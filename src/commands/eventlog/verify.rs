//! Compare a replayed event log with live PCR values.
//!
//! [`verify_eventlog_pcrs`] reads the log, replays every bank, and returns a per-PCR report.

use std::collections::BTreeMap;
use std::path::Path;

use rust_tpm::eventlog::{
    parse, replay, verify_pcr_read, ExpectedPcrs, PcrMatch, PcrReadView, ReplayOptions,
    VerifyReport,
};
use rust_tpm::{Context, DigestList, HashingAlgorithm, PcrReadResponse, PcrSelectionList, Tcti};

use super::format::CliEventLogFormat;
use super::run::hex_bytes;

/// Parses `path`, replays every bank in the log, reads those live PCRs, and compares them.
///
/// # Errors
///
/// File, parse, replay, or live PCR read failures. A mismatch or a PCR absent from
/// the read is also an error; the string is the per-PCR report (it is not a panic).
pub fn verify_eventlog_pcrs<T: Tcti>(
    client: &mut Context<T>,
    path: &Path,
    format: CliEventLogFormat,
) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let log = parse(&bytes, format.to_lib()).map_err(|e| e.to_string())?;
    let expected = replay(&log, &ReplayOptions::default()).map_err(|e| e.to_string())?;
    let view = read_replay_banks(client, &expected)?;
    format_report(&verify_pcr_read(&expected, &view))
}

/// One `PCR_Read` returns at most [`DigestList::MAX`] digests.
fn banks_to_read(expected: &ExpectedPcrs) -> Vec<(u16, Vec<u8>)> {
    let mut by_alg: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    for &(pcr, alg) in expected.digests.keys() {
        by_alg.entry(alg).or_default().push(pcr);
    }
    let mut plan = Vec::new();
    for (alg, mut pcrs) in by_alg {
        pcrs.sort_unstable();
        pcrs.dedup();
        for chunk in pcrs.chunks(DigestList::MAX) {
            plan.push((alg, chunk.to_vec()));
        }
    }
    plan
}

fn bank_hash(alg_id: u16) -> Result<HashingAlgorithm, String> {
    let hash = HashingAlgorithm::try_from(alg_id)
        .map_err(|_| format!("unsupported pcr bank 0x{alg_id:04x}"))?;
    if hash.digest_size() == 0 {
        return Err(format!("unsupported pcr bank 0x{alg_id:04x}"));
    }
    Ok(hash)
}

fn read_replay_banks<T: Tcti>(
    client: &mut Context<T>,
    expected: &ExpectedPcrs,
) -> Result<PcrReadView, String> {
    let mut digests = BTreeMap::new();
    for (alg_id, pcrs) in banks_to_read(expected) {
        let hash = bank_hash(alg_id)?;
        let mut left = pcrs;
        while !left.is_empty() {
            let n = left.len().min(DigestList::MAX);
            let request = left[..n].to_vec();
            let selection =
                PcrSelectionList::from_indices(hash, &request).map_err(|e| e.to_string())?;
            let resp = client.pcr_read(selection).map_err(|e| e.to_string())?;
            let got = absorb(&mut digests, alg_id, &resp)?;
            let before = left.len();
            left.retain(|pcr| !got.contains(pcr));
            if left.len() == before {
                return Err(format!(
                    "PCR_Read returned none of the requested {hash} values"
                ));
            }
        }
    }
    Ok(PcrReadView { digests })
}

fn absorb(
    digests: &mut BTreeMap<(u8, u16), Vec<u8>>,
    want_alg: u16,
    resp: &PcrReadResponse,
) -> Result<Vec<u8>, String> {
    let values = resp.pcr_values.digests();
    let mut index = 0;
    let mut got = Vec::new();
    for sel in resp.pcr_selection_out.selections() {
        let alg = sel.hash().id();
        for pcr in sel.indices() {
            let dig = values
                .get(index)
                .ok_or_else(|| "PCR_Read returned fewer digests than the selection".to_string())?;
            index += 1;
            if alg == want_alg {
                digests.insert((pcr, alg), dig.as_bytes().to_vec());
                got.push(pcr);
            }
        }
    }
    if index != values.len() {
        return Err("PCR_Read returned more digests than the selection".into());
    }
    Ok(got)
}

fn format_report(report: &VerifyReport) -> Result<String, String> {
    if report.results.is_empty() {
        return Ok("pcr verify: match\n".to_string());
    }
    let mut lines = Vec::new();
    let mut matched = true;
    for ((pcr, alg), outcome) in &report.results {
        let name = bank_hash(*alg)
            .map(|h| h.to_string())
            .unwrap_or_else(|_| format!("0x{alg:04x}"));
        match outcome {
            PcrMatch::Match => lines.push(format!("pcr {pcr} {name}: match")),
            PcrMatch::Mismatch { expected, actual } => {
                matched = false;
                lines.push(format!(
                    "pcr {pcr} {name}: mismatch expected={} actual={}",
                    hex_bytes(expected),
                    hex_bytes(actual)
                ));
            }
            PcrMatch::Missing => {
                matched = false;
                lines.push(format!("pcr {pcr} {name}: missing"));
            }
        }
    }
    let text = lines.join("\n");
    if matched {
        Ok(format!("{text}\n"))
    } else {
        Err(text)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Write;
    use std::rc::Rc;

    use rust_tpm::eventlog::{parse, replay, EventLogFormat, ExpectedPcrs, ReplayOptions};
    use rust_tpm::{
        Context, Digest, DigestList, HashingAlgorithm, Marshal, PcrSelectionList, Tcti,
    };

    use super::*;
    use crate::OutputFormat;

    const CC_PCR_READ: u32 = 0x0000_017E;

    type Sent = Rc<RefCell<Vec<Vec<u8>>>>;

    struct RemoveFile(std::path::PathBuf);

    impl Drop for RemoveFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
        sent: Sent,
    }

    impl Tcti for MockTcti {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, rust_tpm::tcti::Error> {
            self.sent.borrow_mut().push(command.to_vec());
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    fn command_code(cmd: &[u8]) -> u32 {
        u32::from_be_bytes(cmd[6..10].try_into().unwrap())
    }

    fn canned_pcr_read(hash: HashingAlgorithm, indices: &[u8], digests: &[&[u8]]) -> Vec<u8> {
        let selection = PcrSelectionList::from_indices(hash, indices).unwrap();
        let values = DigestList::try_from(
            digests
                .iter()
                .map(|d| Digest::try_from(*d).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&selection.to_tpm_bytes());
        body.extend_from_slice(&values.to_tpm_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn responses_for(
        expected: &ExpectedPcrs,
        actual: &BTreeMap<(u8, u16), Vec<u8>>,
    ) -> Vec<Vec<u8>> {
        super::banks_to_read(expected)
            .into_iter()
            .map(|(alg, pcrs)| {
                let hash = HashingAlgorithm::try_from(alg).unwrap();
                let digs: Vec<&[u8]> = pcrs
                    .iter()
                    .map(|pcr| actual[&(*pcr, alg)].as_slice())
                    .collect();
                canned_pcr_read(hash, &pcrs, &digs)
            })
            .collect()
    }

    fn client(responses: Vec<Vec<u8>>) -> (Context<MockTcti>, Sent) {
        let sent = Rc::new(RefCell::new(Vec::new()));
        let tcti = MockTcti {
            responses,
            i: 0,
            sent: Rc::clone(&sent),
        };
        (Context::with_tcti(tcti), sent)
    }

    #[test]
    fn verify_pcrs_mock_match_and_mismatch() {
        let raw = rust_tpm::eventlog::synthetic_cel();
        let path = std::env::temp_dir().join(format!(
            "rust_tpm_eventlog_verify_{}_{:?}.bin",
            std::process::id(),
            std::thread::current().id()
        ));
        let _cleanup = RemoveFile(path.clone());
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&raw)
            .unwrap();

        let parsed = crate::try_parse_cli([
            "rust-tpm-tool",
            "eventlog",
            path.to_str().unwrap(),
            "--format",
            "cel",
            "--verify-pcrs",
        ])
        .unwrap();
        match parsed.cmd {
            crate::Commands::Eventlog {
                verify_pcrs: true,
                replay: false,
                ..
            } => {}
            other => panic!("--verify-pcrs not wired: {other:?}"),
        }
        let plain = crate::try_parse_cli([
            "rust-tpm-tool",
            "eventlog",
            path.to_str().unwrap(),
            "--replay",
        ])
        .unwrap();
        match plain.cmd {
            crate::Commands::Eventlog {
                verify_pcrs: false,
                replay: true,
                ..
            } => {}
            other => panic!("replay flag changed: {other:?}"),
        }

        let replay_out = crate::commands::eventlog::run_eventlog(
            &path,
            CliEventLogFormat::Cel,
            OutputFormat::Json,
            true,
            false,
        )
        .unwrap();
        assert!(replay_out.contains("expected_pcrs"));
        assert!(!replay_out.contains("mismatch"));

        let log = parse(&raw, Some(EventLogFormat::Cel)).unwrap();
        let expected = replay(&log, &ReplayOptions::default()).unwrap();
        assert!(expected.digests.contains_key(&(7, 0x000B)));
        assert!(expected.digests.contains_key(&(7, 0x000C)));

        let (mut ok_client, sent) = client(responses_for(&expected, &expected.digests));
        let out = verify_eventlog_pcrs(&mut ok_client, &path, CliEventLogFormat::Cel).unwrap();
        assert!(out.contains("pcr 7 SHA256: match"));
        assert!(out.contains("pcr 7 SHA384: match"));
        assert!(!out.contains("mismatch"));
        let codes: Vec<u32> = sent.borrow().iter().map(|c| command_code(c)).collect();
        assert_eq!(codes, vec![CC_PCR_READ, CC_PCR_READ]);

        let mut flipped = expected.digests.clone();
        flipped.get_mut(&(7, 0x000B)).unwrap()[0] ^= 0xff;
        let (mut bad_client, _) = client(responses_for(&expected, &flipped));
        let err = verify_eventlog_pcrs(&mut bad_client, &path, CliEventLogFormat::Cel)
            .expect_err("mismatch must be an error, not a panic");
        assert!(err.contains("pcr 7 SHA256: mismatch"));
        assert!(err.contains("expected="));
        assert!(err.contains("actual="));
        assert!(err.contains("pcr 7 SHA384: match"));
    }
}
