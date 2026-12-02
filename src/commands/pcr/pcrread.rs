//! Read PCR digests for a selection.
//!
//! [`run`] returns one digest per selected PCR. A bank prefix defaults to SHA-256.

use std::collections::HashMap;

use rust_tpm::types::constants::TPM_CC_PCR_READ;
use rust_tpm::{
    Context, Digest, Error, HashingAlgorithm, PcrReadResponse, PcrSelectionList, PcrSlot,
    Result as TpmResult, Tcti,
};

use crate::parse::{hex_bytes, parse_pcr_list};
use crate::OutputFormat;

type Pcr = (HashingAlgorithm, u8);

/// Reads the PCR selection in `pcrs` (SHA-256 when a bank prefix is omitted) and returns one digest per PCR as JSON or human text.
/// An invalid selection, PCR values that change between pages, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    pcrs: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let selection = parse_pcr_list(pcrs)?;
    let requested: Vec<_> = selected_pcrs(&selection).collect();
    let mut remaining = selection;
    let mut values = HashMap::with_capacity(requested.len());
    let mut update_counter = None;
    while !remaining.is_empty() {
        let response = client.pcr_read(remaining.clone())?;
        if update_counter.is_some_and(|counter| counter != response.pcr_update_counter) {
            return Err(invalid_response("PCRs changed between PCR_Read replies"));
        }
        update_counter = Some(response.pcr_update_counter);
        let pending = collect_page(&remaining, &response, &mut values)?;
        remaining = pending;
    }

    let legacy_human = requested
        .iter()
        .all(|(bank, _)| *bank == HashingAlgorithm::Sha256);
    let mut json = Vec::new();
    let mut human = String::new();
    for (bank, index) in requested {
        let digest = hex_bytes(values[&(bank, index)].as_bytes());
        let bank = bank.to_string().to_ascii_lowercase();
        match format {
            OutputFormat::Json => json.push(serde_json::json!({
                "bank": bank,
                "pcr": index,
                "digest": digest,
            })),
            OutputFormat::Human if legacy_human => {
                human.push_str(&format!("pcr{index}: {digest}\n"));
            }
            OutputFormat::Human => {
                human.push_str(&format!("{bank}:pcr{index}: {digest}\n"));
            }
        }
    }
    match format {
        OutputFormat::Json => Ok(format!("{}\n", serde_json::Value::Array(json))),
        OutputFormat::Human => Ok(human),
    }
}

fn selected_pcrs(selection: &PcrSelectionList) -> impl Iterator<Item = Pcr> + '_ {
    selection
        .selections()
        .iter()
        .flat_map(|bank| bank.indices().into_iter().map(|index| (bank.hash(), index)))
}

fn invalid_response(reason: &'static str) -> Error {
    Error::ResponseUnverified {
        command: TPM_CC_PCR_READ.into(),
        created_handle: None,
        reason,
    }
}

fn collect_page(
    remaining: &PcrSelectionList,
    response: &PcrReadResponse,
    values: &mut HashMap<Pcr, Digest>,
) -> TpmResult<PcrSelectionList> {
    let returned: Vec<_> = selected_pcrs(&response.pcr_selection_out).collect();
    let digests = response.pcr_values.digests();
    if returned.len() != digests.len() {
        return Err(invalid_response(
            "PCR_Read selection and digest counts differ",
        ));
    }
    if returned.is_empty() {
        return Err(Error::InvalidInput {
            reason: "requested PCRs are unavailable in the selected banks",
        });
    }

    let pending: Vec<_> = selected_pcrs(remaining).collect();
    for (pcr, digest) in returned.into_iter().zip(digests) {
        if !pending.contains(&pcr) || values.contains_key(&pcr) {
            return Err(invalid_response(
                "PCR_Read returned an unexpected or duplicate PCR",
            ));
        }
        if digest.as_bytes().len() != pcr.0.digest_size() {
            return Err(invalid_response(
                "PCR_Read digest size does not match its bank",
            ));
        }
        values.insert(pcr, digest.clone());
    }

    let mut builder = PcrSelectionList::builder();
    for bank in remaining.selections() {
        let slots = bank
            .indices()
            .into_iter()
            .filter(|index| !values.contains_key(&(bank.hash(), *index)))
            .map(PcrSlot::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        if !slots.is_empty() {
            builder = builder.with_selection(bank.hash(), &slots);
        }
    }
    Ok(builder.build()?)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use rust_tpm::{DigestList, Marshal};

    use super::*;

    struct MockTcti(VecDeque<Vec<u8>>);

    impl Tcti for MockTcti {
        fn transmit(&mut self, _: &[u8]) -> Result<Vec<u8>, rust_tpm::tcti::Error> {
            Ok(self.0.pop_front().expect("unexpected TPM command"))
        }
    }

    fn page(counter: u32, indices: &[u8], digest_count: usize) -> Vec<u8> {
        let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, indices).unwrap();
        let digests = DigestList::try_from(vec![
            Digest::try_from(&[0u8; 32][..]).unwrap();
            digest_count
        ])
        .unwrap();
        let mut body = counter.to_be_bytes().to_vec();
        body.extend(selection.to_tpm_bytes());
        body.extend(digests.to_tpm_bytes());
        let mut response = 0x8001u16.to_be_bytes().to_vec();
        response.extend(((10 + body.len()) as u32).to_be_bytes());
        response.extend(0u32.to_be_bytes());
        response.extend(body);
        response
    }

    #[test]
    fn rejects_inconsistent_pcr_reads() {
        for (responses, expected) in [
            (
                VecDeque::from([page(1, &[0], 1), page(2, &[1], 1)]),
                "PCRs changed between PCR_Read replies",
            ),
            (
                VecDeque::from([page(1, &[0, 1], 1)]),
                "PCR_Read selection and digest counts differ",
            ),
            (
                VecDeque::from([page(1, &[0], 1), page(1, &[0], 1)]),
                "PCR_Read returned an unexpected or duplicate PCR",
            ),
        ] {
            let mut ctx = Context::with_tcti(MockTcti(responses));
            let err = run(&mut ctx, "0,1", OutputFormat::Json).unwrap_err();
            assert!(matches!(err, Error::ResponseUnverified { reason, .. } if reason == expected));
        }
    }
}
