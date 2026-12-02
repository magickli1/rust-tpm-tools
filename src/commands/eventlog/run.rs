//! Parse an event log and optionally replay PCR digests.
//!
//! [`run_eventlog`] does not open a TPM. Explanation mode does not read the file.

use std::path::Path;

use rust_tpm::eventlog::{log_to_human_lines, log_to_json, parse, replay};

use crate::OutputFormat;

use super::explain::explain_eventlog;
use super::format::CliEventLogFormat;

pub(crate) fn hex_bytes(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Parses `path` as `format` and returns events as JSON or human text, a PCR replay when `replay_pcrs` is set, or a dry-run plan when `explain` is set.
/// A missing file, a parse failure, or a replay failure is an error string. Explanation does not read the file or open a TPM.
pub fn run_eventlog(
    path: &Path,
    format: CliEventLogFormat,
    output: OutputFormat,
    replay_pcrs: bool,
    explain: bool,
) -> Result<String, String> {
    if explain {
        return Ok(explain_eventlog(path, format, replay_pcrs));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let log = parse(&bytes, format.to_lib()).map_err(|e| e.to_string())?;
    if replay_pcrs {
        let pcrs = replay(&log, &Default::default()).map_err(|e| e.to_string())?;
        let v = serde_json::json!({
            "format": format!("{:?}", log.format()).to_lowercase(),
            "expected_pcrs": pcrs.digests.iter().map(|((pcr, alg), d)| {
                serde_json::json!({ "pcr": pcr, "algorithm": alg, "digest": hex_bytes(d) })
            }).collect::<Vec<_>>(),
        });
        return Ok(format!(
            "{}\n",
            serde_json::to_string(&v).map_err(|e| e.to_string())?
        ));
    }
    match output {
        OutputFormat::Json => {
            let v = log_to_json(&log);
            Ok(format!(
                "{}\n",
                serde_json::to_string(&v).map_err(|e| e.to_string())?
            ))
        }
        OutputFormat::Human => {
            let lines = log_to_human_lines(&log);
            Ok(format!("{}\n", lines.join("\n")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_tpm::eventlog::synthetic_cel;
    use std::io::Write;

    #[test]
    fn explain_json_without_reading_file() {
        let out = run_eventlog(
            Path::new("/nope"),
            CliEventLogFormat::Auto,
            OutputFormat::Json,
            true,
            true,
        )
        .unwrap();
        assert!(out.contains("\"command\":\"eventlog\""));
    }

    #[test]
    fn replay_cel_tempfile() {
        let path =
            std::env::temp_dir().join(format!("rust_tpm_eventlog_cel_{}.bin", std::process::id()));
        let raw = synthetic_cel();
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&raw)
            .unwrap();
        let out = run_eventlog(
            &path,
            CliEventLogFormat::Cel,
            OutputFormat::Json,
            true,
            false,
        )
        .unwrap();
        assert!(out.contains("expected_pcrs"));
        let human = run_eventlog(
            &path,
            CliEventLogFormat::Auto,
            OutputFormat::Human,
            false,
            false,
        )
        .unwrap();
        assert!(!human.is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
