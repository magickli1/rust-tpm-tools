//! `acgetcapability` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;
use crate::OutputFormat;

/// Reads `count` capability records of `capability` from attached component `ac` and returns them as JSON or human text.
/// A bad component handle or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    ac: &str,
    capability: u32,
    count: u32,
    format: OutputFormat,
) -> TpmResult<String> {
    let ac = parse_handle(ac)?;
    let response = client.ac_get_capability(ac, capability, count)?;
    let more = response.more_data;
    let caps = response.capabilities_data;
    match format {
        OutputFormat::Json => {
            let entries: Vec<String> = caps
                .iter()
                .map(|entry| format!("{{\"tag\":{},\"data\":{}}}", entry.tag, entry.data))
                .collect();
            Ok(format!(
                "{{\"moreData\":{},\"capabilities\":[{}]}}\n",
                more,
                entries.join(",")
            ))
        }
        OutputFormat::Human => {
            let mut out = format!("moreData={more}\n");
            for entry in caps {
                out.push_str(&format!("tag={} data={}\n", entry.tag, entry.data));
            }
            Ok(out)
        }
    }
}
