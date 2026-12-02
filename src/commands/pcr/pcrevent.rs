//! Extend a PCR with raw event bytes.
//!
//! [`run`] returns the new digests as hex.

use rust_tpm::types::Event;
use rust_tpm::{Context, PcrHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_hex};
use crate::OutputFormat;

/// Extends PCR `pcr` with the event bytes in `data_hex` and returns the new digests as hex.
/// Bad hex, a bad index, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    pcr: u8,
    data_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let data = parse_hex(data_hex)?;
    let d = client.pcr_event(PcrHandle::pcr(pcr)?, Event::try_from(data.as_slice())?)?;
    let digests = d
        .values()
        .first()
        .map(|t| t.digest().as_bytes().to_vec())
        .ok_or(rust_tpm::Error::InvalidInput {
            reason: "PCR_Event response contained no digests",
        })?;
    match format {
        OutputFormat::Json => Ok(format!("{{\"digests\":\"{}\"}}\n", hex_bytes(&digests))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&digests))),
    }
}
