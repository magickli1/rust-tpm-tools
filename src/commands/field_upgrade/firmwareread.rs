//! `firmwareread` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::hex_bytes;
use crate::OutputFormat;

/// Reads firmware bytes at `sequence_number` and returns them as hex.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    sequence_number: u32,
    format: OutputFormat,
) -> TpmResult<String> {
    let out = client.firmware_read(sequence_number)?;
    let out = out.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"data\":\"{}\"}}\n", hex_bytes(out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(out))),
    }
}
