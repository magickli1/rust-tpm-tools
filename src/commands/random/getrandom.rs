//! `getrandom` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::hex_bytes;
use crate::OutputFormat;

/// Draws `bytes` of TPM random data and returns them as hex.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    bytes: u16,
    format: OutputFormat,
) -> TpmResult<String> {
    let r = client.get_random(bytes)?;
    let r = r.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"hex\":\"{}\"}}\n", hex_bytes(r))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(r))),
    }
}
