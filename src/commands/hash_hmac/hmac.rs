//! `hmac` leaf.

use rust_tpm::{Context, HashingAlgorithm, KeyHandle, MaxBuffer, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Computes HMAC-SHA256 of `data_hex` with keyed object `key` and returns the MAC as hex.
/// A bad key, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    data_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let data = parse_hex(data_hex)?;
    let mac = client.hmac(
        KeyHandle::from_tpm(key),
        MaxBuffer::try_from(data.as_slice())?,
        HashingAlgorithm::Sha256,
    )?;
    match format {
        OutputFormat::Json => Ok(format!("{{\"hmac\":\"{}\"}}\n", hex_bytes(mac.as_bytes()))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(mac.as_bytes()))),
    }
}
