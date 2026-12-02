//! `activatecredential` leaf.

use rust_tpm::{Context, EncryptedSecret, IdObject, KeyHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Unwraps credential blob `blob_hex` and secret `secret_hex` with handles `activate` and `key`, and returns the recovered credential as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    activate: &str,
    key: &str,
    blob_hex: &str,
    secret_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let a = parse_handle(activate)?;
    let k = parse_handle(key)?;
    let blob = parse_hex(blob_hex)?;
    let secret = parse_hex(secret_hex)?;
    let info = client.activate_credential(
        KeyHandle::from_tpm(a),
        KeyHandle::from_tpm(k),
        IdObject::try_from(blob.as_slice())?,
        EncryptedSecret::try_from(secret.as_slice())?,
    )?;
    let info = info.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"cert_info\":\"{}\"}}\n", hex_bytes(info))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(info))),
    }
}
