//! `makecredential` leaf.

use rust_tpm::{Context, Digest, KeyHandle, Name, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Wraps `credential_hex` for object name `name_hex` under key `handle` and returns the credential blob as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    handle: &str,
    credential_hex: &str,
    name_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let h = parse_handle(handle)?;
    let cred = parse_hex(credential_hex)?;
    let name = parse_hex(name_hex)?;
    let r = client.make_credential(
        KeyHandle::from_tpm(h),
        Digest::try_from(cred)?,
        Name::try_from(name)?,
    )?;
    let out = r.credential_blob.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"blob\":\"{}\"}}\n", hex_bytes(out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(out))),
    }
}
