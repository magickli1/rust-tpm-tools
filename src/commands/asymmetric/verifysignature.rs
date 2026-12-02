//! `verifysignature` leaf.

use rust_tpm::Marshal;
use rust_tpm::{Context, Digest, KeyHandle, Result as TpmResult, Signature, Tcti, Unmarshal};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Checks `signature_hex` over `digest_hex` with key `key` and returns the verification ticket as hex.
/// A bad key, bad hex, or a rejected signature is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    digest_hex: &str,
    signature_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let digest = parse_hex(digest_hex)?;
    let signature = parse_hex(signature_hex)?;
    let sig = Signature::from_tpm_bytes(&signature).map_err(rust_tpm::Error::from)?;
    let ticket =
        client.verify_signature(KeyHandle::from_tpm(key), Digest::try_from(digest)?, sig)?;
    let ticket = ticket.to_tpm_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"ticket\":\"{}\"}}\n", hex_bytes(&ticket))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&ticket))),
    }
}
