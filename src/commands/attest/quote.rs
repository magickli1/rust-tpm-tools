//! `quote` leaf.

use rust_tpm::{
    types::Data, Context, HashingAlgorithm, KeyHandle, Marshal, Result as TpmResult,
    SignatureScheme, Tcti,
};

use crate::parse::{hex_bytes, parse_handle, parse_hex, parse_pcr_list};
use crate::OutputFormat;

/// Signs PCR selection `pcrs` with key `key` and nonce `nonce_hex` (ECDSA SHA-256) and returns the quote and signature as hex.
/// A bad key, bad hex, a bad PCR list, or a TPM rejection is an error. An empty nonce is allowed.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    nonce_hex: &str,
    pcrs: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let nonce = if nonce_hex.is_empty() {
        Vec::new()
    } else {
        parse_hex(nonce_hex)?
    };
    let selection = parse_pcr_list(pcrs)?;
    let q = client.quote(
        KeyHandle::from_tpm(key),
        Data::try_from(nonce.as_slice())?,
        SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
        selection,
    )?;
    let mut out = q.quoted.as_bytes().to_vec();
    out.extend_from_slice(&q.signature.to_tpm_bytes());
    match format {
        OutputFormat::Json => Ok(format!("{{\"quote\":\"{}\"}}\n", hex_bytes(&out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&out))),
    }
}
