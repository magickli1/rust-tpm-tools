//! `certify` leaf.

use rust_tpm::Marshal;
use rust_tpm::{
    Context, Data, HashingAlgorithm, KeyHandle, ObjectHandle, Result as TpmResult, SignatureScheme,
    Tcti,
};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Attests object `object` with signing key `key` and qualifying data `qualifying_hex` (empty is allowed), and returns the attestation as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    object: &str,
    key: &str,
    qualifying_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let o = parse_handle(object)?;
    let k = parse_handle(key)?;
    let q = if qualifying_hex.is_empty() {
        Vec::new()
    } else {
        parse_hex(qualifying_hex)?
    };
    let r = client.certify(
        ObjectHandle::from(o),
        Some(KeyHandle::from_tpm(k)),
        Data::try_from(q.as_slice())?,
        SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
    )?;
    let mut out = r.certify_info.as_bytes().to_vec();
    out.extend_from_slice(&r.signature.to_tpm_bytes());
    match format {
        OutputFormat::Json => Ok(format!("{{\"certify\":\"{}\"}}\n", hex_bytes(&out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&out))),
    }
}
