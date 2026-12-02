//! `getsessionauditdigest` leaf.

use rust_tpm::Marshal;
use rust_tpm::{
    AuthHandle, Context, Data, HashingAlgorithm, KeyHandle, Result as TpmResult, SessionHandle,
    SignatureScheme, Tcti,
};

use crate::parse::{hex_bytes, parse_handle, parse_hex, parse_optional_handle};
use crate::OutputFormat;

/// Signs the audit digest of session `session` with privacy handle `privacy` and optional signing key `sign`, bound to `qualifying_hex`, and returns it as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    privacy: &str,
    sign: &str,
    session: &str,
    qualifying_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let privacy = parse_handle(privacy)?;
    let sign = parse_optional_handle(sign)?;
    let session = parse_handle(session)?;
    let qualifying = parse_hex(qualifying_hex)?;
    let r = client.get_session_audit_digest(
        AuthHandle::try_from(privacy)?,
        sign.map(KeyHandle::from_tpm),
        SessionHandle::from_tpm(session),
        Data::try_from(qualifying.as_slice())?,
        SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
    )?;
    let mut out = r.audit_info.as_bytes().to_vec();
    out.extend_from_slice(&r.signature.to_tpm_bytes());
    match format {
        OutputFormat::Json => Ok(format!("{{\"audit\":\"{}\"}}\n", hex_bytes(&out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&out))),
    }
}
