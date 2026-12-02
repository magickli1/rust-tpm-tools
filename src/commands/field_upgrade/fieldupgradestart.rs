//! `fieldupgradestart` leaf.

use rust_tpm::{
    AuthHandle, Context, Digest, KeyHandle, Result as TpmResult, Signature, Tcti, Unmarshal,
};

use crate::parse::{parse_handle, parse_hex};

/// Starts a field upgrade authorized by `authorization`, checked with key `key`, digest `digest_hex`, and signature `signature_hex`, and returns an empty string.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    authorization: &str,
    key: &str,
    digest_hex: &str,
    signature_hex: &str,
) -> TpmResult<String> {
    let authorization = parse_handle(authorization)?;
    let key = parse_handle(key)?;
    let digest = parse_hex(digest_hex)?;
    let signature = parse_hex(signature_hex)?;
    client.field_upgrade_start(
        AuthHandle::try_from(authorization)?,
        KeyHandle::from_tpm(key),
        Digest::try_from(digest)?,
        Signature::from_tpm_bytes(&signature).map_err(rust_tpm::Error::from)?,
    )?;
    Ok(String::new())
}
