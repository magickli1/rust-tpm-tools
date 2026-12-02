//! Bind a policy session to a command-parameter hash.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, Digest, PolicySession, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_hex};

/// Extends policy session `session` with the command-parameter hash `cp_hash_hex` and returns an empty string.
/// Bad hex, a bad session handle, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    session: &str,
    cp_hash_hex: &str,
) -> TpmResult<String> {
    let s = parse_handle(session)?;
    let digest = parse_hex(cp_hash_hex)?;
    client.policy_cp_hash(PolicySession::new(s)?, Digest::try_from(digest)?)?;
    Ok(String::new())
}
