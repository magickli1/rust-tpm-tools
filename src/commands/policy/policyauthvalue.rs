//! Require an object's auth value in a policy session.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, PolicySession, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Extends policy session `session` so the next use must present the object auth value, and returns an empty string.
/// A bad session handle or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, session: &str) -> TpmResult<String> {
    let s = parse_handle(session)?;
    client.policy_auth_value(PolicySession::new(s)?)?;
    Ok(String::new())
}
