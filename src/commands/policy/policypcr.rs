//! Bind a policy session to selected PCR values.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, Digest, PolicySession, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_pcr_list};

/// Extends policy session `session` with the current values of PCR selection `pcrs` and returns an empty string.
/// A bad session, a bad PCR list, or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, session: &str, pcrs: &str) -> TpmResult<String> {
    let s = parse_handle(session)?;
    let selection = parse_pcr_list(pcrs)?;
    client.policy_pcr(PolicySession::new(s)?, Digest::default(), selection)?;
    Ok(String::new())
}
