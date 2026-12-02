//! `actsettimeout` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Sets the start timeout of authenticated countdown timer `act` to `start_timeout` and returns an empty string.
/// A bad timer handle or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, act: &str, start_timeout: u32) -> TpmResult<String> {
    let act = parse_handle(act)?;
    client.act_set_timeout(act, start_timeout)?;
    Ok(String::new())
}
