//! `selftest` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

/// Runs a TPM self-test, full when `full` is set, and returns an empty string.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, full: bool) -> TpmResult<String> {
    client.self_test(full)?;
    Ok(String::new())
}
