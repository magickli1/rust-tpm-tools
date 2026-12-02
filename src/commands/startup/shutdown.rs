//! `shutdown` leaf.

use rust_tpm::{Context, Result as TpmResult, StartupType, Tcti};

/// Shuts the TPM down in the clear state and returns an empty string.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>) -> TpmResult<String> {
    client.shutdown(StartupType::Clear)?;
    Ok(String::new())
}
