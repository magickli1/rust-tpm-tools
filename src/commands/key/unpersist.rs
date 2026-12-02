//! Drop a persisted identity handle.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::commands::key::parse_identity_kind;

/// Removes the persisted identity named by `kind` and returns an empty string.
/// An unknown kind or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, kind: &str) -> TpmResult<String> {
    let k = parse_identity_kind(kind)?;
    rust_tpm::unpersist_identity(client, k)?;
    Ok(String::new())
}
