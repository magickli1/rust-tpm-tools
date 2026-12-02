//! Delete a certificate stored in NV.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Deletes the certificate at NV index `index` and returns an empty string.
/// A bad index or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, index: &str) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    rust_tpm::identity::delete_certificate(client, idx)?;
    Ok(String::new())
}
