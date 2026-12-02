//! Store a PEM or DER X.509 certificate in NV.
//!
//! [`run`] prints nothing on success.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Stores the PEM or DER certificate in `file` at NV index `index` and returns an empty string.
/// An unreadable file, a bad index, or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, index: &str, file: &PathBuf) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let bytes = std::fs::read(file).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    rust_tpm::identity::write_certificate_der(client, idx, &bytes)?;
    Ok(String::new())
}
