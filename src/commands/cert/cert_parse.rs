//! Summarize an X.509 PEM file without a TPM.
//!
//! [`run`] prints subject, issuer, and validity.

use std::path::Path;

use rust_tpm::Result as TpmResult;

use crate::OutputFormat;

/// Parses the X.509 PEM at `file` and returns subject, issuer, and validity as JSON or human text.
/// An unreadable file or a certificate that cannot be parsed is an error. This does not open a TPM.
pub fn run(file: &Path, format: OutputFormat) -> TpmResult<String> {
    let bytes = std::fs::read(file).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let der = rust_tpm::identity::pem_to_der(&bytes)?;
    let s = rust_tpm::identity::parse_certificate_summary(&der)?;
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"subject\":\"{}\",\"issuer\":\"{}\",\"not_before\":{},\"not_after\":{}}}\n",
            s.subject, s.issuer, s.not_before_unix, s.not_after_unix
        )),
        OutputFormat::Human => Ok(format!(
            "subject={}\nissuer={}\nnot_before={}\nnot_after={}\n",
            s.subject, s.issuer, s.not_before_unix, s.not_after_unix
        )),
    }
}
