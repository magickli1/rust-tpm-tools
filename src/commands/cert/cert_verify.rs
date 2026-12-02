//! Check a certificate chain without a TPM.
//!
//! [`run`] prints success only when the path verifies.

use std::path::PathBuf;

use rust_tpm::Result as TpmResult;

use crate::OutputFormat;

fn read_pem_list(comma_paths: &str) -> TpmResult<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for p in comma_paths.split(',') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let bytes = std::fs::read(p).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
        out.push(rust_tpm::identity::pem_to_der(&bytes)?);
    }
    Ok(out)
}

/// Verifies PEM `leaf` against comma-separated `anchors` and optional `intermediates` at `time` (or the certificate's midpoint).
/// Returns a success line, or an error if a file is unreadable or the path does not verify. This does not open a TPM.
pub fn run(
    leaf: &PathBuf,
    anchors: &str,
    intermediates: &str,
    time: Option<i64>,
    format: OutputFormat,
) -> TpmResult<String> {
    let leaf_b = std::fs::read(leaf).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let leaf_der = rust_tpm::identity::pem_to_der(&leaf_b)?;
    let anchor_ders = read_pem_list(anchors)?;
    let inter_ders = if intermediates.is_empty() {
        Vec::new()
    } else {
        read_pem_list(intermediates)?
    };
    let verify_time = time.unwrap_or_else(|| {
        rust_tpm::identity::parse_certificate_summary(&leaf_der)
            .map(|s| (s.not_before_unix + s.not_after_unix) / 2)
            .unwrap_or(0)
    });
    let anchor_refs: Vec<&[u8]> = anchor_ders.iter().map(|v| v.as_slice()).collect();
    let inter_refs: Vec<&[u8]> = inter_ders.iter().map(|v| v.as_slice()).collect();
    rust_tpm::identity::verify_cert_path(&leaf_der, &inter_refs, &anchor_refs, verify_time)
        .map_err(|e| rust_tpm::Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: e.as_str(),
        })?;
    match format {
        OutputFormat::Json => Ok("{\"ok\":true}\n".into()),
        OutputFormat::Human => Ok("ok\n".into()),
    }
}
