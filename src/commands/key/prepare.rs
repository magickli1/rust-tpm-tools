//! Create or reload an identity key, optionally checking a certificate.
//!
//! [`run`] returns the handle and whether the key was persisted.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::commands::key::{parse_identity_kind, read_pem_list};
use crate::OutputFormat;

/// Creates or reloads identity `kind`, optionally persisting it and checking `cert` against `anchors` and `intermediates` at `time`.
/// Returns the handle and persist flag. A bad kind, unreadable PEM, a failed chain check, or a TPM error is returned.
#[allow(clippy::too_many_arguments, reason = "argv fields map 1:1")]
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    kind: &str,
    persist: bool,
    cert: &Option<PathBuf>,
    anchors: &str,
    intermediates: &str,
    time: Option<i64>,
    format: OutputFormat,
) -> TpmResult<String> {
    let k = parse_identity_kind(kind)?;
    let cert_bytes = match cert {
        Some(path) => Some(std::fs::read(path).map_err(|e| rust_tpm::Error::Tcti { source: e })?),
        None => None,
    };
    let anchor_ders = if anchors.is_empty() {
        Vec::new()
    } else {
        read_pem_list(anchors)?
    };
    let inter_ders = if intermediates.is_empty() {
        Vec::new()
    } else {
        read_pem_list(intermediates)?
    };
    let anchor_refs: Vec<&[u8]> = anchor_ders.iter().map(|v| v.as_slice()).collect();
    let inter_refs: Vec<&[u8]> = inter_ders.iter().map(|v| v.as_slice()).collect();
    let verify_time = time.unwrap_or_else(|| {
        cert_bytes
            .as_ref()
            .and_then(|b| rust_tpm::identity::pem_to_der(b).ok())
            .and_then(|d| rust_tpm::identity::parse_certificate_summary(&d).ok())
            .map(|s| (s.not_before_unix + s.not_after_unix) / 2)
            .unwrap_or(0)
    });
    let ready = rust_tpm::prepare_identity_ecc(
        client,
        k,
        cert_bytes.as_deref(),
        &anchor_refs,
        &inter_refs,
        verify_time,
        if persist {
            rust_tpm::IdentityPersist::Persist
        } else {
            rust_tpm::IdentityPersist::Transient
        },
    )?;
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"persisted\":{}}}\n",
            ready.handle, ready.persisted
        )),
        OutputFormat::Human => Ok(format!(
            "handle=0x{:08x} persisted={}\n",
            ready.handle, ready.persisted
        )),
    }
}
