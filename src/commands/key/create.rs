//! Create a temporary endorsement, attestation, or IDevID primary.
//!
//! [`run`] can persist it and returns the handle.

use rust_tpm::{Context, IdentityKind, Result as TpmResult, Tcti};

use crate::commands::key::{
    default_persistent_handle, parse_identity_kind, require_ecc_p256_profile,
};
use crate::OutputFormat;

/// Creates a temporary ECC P-256 identity primary for `kind` when `profile` is `ecc-p256`, persists it when `persist` is set, and returns the handle and whether it was persisted.
/// An unknown kind, any other profile, or a TPM error is returned.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    kind: &str,
    profile: &str,
    persist: bool,
    format: OutputFormat,
) -> TpmResult<String> {
    require_ecc_p256_profile(profile)?;
    let k = parse_identity_kind(kind)?;
    let persist_to = if persist {
        Some(default_persistent_handle(k))
    } else {
        None
    };
    let (handle, persisted) = match k {
        IdentityKind::EkEcc => rust_tpm::identity::create_ek_ecc(client, persist_to)?,
        IdentityKind::IakEcc => rust_tpm::identity::create_iak_ecc(client, persist_to)?,
        IdentityKind::IdevidEcc => rust_tpm::identity::create_idevid_ecc(client, persist_to)?,
    };
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"persisted\":{}}}\n",
            handle, persisted
        )),
        OutputFormat::Human => Ok(format!("handle=0x{:08x} persisted={}\n", handle, persisted)),
    }
}
