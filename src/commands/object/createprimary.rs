//! Create a hierarchy primary from a named profile.
//!
//! [`run`] can save the new object as a native context file and returns its handle.

use std::path::PathBuf;

use rust_tpm::{
    Auth, Context, Data, Hierarchy, PcrSelectionList, PrimaryTemplate, Result as TpmResult,
    SensitiveCreate, SensitiveData, Tcti,
};

use crate::cli::args::auth::ObjectAuthArgs;
use crate::formats::context;
use crate::OutputFormat;

fn parse_profile(name: &str) -> Option<(Hierarchy, PrimaryTemplate, &'static str)> {
    match name {
        "ecc-storage" | "nv-ordinary" => {
            Some((Hierarchy::Owner, PrimaryTemplate::EccStorage, "ecc-storage"))
        }
        "rsa-storage" => Some((Hierarchy::Owner, PrimaryTemplate::RsaStorage, "rsa-storage")),
        "ecc-signing" => Some((
            Hierarchy::Endorsement,
            PrimaryTemplate::IakEcc,
            "ecc-signing",
        )),
        _ => None,
    }
}

/// Creates a primary from `profile` (`ecc-storage`, `rsa-storage`, or `ecc-signing`) with `auth`, and saves a native context file when `context_out` is set.
/// Returns the handle and profile name. An unknown profile, a bad auth, or a TPM error is returned.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    profile: &str,
    auth: &ObjectAuthArgs,
    context_out: Option<&PathBuf>,
    format: OutputFormat,
) -> TpmResult<String> {
    let secret = auth.read_secret()?;
    let (hierarchy, template, profile_name) =
        parse_profile(profile).ok_or(rust_tpm::Error::InvalidInput {
            reason: "unknown profile (try ecc-storage|rsa-storage|ecc-signing)",
        })?;
    let resp = client.create_primary(
        hierarchy,
        SensitiveCreate::new(Auth::try_from(secret)?, SensitiveData::default()),
        template.to_public()?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let handle = resp.object_handle.value();
    if let Some(path) = context_out {
        context::save_object(client, handle, path)?;
    }
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"profile\":\"{}\"}}\n",
            handle, profile_name
        )),
        OutputFormat::Human => Ok(format!(
            "handle=0x{:08x} profile={}\n",
            handle, profile_name
        )),
    }
}
