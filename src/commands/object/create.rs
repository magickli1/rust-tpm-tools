//! Create an ECC storage child under an existing parent.
//!
//! [`run`] writes private and public blobs when asked and returns their lengths.

use std::path::PathBuf;

use rust_tpm::{
    Context, Data, EccCurve, KeyHandle, PcrSelectionList, PublicBuilder, Result as TpmResult,
    SensitiveCreate, Tcti,
};

use crate::cli::args::handle::ObjectRef;
use crate::OutputFormat;

/// Creates an ECC storage child under `parent`, writes private and public blobs when those paths are set, and returns their lengths as JSON or human text.
/// A bad parent, a TPM rejection, or a failed write is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    parent: &ObjectRef,
    private_out: Option<&PathBuf>,
    public_out: Option<&PathBuf>,
    format: OutputFormat,
) -> TpmResult<String> {
    let parent = parent.resolve(client)?;
    let r = client.create(
        KeyHandle::from_tpm(parent),
        SensitiveCreate::default(),
        PublicBuilder::ecc_storage(EccCurve::NistP256)?,
        Data::default(),
        PcrSelectionList::default(),
    )?;
    let priv_b = r.out_private.as_bytes().to_vec();
    let pub_b = r.out_public.to_tpm2b_bytes();
    if let Some(path) = private_out {
        crate::formats::context::write_owner_only(path, &priv_b)?;
    }
    if let Some(path) = public_out {
        std::fs::write(path, &pub_b).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    }
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"private_len\":{},\"public_len\":{}}}\n",
            priv_b.len(),
            pub_b.len()
        )),
        OutputFormat::Human => Ok(format!(
            "private_len={} public_len={}\n",
            priv_b.len(),
            pub_b.len()
        )),
    }
}
