//! Load a child from private and public blob files.
//!
//! [`run`] can save a native context file and returns the new handle and name.

use std::path::PathBuf;

use rust_tpm::{Context, KeyHandle, Private, Public, Result as TpmResult, Tcti};

use crate::cli::args::handle::ObjectRef;
use crate::formats::context;
use crate::parse::hex_bytes;
use crate::OutputFormat;

/// Loads `private` and `public` under `parent`, optionally saving a native context file, and returns the handle and name.
/// A bad parent, an unreadable file, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    parent: &ObjectRef,
    private: &PathBuf,
    public: &PathBuf,
    context_out: Option<&PathBuf>,
    format: OutputFormat,
) -> TpmResult<String> {
    let parent = parent.resolve(client)?;
    let priv_b = std::fs::read(private).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let pub_b = std::fs::read(public).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let loaded = client.load(
        KeyHandle::from_tpm(parent),
        Private::try_from(priv_b.as_slice())?,
        Public::from_tpm2b_bytes(&pub_b)?,
    )?;
    let handle = loaded.object_handle.value();
    let name = loaded.name.as_bytes().to_vec();
    if let Some(path) = context_out {
        context::save_object(client, handle, path)?;
    }
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"name\":\"{}\"}}\n",
            handle,
            hex_bytes(&name)
        )),
        OutputFormat::Human => Ok(format!(
            "handle=0x{:08x} name={}\n",
            handle,
            hex_bytes(&name)
        )),
    }
}
