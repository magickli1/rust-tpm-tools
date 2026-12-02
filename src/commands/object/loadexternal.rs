//! Load a public blob, and an optional private blob, into a hierarchy.
//!
//! [`run`] returns the new handle and name.

use std::path::PathBuf;

use rust_tpm::{Context, Hierarchy, Public, Result as TpmResult, Sensitive, Tcti};

use crate::parse::{hex_bytes, parse_handle};
use crate::OutputFormat;

/// Loads `public` (and `private` when set) into `hierarchy` and returns the handle and name.
/// A bad hierarchy, an unreadable file, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    hierarchy: &str,
    public: &PathBuf,
    private: Option<&PathBuf>,
    format: OutputFormat,
) -> TpmResult<String> {
    let hierarchy = parse_handle(hierarchy)?;
    let pub_b = std::fs::read(public).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let in_private = match private {
        Some(p) => {
            let b = std::fs::read(p).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
            if b.is_empty() {
                Sensitive::default()
            } else {
                Sensitive::try_from(b.as_slice())?
            }
        }
        None => Sensitive::default(),
    };
    let r = client.load_external(
        in_private,
        Public::from_tpm2b_bytes(&pub_b)?,
        Hierarchy::try_from(hierarchy)?,
    )?;
    let handle = r.object_handle.value();
    let name = r.name.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"name\":\"{}\"}}\n",
            handle,
            hex_bytes(name)
        )),
        OutputFormat::Human => Ok(format!(
            "handle=0x{:08x} name={}\n",
            handle,
            hex_bytes(name)
        )),
    }
}
