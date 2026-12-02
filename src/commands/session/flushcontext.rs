//! Drop a loaded session or object.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Flushes the loaded context at `handle` and returns an empty string.
/// A bad handle or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, handle: &str) -> TpmResult<String> {
    let h = parse_handle(handle)?;
    client.flush_context(h)?;
    Ok(String::new())
}
