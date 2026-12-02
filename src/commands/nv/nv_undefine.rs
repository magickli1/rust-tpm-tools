//! Remove an NV index.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, NvIndexHandle, Provision, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Removes NV index `index` and returns an empty string.
/// A bad index or a rejected removal is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, index: &str) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    client.nv_undefine_space(Provision::Owner, NvIndexHandle::new(idx)?)?;
    Ok(String::new())
}
