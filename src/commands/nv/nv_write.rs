//! Write hex bytes to an NV index.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, MaxNvBuffer, NvAuth, NvIndexHandle, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_hex};

/// Writes `data_hex` to NV index `index` and returns an empty string.
/// Bad hex, a bad index, or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, index: &str, data_hex: &str) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let data = parse_hex(data_hex)?;
    client.nv_write(
        NvAuth::Owner,
        NvIndexHandle::new(idx)?,
        MaxNvBuffer::try_from(data.as_slice())?,
        0,
    )?;
    Ok(String::new())
}
