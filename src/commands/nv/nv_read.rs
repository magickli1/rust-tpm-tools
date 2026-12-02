//! Read bytes from an NV index.
//!
//! [`run`] returns those bytes as hex.

use rust_tpm::{Context, NvAuth, NvIndexHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle};
use crate::OutputFormat;

/// Reads `size` bytes from the start of NV index `index` and returns them as hex, JSON or plain.
/// A bad index or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    index: &str,
    size: u16,
    format: OutputFormat,
) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let data = client.nv_read(NvAuth::Owner, NvIndexHandle::new(idx)?, size, 0)?;
    let data = data.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"hex\":\"{}\"}}\n", hex_bytes(data))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(data))),
    }
}
