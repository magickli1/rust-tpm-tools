//! Read the public size of an NV index.

use rust_tpm::{Context, NvIndexHandle, Result as TpmResult, Tcti};

use crate::parse::parse_handle;
use crate::OutputFormat;

/// Reads the public area of NV index `index` and returns its data size.
/// A bad index or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    index: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let size = client
        .nv_read_public(NvIndexHandle::new(idx)?)?
        .nv_public
        .data_size();
    match format {
        OutputFormat::Json => Ok(format!("{{\"data_size\":{size}}}\n")),
        OutputFormat::Human => Ok(format!("data_size={size}\n")),
    }
}
