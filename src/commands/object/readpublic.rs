//! Read an object's public name.
//!
//! [`run`] returns the name as JSON or human text.

use rust_tpm::{Context, ObjectHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle};
use crate::OutputFormat;

/// Reads the public area of `handle` and returns its name as JSON or human text.
/// A bad handle or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    handle: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let h = parse_handle(handle)?;
    let pub_ = client.read_public(ObjectHandle::from(h))?;
    let name = pub_.name.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"name\":\"{}\"}}\n", hex_bytes(name))),
        OutputFormat::Human => Ok(format!("name={}\n", hex_bytes(name))),
    }
}
