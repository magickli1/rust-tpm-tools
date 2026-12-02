//! Recover sealed bytes from a loaded object.
//!
//! [`run`] returns a length, or raw hex when binary stdout is requested.

use rust_tpm::{Context, ObjectHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle};
use crate::OutputFormat;

/// Unseals `handle` and returns a binary-stdout hex marker when `stdout_bin` is set, otherwise the plaintext length.
/// A bad handle or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    handle: &str,
    stdout_bin: bool,
    format: OutputFormat,
) -> TpmResult<String> {
    let h = parse_handle(handle)?;
    let plain = client.unseal(ObjectHandle::from(h))?;
    let plain = plain.as_bytes();
    if stdout_bin {
        Ok(format!("__STDOUT_BIN__{}", hex_bytes(plain)))
    } else {
        match format {
            OutputFormat::Json => Ok(format!("{{\"len\":{}}}\n", plain.len())),
            OutputFormat::Human => Ok(format!("len={}\n", plain.len())),
        }
    }
}
