//! Recover plaintext from a sealed product file.
//!
//! [`run`] returns a length, or raw hex when binary stdout is requested.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::hex_bytes;
use crate::{read_seal_product, OutputFormat};

/// Recovers plaintext from `product`, returning a binary-stdout hex marker when `stdout_bin` is set and the plaintext length otherwise.
/// An unreadable product file or a failed unseal is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    product: &PathBuf,
    stdout_bin: bool,
    format: OutputFormat,
) -> TpmResult<String> {
    let product = read_seal_product(product)?;
    let plain = rust_tpm::recover_sealed_plaintext(client, &product)?;
    if stdout_bin {
        Ok(format!("__STDOUT_BIN__{}", hex_bytes(&plain)))
    } else {
        match format {
            OutputFormat::Json => Ok(format!("{{\"len\":{}}}\n", plain.len())),
            OutputFormat::Human => Ok(format!("len={}\n", plain.len())),
        }
    }
}
