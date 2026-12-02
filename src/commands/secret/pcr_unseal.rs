//! Recover plaintext from a PCR-bound product file.
//!
//! [`run`] checks `pcrs` and returns a length or raw hex.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_pcr_list};
use crate::{read_seal_product, OutputFormat};

/// Recovers plaintext from a PCR-bound `product` using `pcrs`, as a binary-stdout hex marker or a length.
/// A bad PCR list, an unreadable product, or a policy failure is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    product: &PathBuf,
    pcrs: &str,
    stdout_bin: bool,
    format: OutputFormat,
) -> TpmResult<String> {
    let product = read_seal_product(product)?;
    let selection = parse_pcr_list(pcrs)?;
    let plain = rust_tpm::recover_pcr_bound_plaintext_with_selection(client, &product, &selection)?;
    if stdout_bin {
        Ok(format!("__STDOUT_BIN__{}", hex_bytes(&plain)))
    } else {
        match format {
            OutputFormat::Json => Ok(format!("{{\"len\":{}}}\n", plain.len())),
            OutputFormat::Human => Ok(format!("len={}\n", plain.len())),
        }
    }
}
