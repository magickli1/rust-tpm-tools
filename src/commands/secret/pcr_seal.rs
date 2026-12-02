//! Seal plaintext so it opens only for a PCR selection.
//!
//! [`run`] writes a product file and returns its path.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::parse::{parse_hex, parse_pcr_list};
use crate::{write_seal_product, OutputFormat};

/// Seals `plaintext_hex` to the PCR selection `pcrs`, writes the product to `out`, and returns that path.
/// Bad hex, a bad PCR list, a file error, or a TPM error is returned.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    plaintext_hex: &str,
    pcrs: &str,
    out: &PathBuf,
    format: OutputFormat,
) -> TpmResult<String> {
    let plain = parse_hex(plaintext_hex)?;
    let selection = parse_pcr_list(pcrs)?;
    let product = rust_tpm::seal_pcr_bound_product_with_selection(client, &plain, &selection)?;
    write_seal_product(out, &product)?;
    match format {
        OutputFormat::Json => Ok(format!(
            "{}\n",
            serde_json::json!({
                "out": out,
                "pcrs": pcrs,
                "sealed": true,
            })
        )),
        OutputFormat::Human => Ok(format!("wrote {}\n", out.display())),
    }
}
