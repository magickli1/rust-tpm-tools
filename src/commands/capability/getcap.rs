//! `getcap` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::OutputFormat;

/// Prints the TPM family indicator when `category` is `properties-fixed`.
/// Any other category is an input error. A TPM rejection is returned as an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    category: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    if category != "properties-fixed" {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "only properties-fixed (family indicator) supported in this slice",
        });
    }
    let family = rust_tpm::capabilities::get_family_indicator(client)?;
    match format {
        OutputFormat::Json => Ok(format!("{{\"TPM_PT_FAMILY_INDICATOR\":{family}}}\n")),
        OutputFormat::Human => Ok(format!("TPM_PT_FAMILY_INDICATOR=0x{family:08x}\n")),
    }
}
