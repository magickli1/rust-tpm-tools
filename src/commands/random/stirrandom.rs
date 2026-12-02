//! `stirrandom` leaf.

use rust_tpm::{Context, Result as TpmResult, SensitiveData, Tcti};

use crate::parse::parse_hex;

/// Mixes entropy `hex` into the TPM random number generator and returns an empty string.
/// Bad hex or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, hex: &str) -> TpmResult<String> {
    let entropy = parse_hex(hex)?;
    client.stir_random(SensitiveData::try_from(entropy)?)?;
    Ok(String::new())
}
