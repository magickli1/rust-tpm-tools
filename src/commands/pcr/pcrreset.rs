//! Reset one PCR.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{Context, PcrHandle, Result as TpmResult, Tcti};

/// Resets PCR `pcr` and returns an empty string.
/// A bad index or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, pcr: u8) -> TpmResult<String> {
    client.pcr_reset(PcrHandle::pcr(pcr)?)?;
    Ok(String::new())
}
