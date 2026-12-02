//! Extend one SHA-256 PCR with a 32-byte digest.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{
    Context, Digest, DigestValues, HashingAlgorithm, PcrHandle, Result as TpmResult, Tcti,
};

use crate::parse::parse_hex;

/// Extends PCR `pcr` in the SHA-256 bank with a 32-byte `digest_hex` and returns an empty string.
/// A digest that is not 32 bytes, a bad index, or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, pcr: u8, digest_hex: &str) -> TpmResult<String> {
    let d = parse_hex(digest_hex)?;
    if d.len() != 32 {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "PCR digest must be 32 bytes",
        });
    }
    let digests = DigestValues::new([(HashingAlgorithm::Sha256, Digest::try_from(d.as_slice())?)])?;
    client.pcr_extend(PcrHandle::pcr(pcr)?, digests)?;
    Ok(String::new())
}
