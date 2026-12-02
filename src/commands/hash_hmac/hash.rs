//! `hash` leaf.

use rust_tpm::{Context, HashingAlgorithm, Hierarchy, MaxBuffer, Result as TpmResult, Tcti};

use crate::parse::hex_bytes;
use crate::OutputFormat;

/// Hashes UTF-8 `data` with SHA-256 and returns the digest as hex.
/// Data that is too long for one hash, or a TPM rejection, is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    data: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let resp = client.hash(
        MaxBuffer::try_from(data.as_bytes())?,
        HashingAlgorithm::Sha256,
        Hierarchy::Null,
    )?;
    let d = resp.out_hash.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"digest\":\"{}\"}}\n", hex_bytes(d))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(d))),
    }
}
