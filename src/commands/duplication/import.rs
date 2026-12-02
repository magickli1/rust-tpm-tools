//! `import` leaf.

use std::path::PathBuf;

use rust_tpm::{
    Context, Data, EncryptedSecret, KeyHandle, Private, Public, Result as TpmResult,
    SymmetricDefinition, Tcti,
};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Imports a duplicated object under `parent` from public file `public`, `duplicate_hex`, and `sym_seed_hex`, and returns the private blob as hex.
/// A bad parent, an unreadable file, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    parent: &str,
    encryption_key_hex: &str,
    public: &PathBuf,
    duplicate_hex: &str,
    sym_seed_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let parent = parse_handle(parent)?;
    let enc_key = parse_hex(encryption_key_hex)?;
    let pub_b = std::fs::read(public).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let dup = parse_hex(duplicate_hex)?;
    let seed = parse_hex(sym_seed_hex)?;
    let out = client.import(
        KeyHandle::from_tpm(parent),
        Data::try_from(enc_key.as_slice())?,
        Public::from_tpm2b_bytes(&pub_b)?,
        Private::try_from(dup.as_slice())?,
        EncryptedSecret::try_from(seed.as_slice())?,
        SymmetricDefinition::Null,
    )?;
    let out = out.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"private\":\"{}\"}}\n", hex_bytes(out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(out))),
    }
}
