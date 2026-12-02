//! `rewrap` leaf.

use rust_tpm::{Context, EncryptedSecret, KeyHandle, Name, Private, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_hex, parse_optional_handle};
use crate::OutputFormat;

/// Rewraps `duplicate_hex` from `old_parent` to `new_parent` using `name_hex` and `sym_seed_hex`, and returns the new duplicate and seed as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    old_parent: &str,
    new_parent: &str,
    duplicate_hex: &str,
    name_hex: &str,
    sym_seed_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let old_parent = parse_optional_handle(old_parent)?;
    let new_parent = parse_optional_handle(new_parent)?;
    let dup = parse_hex(duplicate_hex)?;
    let name = parse_hex(name_hex)?;
    let seed = parse_hex(sym_seed_hex)?;
    let r = client.rewrap(
        old_parent.map(KeyHandle::from_tpm),
        new_parent.map(KeyHandle::from_tpm),
        Private::try_from(dup.as_slice())?,
        Name::try_from(name)?,
        EncryptedSecret::try_from(seed.as_slice())?,
    )?;
    let out_dup = r.out_duplicate.as_bytes();
    let out_seed = r.out_sym_seed.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"duplicate\":\"{}\",\"symSeed\":\"{}\"}}\n",
            hex_bytes(out_dup),
            hex_bytes(out_seed)
        )),
        OutputFormat::Human => Ok(format!(
            "duplicate={} symSeed={}\n",
            hex_bytes(out_dup),
            hex_bytes(out_seed)
        )),
    }
}
