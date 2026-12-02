//! `duplicate` leaf.

use rust_tpm::{
    Context, Data, KeyHandle, ObjectHandle, Result as TpmResult, SymmetricDefinition, Tcti,
};

use crate::parse::{hex_bytes, parse_handle, parse_hex, parse_optional_handle};
use crate::OutputFormat;

/// Duplicates object `object` for new parent `new_parent` using `encryption_key_hex`, with no inner symmetric wrapper, and returns the key, duplicate, and seed as hex.
/// A bad handle, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    object: &str,
    new_parent: &str,
    encryption_key_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let object = parse_handle(object)?;
    let new_parent = parse_optional_handle(new_parent)?;
    let key_in = parse_hex(encryption_key_hex)?;
    let r = client.duplicate(
        ObjectHandle::from(object),
        new_parent.map(KeyHandle::from_tpm),
        Data::try_from(key_in.as_slice())?,
        SymmetricDefinition::Null,
    )?;
    let enc_out = r.encryption_key_out.as_bytes();
    let dup = r.duplicate.as_bytes();
    let seed = r.out_sym_seed.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"encryptionKey\":\"{}\",\"duplicate\":\"{}\",\"symSeed\":\"{}\"}}\n",
            hex_bytes(enc_out),
            hex_bytes(dup),
            hex_bytes(seed)
        )),
        OutputFormat::Human => Ok(format!(
            "encryptionKey={} duplicate={} symSeed={}\n",
            hex_bytes(enc_out),
            hex_bytes(dup),
            hex_bytes(seed)
        )),
    }
}
