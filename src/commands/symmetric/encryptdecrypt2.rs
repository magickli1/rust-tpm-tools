//! `encryptdecrypt2` leaf.

use rust_tpm::types::Iv;
use rust_tpm::{Context, KeyHandle, MaxBuffer, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

fn sym_mode(mode: &str) -> rust_tpm::Result<rust_tpm::types::SymmetricMode> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "null" => Ok(rust_tpm::types::SymmetricMode::Null),
        "cfb" => Ok(rust_tpm::types::SymmetricMode::Cfb),
        "cbc" => Ok(rust_tpm::types::SymmetricMode::Cbc),
        "ctr" => Ok(rust_tpm::types::SymmetricMode::Ctr),
        "ofb" => Ok(rust_tpm::types::SymmetricMode::Ofb),
        "ecb" => Ok(rust_tpm::types::SymmetricMode::Ecb),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "symmetric mode must be null|cfb|cbc|ctr|ofb|ecb",
        }),
    }
}

/// Encrypts or decrypts `data_hex` with key `key`, mode `mode`, and IV `iv_hex` (`decrypt` selects decrypt) and returns the output and next IV as hex.
/// A bad key, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    decrypt: bool,
    mode: &str,
    iv_hex: &str,
    data_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let iv = parse_hex(iv_hex)?;
    let data = parse_hex(data_hex)?;
    let r = client.encrypt_decrypt_2(
        KeyHandle::from_tpm(key),
        MaxBuffer::try_from(data.as_slice())?,
        decrypt,
        sym_mode(mode)?,
        Iv::try_from(iv.as_slice())?,
    )?;
    let out = r.out_data.as_bytes();
    let iv_out = r.iv_out.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"out\":\"{}\",\"iv\":\"{}\"}}\n",
            hex_bytes(out),
            hex_bytes(iv_out)
        )),
        OutputFormat::Human => Ok(format!("out={} iv={}\n", hex_bytes(out), hex_bytes(iv_out))),
    }
}
