//! `rsadecrypt` leaf.

use rust_tpm::types::{AsymmetricScheme, PublicKeyRsa};
use rust_tpm::{Context, Data, HashingAlgorithm, KeyHandle, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_hex};
use crate::OutputFormat;

/// Decrypts `cipher_hex` with RSA key `key` and returns the plaintext length.
/// A bad key, bad hex, or a TPM rejection is an error. The plaintext bytes are not printed.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    cipher_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let ct = parse_hex(cipher_hex)?;
    let out = client.rsa_decrypt(
        KeyHandle::from_tpm(key),
        PublicKeyRsa::try_from(ct.as_slice())?,
        AsymmetricScheme::Oaep(HashingAlgorithm::Sha256),
        Data::default(),
    )?;
    let out = out.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"plain_len\":{}}}\n", out.len())),
        OutputFormat::Human => Ok(format!("plain_len={}\n", out.len())),
    }
}
