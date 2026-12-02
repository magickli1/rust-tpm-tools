//! `rsaencrypt` leaf.

use rust_tpm::types::{AsymmetricScheme, PublicKeyRsa};
use rust_tpm::{Context, Data, HashingAlgorithm, KeyHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle, parse_hex};
use crate::OutputFormat;

/// Encrypts `message_hex` with RSA key `key` and returns the ciphertext as hex.
/// A bad key, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &str,
    message_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let key = parse_handle(key)?;
    let msg = parse_hex(message_hex)?;
    let out = client.rsa_encrypt(
        KeyHandle::from_tpm(key),
        PublicKeyRsa::try_from(msg.as_slice())?,
        AsymmetricScheme::Oaep(HashingAlgorithm::Sha256),
        Data::default(),
    )?;
    let out = out.as_bytes();
    match format {
        OutputFormat::Json => Ok(format!("{{\"cipher\":\"{}\"}}\n", hex_bytes(out))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(out))),
    }
}
