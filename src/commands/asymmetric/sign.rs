//! `sign` leaf.

use std::path::PathBuf;

use rust_tpm::{
    types::HashcheckTicket, Context, Digest, HashingAlgorithm, KeyHandle, Marshal,
    Result as TpmResult, SignatureScheme, Tcti,
};

use crate::cli::args::handle::ObjectRef;
use crate::parse::{hex_bytes, parse_hex};
use crate::OutputFormat;

/// Signs a 32-byte `digest_hex` with ECDSA SHA-256 using `key`, writes the signature when `sig_out` is set, and returns the signature as hex.
/// A digest that is not 32 bytes, a bad key, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    key: &ObjectRef,
    digest_hex: &str,
    sig_out: Option<&PathBuf>,
    format: OutputFormat,
) -> TpmResult<String> {
    let d = parse_hex(digest_hex)?;
    if d.len() != 32 {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "sign digest must be 32 bytes",
        });
    }
    let key = key.resolve(client)?;
    let sig = client.sign(
        KeyHandle::from_tpm(key),
        Digest::try_from(d.as_slice())?,
        SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
        HashcheckTicket::null(),
    )?;
    let bytes = sig.to_tpm_bytes();
    if let Some(path) = sig_out {
        std::fs::write(path, &bytes).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    }
    match format {
        OutputFormat::Json => Ok(format!("{{\"signature\":\"{}\"}}\n", hex_bytes(&bytes))),
        OutputFormat::Human => Ok(format!("{}\n", hex_bytes(&bytes))),
    }
}

/// Split `sign` argv into the key and the digest hex.
///
/// Without `-c`, positionals are `KEY [DIGEST]`. With `-c`, the only positional is the digest.
/// `-d` always supplies the digest and excludes a positional digest.
pub fn resolve_args(
    context: Option<&str>,
    positional_key: Option<&str>,
    positional_digest: Option<&str>,
    digest_flag: Option<&str>,
) -> TpmResult<(ObjectRef, String)> {
    let (key_pos, digest_pos) = match (context, positional_key, positional_digest) {
        (Some(_), Some(only), None) => (None, Some(only)),
        _ => (positional_key, positional_digest),
    };
    let digest = match (digest_flag, digest_pos) {
        (Some(_), Some(_)) => {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "use either --digest-hex or a positional digest, not both",
            })
        }
        (Some(d), None) | (None, Some(d)) => d,
        (None, None) => {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "digest required (--digest-hex or positional)",
            })
        }
    };
    Ok((ObjectRef::select(context, key_pos)?, digest.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_args_forms() {
        let (k, d) = resolve_args(None, Some("0x80000001"), Some("aa"), None).unwrap();
        assert_eq!((k, d.as_str()), (ObjectRef::Handle(0x8000_0001), "aa"));

        let (k, d) = resolve_args(Some("k.ctx"), Some("bb"), None, None).unwrap();
        assert_eq!(
            (k, d.as_str()),
            (ObjectRef::ContextFile("k.ctx".into()), "bb")
        );

        let (k, d) = resolve_args(Some("k.ctx"), None, None, Some("cc")).unwrap();
        assert_eq!(
            (k, d.as_str()),
            (ObjectRef::ContextFile("k.ctx".into()), "cc")
        );

        let (k, d) = resolve_args(None, Some("0x1"), None, Some("dd")).unwrap();
        assert_eq!((k, d.as_str()), (ObjectRef::Handle(1), "dd"));

        assert!(resolve_args(None, Some("0x1"), None, None).is_err());
        assert!(resolve_args(None, None, None, Some("dd")).is_err());
        assert!(resolve_args(Some("k.ctx"), Some("0x1"), Some("aa"), None).is_err());
        assert!(resolve_args(None, Some("0x1"), Some("aa"), Some("dd")).is_err());
    }
}
