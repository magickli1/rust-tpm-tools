//! Asymmetric signing and RSA encrypt or decrypt.
//!
//! `sign::run` and `verifysignature::run` sign and check a digest.
//! `rsaencrypt::run` and `rsadecrypt::run` encrypt and decrypt with an RSA key.
//! Each prints hex or a length, or returns an error if the key, the hex, or the TPM step fails.

pub mod rsadecrypt;
pub mod rsaencrypt;
pub mod sign;
pub mod verifysignature;
