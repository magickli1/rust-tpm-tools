//! Attestation for callers of `run`.
//!
//! `quote::run` signs selected PCR values. `certify::run` attests one object.
//! `makecredential::run` wraps a credential for a key name; `activatecredential::run`
//! unwraps it. Callers get hex text, or an error when a handle, hex, or the TPM step fails.

pub mod activatecredential;
pub mod certify;
pub mod makecredential;
pub mod quote;
