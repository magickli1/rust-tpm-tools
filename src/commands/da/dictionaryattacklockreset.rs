//! `dictionaryattacklockreset` leaf.

use rust_tpm::{AuthHandle, Context, Result as TpmResult, Tcti};

/// Clears the dictionary-attack lockout and returns an empty string.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>) -> TpmResult<String> {
    client.dictionary_attack_lock_reset(AuthHandle::Lockout)?;
    Ok(String::new())
}
