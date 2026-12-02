//! `clear` leaf.

use rust_tpm::{AuthHandle, Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Clears the hierarchy authorized by `auth` and returns an empty string.
/// A bad auth handle or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, auth: &str) -> TpmResult<String> {
    let a = parse_handle(auth)?;
    client.clear(AuthHandle::try_from(a)?)?;
    Ok(String::new())
}
