//! `evictcontrol` leaf.

use rust_tpm::{Context, ObjectHandle, Persistent, Provision, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Makes transient object `object` persistent at `persistent`, or evicts that persistent handle, and returns an empty string.
/// A bad handle or a TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, object: &str, persistent: &str) -> TpmResult<String> {
    let o = parse_handle(object)?;
    let p = parse_handle(persistent)?;
    client.evict_control(Provision::Owner, ObjectHandle::from(o), Persistent::new(p)?)?;
    Ok(String::new())
}
