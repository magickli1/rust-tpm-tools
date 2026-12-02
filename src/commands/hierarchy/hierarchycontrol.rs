//! `hierarchycontrol` leaf.

use rust_tpm::{AuthHandle, Context, Result as TpmResult, Tcti};

use crate::parse::parse_handle;

/// Enables or disables hierarchy `enable` (`state` is `true`/`false`, `1`/`0`, or `yes`/`no`) using auth handle `auth`, and returns an empty string.
/// Any other state, a bad handle, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    auth: &str,
    enable: &str,
    state: &str,
) -> TpmResult<String> {
    let a = parse_handle(auth)?;
    let e = parse_handle(enable)?;
    let on = match state {
        "true" | "1" | "yes" => true,
        "false" | "0" | "no" => false,
        _ => {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "hierarchy state must be true|false",
            });
        }
    };
    client.hierarchy_control(AuthHandle::try_from(a)?, AuthHandle::try_from(e)?, on)?;
    Ok(String::new())
}
