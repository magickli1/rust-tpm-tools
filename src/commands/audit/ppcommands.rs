//! `ppcommands` leaf.

use rust_tpm::{AuthHandle, Context, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_u32_list};

/// Changes which commands require physical presence: `set_list` adds command codes and `clear_list` removes them, authorized by `auth`.
/// Returns an empty string. A bad handle, a bad code list, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    auth: &str,
    set_list: &str,
    clear_list: &str,
) -> TpmResult<String> {
    let auth = parse_handle(auth)?;
    let set_list: Vec<_> = parse_u32_list(set_list)?
        .into_iter()
        .map(rust_tpm::types::constants::CommandCode::from)
        .collect();
    let clear_list: Vec<_> = parse_u32_list(clear_list)?
        .into_iter()
        .map(rust_tpm::types::constants::CommandCode::from)
        .collect();
    client.pp_commands(AuthHandle::try_from(auth)?, &set_list, &clear_list)?;
    Ok(String::new())
}
