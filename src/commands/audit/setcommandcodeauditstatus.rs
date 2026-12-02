//! `setcommandcodeauditstatus` leaf.

use rust_tpm::{Context, HashingAlgorithm, Provision, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_u32_list};

fn provision_from_u32(v: u32) -> rust_tpm::Result<Provision> {
    match v {
        0x4000_0001 => Ok(Provision::Owner),
        0x4000_000C => Ok(Provision::Platform),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "provision auth must be owner (0x40000001) or platform (0x4000000C)",
        }),
    }
}

/// Changes which command codes are audited: `set_list` adds codes and `clear_list` removes them, authorized by `auth`, using SHA-256.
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
    client.set_command_code_audit_status(
        provision_from_u32(auth)?,
        HashingAlgorithm::Sha256,
        &set_list,
        &clear_list,
    )?;
    Ok(String::new())
}
