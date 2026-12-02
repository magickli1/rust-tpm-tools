//! `acsend` leaf.

use rust_tpm::types::constants::{TPM_RH_OWNER, TPM_RH_PLATFORM};
use rust_tpm::{Context, MaxBuffer, NvAuth, NvIndexHandle, Result as TpmResult, Tcti};

use crate::parse::{parse_handle, parse_hex};
use crate::OutputFormat;

/// Sends `data_hex` to attached component `ac` using `send_object` and auth handle `auth`, and returns the reply tag and data.
/// Bad handles, bad hex, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    send_object: &str,
    auth: &str,
    ac: &str,
    data_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let send_object = parse_handle(send_object)?;
    let auth = parse_handle(auth)?;
    let ac = parse_handle(ac)?;
    let data = parse_hex(data_hex)?;
    let auth = match auth {
        TPM_RH_OWNER => NvAuth::Owner,
        TPM_RH_PLATFORM => NvAuth::Platform,
        index => NvAuth::NvIndex(NvIndexHandle::new(index)?),
    };
    let out = client.ac_send(send_object, auth, ac, MaxBuffer::try_from(data)?)?;
    let (tag, data) = (out.tag, out.data);
    match format {
        OutputFormat::Json => Ok(format!("{{\"tag\":{tag},\"data\":{data}}}\n")),
        OutputFormat::Human => Ok(format!("tag={tag} data={data}\n")),
    }
}
