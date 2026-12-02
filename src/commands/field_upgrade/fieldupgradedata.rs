//! `fieldupgradedata` leaf.

use rust_tpm::Marshal;
use rust_tpm::{Context, MaxBuffer, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_hex};
use crate::OutputFormat;

/// Sends one firmware chunk `data_hex` and returns the next digest and the first digest as hex.
/// Bad hex or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    data_hex: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let data = parse_hex(data_hex)?;
    let r = client.field_upgrade_data(MaxBuffer::try_from(data.as_slice())?)?;
    let next = r.next_digest.to_tpm_bytes();
    let first = r.first_digest.to_tpm_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"nextDigest\":\"{}\",\"firstDigest\":\"{}\"}}\n",
            hex_bytes(&next),
            hex_bytes(&first)
        )),
        OutputFormat::Human => Ok(format!(
            "nextDigest={} firstDigest={}\n",
            hex_bytes(&next),
            hex_bytes(&first)
        )),
    }
}
