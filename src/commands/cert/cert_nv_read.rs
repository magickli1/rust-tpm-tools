//! Read a certificate from NV as PEM or DER.
//!
//! [`run`] prints the certificate, writes a file, or both, and can add slot status.

use std::path::Path;

use rust_tpm::{Context, NvIndexHandle, Result as TpmResult, Tcti};

use crate::parse::{hex_bytes, parse_handle};
use crate::OutputFormat;

/// Print the certificate when `--text` is set, or when `-o` was omitted.
///
/// Omitting both flags matches `--text`: PEM text on stdout and no file.
pub(crate) fn prints_certificate(text: bool, has_output_file: bool) -> bool {
    text || !has_output_file
}

/// PEM (default) or DER bytes shared by stdout and `-o`.
pub(crate) fn certificate_encoding(der: &[u8], as_der: bool) -> TpmResult<Vec<u8>> {
    if as_der {
        Ok(der.to_vec())
    } else {
        rust_tpm::identity::der_to_pem(der)
    }
}

/// Stdout frame for certificate bytes. DER uses the binary stdout prefix.
pub(crate) fn stdout_for_certificate(bytes: &[u8], as_der: bool) -> TpmResult<String> {
    if as_der {
        Ok(format!("__STDOUT_BIN__{}\n", hex_bytes(bytes)))
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|_| rust_tpm::Error::InvalidInput {
            reason: "certificate text is not UTF-8",
        })
    }
}

/// Expert slot status. Callers must pass this only for `--verbose` / `--show-nv`.
pub(crate) fn format_slot_status(
    format: OutputFormat,
    index: u32,
    data_size: u16,
    cert_len: usize,
    attributes: u32,
) -> String {
    match format {
        OutputFormat::Json => format!(
            "{{\"slot_index\":{index},\"data_size\":{data_size},\"cert_len\":{cert_len},\"attributes\":{attributes}}}\n"
        ),
        OutputFormat::Human => format!(
            "slot_index=0x{index:08x}\ndata_size={data_size}\ncert_len={cert_len}\nattributes=0x{attributes:08x}\n"
        ),
    }
}

/// Rendered certificate. Slot text stays off the binary stdout frame.
pub(crate) struct RenderedCert {
    /// Certificate text, binary frame, and (for PEM) optional slot status.
    pub stdout: String,
    /// Slot status that would corrupt a DER stdout frame.
    pub slot_on_stderr: Option<String>,
}

/// Build stdout for one `nv-read` invocation.
///
/// `slot_status` is included only when the caller already decided the expert
/// flags are set. It is not part of the certificate bytes written to `-o`.
pub(crate) fn render_certificate(
    bytes: &[u8],
    as_der: bool,
    text: bool,
    has_output_file: bool,
    slot_status: Option<String>,
) -> TpmResult<RenderedCert> {
    let print = prints_certificate(text, has_output_file);
    let mut stdout = String::new();
    if print {
        stdout.push_str(&stdout_for_certificate(bytes, as_der)?);
    }
    let binary = as_der && print;
    if binary {
        return Ok(RenderedCert {
            stdout,
            slot_on_stderr: slot_status,
        });
    }
    if let Some(status) = slot_status {
        stdout.push_str(&status);
    }
    Ok(RenderedCert {
        stdout,
        slot_on_stderr: None,
    })
}

fn write_certificate_file(path: &Path, bytes: &[u8]) -> TpmResult<()> {
    std::fs::write(path, bytes).map_err(|e| rust_tpm::Error::Tcti { source: e })
}

/// Reads the certificate at `index` as PEM, or DER when `as_der` is set, prints it unless the caller asked only for `output_file`, and writes that file when set.
/// Slot status is included when `show_slot` is set (stderr for a DER dump). A bad index, encoding failure, or TPM error is returned.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    index: &str,
    format: OutputFormat,
    text: bool,
    output_file: Option<&Path>,
    as_der: bool,
    show_slot: bool,
) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let der = rust_tpm::identity::read_certificate_der(client, idx)?;
    let bytes = certificate_encoding(&der, as_der)?;
    let slot = if show_slot {
        let public = client.nv_read_public(NvIndexHandle::new(idx)?)?;
        Some(format_slot_status(
            format,
            idx,
            public.nv_public.data_size(),
            der.len(),
            public.nv_public.attributes().bits(),
        ))
    } else {
        None
    };
    if let Some(path) = output_file {
        write_certificate_file(path, &bytes)?;
    }
    let rendered = render_certificate(&bytes, as_der, text, output_file.is_some(), slot)?;
    if let Some(status) = rendered.slot_on_stderr {
        eprintln!("{status}");
    }
    Ok(rendered.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_hex;

    fn decode_stdout_der(stdout: &str) -> TpmResult<Vec<u8>> {
        let hex = stdout
            .strip_prefix("__STDOUT_BIN__")
            .ok_or(rust_tpm::Error::InvalidInput {
                reason: "missing DER stdout frame",
            })?;
        parse_hex(hex)
    }

    const DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

    #[test]
    fn default_and_text_print_pem_without_slot_noise() {
        let pem = certificate_encoding(DER, false).unwrap();
        let default = render_certificate(&pem, false, false, false, None).unwrap();
        let text = render_certificate(&pem, false, true, false, None).unwrap();
        assert_eq!(default.stdout, text.stdout);
        assert!(default.slot_on_stderr.is_none());
        assert_eq!(default.stdout.as_bytes(), pem.as_slice());
        assert!(default.stdout.contains("BEGIN CERTIFICATE"));
        assert!(!default.stdout.contains("NV"));
        assert!(!default.stdout.contains("padding"));
        assert!(!default.stdout.contains("slot_index"));
        assert!(!default.stdout.contains("attributes"));
    }

    #[test]
    fn output_file_only_is_silent_and_text_plus_file_match() {
        let pem = certificate_encoding(DER, false).unwrap();
        let file_only = render_certificate(&pem, false, false, true, None).unwrap();
        assert_eq!(file_only.stdout, "");
        assert!(!file_only.stdout.contains("NV"));
        let both = render_certificate(&pem, false, true, true, None).unwrap();
        assert_eq!(both.stdout.as_bytes(), pem.as_slice());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");
        write_certificate_file(&path, &pem).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), both.stdout.as_bytes());
    }

    #[test]
    fn der_flag_roundtrips_and_slot_stays_off_the_frame() {
        let der = certificate_encoding(DER, true).unwrap();
        assert_eq!(der, DER);
        let rendered = render_certificate(&der, true, false, false, None).unwrap();
        assert_eq!(decode_stdout_der(&rendered.stdout).unwrap(), DER);
        let status = format_slot_status(OutputFormat::Human, 0x01c0_000a, 8, DER.len(), 0x20002);
        let with_slot = render_certificate(&der, true, true, false, Some(status.clone())).unwrap();
        assert_eq!(decode_stdout_der(&with_slot.stdout).unwrap(), DER);
        assert_eq!(with_slot.slot_on_stderr.as_deref(), Some(status.as_str()));
        assert!(!with_slot.stdout.contains("slot_index"));
        let pem = certificate_encoding(DER, false).unwrap();
        let pem_slot = render_certificate(&pem, false, true, true, Some(status.clone())).unwrap();
        assert!(pem_slot
            .stdout
            .starts_with(std::str::from_utf8(&pem).unwrap()));
        assert!(pem_slot.stdout.contains("slot_index"));
        assert!(pem_slot.slot_on_stderr.is_none());
        assert!(prints_certificate(false, false));
        assert!(prints_certificate(true, false));
        assert!(!prints_certificate(false, true));
        assert!(prints_certificate(true, true));
    }
}
