//! Seal plaintext into a durable product file.
//!
//! [`run`] writes that file and returns its path.

use std::path::PathBuf;

use rust_tpm::{Context, Marshal, Result as TpmResult, Tcti};

use crate::parse::parse_hex;
use crate::{write_seal_product, OutputFormat};

/// Seals `plaintext_hex` into the product file `out` and returns that path (JSON also reports that it sealed).
/// Bad hex, a file write failure, or a TPM error is returned.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    plaintext_hex: &str,
    out: &PathBuf,
    format: OutputFormat,
) -> TpmResult<String> {
    let plain = parse_hex(plaintext_hex)?;
    let product = rust_tpm::seal_to_durable_product(client, &plain)?;
    write_seal_product(out, &product)?;
    match format {
        OutputFormat::Json => Ok(format!(
            "{}\n",
            serde_json::json!({
                "out": out,
                "parent_context_len": product.parent_context.to_tpm_bytes().len(),
                "sealed": true,
            })
        )),
        OutputFormat::Human => Ok(format!("wrote {}\n", out.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_seal_product;
    use rust_tpm::PrimaryTemplate;

    #[test]
    fn json_out_escapes_windows_style_paths() {
        let out = PathBuf::from(r"C:\tmp\product.bin");
        let raw = format!(
            "{}\n",
            serde_json::json!({
                "out": out,
                "parent_context_len": 1u32,
                "sealed": true,
            })
        );
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse seal json");
        assert_eq!(v["out"].as_str(), out.to_str());
        assert_eq!(v["sealed"], true);
    }

    #[test]
    fn roundtrip_seal_file_helpers() {
        let dir = std::env::temp_dir().join(format!("rust-tpm-seal-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("product.bin");
        let product = rust_tpm::SealProduct {
            parent_context: rust_tpm::SavedContext {
                sequence: 1,
                saved_handle: 0x8000_0000,
                hierarchy: rust_tpm::Hierarchy::Owner as u32,
                context_blob: rust_tpm::types::ContextData::try_from(vec![9u8; 20])
                    .expect("context blob"),
            },
            sealed_private: rust_tpm::Private::try_from(vec![0x01, 0x02]).expect("private"),
            sealed_public: PrimaryTemplate::EccStorage.to_public().expect("public"),
        };
        write_seal_product(&path, &product).unwrap();
        assert_eq!(read_seal_product(&path).unwrap(), product);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
