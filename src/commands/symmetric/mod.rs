//! Symmetric encrypt and decrypt.
//!
//! `encryptdecrypt::run` and `encryptdecrypt2::run` take a key, a direction, a mode,
//! an IV, and data, and print the output bytes plus the next IV.

pub mod encryptdecrypt;
pub mod encryptdecrypt2;

#[cfg(test)]
mod tests {
    use crate::parse::try_parse_cli;
    use crate::Commands;

    #[test]
    fn parses_encryptdecrypt_and_alias() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "encryptdecrypt",
            "0x80000001",
            "--decrypt",
            "--mode",
            "cfb",
            "--iv-hex",
            "00",
            "--data-hex",
            "aabb",
        ])
        .unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Encryptdecrypt {
                key,
                decrypt: true,
                mode,
                iv_hex,
                data_hex,
            } if key == "0x80000001" && mode == "cfb" && iv_hex == "00" && data_hex == "aabb"
        ));
        let err = try_parse_cli([
            "rust-tpm-tool",
            "tpm2_encryptdecrypt",
            "0x80000001",
            "--data-hex",
            "aa",
        ])
        .unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "encryptdecrypt2",
            "0x80000001",
            "--data-hex",
            "aa",
        ])
        .is_ok());
    }
}
