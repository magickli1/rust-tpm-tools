//! Move an object to another parent.
//!
//! `duplicate::run` exports a wrapped object. `import::run` loads that blob under
//! a new parent. `rewrap::run` changes the parent wrapping. Printed fields are
//! hex; bad hex, a missing file, or a TPM rejection is an error.

pub mod duplicate;
pub mod import;
pub mod rewrap;

#[cfg(test)]
mod tests {
    use crate::parse::try_parse_cli;
    use crate::Commands;

    #[test]
    fn parses_duplication_family() {
        assert!(try_parse_cli(["rust-tpm-tool", "duplicate", "0x80000001"]).is_ok());
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "import",
            "0x80000000",
            "--public",
            "/tmp/pub.bin",
            "--duplicate-hex",
            "aa",
        ])
        .is_ok());
        let err = try_parse_cli([
            "rust-tpm-tool",
            "tpm2_import",
            "0x80000000",
            "--public",
            "/tmp/pub.bin",
            "--duplicate-hex",
            "bb",
        ])
        .unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "rewrap",
            "--duplicate-hex",
            "aa",
            "--name-hex",
            "bb",
        ])
        .unwrap();
        assert!(matches!(&cli.cmd, Commands::Rewrap { .. }));
    }
}
