//! Command and session audit.
//!
//! `setcommandcodeauditstatus::run` and `ppcommands::run` change which commands
//! are audited or gated, and print nothing on success. `getcommandauditdigest::run`
//! and `getsessionauditdigest::run` print a signed audit digest as hex.

pub mod getcommandauditdigest;
pub mod getsessionauditdigest;
pub mod ppcommands;
pub mod setcommandcodeauditstatus;

#[cfg(test)]
mod tests {
    use crate::parse::try_parse_cli;
    use crate::Commands;

    #[test]
    fn parses_audit_family() {
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "setcommandcodeauditstatus",
            "--set",
            "0x00000144",
        ])
        .is_ok());
        assert!(try_parse_cli(["rust-tpm-tool", "ppcommands", "--set", "0x11"]).is_ok());
        assert!(try_parse_cli(["rust-tpm-tool", "getcommandauditdigest"]).is_ok());
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "getsessionauditdigest",
            "0x03000000",
            "--sign",
            "0x80000001",
        ])
        .unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Getsessionauditdigest {
                privacy,
                sign,
                session,
                qualifying_hex,
            } if privacy == "0x4000000B"
                && sign == "0x80000001"
                && session == "0x03000000"
                && qualifying_hex.is_empty()
        ));
    }
}
