//! Attached-component commands.
//!
//! `getcapability::run` prints a slice of one component's capabilities.
//! `send::run` delivers a data buffer and prints the reply. Bad handles or a
//! rejected command are errors.

pub mod getcapability;
pub mod send;

#[cfg(test)]
mod tests {
    use crate::parse::try_parse_cli;
    use crate::Commands;

    #[test]
    fn parses_ac_family() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "acgetcapability",
            "0x1400000",
            "--capability",
            "1",
            "--count",
            "2",
        ])
        .unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Acgetcapability {
                ac,
                capability: 1,
                count: 2,
            } if ac == "0x1400000"
        ));
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "acsend",
            "--send-object",
            "0x80000001",
            "0x40000001",
            "0x1400000",
            "--data-hex",
            "01",
        ])
        .is_ok());
    }
}
