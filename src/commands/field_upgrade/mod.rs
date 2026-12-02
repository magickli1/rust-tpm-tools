//! Firmware field upgrade.
//!
//! `fieldupgradestart::run` starts an upgrade and prints nothing.
//! `fieldupgradedata::run` sends one chunk and prints the following digests.
//! `firmwareread::run` prints firmware bytes for a sequence number.

pub mod fieldupgradedata;
pub mod fieldupgradestart;
pub mod firmwareread;

#[cfg(test)]
mod tests {
    use crate::parse::try_parse_cli;
    use crate::Commands;

    #[test]
    fn parses_field_upgrade_family() {
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "fieldupgradestart",
            "0x4000000C",
            "0x80000001",
            "--digest-hex",
            "00",
            "--signature-hex",
            "11",
        ])
        .is_ok());
        let cli =
            try_parse_cli(["rust-tpm-tool", "fieldupgradedata", "--data-hex", "aabb"]).unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Fieldupgradedata { data_hex } if data_hex == "aabb"
        ));
        let cli = try_parse_cli(["rust-tpm-tool", "firmwareread", "--sequence", "3"]).unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Firmwareread { sequence_number: 3 }
        ));
    }
}
