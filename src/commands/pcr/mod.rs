//! PCR banks for callers of `run`.
//!
//! `pcrread::run` prints digests for a selection such as `sha256:0,1`.
//! `pcrextend::run` mixes a 32-byte digest into one SHA-256 PCR and prints nothing.
//! `pcrreset::run` resets a resettable PCR. `pcrevent::run` extends raw event
//! bytes and prints the new digests. Bad selections and TPM errors are `Err`.

pub mod pcrevent;
pub mod pcrextend;
pub mod pcrread;
pub mod pcrreset;

#[cfg(test)]
mod tests {
    use rust_tpm::{Context, Tcti};

    use crate::{run_with_context, Commands, OutputFormat};

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    #[test]
    fn parses_pcr_leaves_aliases_and_bank_prefix() {
        let cli = crate::parse::try_parse_cli(["rust-tpm-tool", "pcrread", "sha256:0,1"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Pcrread {
                pcrs: "sha256:0,1".into()
            }
        );
        let err = crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_pcrread", "0"]).unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let digest = "11".repeat(32);
        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "pcrextend", "0", &digest]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Pcrextend {
                pcr: 0,
                digest_hex: digest.clone(),
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_pcrextend", "1", &digest])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli = crate::parse::try_parse_cli(["rust-tpm-tool", "pcrreset", "16"]).unwrap();
        assert_eq!(cli.cmd, Commands::Pcrreset { pcr: 16 });
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_pcrreset", "16"])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "pcrevent", "0", "--data-hex", "aabb"])
                .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Pcrevent {
                pcr: 0,
                data_hex: "aabb".into(),
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli([
                "rust-tpm-tool",
                "tpm2_pcrevent",
                "0",
                "--data-hex",
                "aa"
            ])
            .unwrap_err()
            .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
    }

    #[test]
    fn pcrread_mock_accepts_tpm2_style_sha256_list() {
        let digest = [0x22u8; 32];
        let pcr = crate::mock::pcr_read_sha256(&[&digest]).unwrap();
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![pcr],
            i: 0,
        });
        let out = run_with_context(
            &mut client,
            &Commands::Pcrread {
                pcrs: "sha256:0".into(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(out.starts_with("pcr0: "));
        assert!(out.contains(&"22".repeat(32)));
    }

    #[test]
    fn pcrextend_rejects_wrong_digest_len() {
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![],
            i: 0,
        });
        let err = run_with_context(
            &mut client,
            &Commands::Pcrextend {
                pcr: 0,
                digest_hex: "aabb".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("32 bytes"));
    }
}
