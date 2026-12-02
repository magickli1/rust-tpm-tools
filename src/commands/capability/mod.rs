//! TPM capability queries.
//!
//! `getcap::run` prints the family indicator. Any category other than fixed
//! properties is an input error.

pub mod getcap;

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
    fn parses_getcap_and_tpm2_alias() {
        let cli = crate::parse::try_parse_cli(["rust-tpm-tool", "getcap"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Getcap {
                category: "properties-fixed".into()
            }
        );
        let err = crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_getcap", "properties-fixed"])
            .unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
        let cli = crate::parse::try_parse_cli(["rust-tpm-tool", "getcap", "algorithms"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Getcap {
                category: "algorithms".into()
            }
        );
    }

    #[test]
    fn getcap_properties_fixed_mock_like_tpm2_getcap() {
        let family = crate::mock::get_capability(
            false,
            &rust_tpm::CapabilityData::TpmProperties(vec![rust_tpm::types::TaggedProperty {
                property: rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR,
                value: rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR_VALUE,
            }]),
        );
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![family.clone(), family],
            i: 0,
        });
        let human = run_with_context(
            &mut client,
            &Commands::Getcap {
                category: "properties-fixed".into(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(human.contains("TPM_PT_FAMILY_INDICATOR=0x322e3000"));
        let json = run_with_context(
            &mut client,
            &Commands::Getcap {
                category: "properties-fixed".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        assert!(json.contains("TPM_PT_FAMILY_INDICATOR"));

        let err = run_with_context(
            &mut client,
            &Commands::Getcap {
                category: "algorithms".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("properties-fixed"));
    }
}
