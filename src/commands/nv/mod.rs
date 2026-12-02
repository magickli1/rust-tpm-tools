//! NV indexes for callers of `run`.
//!
//! `nv_define::run` and `nv_undefine::run` create or remove an index and print
//! nothing. `nv_write::run` stores hex bytes. `nv_read::run` prints data as hex.
//! `nv_readpublic::run` prints the data size. A bad index or a TPM rejection is an error.

pub mod nv_define;
pub mod nv_read;
pub mod nv_readpublic;
pub mod nv_undefine;
pub mod nv_write;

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
    fn parses_nv_leaves_and_tpm2_aliases() {
        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "nvdefine", "0x01000001", "32"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Nvdefine {
                index: "0x01000001".into(),
                size: 32,
            }
        );
        let err =
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_nvdefine", "0x01000002", "16"])
                .unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "nvwrite", "0x01000001", "deadbeef"])
                .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Nvwrite {
                index: "0x01000001".into(),
                data_hex: "deadbeef".into(),
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_nvwrite", "1", "aa"])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "nvread", "0x01000001", "4"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Nvread {
                index: "0x01000001".into(),
                size: 4,
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_nvread", "1", "2"])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "nvreadpublic", "0x01000001"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Nvreadpublic {
                index: "0x01000001".into(),
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_nvreadpublic", "1"])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));

        let cli =
            crate::parse::try_parse_cli(["rust-tpm-tool", "nvundefine", "0x01000001"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Nvundefine {
                index: "0x01000001".into(),
            }
        );
        assert!(matches!(
            crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_nvundefine", "1"])
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
    }

    #[test]
    fn nv_roundtrip_mock_like_tpm2_nv_tools() {
        // Mirrors tpm2_nvdefine → nvwrite → nvread → nvreadpublic → nvundefine.
        let sess = crate::mock::sessions_ok(1).unwrap();
        let payload = [0xde, 0xad];
        let nv_pub = rust_tpm::NvPublicBuilder::default()
            .with_nv_index(rust_tpm::NvIndexHandle::new(0x0100_0001).unwrap())
            .with_name_alg(rust_tpm::HashingAlgorithm::Sha256)
            .with_attributes(rust_tpm::NvIndexAttributes::owner_read_write())
            .with_data_size(2)
            .build()
            .unwrap();
        let nv_rp = crate::mock::nv_read_public(&nv_pub).unwrap();
        let nv_rd = crate::mock::nv_read_payload(&payload).unwrap();

        let mut client = Context::with_tcti(MockTcti {
            responses: vec![
                sess.clone(), // define
                sess.clone(), // write
                nv_rd,        // read
                nv_rp,        // readpublic
                sess,         // undefine
            ],
            i: 0,
        });

        run_with_context(
            &mut client,
            &Commands::Nvdefine {
                index: "0x01000001".into(),
                size: 2,
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvwrite {
                index: "0x01000001".into(),
                data_hex: "dead".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        let read = run_with_context(
            &mut client,
            &Commands::Nvread {
                index: "0x01000001".into(),
                size: 2,
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert_eq!(read, "dead\n");
        let pub_out = run_with_context(
            &mut client,
            &Commands::Nvreadpublic {
                index: "0x01000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        assert!(pub_out.contains("\"data_size\":2"));
        run_with_context(
            &mut client,
            &Commands::Nvundefine {
                index: "0x01000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
    }
}
