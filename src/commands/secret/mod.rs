//! Sealed secrets for callers of `run`.
//!
//! `seal::run` and `pcr_seal::run` write a durable product file and print its path.
//! `unseal::run` and `pcr_unseal::run` recover plaintext as a length, or as raw
//! bytes when binary stdout is requested. Bad hex, a bad PCR list, or a failed unseal is an error.

mod args;

pub mod pcr_seal;
pub mod pcr_unseal;
pub mod seal;
pub mod unseal;

pub use args::SecretCmd;

#[cfg(test)]
mod clap_tests {
    use std::path::PathBuf;

    use crate::cli::args::pcr::PcrListArg;
    use crate::parse::try_parse_cli;
    use crate::{Commands, SecretCmd};

    #[test]
    fn parses_all_secret_leaves() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "secret",
            "seal",
            "--plaintext-hex",
            "ab",
            "--out",
            "/tmp/x.rtpmseal",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Secret {
                cmd: SecretCmd::Seal {
                    plaintext_hex: "ab".into(),
                    out: PathBuf::from("/tmp/x.rtpmseal"),
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "secret",
            "unseal",
            "--product",
            "/tmp/x.rtpmseal",
            "--stdout-bin",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Secret {
                cmd: SecretCmd::Unseal {
                    product: PathBuf::from("/tmp/x.rtpmseal"),
                    stdout_bin: true,
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "secret",
            "pcr-seal",
            "--plaintext-hex",
            "ef",
            "--pcrs",
            "0,1",
            "--out",
            "/tmp/p.rtpmseal",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Secret {
                cmd: SecretCmd::PcrSeal {
                    plaintext_hex: "ef".into(),
                    pcrs: PcrListArg { pcrs: "0,1".into() },
                    out: PathBuf::from("/tmp/p.rtpmseal"),
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "secret",
            "pcr-unseal",
            "--product",
            "/tmp/p.rtpmseal",
            "-l",
            "sha384:1",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Secret {
                cmd: SecretCmd::PcrUnseal {
                    product: PathBuf::from("/tmp/p.rtpmseal"),
                    pcrs: PcrListArg {
                        pcrs: "sha384:1".into(),
                    },
                    stdout_bin: false,
                }
            }
        );

        assert!(try_parse_cli(["rust-tpm-tool", "secret", "seal"]).is_err());
        assert!(try_parse_cli(["rust-tpm-tool", "secret"]).is_err());
    }
}
