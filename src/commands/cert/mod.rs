//! Certificates for callers of `run`.
//!
//! `cert_parse::run` and `cert_verify::run` read PEM files and do not open a TPM.
//! `cert_nv_read::run`, `cert_nv_write::run`, and `cert_nv_delete::run` move an
//! X.509 certificate through an NV index. Failures are file, parse, or TPM errors.

mod args;

pub mod cert_nv_delete;
pub mod cert_nv_read;
pub mod cert_nv_write;
pub mod cert_parse;
pub mod cert_verify;

pub use args::{CertCmd, CertNvVerb};

/// Map a certificate kind to its spec index in `identity::nv_indexes`.
pub(crate) fn cert_identity_nv_index(identity: &str) -> rust_tpm::Result<u32> {
    match identity {
        "ek-ecc" | "ek" => Ok(rust_tpm::identity::NV_EK_CERT_ECC),
        "ek-rsa" => Ok(rust_tpm::identity::NV_EK_CERT_RSA),
        "iak" => Ok(rust_tpm::identity::NV_IAK_CERT_VENDOR_SAMPLE),
        "idevid" => Ok(rust_tpm::identity::NV_IDEVID_CERT_TCG),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "cert --identity must be ek|ek-ecc|ek-rsa|iak|idevid",
        }),
    }
}

/// Resolve an expert `--index` override, or the kind's spec index.
pub(crate) fn resolve_cert_nv_index(
    index: &Option<String>,
    identity: &Option<String>,
) -> rust_tpm::Result<String> {
    match (index.as_deref(), identity.as_deref()) {
        (Some(i), _) => Ok(i.to_string()),
        (None, Some(id)) => Ok(format!("0x{:08x}", cert_identity_nv_index(id)?)),
        (None, None) => Err(rust_tpm::Error::InvalidInput {
            reason: "cert nv-* requires --index or a kind",
        }),
    }
}

#[cfg(test)]
mod clap_tests {
    use std::path::PathBuf;

    use clap::{ColorChoice, CommandFactory};

    use crate::cli::args::wire::OutputFileArg;
    use crate::parse::try_parse_cli;
    use crate::{CertCmd, CertNvVerb, Cli, Commands};

    const SPEC_INDEX_HELP_TEXT: &str =
        "The default index is the spec index. Custom templates are not supported";

    fn long_help(path: &[&str]) -> String {
        let mut cmd = Cli::command().color(ColorChoice::Never);
        for name in path {
            cmd = cmd
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("missing subcommand {name}"))
                .clone();
        }
        let mut buf = Vec::new();
        cmd.write_long_help(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn squash(help: &str) -> String {
        help.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn assert_spec_help(help: &str) {
        let flat = squash(help);
        assert!(flat.contains(SPEC_INDEX_HELP_TEXT), "{help}");
        assert!(!flat.contains("NV index"), "{help}");
        assert!(!help.contains("padding"), "{help}");
        assert!(
            !help.contains("0x01c0000a") && !help.contains("0x01C0000A"),
            "{help}"
        );
    }

    #[test]
    fn parses_all_cert_leaves() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "ek",
            "nv-write",
            "--index",
            "0x01c0000a",
            "--file",
            "/tmp/c.pem",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Ek {
                    verb: CertNvVerb::NvWrite {
                        index: Some("0x01c0000a".into()),
                        file: PathBuf::from("/tmp/c.pem"),
                    }
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "ek",
            "nv-write",
            "--file",
            "/tmp/c.pem",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Ek {
                    verb: CertNvVerb::NvWrite {
                        index: None,
                        file: PathBuf::from("/tmp/c.pem"),
                    }
                }
            }
        );

        let cli = try_parse_cli(["rust-tpm-tool", "cert", "iak", "nv-read"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Iak {
                    verb: CertNvVerb::NvRead {
                        index: None,
                        text: false,
                        out: OutputFileArg::default(),
                        der: false,
                        show_nv: false,
                        verbose: false,
                    }
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "idevid",
            "nv-delete",
            "--index",
            "0x01c00002",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Idevid {
                    verb: CertNvVerb::NvDelete {
                        index: Some("0x01c00002".into())
                    }
                }
            }
        );

        let cli = try_parse_cli(["rust-tpm-tool", "cert", "parse", "/tmp/leaf.pem"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Parse {
                    file: PathBuf::from("/tmp/leaf.pem")
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "verify",
            "--leaf",
            "/tmp/leaf.pem",
            "--anchor",
            "/tmp/ca.pem",
            "--intermediate",
            "/tmp/int.pem",
            "--time",
            "1",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Verify {
                    leaf: PathBuf::from("/tmp/leaf.pem"),
                    anchors: "/tmp/ca.pem".into(),
                    intermediates: "/tmp/int.pem".into(),
                    time: Some(1),
                }
            }
        );

        assert!(try_parse_cli(["rust-tpm-tool", "cert", "ek"]).is_err());
        for old in [
            "cert-nv-read",
            "cert-parse",
            "cert-verify",
            "getekcertificate",
        ] {
            assert!(try_parse_cli(["rust-tpm-tool", old]).is_err(), "{old}");
        }
    }

    #[test]
    fn nv_read_flag_combinations() {
        let both = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "ek",
            "nv-read",
            "--text",
            "-o",
            "/tmp/ek.pem",
            "--der",
        ])
        .unwrap();
        assert_eq!(
            both.cmd,
            Commands::Cert {
                cmd: CertCmd::Ek {
                    verb: CertNvVerb::NvRead {
                        index: None,
                        text: true,
                        out: OutputFileArg {
                            output_file: Some(PathBuf::from("/tmp/ek.pem")),
                        },
                        der: true,
                        show_nv: false,
                        verbose: false,
                    }
                }
            }
        );

        let long_out = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "idevid",
            "nv-read",
            "--output-file",
            "/tmp/id.crt",
        ])
        .unwrap();
        match long_out.cmd {
            Commands::Cert {
                cmd:
                    CertCmd::Idevid {
                        verb: CertNvVerb::NvRead { text, out, der, .. },
                    },
            } => {
                assert!(!text);
                assert!(!der);
                assert_eq!(out.output_file, Some(PathBuf::from("/tmp/id.crt")));
                assert!(!crate::commands::cert::cert_nv_read::prints_certificate(
                    text,
                    out.output_file.is_some(),
                ));
            }
            other => panic!("unexpected {other:?}"),
        }

        let expert = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "iak",
            "nv-read",
            "--text",
            "--index",
            "0x01c90100",
            "--show-nv",
            "--verbose",
        ])
        .unwrap();
        match expert.cmd {
            Commands::Cert {
                cmd:
                    CertCmd::Iak {
                        verb:
                            CertNvVerb::NvRead {
                                index,
                                text,
                                show_nv,
                                verbose,
                                ..
                            },
                    },
            } => {
                assert_eq!(index.as_deref(), Some("0x01c90100"));
                assert!(text && show_nv && verbose);
            }
            other => panic!("unexpected {other:?}"),
        }

        assert!(try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "ek",
            "nv-read",
            "--template",
            "aabb",
        ])
        .is_err());
        assert!(try_parse_cli(["rust-tpm-tool", "cert", "ek", "nv-write"]).is_err());
    }

    #[test]
    fn help_states_spec_index_and_hides_slot_internals() {
        for path in [
            &["cert", "ek", "nv-read"][..],
            &["cert", "iak", "nv-write"],
            &["cert", "idevid", "nv-delete"],
            &["key", "ek", "create"],
        ] {
            assert_spec_help(&long_help(path));
        }
        let read = long_help(&["cert", "ek", "nv-read"]);
        assert!(read.contains("--text"));
        assert!(read.contains("--output-file"));
        assert!(read.contains("--der"));
        assert!(read.contains("Expert"));
        assert!(read.contains("--show-nv"));
        assert!(read.contains("--verbose"));
        let write = long_help(&["cert", "ek", "nv-write"]);
        assert!(write.contains("PEM or DER"));
        assert!(!write.to_ascii_lowercase().contains("nv blob"));
    }

    #[test]
    fn resolve_identity_indexes() {
        assert_eq!(
            super::cert_identity_nv_index("ek").unwrap(),
            rust_tpm::identity::NV_EK_CERT_ECC
        );
        assert_eq!(
            super::cert_identity_nv_index("iak").unwrap(),
            rust_tpm::identity::NV_IAK_CERT_VENDOR_SAMPLE
        );
        assert_eq!(
            super::cert_identity_nv_index("idevid").unwrap(),
            rust_tpm::identity::NV_IDEVID_CERT_TCG
        );
        assert_eq!(
            super::resolve_cert_nv_index(&None, &Some("ek".into())).unwrap(),
            format!("0x{:08x}", rust_tpm::identity::NV_EK_CERT_ECC)
        );
        assert_eq!(
            super::resolve_cert_nv_index(&None, &Some("ek-ecc".into())).unwrap(),
            "0x01c0000a"
        );
        assert_eq!(
            super::resolve_cert_nv_index(&Some("0x01".into()), &Some("iak".into())).unwrap(),
            "0x01"
        );
        assert!(super::resolve_cert_nv_index(&None, &None).is_err());
        assert!(super::cert_identity_nv_index("nope").is_err());
    }
}
