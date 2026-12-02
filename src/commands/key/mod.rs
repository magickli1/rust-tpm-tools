//! Identity keys (endorsement, attestation, and IDevID) for callers of `run`.
//!
//! `create::run` makes a temporary ECC P-256 primary and can persist it.
//! `prepare::run` creates or reloads that key and can check a certificate.
//! `readpublic::run` prints the public area. `unpersist::run` drops the saved handle.

mod args;

pub mod create;
pub mod prepare;
pub mod readpublic;
pub mod unpersist;

pub use args::{KeyCmd, KeyVerb};

pub(crate) fn default_persistent_handle(kind: rust_tpm::IdentityKind) -> u32 {
    match kind {
        rust_tpm::IdentityKind::EkEcc => rust_tpm::identity::HANDLE_EK_ECC_PERSISTENT,
        rust_tpm::IdentityKind::IakEcc => rust_tpm::identity::default_iak_persistent(),
        rust_tpm::IdentityKind::IdevidEcc => rust_tpm::identity::default_idevid_persistent(),
    }
}

pub(crate) fn require_ecc_p256_profile(profile: &str) -> rust_tpm::Result<()> {
    match profile {
        "ecc-p256" => Ok(()),
        "rsa-2048" => Err(rust_tpm::Error::InvalidInput {
            reason: "rsa-2048 identity profile is not supported yet",
        }),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "identity profile must be ecc-p256|rsa-2048",
        }),
    }
}

pub(crate) fn read_pem_list(comma_paths: &str) -> rust_tpm::Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for p in comma_paths.split(',') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let bytes = std::fs::read(p).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
        out.push(rust_tpm::identity::pem_to_der(&bytes)?);
    }
    if out.is_empty() {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "expected at least one certificate path",
        });
    }
    Ok(out)
}

pub(crate) fn parse_identity_kind(kind: &str) -> rust_tpm::Result<rust_tpm::IdentityKind> {
    match kind {
        "ek" => Ok(rust_tpm::IdentityKind::EkEcc),
        "iak" => Ok(rust_tpm::IdentityKind::IakEcc),
        "idevid" => Ok(rust_tpm::IdentityKind::IdevidEcc),
        _ => Err(rust_tpm::Error::InvalidInput {
            reason: "identity kind must be ek|iak|idevid",
        }),
    }
}

#[cfg(test)]
mod clap_tests {
    use std::path::PathBuf;

    use crate::cli::args::context::ObjectArg;
    use crate::parse::try_parse_cli;
    use crate::{Commands, KeyCmd, KeyVerb};

    #[test]
    fn parses_all_key_leaves_and_aliases() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "key",
            "idevid",
            "create",
            "--profile",
            "ecc-p256",
            "--persist",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Idevid {
                    verb: KeyVerb::Create {
                        profile: "ecc-p256".into(),
                        persist: true,
                    }
                }
            }
        );

        let cli = try_parse_cli(["rust-tpm-tool", "key", "ek", "readpublic"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Readpublic {
                        object: ObjectArg::default(),
                    }
                }
            }
        );
        let cli =
            try_parse_cli(["rust-tpm-tool", "key", "ek", "readpublic", "-c", "ek.ctx"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Readpublic {
                        object: ObjectArg {
                            context: Some("ek.ctx".into()),
                        },
                    }
                }
            }
        );
        let legacy = try_parse_cli([
            "rust-tpm-tool",
            "key",
            "ek",
            "readpublic",
            "--handle",
            "0x81010000",
        ])
        .unwrap();
        assert!(matches!(
            legacy.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Readpublic { object },
                },
            } if object.context.as_deref() == Some("0x81010000")
        ));

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "key",
            "iak",
            "prepare",
            "--persist",
            "--cert",
            "/tmp/leaf.pem",
            "--anchor",
            "/tmp/ca.pem",
            "--intermediate",
            "/tmp/int.pem",
            "--time",
            "42",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Iak {
                    verb: KeyVerb::Prepare {
                        persist: true,
                        cert: Some(PathBuf::from("/tmp/leaf.pem")),
                        anchors: "/tmp/ca.pem".into(),
                        intermediates: "/tmp/int.pem".into(),
                        time: Some(42),
                    }
                }
            }
        );

        let cli = try_parse_cli(["rust-tpm-tool", "key", "ek", "unpersist"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Unpersist
                }
            }
        );

        let cli = try_parse_cli([
            "rust-tpm-tool",
            "createek",
            "--persist",
            "--cert",
            "/tmp/ek.pem",
            "--anchor",
            "/tmp/ca.pem",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Createek {
                persist: true,
                cert: Some(PathBuf::from("/tmp/ek.pem")),
                anchors: "/tmp/ca.pem".into(),
                intermediates: String::new(),
                time: None,
            }
        );

        let cli = try_parse_cli(["rust-tpm-tool", "createak", "--time", "99"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Createak {
                persist: false,
                cert: None,
                anchors: String::new(),
                intermediates: String::new(),
                time: Some(99),
            }
        );

        assert!(try_parse_cli(["rust-tpm-tool", "key", "ek"]).is_err());
        assert!(try_parse_cli(["rust-tpm-tool", "key", "nope", "create"]).is_err());
        assert!(
            try_parse_cli(["rust-tpm-tool", "key", "ek", "create", "--template", "aabb",]).is_err()
        );
        assert!(try_parse_cli([
            "rust-tpm-tool",
            "key",
            "iak",
            "create",
            "--tpmt-public",
            "/tmp/pub.tpmt",
        ])
        .is_err());
    }
}
