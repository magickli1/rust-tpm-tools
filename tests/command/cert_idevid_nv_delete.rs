use super::common::{assert_dry_run_explain, assert_requires_yes, cmd_dbg, run_mock};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

/// Spec IDevID certificate index (`NV_IDEVID_CERT_TCG`).
const IDEVID_CERT: &str = "0x01c90000";
const OWNER_AND_IDEVID_CERT: &str = "40 00 00 01 01 c9 00 00";

#[test]
fn parses_cert_idevid_nv_delete() {
    let default = try_parse_cli(["rust-tpm-tool", "cert", "idevid", "nv-delete"]).unwrap();
    assert!(matches!(default.cmd, Commands::Cert { .. }));
    assert!(cmd_dbg(&default.cmd).contains("NvDelete"));
    assert!(cmd_dbg(&default.cmd).contains("index: None"));

    let with_index = try_parse_cli([
        "rust-tpm-tool",
        "cert",
        "idevid",
        "nv-delete",
        "--index",
        IDEVID_CERT,
    ])
    .unwrap();
    assert!(cmd_dbg(&with_index.cmd).contains(r#"index: Some("0x01c90000")"#));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["cert", "idevid", "nv-delete"]);
}

#[test]
fn dry_run_cert_idevid_nv_delete() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--yes",
        "--dry-run",
        "cert",
        "idevid",
        "nv-delete",
    ]);
}

#[test]
fn mock_cert_idevid_nv_delete_undefines_default_index() {
    let out = run_mock(
        &["cert", "idevid", "nv-delete"],
        OutputFormat::Json,
        vec![Exchange::new(
            0x122,
            OWNER_AND_IDEVID_CERT,
            1,
            "",
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_cert_idevid_nv_delete_undefines_explicit_index() {
    let out = run_mock(
        &["cert", "idevid", "nv-delete", "--index", IDEVID_CERT],
        OutputFormat::Human,
        vec![Exchange::new(
            0x122,
            OWNER_AND_IDEVID_CERT,
            1,
            "",
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_cert_idevid_nv_delete_propagates_tpm_error() {
    let err = run_mock(
        &["cert", "idevid", "nv-delete", "--index", IDEVID_CERT],
        OutputFormat::Json,
        vec![Exchange::new(
            0x122,
            OWNER_AND_IDEVID_CERT,
            1,
            "",
            reply::tpm_error_rc(0x18b),
        )],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::Tpm { .. }), "{err:?}");
}
