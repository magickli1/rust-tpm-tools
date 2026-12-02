use super::common::{assert_dry_run_explain, assert_requires_yes, cmd_dbg, run_mock};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

/// Spec EK ECC certificate index (`NV_EK_CERT_ECC`).
const EK_CERT_ECC: &str = "0x01c0000a";
const OWNER_AND_EK_CERT: &str = "40 00 00 01 01 c0 00 0a";

#[test]
fn parses_cert_ek_nv_delete() {
    let default = try_parse_cli(["rust-tpm-tool", "cert", "ek", "nv-delete"]).unwrap();
    assert!(matches!(default.cmd, Commands::Cert { .. }));
    assert!(cmd_dbg(&default.cmd).contains("NvDelete"));
    assert!(cmd_dbg(&default.cmd).contains("index: None"));

    let with_index = try_parse_cli([
        "rust-tpm-tool",
        "cert",
        "ek",
        "nv-delete",
        "--index",
        EK_CERT_ECC,
    ])
    .unwrap();
    assert!(cmd_dbg(&with_index.cmd).contains(r#"index: Some("0x01c0000a")"#));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["cert", "ek", "nv-delete"]);
}

#[test]
fn dry_run_cert_ek_nv_delete() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--yes",
        "--dry-run",
        "cert",
        "ek",
        "nv-delete",
    ]);
}

#[test]
fn mock_cert_ek_nv_delete_undefines_default_index() {
    let out = run_mock(
        &["cert", "ek", "nv-delete"],
        OutputFormat::Json,
        vec![Exchange::new(
            0x122,
            OWNER_AND_EK_CERT,
            1,
            "",
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_cert_ek_nv_delete_undefines_explicit_index() {
    let out = run_mock(
        &["cert", "ek", "nv-delete", "--index", EK_CERT_ECC],
        OutputFormat::Human,
        vec![Exchange::new(
            0x122,
            OWNER_AND_EK_CERT,
            1,
            "",
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_cert_ek_nv_delete_propagates_tpm_error() {
    let err = run_mock(
        &["cert", "ek", "nv-delete", "--index", EK_CERT_ECC],
        OutputFormat::Json,
        vec![Exchange::new(
            0x122,
            OWNER_AND_EK_CERT,
            1,
            "",
            reply::tpm_error_rc(0x18b),
        )],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::Tpm { .. }), "{err:?}");
}
