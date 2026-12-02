use super::common::{assert_dry_run_explain, assert_requires_yes, cmd_dbg, run_mock};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

/// Default EK ECC persistent handle (`HANDLE_EK_ECC_PERSISTENT`).
const OWNER_AND_EK: &str = "40 00 00 01 81 01 00 00";
const EK_PERSISTENT: &str = "81 01 00 00";

#[test]
fn parses_key_ek_unpersist() {
    let cli = try_parse_cli(["rust-tpm-tool", "key", "ek", "unpersist"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Key { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("Unpersist"));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["key", "ek", "unpersist"]);
}

#[test]
fn dry_run_key_ek_unpersist() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--yes",
        "--dry-run",
        "key",
        "ek",
        "unpersist",
    ]);
}

#[test]
fn mock_key_ek_unpersist_evicts_persistent() {
    let out = run_mock(
        &["key", "ek", "unpersist"],
        OutputFormat::Json,
        vec![Exchange::new(
            0x120,
            OWNER_AND_EK,
            1,
            EK_PERSISTENT,
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_key_ek_unpersist_propagates_tpm_error() {
    let err = run_mock(
        &["key", "ek", "unpersist"],
        OutputFormat::Human,
        vec![Exchange::new(
            0x120,
            OWNER_AND_EK,
            1,
            EK_PERSISTENT,
            reply::tpm_error_rc(0x18b),
        )],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::Tpm { .. }), "{err:?}");
}
