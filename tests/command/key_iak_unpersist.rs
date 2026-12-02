use super::common::{assert_dry_run_explain, assert_requires_yes, cmd_dbg, run_mock};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

/// Default IAK persistent handle (`HANDLE_IAK_PERSISTENT`).
const OWNER_AND_IAK: &str = "40 00 00 01 81 02 00 01";
const IAK_PERSISTENT: &str = "81 02 00 01";

#[test]
fn parses_key_iak_unpersist() {
    let cli = try_parse_cli(["rust-tpm-tool", "key", "iak", "unpersist"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Key { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("Unpersist"));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["key", "iak", "unpersist"]);
}

#[test]
fn dry_run_key_iak_unpersist() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--yes",
        "--dry-run",
        "key",
        "iak",
        "unpersist",
    ]);
}

#[test]
fn mock_key_iak_unpersist_evicts_persistent() {
    let out = run_mock(
        &["key", "iak", "unpersist"],
        OutputFormat::Json,
        vec![Exchange::new(
            0x120,
            OWNER_AND_IAK,
            1,
            IAK_PERSISTENT,
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_key_iak_unpersist_propagates_tpm_error() {
    let err = run_mock(
        &["key", "iak", "unpersist"],
        OutputFormat::Human,
        vec![Exchange::new(
            0x120,
            OWNER_AND_IAK,
            1,
            IAK_PERSISTENT,
            reply::tpm_error_rc(0x18b),
        )],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::Tpm { .. }), "{err:?}");
}
