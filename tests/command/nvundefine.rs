use super::common::{assert_dry_run_explain, assert_requires_yes, cmd_dbg, run_mock};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

const INDEX: &str = "0x01000001";
const OWNER_AND_INDEX: &str = "40 00 00 01 01 00 00 01";

#[test]
fn parses_nvundefine() {
    let cli = try_parse_cli(["rust-tpm-tool", "nvundefine", INDEX]).unwrap();
    assert!(matches!(cli.cmd, Commands::Nvundefine { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"index: "0x01000001""#));
}

#[test]
fn rejects_tpm2_nvundefine_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_nvundefine", INDEX]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["nvundefine", INDEX]);
}

#[test]
fn dry_run_nvundefine() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--yes",
        "--dry-run",
        "nvundefine",
        INDEX,
    ]);
}

#[test]
fn mock_nvundefine_succeeds() {
    let out = run_mock(
        &["nvundefine", INDEX],
        OutputFormat::Json,
        vec![Exchange::new(
            0x122,
            OWNER_AND_INDEX,
            1,
            "",
            reply::sessions_ok(1).unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(out, "");
}

#[test]
fn mock_nvundefine_propagates_tpm_error() {
    let err = run_mock(
        &["nvundefine", INDEX],
        OutputFormat::Human,
        vec![Exchange::new(
            0x122,
            OWNER_AND_INDEX,
            1,
            "",
            reply::tpm_error_rc(0x18b),
        )],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::Tpm { .. }), "{err:?}");
}
