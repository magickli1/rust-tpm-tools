use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_stirrandom() {
    let cli = try_parse_cli(["rust-tpm-tool", "stirrandom", "deadbeef"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Stirrandom { hex } if hex == "deadbeef"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("deadbeef"));
}

#[test]
fn dry_run_stirrandom() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "stirrandom",
        "aabb",
    ]);
}

#[test]
fn stirrandom_rejects_odd_hex_without_tpm() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &["rust-tpm-tool", "stirrandom", "abc"],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}

#[test]
fn mock_stirrandom() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "stirrandom", "deadbeef"],
        OutputFormat::Json,
    )
    .unwrap();
}
