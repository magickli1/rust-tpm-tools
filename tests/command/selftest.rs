use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_selftest() {
    let cli = try_parse_cli(["rust-tpm-tool", "selftest", "--full"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Selftest { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("full: true"));
}

#[test]
fn dry_run_selftest() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "selftest",
    ]);
}

#[test]
fn mock_selftest() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "selftest", "--full"],
        OutputFormat::Json,
    )
    .unwrap();
}
