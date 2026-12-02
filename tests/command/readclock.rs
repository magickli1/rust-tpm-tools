use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_readclock() {
    let cli = try_parse_cli(["rust-tpm-tool", "readclock"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Readclock));
    assert!(cmd_dbg(&cli.cmd).contains("Readclock"));
}

#[test]
fn dry_run_readclock() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "readclock",
    ]);
}

#[test]
fn mock_readclock() {
    let rsp = rust_tpm_tools::mock::read_clock(7, 11);
    let mut client = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "readclock"],
        OutputFormat::Json,
    )
    .unwrap();
    assert!(
        out.contains("\"time\":7") || out.contains("\"time\": 7"),
        "{out}"
    );
    assert!(
        out.contains("\"clock\":11") || out.contains("\"clock\": 11"),
        "{out}"
    );
}
