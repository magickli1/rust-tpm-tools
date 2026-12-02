use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_pcrreset() {
    let cli = try_parse_cli(["rust-tpm-tool", "pcrreset", "16"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Pcrreset { pcr: 16 }));
    assert!(cmd_dbg(&cli.cmd).contains("pcr: 16"));
}

#[test]
fn rejects_tpm2_pcrreset_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_pcrreset", "16"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_pcrreset() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "pcrreset",
        "16",
    ]);
}

#[test]
fn mock_pcrreset() {
    let ok = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![ok]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "pcrreset", "16"],
        OutputFormat::Json,
    )
    .unwrap();
}
