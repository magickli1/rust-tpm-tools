use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_flushcontext() {
    let cli = try_parse_cli(["rust-tpm-tool", "flushcontext", "0x02000000"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Flushcontext { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"handle: "0x02000000""#));
}

#[test]
fn rejects_tpm2_flushcontext_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_flushcontext"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn mock_flushcontext() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "flushcontext", "0x02000001"],
        OutputFormat::Json,
    )
    .unwrap();
}
