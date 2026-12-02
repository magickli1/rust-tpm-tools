use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_policypcr() {
    let cli = try_parse_cli(["rust-tpm-tool", "policypcr", "0x03000001", "--pcrs", "0,1"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Policypcr { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"session: "0x03000001""#));
    assert!(dbg.contains(r#"pcrs: "0,1""#));
}

#[test]
fn mock_policypcr() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "policypcr", "0x03000001", "--pcrs", "0,1"],
        OutputFormat::Json,
    )
    .unwrap();
}
