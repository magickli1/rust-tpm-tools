use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_policyauthvalue() {
    let cli = try_parse_cli(["rust-tpm-tool", "policyauthvalue", "0x03000001"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Policyauthvalue { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"session: "0x03000001""#));
}

#[test]
fn mock_policyauthvalue() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "policyauthvalue", "0x03000001"],
        OutputFormat::Json,
    )
    .unwrap();
}
