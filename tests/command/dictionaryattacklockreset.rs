use super::common::{run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_dictionaryattacklockreset() {
    let cli = try_parse_cli(["rust-tpm-tool", "dictionaryattacklockreset"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Dictionaryattacklockreset));
}

#[test]
fn mock_dictionaryattacklockreset() {
    let sess = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![sess]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "dictionaryattacklockreset"],
        OutputFormat::Json,
    )
    .unwrap();
}
