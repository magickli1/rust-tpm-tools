use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_policycphash() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "policycphash",
        "0x03000001",
        "--cp-hash-hex",
        &"11".repeat(32),
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Policycphash { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"session: "0x03000001""#));
}

#[test]
fn mock_policycphash() {
    let empty = rust_tpm_tools::mock::success_empty();
    let cp = "00".repeat(32);
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "policycphash",
            "0x03000001",
            "--cp-hash-hex",
            &cp,
        ],
        OutputFormat::Json,
    )
    .unwrap();
}
