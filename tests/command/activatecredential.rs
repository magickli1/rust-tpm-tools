use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_activatecredential() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "activatecredential",
        "0x80000001",
        "0x80000002",
        "--blob-hex",
        "cccc",
        "--secret-hex",
        "dddd",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Activatecredential { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"activate: "0x80000001""#));
    assert!(dbg.contains(r#"key: "0x80000002""#));
    assert!(dbg.contains(r#"blob_hex: "cccc""#));
    assert!(dbg.contains(r#"secret_hex: "dddd""#));
}

#[test]
fn mock_activatecredential() {
    let act = rust_tpm_tools::mock::sessions_digest(2, &[0x08, 0x08]).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![act]));
    let a = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "activatecredential",
            "0x80000001",
            "0x80000002",
            "--blob-hex",
            "cccc",
            "--secret-hex",
            "dddd",
        ],
        OutputFormat::Json,
    )
    .unwrap();
    assert!(a.contains("\"cert_info\""));
}
