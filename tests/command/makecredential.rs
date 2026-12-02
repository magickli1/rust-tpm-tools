use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_makecredential() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "makecredential",
        "0x80000001",
        "--credential-hex",
        "aa",
        "--name-hex",
        "bb",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Makecredential { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"handle: "0x80000001""#));
    assert!(dbg.contains(r#"credential_hex: "aa""#));
    assert!(dbg.contains(r#"name_hex: "bb""#));
}

#[test]
fn mock_makecredential() {
    let make = rust_tpm_tools::mock::make_credential_minimal().unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![make]));
    let m = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "makecredential",
            "0x80000001",
            "--credential-hex",
            "aa",
            "--name-hex",
            "bb",
        ],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(!m.trim().is_empty());
}
