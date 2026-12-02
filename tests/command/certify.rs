use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_certify() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "certify",
        "0x80000001",
        "0x80000002",
        "--qualifying-hex",
        "01",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Certify { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"object: "0x80000001""#));
    assert!(dbg.contains(r#"key: "0x80000002""#));
    assert!(dbg.contains(r#"qualifying_hex: "01""#));
}

#[test]
fn mock_certify() {
    let sig = rust_tpm_tools::mock::ecdsa_sha256_signature();
    let certify = rust_tpm_tools::mock::certify_sessions(&sig).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![certify]));
    let c = run_argv(
        &mut client,
        &["rust-tpm-tool", "certify", "0x80000001", "0x80000002"],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(!c.trim().is_empty());
}
