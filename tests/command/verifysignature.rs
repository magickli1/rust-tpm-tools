use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::{Context, Marshal};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_verifysignature() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "verifysignature",
        "0x80000001",
        "--digest-hex",
        "aa",
        "--signature-hex",
        "bb",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Verifysignature { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn rejects_tpm2_verifysignature_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_verifysignature"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_verifysignature() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "verifysignature",
        "0x80000001",
        "--digest-hex",
        "aa",
        "--signature-hex",
        "bb",
    ]);
}

#[test]
fn verifysignature_rejects_bad_hex_without_tpm() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "verifysignature",
            "0x80000001",
            "--digest-hex",
            "zz",
            "--signature-hex",
            "bb",
        ],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}

#[test]
fn mock_verifysignature() {
    let dig = "22".repeat(32);
    let sig = rust_tpm_tools::mock::ecdsa_sha256_signature();
    let sig_hex: String = sig
        .to_tpm_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let verify_rsp = rust_tpm_tools::mock::verify_signature_ticket();
    let mut client = Context::with_tcti(MockTcti::new(vec![verify_rsp]));
    let out = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "verifysignature",
            "0x80000001",
            "--digest-hex",
            &dig,
            "--signature-hex",
            &sig_hex,
        ],
        OutputFormat::Json,
    )
    .unwrap();
    assert!(out.contains("\"ticket\""));
}
