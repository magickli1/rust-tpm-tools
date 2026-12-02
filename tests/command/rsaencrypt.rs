use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_rsaencrypt() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "rsaencrypt",
        "0x80000001",
        "--message-hex",
        "aa",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Rsaencrypt { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn parses_rsadecrypt() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "rsadecrypt",
        "0x80000001",
        "--cipher-hex",
        "bb",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Rsadecrypt { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn dry_run_rsa_family() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "rsaencrypt",
        "0x80000001",
        "--message-hex",
        "aa",
    ]);
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "rsadecrypt",
        "0x80000001",
        "--cipher-hex",
        "bb",
    ]);
}

#[test]
fn mock_rsaencrypt() {
    let enc_rsp = rust_tpm_tools::mock::rsa_message(&[0xab, 0xcd]).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![enc_rsp]));
    let out = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "rsaencrypt",
            "0x80000002",
            "--message-hex",
            "0102",
        ],
        OutputFormat::Human,
    )
    .unwrap();
    assert_eq!(out.trim(), "abcd");
}

#[test]
fn mock_rsadecrypt() {
    let dec_rsp = rust_tpm_tools::mock::rsa_decrypt_sessions(&[0x11, 0x22]).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![dec_rsp]));
    let out = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "rsadecrypt",
            "0x80000002",
            "--cipher-hex",
            "aabbccdd",
        ],
        OutputFormat::Json,
    )
    .unwrap();
    assert_eq!(out, "{\"plain_len\":2}\n");
}
