use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_hmac() {
    let cli = try_parse_cli(["rust-tpm-tool", "hmac", "0x80000001", "aabb"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Hmac {
            key,
            data_hex,
        } if key == "0x80000001" && data_hex == "aabb"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("aabb"));
}

#[test]
fn dry_run_hmac() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "hmac",
        "0x80000001",
        "deadbeef",
    ]);
}

#[test]
fn hmac_rejects_odd_hex_without_tpm() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &["rust-tpm-tool", "hmac", "0x80000001", "abc"],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}

#[test]
fn mock_hmac() {
    let hmac_rsp = rust_tpm_tools::mock::hmac_out(&[0x44, 0x55]).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![hmac_rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "hmac", "0x80000001", "aa"],
        OutputFormat::Json,
    )
    .unwrap();
    assert!(out.contains("\"hmac\":\"4455\""));
}
