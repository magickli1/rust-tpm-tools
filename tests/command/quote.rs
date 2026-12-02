use super::common::{
    assert_ok, cmd_dbg, run_argv, run_rust_tpm, skip_unless_live, MockTcti, SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_quote() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "quote",
        "0x81010016",
        "--nonce-hex",
        "aabbccdd",
        "--pcrs",
        "16,17,18",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Quote { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"key: "0x81010016""#));
    assert!(dbg.contains(r#"nonce_hex: "aabbccdd""#));
    assert!(dbg.contains(r#"pcrs: "16,17,18""#));
}

#[test]
fn rejects_tpm2_quote_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_quote"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn mock_quote() {
    let quote = rust_tpm_tools::mock::quote_sessions(&rust_tpm::Signature::Null).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![quote]));
    let q = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "quote",
            "0x80000001",
            "--nonce-hex",
            "aabb",
            "--pcrs",
            "0",
        ],
        OutputFormat::Json,
    )
    .unwrap();
    assert!(q.contains("\"quote\""));
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_quote_dry_run_argv() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let quote = run_rust_tpm(
        &tcti,
        &[
            "--dry-run",
            "quote",
            "0x80000000",
            "--nonce-hex",
            "aa",
            "--pcrs",
            "0",
        ],
    );
    assert_ok(&quote, "quote --dry-run");
    assert!(
        String::from_utf8_lossy(&quote.stdout).contains("Quote"),
        "explain quote: {}",
        String::from_utf8_lossy(&quote.stdout)
    );
}
