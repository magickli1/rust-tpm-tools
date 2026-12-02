use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_pcrextend() {
    let digest = "11".repeat(32);
    let cli = try_parse_cli(["rust-tpm-tool", "pcrextend", "0", &digest]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Pcrextend {
            pcr: 0,
            digest_hex
        } if digest_hex == &digest
    ));
    assert!(cmd_dbg(&cli.cmd).contains("pcr: 0"));
}

#[test]
fn rejects_tpm2_pcrextend_alias() {
    let digest = "11".repeat(32);
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_pcrextend", "0", &digest]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_pcrextend() {
    let digest = "11".repeat(32);
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "pcrextend",
        "0",
        &digest,
    ]);
}

#[test]
fn pcrextend_rejects_wrong_digest_len() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &["rust-tpm-tool", "pcrextend", "0", "aabb"],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("32 bytes"),
        "unexpected error: {err}"
    );
}

#[test]
fn mock_pcrextend() {
    let digest = "22".repeat(32);
    let ok = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![ok]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "pcrextend", "0", &digest],
        OutputFormat::Json,
    )
    .unwrap();
}
