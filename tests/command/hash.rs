use super::common::{
    assert_dry_run_explain, assert_ok, cmd_dbg, run_argv, run_rust_tpm, skip_unless_live, MockTcti,
    SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_hash() {
    let cli = try_parse_cli(["rust-tpm-tool", "hash", "hello"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Hash { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("hello"));
}

#[test]
fn rejects_tpm2_hash_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_hash", "hello"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_hash() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "hash",
        "abc",
    ]);
}

#[test]
fn mock_hash() {
    let digest = [0x33u8; 32];
    let hash_rsp = rust_tpm_tools::mock::hash_digest(&digest);
    let mut client = Context::with_tcti(MockTcti::new(vec![hash_rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "hash", "abc"],
        OutputFormat::Human,
    )
    .unwrap();
    assert_eq!(out.trim().len(), 64);
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_hash() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let hash = run_rust_tpm(&tcti, &["--output", "human", "hash", "abc"]);
    assert_ok(&hash, "hash");
    let digest = String::from_utf8_lossy(&hash.stdout).trim().to_string();
    assert_eq!(digest.len(), 64, "sha256 hex: {digest}");
}
