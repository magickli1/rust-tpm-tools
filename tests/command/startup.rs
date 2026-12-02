use super::common::{
    assert_dry_run_explain, assert_ok, run_argv, run_offline, run_rust_tpm, skip_unless_live,
    MockTcti, SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};
use std::process::Command;

#[test]
fn parses_startup() {
    let cli = try_parse_cli(["rust-tpm-tool", "startup"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Startup));
}

#[test]
fn rejects_tpm2_startup_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_startup"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_startup() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "startup",
    ]);
}

#[test]
fn global_flags_parse_via_dry_run() {
    let out = run_offline(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--output",
        "human",
        "--dry-run",
        "startup",
    ]);
    assert_ok(&out, "dry-run startup");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("explain:"), "dry-run should explain: {s}");
}

#[test]
fn rust_tpm_tcti_env_used_on_dry_run() {
    let mut cmd = Command::new(super::common::rust_tpm_bin());
    cmd.env("RUST_TPM_TCTI", "swtpm:host=127.0.0.1,port=2")
        .env_remove("TPM2TOOLS_TCTI")
        .env_remove("TCTI")
        .args(["--dry-run", "startup"]);
    let out = cmd.output().expect("spawn");
    assert_ok(&out, "RUST_TPM_TCTI dry-run startup");
}

#[test]
fn mock_startup() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "startup"],
        OutputFormat::Json,
    )
    .unwrap();
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_startup() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
}
