use super::common::{
    assert_dry_run_explain, assert_ok, cmd_dbg, exchange, run_argv, run_rust_tpm, run_rust_tpm_env,
    skip_unless_live, MockTcti, SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::mock::wire::bytes;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};
use std::process::Command;

#[test]
fn parses_getrandom() {
    let cli = try_parse_cli(["rust-tpm-tool", "getrandom"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Getrandom { bytes: 16 }));
    let cli = try_parse_cli(["rust-tpm-tool", "getrandom", "32"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Getrandom { bytes: 32 }));
    assert!(cmd_dbg(&cli.cmd).contains("32"));
}

#[test]
fn rejects_tpm2_getrandom_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_getrandom", "32"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_getrandom() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "getrandom",
        "32",
    ]);
}

#[test]
fn mock_getrandom() {
    let rnd = rust_tpm_tools::mock::get_random(&[0x10, 0x20, 0x30]);
    let mut client = Context::with_tcti(MockTcti::new(vec![rnd]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "getrandom", "3"],
        OutputFormat::Json,
    )
    .unwrap();
    assert_eq!(out, "{\"hex\":\"102030\"}\n");
}

#[test]
fn tpm2tools_tcti_env_used_on_dry_run() {
    let mut cmd = Command::new(super::common::rust_tpm_bin());
    cmd.env("TPM2TOOLS_TCTI", "swtpm:host=127.0.0.1,port=1")
        .env_remove("RUST_TPM_TCTI")
        .env_remove("TCTI")
        .args(["--dry-run", "getrandom", "8"]);
    let out = cmd.output().expect("spawn");
    assert_ok(&out, "TPM2TOOLS_TCTI dry-run getrandom");
}

#[test]
fn read_failure_after_sending_a_command_reports_an_unknown_outcome() {
    let out = exchange(
        &["getrandom", "2"],
        bytes("80 01 00 00 00 0c 00 00 01 7b 00 02"),
        bytes("80 01 00 00 00 0e 00 00 00 00 00 02"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("execution outcome unknown"));
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_getrandom() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let rnd = run_rust_tpm(&tcti, &["--output", "human", "getrandom", "32"]);
    assert_ok(&rnd, "getrandom 32");
    let hex = String::from_utf8_lossy(&rnd.stdout).trim().to_string();
    assert_eq!(hex.len(), 64, "32 bytes as hex: {hex}");
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_tpm2tools_tcti_env() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm_env(&tcti, &["startup"]), "env startup");
    let out = run_rust_tpm_env(&tcti, &["--output", "human", "getrandom", "4"]);
    assert_ok(&out, "env getrandom");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim().len(), 8);
}
