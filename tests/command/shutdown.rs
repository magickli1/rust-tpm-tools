use super::common::{assert_ok, run_argv, run_rust_tpm, skip_unless_live, MockTcti, SwtpmInstance};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_shutdown() {
    let cli = try_parse_cli(["rust-tpm-tool", "shutdown"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Shutdown));
}

#[test]
fn rejects_tpm2_shutdown_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_shutdown"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn mock_shutdown() {
    let empty = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![empty]));
    run_argv(
        &mut client,
        &["rust-tpm-tool", "shutdown"],
        OutputFormat::Json,
    )
    .unwrap();
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_shutdown_after_startup() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    assert_ok(&run_rust_tpm(&tcti, &["shutdown"]), "shutdown");
}
