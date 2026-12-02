use super::common::{
    assert_fail, assert_ok, assert_requires_yes, run_argv, run_rust_tpm, skip_unless_live,
    MockTcti, SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_clear() {
    let cli = try_parse_cli(["rust-tpm-tool", "clear"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Clear { .. }));
    assert!(format!("{:?}", cli.cmd).contains(r#"auth: "0x4000000A""#));
}

#[test]
fn rejects_tpm2_clear_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_clear"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["clear"]);
}

#[test]
fn mock_clear() {
    let sess = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![sess]));
    // Clear is destructive; --yes is enforced in main_entry, not run_with_context.
    run_argv(&mut client, &["rust-tpm-tool", "clear"], OutputFormat::Json).unwrap();
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_clear_requires_yes_then_succeeds() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    assert_fail(&run_rust_tpm(&tcti, &["clear"]), "clear without --yes");
    assert_ok(&run_rust_tpm(&tcti, &["--yes", "clear"]), "clear --yes");
}
