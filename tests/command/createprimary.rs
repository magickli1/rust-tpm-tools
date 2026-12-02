use super::common::{
    assert_dry_run_explain, assert_ok, cmd_dbg, object_sign_flow, run_argv, run_rust_tpm,
    skip_unless_live, MockTcti, SwtpmInstance,
};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_createprimary() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "createprimary",
        "--profile",
        "rsa-storage",
        "--auth-file",
        "/tmp/auth.bin",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Createprimary { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains("rsa-storage"));
    assert!(dbg.contains("auth.bin"));
}

#[test]
fn createprimary_rejects_auth_file_and_prompt() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "createprimary",
            "--profile",
            "ecc-storage",
            "--auth-file",
            "/tmp/x",
            "--auth-prompt",
        ],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}

#[test]
fn dry_run_createprimary() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "createprimary",
        "--profile",
        "ecc-storage",
    ]);
}

#[test]
fn mock_createprimary_writes_native_context_file() {
    object_sign_flow::with_large_stack(|| {
        let dir = tempfile::tempdir().unwrap();
        let paths = object_sign_flow::Paths::new(dir.path());
        object_sign_flow::mock_createprimary(&paths);
    });
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_createprimary() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let primary = run_rust_tpm(
        &tcti,
        &[
            "--output",
            "json",
            "createprimary",
            "--profile",
            "ecc-storage",
        ],
    );
    assert_ok(&primary, "createprimary");
    let body = String::from_utf8_lossy(&primary.stdout);
    assert!(
        body.contains("handle") || body.contains("0x"),
        "createprimary json: {body}"
    );
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_createprimary_ecc_signing() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let primary = run_rust_tpm(
        &tcti,
        &[
            "--output",
            "json",
            "createprimary",
            "--profile",
            "ecc-signing",
        ],
    );
    assert_ok(&primary, "createprimary ecc-signing");
    let text = String::from_utf8_lossy(&primary.stdout);
    assert!(text.contains("\"handle\""), "createprimary json: {text}");
}
