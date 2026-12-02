use super::common::{assert_dry_run_explain, cmd_dbg, object_sign_flow, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_sign() {
    let dig = "22".repeat(32);
    let cli = try_parse_cli(["rust-tpm-tool", "sign", "0x80000001", &dig]).unwrap();
    assert!(matches!(cli.cmd, Commands::Sign { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn parses_sign_with_context_and_out() {
    let dig = "11".repeat(32);
    let cli =
        try_parse_cli(["rust-tpm-tool", "sign", "-c", "k.ctx", "-o", "s.tpmt", &dig]).unwrap();
    assert!(matches!(cli.cmd, Commands::Sign { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains("k.ctx"));
    assert!(dbg.contains("s.tpmt"));
}

#[test]
fn sign_rejects_short_digest() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &["rust-tpm-tool", "sign", "0x80000001", "aabb"],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("32 bytes"),
        "unexpected error: {err}"
    );
}

#[test]
fn dry_run_sign() {
    let dig = "33".repeat(32);
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "sign",
        "0x80000001",
        &dig,
    ]);
}

#[test]
fn mock_sign_uses_key_native_context() {
    object_sign_flow::with_large_stack(|| {
        object_sign_flow::via_native_context_files();
    });
}
