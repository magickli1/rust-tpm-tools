use super::common::{assert_dry_run_explain, cmd_dbg, object_sign_flow};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_create() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "create",
        "0x80000001",
        "-u",
        "/tmp/k.pub",
        "-r",
        "/tmp/k.priv",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Create { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001") || cmd_dbg(&cli.cmd).contains("k.pub"));
}

#[test]
fn rejects_tpm2_create_alias() {
    let err = try_parse_cli(["rust-tpm-tool", "tpm2_create"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_create() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "create",
        "0x80000001",
        "-u",
        "/tmp/k.pub",
        "-r",
        "/tmp/k.priv",
    ]);
}

#[test]
fn mock_create_uses_parent_native_context() {
    object_sign_flow::with_large_stack(|| {
        let dir = tempfile::tempdir().unwrap();
        let paths = object_sign_flow::Paths::new(dir.path());
        let prim_saved = object_sign_flow::mock_createprimary(&paths);
        object_sign_flow::mock_create(&paths, &prim_saved);
    });
}
