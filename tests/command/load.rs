use super::common::{assert_dry_run_explain, cmd_dbg, object_sign_flow};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_load() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "load",
        "0x80000001",
        "-r",
        "/tmp/k.priv",
        "-u",
        "/tmp/k.pub",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Load { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains("k.priv") || dbg.contains("0x80000001"));
}

#[test]
fn dry_run_load() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "load",
        "0x80000001",
        "-r",
        "/tmp/k.priv",
        "-u",
        "/tmp/k.pub",
    ]);
}

#[test]
fn mock_load_saves_key_native_context() {
    object_sign_flow::with_large_stack(|| {
        let dir = tempfile::tempdir().unwrap();
        let paths = object_sign_flow::Paths::new(dir.path());
        let prim_saved = object_sign_flow::mock_createprimary(&paths);
        object_sign_flow::mock_create(&paths, &prim_saved);
        object_sign_flow::mock_load(&paths, &prim_saved);
    });
}
