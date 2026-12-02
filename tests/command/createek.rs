use super::common::{assert_dry_run_explain, cmd_dbg};
use rust_tpm_tools::{try_parse_cli, Commands};
use std::path::PathBuf;

#[test]
fn parses_createek() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "createek",
        "--persist",
        "--cert",
        "/tmp/ek.pem",
        "--anchor",
        "/tmp/ca.pem",
    ])
    .unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Createek {
            persist: true,
            cert: Some(path),
            anchors,
            intermediates,
            time: None,
        } if path == &PathBuf::from("/tmp/ek.pem")
            && anchors == "/tmp/ca.pem"
            && intermediates.is_empty()
    ));
    assert!(cmd_dbg(&cli.cmd).contains("persist: true"));
}

#[test]
fn dry_run_createek() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "createek",
    ]);
}
