use super::common::{assert_dry_run_explain, assert_fail, cmd_dbg, run_offline};
use rust_tpm_tools::{try_parse_cli, Commands};
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/command/testdata")
        .join(name)
}

#[test]
fn parses_key_ek_prepare() {
    let cli = try_parse_cli(["rust-tpm-tool", "key", "ek", "prepare"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Key { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("Prepare"));
}

#[test]
fn parses_key_ek_prepare_with_cert_and_anchor() {
    let leaf = fixture("leaf.pem");
    let ca = fixture("ca.pem");
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "key",
        "ek",
        "prepare",
        "--cert",
        leaf.to_str().unwrap(),
        "--anchor",
        ca.to_str().unwrap(),
    ])
    .unwrap();
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains("Prepare"));
    assert!(dbg.contains("cert:"));
    assert!(dbg.contains("anchor"));
}

#[test]
fn dry_run_key_ek_prepare() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "key",
        "ek",
        "prepare",
    ]);
}

#[test]
fn prepare_with_cert_requires_anchor() {
    let leaf = fixture("leaf.pem");
    let out = run_offline(&["key", "ek", "prepare", "--cert", leaf.to_str().unwrap()]);
    assert_fail(&out, "key ek prepare --cert without --anchor");
}
