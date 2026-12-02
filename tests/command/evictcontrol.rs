use super::common::{assert_requires_yes, cmd_dbg, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::commands::context_data::evictcontrol;
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_evictcontrol_and_tpm2_alias() {
    // Prefer `matches!` over `assert_eq!` on `Commands` — PartialEq on the large
    // clap enum can overflow the default test stack.
    let cli = try_parse_cli(["rust-tpm-tool", "evictcontrol", "0x80000001", "0x81000001"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Evictcontrol { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"object: "0x80000001""#));
    assert!(dbg.contains(r#"persistent: "0x81000001""#));

    let err = try_parse_cli([
        "rust-tpm-tool",
        "tpm2_evictcontrol",
        "0x81000001",
        "0x81000001",
    ])
    .unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn evictcontrol_unpersist_requires_yes() {
    assert_requires_yes(&["evictcontrol", "0x81000001", "0x81000001"]);
}

#[test]
fn evictcontrol_persist_mock() {
    // tpm2_evictcontrol -c <transient> <persistent>
    let sess = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![sess]));
    evictcontrol::run(&mut client, "0x80000001", "0x81000001").unwrap();
}
