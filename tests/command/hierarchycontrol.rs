use super::common::{assert_requires_yes, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_hierarchycontrol() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "hierarchycontrol",
        "0x4000000C",
        "0x40000001",
        "true",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Hierarchycontrol { .. }));
    let dbg = cmd_dbg(&cli.cmd);
    assert!(dbg.contains(r#"auth: "0x4000000C""#));
    assert!(dbg.contains(r#"enable: "0x40000001""#));
    assert!(dbg.contains(r#"state: "true""#));
}

#[test]
fn destructive_requires_yes() {
    assert_requires_yes(&["hierarchycontrol", "0x40000001", "0x40000001", "false"]);
}

#[test]
fn mock_hierarchycontrol_and_rejects_bad_state() {
    let sess = rust_tpm_tools::mock::sessions_ok(1).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![sess]));
    run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "hierarchycontrol",
            "0x4000000C",
            "0x40000001",
            "true",
        ],
        OutputFormat::Json,
    )
    .unwrap();

    let mut dead = Context::with_tcti(MockTcti::new(vec![]));
    assert!(run_argv(
        &mut dead,
        &[
            "rust-tpm-tool",
            "hierarchycontrol",
            "0x4000000C",
            "0x40000001",
            "maybe",
        ],
        OutputFormat::Json,
    )
    .is_err());
}
