use super::common::{assert_dry_run_explain, cmd_dbg};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_fieldupgradestart() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "fieldupgradestart",
        "0x4000000C",
        "0x80000001",
        "--digest-hex",
        "00",
        "--signature-hex",
        "11",
    ])
    .unwrap();
    assert!(matches!(cli.cmd, Commands::Fieldupgradestart { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x4000000C"));
}

#[test]
fn dry_run_fieldupgradestart() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "fieldupgradestart",
        "0x4000000C",
        "0x80000001",
        "--digest-hex",
        "00",
        "--signature-hex",
        "11",
    ]);
}
