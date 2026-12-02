use super::common::{assert_dry_run_explain, cmd_dbg};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_nvread() {
    let cli = try_parse_cli(["rust-tpm-tool", "nvread", "0x01000001", "4"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Nvread { index, size: 4 } if index == "0x01000001"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("0x01000001"));
}

#[test]
fn parses_nvreadpublic() {
    let cli = try_parse_cli(["rust-tpm-tool", "nvreadpublic", "0x01000001"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Nvreadpublic { .. }));
    assert!(cmd_dbg(&cli.cmd).contains("0x01000001"));
}

#[test]
fn dry_run_nvread_family() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "nvread",
        "0x01000001",
        "4",
    ]);
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "nvreadpublic",
        "0x01000001",
    ]);
}
