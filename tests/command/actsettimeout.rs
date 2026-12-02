use super::common::{assert_dry_run_explain, cmd_dbg};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_actsettimeout() {
    let cli = try_parse_cli([
        "rust-tpm-tool",
        "actsettimeout",
        "0x1400000",
        "--start-timeout",
        "5",
    ])
    .unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Actsettimeout {
            act,
            start_timeout: 5,
        } if act == "0x1400000"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("start_timeout: 5"));
}

#[test]
fn dry_run_actsettimeout() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "actsettimeout",
        "0x1400000",
        "--start-timeout",
        "5",
    ]);
}
