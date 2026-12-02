use super::common::{assert_dry_run_explain, cmd_dbg, run_json};
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::{try_parse_cli, Commands};
use serde_json::json;

#[test]
fn parses_firmwareread() {
    let cli = try_parse_cli(["rust-tpm-tool", "firmwareread", "--sequence", "3"]).unwrap();
    assert!(matches!(
        cli.cmd,
        Commands::Firmwareread { sequence_number: 3 }
    ));
    assert!(cmd_dbg(&cli.cmd).contains("sequence_number: 3"));
}

#[test]
fn dry_run_firmwareread() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "firmwareread",
        "--sequence",
        "0",
    ]);
}

#[test]
fn mock_firmwareread() {
    let output = run_json(
        &["firmwareread", "--sequence", "0"],
        Exchange::new(
            0x179,
            "",
            0,
            "00 00 00 00",
            reply::firmware_read_payload(&[0xde, 0xad]).unwrap(),
        ),
    );
    assert_eq!(output, json!({"data": "dead"}));
}
