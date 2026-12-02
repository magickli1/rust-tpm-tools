use super::common::{assert_dry_run_explain, cmd_dbg};
use rust_tpm_tools::{try_parse_cli, Commands};

#[test]
fn parses_createak() {
    let cli = try_parse_cli(["rust-tpm-tool", "createak", "--time", "99"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Createak {
            persist: false,
            cert: None,
            anchors,
            intermediates,
            time: Some(99),
        } if anchors.is_empty() && intermediates.is_empty()
    ));
    assert!(cmd_dbg(&cli.cmd).contains("time: Some(99)"));
}

#[test]
fn dry_run_createak() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "createak",
        "--persist",
    ]);
}
