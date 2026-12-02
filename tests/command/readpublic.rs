use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::{Context, PrimaryTemplate};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_readpublic() {
    let cli = try_parse_cli(["rust-tpm-tool", "readpublic", "0x80000001"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Readpublic { handle } if handle == "0x80000001"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn dry_run_readpublic() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "readpublic",
        "0x80000001",
    ]);
}

#[test]
fn mock_readpublic() {
    let public = PrimaryTemplate::EccStorage.to_public().unwrap();
    let read_rsp = rust_tpm_tools::mock::read_public(&public).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![read_rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "readpublic", "0x80000010"],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(out.starts_with("name="));
}
