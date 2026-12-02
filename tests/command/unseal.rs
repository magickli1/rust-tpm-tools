use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_unseal() {
    let cli = try_parse_cli(["rust-tpm-tool", "unseal", "0x80000001"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Unseal {
            handle,
            stdout_bin: false,
        } if handle == "0x80000001"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("0x80000001"));
}

#[test]
fn parses_unseal_stdout_bin() {
    let cli = try_parse_cli(["rust-tpm-tool", "unseal", "0x80000001", "--stdout-bin"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Unseal {
            stdout_bin: true,
            ..
        }
    ));
}

#[test]
fn dry_run_unseal() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "unseal",
        "0x80000001",
    ]);
}

#[test]
fn mock_unseal() {
    let unseal_rsp = rust_tpm_tools::mock::unseal_sessions(&[0xde, 0xad]).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![unseal_rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "unseal", "0x80000010"],
        OutputFormat::Json,
    )
    .unwrap();
    assert_eq!(out, "{\"len\":2}\n");
}
