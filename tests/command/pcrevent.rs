use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::types::{Digest, DigestValues, HashingAlgorithm};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_pcrevent() {
    let cli = try_parse_cli(["rust-tpm-tool", "pcrevent", "0", "--data-hex", "aabb"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Pcrevent {
            pcr: 0,
            data_hex
        } if data_hex == "aabb"
    ));
    assert!(cmd_dbg(&cli.cmd).contains("pcr: 0"));
}

#[test]
fn rejects_tpm2_pcrevent_alias() {
    let err =
        try_parse_cli(["rust-tpm-tool", "tpm2_pcrevent", "0", "--data-hex", "aa"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::InvalidSubcommand
    ));
}

#[test]
fn dry_run_pcrevent() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "pcrevent",
        "0",
        "--data-hex",
        "deadbeef",
    ]);
}

#[test]
fn mock_pcrevent() {
    let values = DigestValues::new([(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x11u8; 32]).unwrap(),
    )])
    .unwrap();
    let rsp = rust_tpm_tools::mock::pcr_event_sessions(&values).unwrap();
    let mut client = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "pcrevent", "0", "--data-hex", "aabb"],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(!out.is_empty(), "{out}");
}
