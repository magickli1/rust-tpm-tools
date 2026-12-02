use super::common::{cmd_dbg, run_argv, MockTcti};
use rust_tpm::Context;
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};

#[test]
fn parses_startauthsession() {
    let cli = try_parse_cli(["rust-tpm-tool", "startauthsession"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Startauthsession { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"kind: "hmac""#));
    let cli = try_parse_cli(["rust-tpm-tool", "startauthsession", "policy"]).unwrap();
    assert!(matches!(cli.cmd, Commands::Startauthsession { .. }));
    assert!(cmd_dbg(&cli.cmd).contains(r#"kind: "policy""#));
}

#[test]
fn startauthsession_rejects_bad_kind_without_tpm() {
    let mut client = Context::with_tcti(MockTcti::new(vec![]));
    let err = run_argv(
        &mut client,
        &["rust-tpm-tool", "startauthsession", "trial"],
        OutputFormat::Json,
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}

#[test]
fn startauthsession_policy_then_flush() {
    let sess = rust_tpm_tools::mock::start_auth_session_response(0x0300_0001).unwrap();
    let empty = rust_tpm_tools::mock::success_empty();

    let mut client = Context::with_tcti(MockTcti::new(vec![
        sess,
        empty.clone(), // PolicyPCR
        empty.clone(), // PolicyAuthValue
        empty.clone(), // PolicyCpHash
        empty.clone(), // FlushContext (explicit)
        empty,         // Context::Drop may FlushContext again if still tracked
    ]));

    let out = run_argv(
        &mut client,
        &["rust-tpm-tool", "startauthsession", "policy"],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(out.contains("handle=0x03000001"));

    run_argv(
        &mut client,
        &["rust-tpm-tool", "policypcr", "0x03000001", "--pcrs", "0,1"],
        OutputFormat::Json,
    )
    .unwrap();
    run_argv(
        &mut client,
        &["rust-tpm-tool", "policyauthvalue", "0x03000001"],
        OutputFormat::Json,
    )
    .unwrap();
    let cp = "00".repeat(32);
    run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "policycphash",
            "0x03000001",
            "--cp-hash-hex",
            &cp,
        ],
        OutputFormat::Json,
    )
    .unwrap();
    run_argv(
        &mut client,
        &["rust-tpm-tool", "flushcontext", "0x03000001"],
        OutputFormat::Json,
    )
    .unwrap();
}
