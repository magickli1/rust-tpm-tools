use super::common::{assert_fail, assert_ok, run_offline};
use rust_tpm_tools::{try_parse_cli, Commands};
use serde_json::Value;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/command/testdata")
        .join(name)
}

#[test]
fn parses_cert_parse_argv() {
    let cert = fixture("selfsigned.pem");
    let cli = try_parse_cli(["rust-tpm-tool", "cert", "parse", cert.to_str().unwrap()]).unwrap();
    assert!(matches!(cli.cmd, Commands::Cert { .. }));
}

#[test]
fn cert_parse_rejects_missing_file_arg() {
    let err = try_parse_cli(["rust-tpm-tool", "cert", "parse"]).unwrap_err();
    assert!(matches!(
        err.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    ));
}

#[test]
fn cert_parse_offline_prints_summary_json() {
    let cert = fixture("selfsigned.pem");
    let out = run_offline(&["cert", "parse", cert.to_str().unwrap()]);
    assert_ok(&out, "cert parse");
    let v: Value = serde_json::from_slice(&out.stdout).expect("json summary");
    assert_eq!(v["subject"], "CN=rust-tpm-test");
    assert_eq!(v["issuer"], "CN=rust-tpm-test");
    assert!(v["not_before"].as_u64().is_some());
    assert!(v["not_after"].as_u64().is_some());
}

#[test]
fn cert_parse_offline_rejects_missing_file() {
    let out = run_offline(&["cert", "parse", "/no/such/cert.pem"]);
    assert_fail(&out, "cert parse missing file");
}
