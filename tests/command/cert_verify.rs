use super::common::{assert_fail, assert_ok, run_offline};
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/command/testdata")
        .join(name)
}

#[test]
fn cert_verify_offline_ok() {
    let leaf = fixture("leaf.pem");
    let ca = fixture("ca.pem");
    let out = run_offline(&[
        "cert",
        "verify",
        "--leaf",
        leaf.to_str().unwrap(),
        "--anchor",
        ca.to_str().unwrap(),
    ]);
    assert_ok(&out, "cert verify");
}

#[test]
fn cert_verify_offline_rejects_missing_anchor() {
    let leaf = fixture("leaf.pem");
    let out = run_offline(&["cert", "verify", "--leaf", leaf.to_str().unwrap()]);
    assert_fail(&out, "cert verify without anchors");
}

#[test]
fn cert_verify_offline_chain_via_intermediate() {
    let leaf = fixture("leaf-via-inter.pem");
    let inter = fixture("inter-ca.pem");
    let ca = fixture("ca.pem");
    let out = run_offline(&[
        "cert",
        "verify",
        "--leaf",
        leaf.to_str().unwrap(),
        "--intermediate",
        inter.to_str().unwrap(),
        "--anchor",
        ca.to_str().unwrap(),
    ]);
    assert_ok(&out, "cert verify leaf→inter→ca");
}
