use super::common::run_json;
use rust_tpm::PrimaryTemplate;
use rust_tpm_tools::mock::{
    self as reply,
    wire::{bytes, Exchange},
};
use serde_json::json;

#[test]
fn import_returns_private_blob() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("object.tpm2b");
    let public = PrimaryTemplate::EccStorage
        .to_public()
        .unwrap()
        .to_tpm2b_bytes();
    std::fs::write(&path, &public).unwrap();
    let mut step = Exchange::new(
        0x156,
        "81 00 00 03",
        1,
        "00 00",
        reply::import_sessions(&[0x01, 0x02], 1).unwrap(),
    );
    step.parameters.extend(public);
    step.parameters.extend(bytes("00 02 d4 e5 00 01 f6 00 10"));
    let output = run_json(
        &[
            "import",
            "0x81000003",
            "--public",
            path.to_str().unwrap(),
            "--duplicate-hex",
            "d4e5",
            "--sym-seed-hex",
            "f6",
        ],
        step,
    );
    assert_eq!(output, json!({"private": "0102"}));
}
