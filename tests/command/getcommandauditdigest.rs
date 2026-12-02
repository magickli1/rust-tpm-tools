use super::common::run_json;
use rust_tpm::Marshal;
use rust_tpm_tools::mock::{self as reply, wire::bytes};
use serde_json::json;

#[test]
fn getcommandauditdigest_returns_attestation_and_signature() {
    let mut raw = bytes("ff 54 43 47");
    raw.extend(0x8015u16.to_be_bytes());
    raw.extend(bytes("00 00 00 01 4a"));
    raw.extend([0; 25]);
    raw.extend(bytes("00 00 00 00 00 00 00 05 00 0b"));
    raw.extend(bytes("00 20"));
    raw.extend([0x34; 32]);
    raw.extend(bytes("00 20"));
    raw.extend([0xab; 32]);

    let signature = reply::ecdsa_sha256_signature().to_tpm_bytes();
    let mut parameters = (raw.len() as u16).to_be_bytes().to_vec();
    parameters.extend(&raw);
    parameters.extend(&signature);
    let output = run_json(
        &[
            "getcommandauditdigest",
            "--sign",
            "0x81000001",
            "--qualifying-hex",
            "4a",
        ],
        reply::wire::Exchange::new(
            0x133,
            "40 00 00 0b 81 00 00 01",
            2,
            "00 01 4a 00 18 00 0b",
            reply::wire::response(&parameters, 2),
        ),
    );
    raw.extend(signature);
    let expected: String = raw.into_iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(output, json!({"audit": expected}));
}
