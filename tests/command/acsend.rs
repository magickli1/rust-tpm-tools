use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn acsend_preserves_handles_and_payload() {
    let output = run_json(
        &[
            "acsend",
            "--send-object",
            "0x81000002",
            "0x01000042",
            "0x90000001",
            "--data-hex",
            "ad5e",
        ],
        Exchange::new(
            0x195,
            "81 00 00 02 01 00 00 42 90 00 00 01",
            2,
            "00 02 ad 5e",
            reply::send_sessions(4, 0x102, 2).unwrap(),
        ),
    );
    assert_eq!(output, json!({"tag": 4, "data": 0x102}));
}
