use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn duplicate_returns_blobs() {
    let output = run_json(
        &["duplicate", "0x81000001", "--new-parent", "0x81000002"],
        Exchange::new(
            0x14b,
            "81 00 00 01 81 00 00 02",
            1,
            "00 00 00 10",
            reply::duplicate_sessions(&[], &[0xa1, 0xb2], &[0xc3], 1).unwrap(),
        ),
    );
    assert_eq!(
        output,
        json!({"encryptionKey": "", "duplicate": "a1b2", "symSeed": "c3"})
    );
}
