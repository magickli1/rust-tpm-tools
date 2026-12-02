use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn rewrap_preserves_duplicate_blob() {
    let output = run_json(
        &[
            "rewrap",
            "--old-parent",
            "0x81000002",
            "--new-parent",
            "0x81000003",
            "--duplicate-hex",
            "a1b2",
            "--name-hex",
            "81000001",
            "--sym-seed-hex",
            "c3",
        ],
        Exchange::new(
            0x152,
            "81 00 00 02 81 00 00 03",
            1,
            "00 02 a1 b2 00 04 81 00 00 01 00 01 c3",
            reply::rewrap_sessions(&[0xd4, 0xe5], &[0xf6], 1).unwrap(),
        ),
    );
    assert_eq!(output, json!({"duplicate": "d4e5", "symSeed": "f6"}));
}
