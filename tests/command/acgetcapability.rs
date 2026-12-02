use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn acgetcapability_preserves_handles_and_payload() {
    let output = run_json(
        &[
            "acgetcapability",
            "0x90000001",
            "--capability",
            "2",
            "--count",
            "3",
        ],
        Exchange::new(
            0x194,
            "90 00 00 01",
            0,
            "00 00 00 02 00 00 00 03",
            reply::component_capability(true, &[(1, 0x12), (3, 0xaf)]),
        ),
    );
    assert_eq!(
        output,
        json!({"moreData": true, "capabilities": [{"tag": 1, "data": 0x12}, {"tag": 3, "data": 0xaf}]}),
    );
}
