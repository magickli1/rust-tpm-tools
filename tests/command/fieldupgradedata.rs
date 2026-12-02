use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn fieldupgradedata_passes_tagged_hashes() {
    let output = run_json(
        &["fieldupgradedata", "--data-hex", "3180"],
        Exchange::new(
            0x141,
            "",
            0,
            "00 02 31 80",
            reply::field_upgrade_data_null().unwrap(),
        ),
    );
    assert_eq!(output, json!({"nextDigest": "0010", "firstDigest": "0010"}));
}
