use super::common::run_json;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use serde_json::json;

#[test]
fn encryptdecrypt2_parameter_order() {
    let exchange = Exchange::new(
        0x193,
        "81 00 00 01",
        1,
        "00 02 a1 b2 01 00 43 00 01 01",
        reply::encrypt_decrypt_sessions(&[0xc3, 0xd4], &[0x02], 1).unwrap(),
    );
    assert_eq!(
        run_json(
            &[
                "encryptdecrypt2",
                "0x81000001",
                "--decrypt",
                "--mode",
                "cfb",
                "--iv-hex",
                "01",
                "--data-hex",
                "a1b2",
            ],
            exchange,
        ),
        json!({"out": "c3d4", "iv": "02"})
    );
}
