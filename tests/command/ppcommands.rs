use super::common::run_mock;
use rust_tpm_tools::mock::{self as reply, wire::Exchange};
use rust_tpm_tools::OutputFormat;

#[test]
fn ppcommands_set_clear_order() {
    let result = run_mock(
        &["ppcommands", "--set", "0x153,0x15d", "--clear", "0x17b"],
        OutputFormat::Json,
        vec![Exchange::new(
            0x12d,
            "40 00 00 0c",
            1,
            "00 00 00 02 00 00 01 53 00 00 01 5d 00 00 00 01 00 00 01 7b",
            reply::sessions_ok(1).unwrap(),
        )],
    );
    assert_eq!(result.unwrap(), "");

    let err = run_mock(
        &["ppcommands", "--set", "0x153,bad"],
        OutputFormat::Json,
        vec![],
    )
    .unwrap_err();
    assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
}
