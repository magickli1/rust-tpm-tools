use super::common::{assert_ok, run_offline};

#[test]
fn rcdecode_offline_success() {
    let out = run_offline(&["rcdecode", "0x100"]);
    assert_ok(&out, "rcdecode");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        !s.trim().is_empty(),
        "rcdecode should print a mnemonic/line"
    );
}
