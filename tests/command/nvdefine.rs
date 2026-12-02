use super::common::{assert_ok, run_rust_tpm, skip_unless_live, SwtpmInstance};

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_nv_define_write_read_undefine() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");

    let index = "0x0100018a";
    assert_ok(&run_rust_tpm(&tcti, &["nvdefine", index, "4"]), "nvdefine");
    assert_ok(
        &run_rust_tpm(&tcti, &["nvwrite", index, "deadbeef"]),
        "nvwrite",
    );
    let read = run_rust_tpm(&tcti, &["--output", "human", "nvread", index, "4"]);
    assert_ok(&read, "nvread");
    let got = String::from_utf8_lossy(&read.stdout).trim().to_lowercase();
    assert_eq!(got, "deadbeef", "nvread hex: {got}");
    assert_ok(
        &run_rust_tpm(&tcti, &["--yes", "nvundefine", index]),
        "nvundefine --yes",
    );
}
