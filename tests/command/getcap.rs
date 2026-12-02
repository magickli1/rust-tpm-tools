use super::common::{
    assert_dry_run_explain, assert_ok, run_rust_tpm, skip_unless_live, SwtpmInstance,
};

#[test]
fn dry_run_getcap() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "getcap",
    ]);
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_getcap() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let cap = run_rust_tpm(&tcti, &["getcap"]);
    assert_ok(&cap, "getcap");
}
