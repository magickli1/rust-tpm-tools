use super::common::{
    assert_dry_run_explain, assert_fail, assert_ok, run_rust_tpm, skip_unless_live, SwtpmInstance,
};
use rust_tpm::types::AuthHandle;
use rust_tpm::{Context, HashingAlgorithm, PcrSelectionList, StartupType, SwtpmTcti};

#[test]
fn dry_run_pcrread() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "pcrread",
        "0,1",
    ]);
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_pcrread() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let pcr = run_rust_tpm(&tcti, &["--output", "human", "pcrread", "0"]);
    assert_ok(&pcr, "pcrread");
    assert!(
        String::from_utf8_lossy(&pcr.stdout).contains("pcr0"),
        "pcrread human: {}",
        String::from_utf8_lossy(&pcr.stdout)
    );
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_multibank_pcrread_returns_all_values_with_bank_labels() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");

    let output = run_rust_tpm(&tcti, &["pcrread", "sha256:0,1,2,3,4,5,6,7,8,9+sha384:0,1"]);
    assert_ok(&output, "read more PCRs than fit in one response");
    let values: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    let expected = (0..10)
        .map(|index| ("sha256", index, 64))
        .chain((0..2).map(|index| ("sha384", index, 96)));
    assert_eq!(values.len(), 12);
    for (value, (bank, index, digest_len)) in values.iter().zip(expected) {
        assert_eq!(value["bank"], bank);
        assert_eq!(value["pcr"], index);
        assert_eq!(value["digest"].as_str().unwrap().len(), digest_len);
    }
    let human = run_rust_tpm(
        &tcti,
        &["--output", "human", "pcrread", "sha384:0+sha256:0"],
    );
    assert_ok(&human, "read the same index in two banks");
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("sha384:pcr0: "));
    assert!(human.contains("sha256:pcr0: "));
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_unallocated_pcr_fails_read() {
    if skip_unless_live() {
        return;
    }
    let mut swtpm = SwtpmInstance::start();
    let mut client = Context::with_tcti(SwtpmTcti::new("127.0.0.1", swtpm.command_port));
    client.startup(StartupType::Clear).unwrap();
    let allocation = PcrSelectionList::from_indices(HashingAlgorithm::Sha384, &[]).unwrap();
    let result = client
        .pcr_allocate(AuthHandle::Platform, allocation)
        .unwrap();
    assert!(result.allocation_success);
    client.shutdown(StartupType::Clear).unwrap();
    drop(client);
    swtpm.restart();
    let tcti = swtpm.tcti_conf();
    assert_ok(
        &run_rust_tpm(&tcti, &["startup"]),
        "startup after reallocation",
    );

    let sha256 = run_rust_tpm(&tcti, &["pcrread", "sha256:5"]);
    assert_ok(&sha256, "SHA-256 PCR is still available");
    let selection = "sha384:3+sha256:5";
    let output = run_rust_tpm(&tcti, &["pcrread", selection]);
    assert_fail(&output, "read with an unallocated PCR");
    assert!(String::from_utf8_lossy(&output.stderr).contains("requested PCRs are unavailable"));
    assert!(output.stdout.is_empty());
}
