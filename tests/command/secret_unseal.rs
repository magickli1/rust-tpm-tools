use super::common::{assert_ok, run_rust_tpm, skip_unless_live, SwtpmInstance};

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_secret_unseal_cold_recover() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");

    let dir = tempfile::tempdir().unwrap();
    let product = dir.path().join("seal.bin");
    let product = product.to_str().unwrap();
    let sealed = run_rust_tpm(
        &tcti,
        &[
            "secret",
            "seal",
            "--plaintext-hex",
            "6162",
            "--out",
            product,
        ],
    );
    assert_ok(&sealed, "secret seal");
    let plain = run_rust_tpm(
        &tcti,
        &["secret", "unseal", "--product", product, "--stdout-bin"],
    );
    assert_ok(&plain, "secret unseal from a new process");
    assert_eq!(plain.stdout, b"ab");
}
