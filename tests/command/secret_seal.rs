use super::common::{assert_ok, run_rust_tpm, secret, skip_unless_live, SwtpmInstance};

#[test]
fn plain_seal_product_recovers_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    secret::round_trip(&dir.path().join("empty-auth.seal"), None);
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_secret_seal() {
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
    assert!(std::path::Path::new(product).exists());
}
