use super::common::{
    assert_fail, assert_ok, run_rust_tpm, secret, skip_unless_live, SwtpmInstance,
};
use rust_tpm::types::AuthHandle;
use rust_tpm::{Context, Digest, DigestValues, HashingAlgorithm, PcrHandle, SwtpmTcti};
use rust_tpm::{PcrSelectionList, StartupType};

#[test]
fn pcr_seal_product_recovers_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let digest = Digest::try_from(&[0x6b; 32][..]).unwrap();
    secret::round_trip(&dir.path().join("policy.seal"), Some(digest));
}

#[test]
fn pcr_seal_flushes_the_parent_and_leaves_no_file_when_create_fails() {
    let dir = tempfile::tempdir().unwrap();
    secret::pcr_seal_create_fail_leaves_no_file(&dir.path().join("failed.seal"));
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_multibank_seal_preserves_order_and_rejects_pcr_change() {
    if skip_unless_live() {
        return;
    }
    let swtpm = SwtpmInstance::start();
    let tcti = swtpm.tcti_conf();
    assert_ok(&run_rust_tpm(&tcti, &["startup"]), "startup");
    let dir = tempfile::tempdir().unwrap();
    let product = dir.path().join("seal.bin");
    let product = product.to_str().unwrap();

    let selection = "sha384:2+sha256:1";
    let sealed = run_rust_tpm(
        &tcti,
        &[
            "secret",
            "pcr-seal",
            "--plaintext-hex",
            "6162",
            "-l",
            selection,
            "--out",
            product,
        ],
    );
    assert_ok(&sealed, "seal across two banks");
    let unseal = |pcrs| {
        run_rust_tpm(
            &tcti,
            &[
                "secret",
                "pcr-unseal",
                "--product",
                product,
                "-l",
                pcrs,
                "--stdout-bin",
            ],
        )
    };
    let plain = unseal(selection);
    assert_ok(&plain, "unseal with the original selection");
    assert_eq!(plain.stdout, b"ab");

    let reordered = unseal("sha256:1+sha384:2");
    assert_fail(&reordered, "unseal with reordered banks");
    assert!(String::from_utf8_lossy(&reordered.stderr).contains("TPM_RC_POLICY_FAIL"));
    assert!(reordered.stdout.is_empty());

    let mut ctx = Context::with_tcti(SwtpmTcti::new("127.0.0.1", swtpm.command_port));
    let digest = Digest::try_from(&[0x11; 48][..]).unwrap();
    let values = DigestValues::new([(HashingAlgorithm::Sha384, digest)]).unwrap();
    ctx.pcr_extend(PcrHandle::pcr(2).unwrap(), values).unwrap();
    let changed = unseal(selection);
    assert_fail(&changed, "unseal after only the SHA-384 PCR changed");
    assert!(String::from_utf8_lossy(&changed.stderr).contains("TPM_RC_POLICY_FAIL"));
    assert!(changed.stdout.is_empty());
}

#[cfg_attr(
    not(feature = "integration-swtpm"),
    ignore = "needs swtpm; enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1"
)]
#[test]
fn live_unallocated_pcr_fails_seal() {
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

    let dir = tempfile::tempdir().unwrap();
    let product = dir.path().join("seal.bin");
    for selection in ["sha384:3", "sha384:3+sha256:5"] {
        let output = run_rust_tpm(
            &tcti,
            &[
                "secret",
                "pcr-seal",
                "--plaintext-hex",
                "6162",
                "-l",
                selection,
                "--out",
                product.to_str().unwrap(),
            ],
        );
        assert_fail(&output, "seal with an unallocated PCR");
        assert!(String::from_utf8_lossy(&output.stderr).contains("unallocated PCR"));
        assert!(!product.exists());
    }
}
