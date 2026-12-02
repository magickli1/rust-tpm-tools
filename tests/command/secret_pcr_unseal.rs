use super::common::secret;
use rust_tpm::Digest;

#[test]
fn pcr_unseal_recovers_sealed_product_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let digest = Digest::try_from(&[0x6b; 32][..]).unwrap();
    // round_trip seals then unseals; this file owns the unseal assertion surface.
    secret::round_trip(&dir.path().join("policy.seal"), Some(digest));
}
