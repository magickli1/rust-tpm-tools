use rust_tpm::{nv_write_roundtrip, NvIndexAttributes, NvIndexHandle, NvPublicBuilder};
use rust_tpm_tools::mock::{
    self as reply,
    wire::{with_script, Exchange},
};

fn nv_public(index: u32, size: u16, attrs: NvIndexAttributes) -> rust_tpm::NvPublic {
    NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(index).unwrap())
        .with_name_alg(rust_tpm::HashingAlgorithm::Sha256)
        .with_data_size(size)
        .with_attributes(attrs)
        .build()
        .unwrap()
}

#[test]
fn nv_round_trip_reports_readback_mismatch() {
    let public = nv_public(0x0100_0042, 2, NvIndexAttributes::owner_read_write());
    let mut define = Exchange::new(
        0x12a,
        "40 00 00 01",
        1,
        "00 00",
        reply::sessions_ok(1).unwrap(),
    );
    define.parameters.extend(public.to_tpm2b_bytes());
    let write = Exchange::new(
        0x137,
        "40 00 00 01 01 00 00 42",
        1,
        "00 02 13 48 00 00",
        reply::sessions_ok(1).unwrap(),
    );
    let read = Exchange::new(
        0x14e,
        "40 00 00 01 01 00 00 42",
        1,
        "00 02 00 00",
        reply::nv_read_payload(&[0x13, 0x49]).unwrap(),
    );
    let error = with_script(vec![define, write, read], |client| {
        nv_write_roundtrip(client, 0x0100_0042, &[0x13, 0x48])
    })
    .unwrap_err();
    assert!(matches!(
        error,
        rust_tpm::Error::OutcomeUnknown {
            reason: "NV readback mismatch",
            ..
        }
    ));
}
