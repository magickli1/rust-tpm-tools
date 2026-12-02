use super::common::{nv_cert, run_mock};
use rust_tpm::NvIndexAttributes;
use rust_tpm_tools::mock::{
    self as reply,
    wire::{bytes, Exchange},
};
use rust_tpm_tools::OutputFormat;

#[test]
fn certificate_nv_read_rejects_locked_slot_before_io() {
    let nv = nv_cert::nv_public(
        0x01c0_0002,
        8,
        NvIndexAttributes::owner_read_write() | NvIndexAttributes::READLOCKED,
    );
    let step = Exchange::new(
        0x169,
        "01 c0 00 02",
        0,
        "",
        reply::nv_read_public(&nv).unwrap(),
    );
    let error = run_mock(
        &["cert", "ek", "nv-read", "--index", "0x01c00002"],
        OutputFormat::Human,
        vec![step],
    )
    .unwrap_err();
    assert!(matches!(
        error,
        rust_tpm::Error::InvalidInput {
            reason: "NV index is not owner-readable"
        }
    ));
}

#[test]
fn certificate_nv_read_checks_bounds_before_exposing_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output.der");
    let cert = bytes("30 05 04 03 aa bb cc");
    let index = "01 c0 00 02";
    let read_public = || {
        Exchange::new(
            0x169,
            index,
            0,
            "",
            reply::nv_read_public(&nv_cert::nv_public(
                0x01c0_0002,
                6,
                NvIndexAttributes::owner_read_write(),
            ))
            .unwrap(),
        )
    };
    let error = run_mock(
        &[
            "cert",
            "ek",
            "nv-read",
            "--index",
            "0x01c00002",
            "--der",
            "-o",
            output.to_str().unwrap(),
        ],
        OutputFormat::Human,
        vec![
            read_public(),
            read_public(),
            Exchange::new(
                0x14e,
                "40 00 00 01 01 c0 00 02",
                1,
                "00 06 00 00",
                reply::nv_read_payload(&cert[..6]).unwrap(),
            ),
        ],
    )
    .unwrap_err();
    assert!(matches!(
        error,
        rust_tpm::Error::OutcomeUnknown {
            reason: "NV certificate DER length exceeds slot contents",
            ..
        }
    ));
    assert!(!output.exists());
}
