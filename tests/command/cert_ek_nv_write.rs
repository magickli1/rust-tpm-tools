use super::common::{nv_cert, run_mock};
use rust_tpm::{identity::der_to_pem, NvIndexAttributes};
use rust_tpm_tools::mock::{
    self as reply,
    wire::{bytes, Exchange},
};
use rust_tpm_tools::OutputFormat;
use serde_json::{json, Value};

#[test]
fn certificate_nv_write_chunks_and_verifies_readback() {
    let mut der = bytes("30 82 04 02");
    der.resize(1030, 0x42);
    der[1023..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.pem");
    let output = dir.path().join("output.der");
    std::fs::write(&input, der_to_pem(&der).unwrap()).unwrap();

    let idx = "01 c0 00 02";
    let handles = "40 00 00 01 01 c0 00 02";
    let nv = nv_cert::nv_public(0x01c0_0002, 1032, NvIndexAttributes::owner_read_write());
    let written = nv.with_attributes_set(NvIndexAttributes::WRITTEN);
    let read_public =
        |public| Exchange::new(0x169, idx, 0, "", reply::nv_read_public(public).unwrap());
    let read = |params, data| {
        Exchange::new(
            0x14e,
            handles,
            1,
            params,
            reply::nv_read_payload(data).unwrap(),
        )
    };
    let write = |data: &[u8], offset: u16| {
        let mut exchange = Exchange::new(0x137, handles, 1, "", reply::sessions_ok(1).unwrap());
        exchange
            .parameters
            .extend((data.len() as u16).to_be_bytes());
        exchange.parameters.extend(data);
        exchange.parameters.extend(offset.to_be_bytes());
        exchange
    };
    let mut last_chunk = der[1024..].to_vec();
    last_chunk.extend([0xff; 2]);
    let read_back = || {
        [
            read_public(&written),
            read_public(&written),
            read("04 00 00 00", &der[..1024]),
            read("00 08 04 00", &last_chunk),
        ]
    };

    assert_eq!(
        run_mock(
            &[
                "cert",
                "ek",
                "nv-write",
                "--index",
                "0x01c00002",
                "--file",
                input.to_str().unwrap()
            ],
            OutputFormat::Json,
            [
                read_public(&nv),
                write(&der[..1024], 0),
                write(&der[1024..], 1024)
            ]
            .into_iter()
            .chain(read_back())
            .collect(),
        )
        .unwrap(),
        ""
    );
    // Verify companion read path still works with the same fixture.
    assert_eq!(
        run_mock(
            &[
                "cert",
                "ek",
                "nv-read",
                "--index",
                "0x01c00002",
                "--der",
                "-o",
                output.to_str().unwrap(),
                "--show-nv"
            ],
            OutputFormat::Json,
            read_back()
                .into_iter()
                .chain([read_public(&written)])
                .collect(),
        )
        .unwrap()
        .parse::<Value>()
        .unwrap(),
        json!({
            "slot_index": 0x01c0_0002,
            "data_size": 1032,
            "cert_len": 1030,
            "attributes": written.attributes().bits()
        })
    );
    assert_eq!(std::fs::read(output).unwrap(), der);
}

#[test]
fn certificate_nv_write_rejects_locked_slot_before_io() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("certificate.der");
    std::fs::write(&path, bytes("30 03 02 01 13")).unwrap();
    let nv = nv_cert::nv_public(
        0x01c0_0002,
        8,
        NvIndexAttributes::owner_read_write() | NvIndexAttributes::WRITELOCKED,
    );
    let step = Exchange::new(
        0x169,
        "01 c0 00 02",
        0,
        "",
        reply::nv_read_public(&nv).unwrap(),
    );
    let error = run_mock(
        &[
            "cert",
            "ek",
            "nv-write",
            "--index",
            "0x01c00002",
            "--file",
            path.to_str().unwrap(),
        ],
        OutputFormat::Human,
        vec![step],
    )
    .unwrap_err();
    assert!(matches!(
        error,
        rust_tpm::Error::InvalidInput {
            reason: "NV index is write-locked"
        }
    ));
}

#[test]
fn certificate_nv_write_checks_bounds_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.der");
    let cert = bytes("30 05 04 03 aa bb cc");
    std::fs::write(&input, &cert).unwrap();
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
            "nv-write",
            "--index",
            "0x01c00002",
            "--file",
            input.to_str().unwrap(),
        ],
        OutputFormat::Json,
        vec![read_public()],
    )
    .unwrap_err();
    assert!(matches!(
        error,
        rust_tpm::Error::InvalidInput {
            reason: "certificate larger than NV dataSize"
        }
    ));
}
