use super::common::{assert_ok, exchange, run_offline, TempWork};
use rust_tpm_tools::mock::{self as reply, wire::bytes};

#[test]
fn eventlog_cel_replay_offline() {
    let work = TempWork::new("eventlog");
    let path = work.path().join("cel.bin");
    std::fs::write(&path, rust_tpm::eventlog::synthetic_cel()).expect("write cel");
    let out = run_offline(&[
        "eventlog",
        path.to_str().unwrap(),
        "--format",
        "cel",
        "--replay",
    ]);
    assert_ok(&out, "eventlog cel --replay");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(!s.trim().is_empty());
}

#[test]
fn verify_pcrs_controls_cli_exit_status_and_report_stream() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("measurements");
    std::fs::write(
        &log,
        format!("10 {} ima /usr/bin/example\n", "19".repeat(32)),
    )
    .unwrap();

    let expected = bytes("3e d4 05 d8 fa b2 17 0f 66 bb 03 94 02 5e b7 ba 80 96 b7 49 cc 30 ba a0 12 10 ae b4 b6 ba 51 54");
    let request = bytes("80 01 00 00 00 14 00 00 01 7e 00 00 00 01 00 0b 03 00 04 00");
    let args = [
        "eventlog",
        log.to_str().unwrap(),
        "--format",
        "ima",
        "--verify-pcrs",
    ];
    let response = |digest: &[u8]| {
        let mut body = bytes("00 00 00 07 00 00 00 01 00 0b 03 00 04 00 00 00 00 01 00 20");
        body.extend_from_slice(digest);
        reply::wire::response(&body, 0)
    };
    let matched = exchange(&args, request.clone(), response(&expected));
    assert!(matched.status.success(), "{matched:?}");
    assert_eq!(matched.stdout, b"pcr 10 SHA256: match\n");
    assert!(matched.stderr.is_empty());

    let mut changed = expected;
    changed[0] ^= 0x80;
    let mismatched = exchange(&args, request, response(&changed));
    assert_eq!(mismatched.status.code(), Some(1));
    assert!(mismatched.stdout.is_empty());
    let diagnostic = String::from_utf8(mismatched.stderr).unwrap();
    assert!(diagnostic.contains("pcr 10 SHA256: mismatch"));
    assert!(diagnostic.contains("expected=3ed405"));
    assert!(diagnostic.contains("actual=bed405"));
}

#[test]
fn offline_eventlog_routing_reports_format_and_transport_errors() {
    let bad_format = run_offline(&["eventlog", "missing", "--format", "unknown"]);
    assert_eq!(bad_format.status.code(), Some(1));
    assert!(String::from_utf8(bad_format.stderr)
        .unwrap()
        .contains("unknown eventlog format"));

    let bad_transport =
        run_offline(&["--tcti", "unknown:", "eventlog", "missing", "--verify-pcrs"]);
    assert_eq!(bad_transport.status.code(), Some(1));
    assert!(String::from_utf8(bad_transport.stderr)
        .unwrap()
        .contains("open transport"));

    let plan = run_offline(&[
        "--dry-run",
        "--tcti",
        "unknown:",
        "eventlog",
        "missing",
        "--verify-pcrs",
    ]);
    assert!(plan.status.success());
    let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan["path"], "missing");
    assert_eq!(plan["verify_pcrs"], true);
}
