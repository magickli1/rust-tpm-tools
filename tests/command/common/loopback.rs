//! Loopback swtpm TCP peer for single-command wire checks.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use super::rust_tpm_bin;

/// Serve one TPM exchange on a free port and run `rust-tpm-tool` against it.
pub fn exchange(args: &[&str], expected: Vec<u8>, response: Vec<u8>) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcti = format!(
        "swtpm:host=127.0.0.1,port={}",
        listener.local_addr().unwrap().port()
    );
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("no TCTI connection: {e}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut header = [0u8; 10];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header, expected[..10]);
        let mut body = vec![0u8; expected.len() - 10];
        stream.read_exact(&mut body).unwrap();
        assert_eq!(body, expected[10..]);
        stream.write_all(&response).unwrap();
    });
    let out = Command::new(rust_tpm_bin())
        .arg("--tcti")
        .arg(tcti)
        .args(args)
        .output()
        .unwrap();
    server.join().unwrap();
    out
}
