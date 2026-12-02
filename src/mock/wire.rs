//! Exact password-session and unauthenticated exchange fixtures for command tests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ops::Range;

use rust_tpm::{Context, Tcti};

use super::responses::{pack_no_sessions, pack_sessions_params};

/// Convert a space-separated byte fixture to bytes.
pub fn bytes(hex: &str) -> Vec<u8> {
    hex.split_ascii_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

/// One expected request and its response.
pub struct Exchange {
    code: u32,
    handles: Vec<u8>,
    auth_area: Vec<u8>,
    nonce: Option<Range<usize>>,
    /// Request parameter bytes.
    pub parameters: Vec<u8>,
    response: Vec<u8>,
}

impl Exchange {
    /// Construct an expected command from wire bytes and a password session count.
    pub fn new(
        code: u32,
        handles: &str,
        passwords: usize,
        parameters: &str,
        response: Vec<u8>,
    ) -> Self {
        Self {
            code,
            handles: bytes(handles),
            // TPM_RS_PW, empty nonce, continueSession, empty authorization value.
            auth_area: [0x40, 0, 0, 9, 0, 0, 1, 0, 0].repeat(passwords),
            nonce: None,
            parameters: bytes(parameters),
            response,
        }
    }
    /// Ignore only the random nonce bytes of a StartAuthSession command. Its length is checked.
    pub fn with_start_nonce(mut self, size: usize) -> Self {
        assert_eq!(self.code, 0x176);
        let start = self.handles.len() + 2;
        self.nonce = Some(start..start + size);
        self
    }

    /// Require one unkeyed policy session with a random caller nonce.
    pub fn with_policy_auth(mut self, handle: u32, nonce_size: u16) -> Self {
        assert!(self.auth_area.is_empty());
        self.auth_area.extend(handle.to_be_bytes());
        self.auth_area.extend(nonce_size.to_be_bytes());
        self.auth_area.extend(vec![0; usize::from(nonce_size)]);
        self.auth_area.extend([1, 0, 0]);
        let start = self.handles.len() + 4 + 6;
        self.nonce = Some(start..start + usize::from(nonce_size));
        self
    }

    /// Set the authValue for a single password session.
    pub fn with_password(mut self, password: &[u8]) -> Self {
        assert_eq!(self.auth_area.len(), 9);
        self.auth_area.truncate(7);
        self.auth_area
            .extend(u16::try_from(password.len()).unwrap().to_be_bytes());
        self.auth_area.extend_from_slice(password);
        self
    }
}

/// TCTI that checks requests against an exchange script.
pub struct Script<'a>(&'a RefCell<VecDeque<Exchange>>);

impl Tcti for Script<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, rust_tpm::tcti::Error> {
        let step = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("unexpected TPM command");
        let mut body = step.handles;
        let tag = if step.auth_area.is_empty() {
            0x8001u16
        } else {
            body.extend_from_slice(&(step.auth_area.len() as u32).to_be_bytes());
            body.extend(step.auth_area);
            0x8002
        };
        body.extend(step.parameters);

        let mut expected = tag.to_be_bytes().to_vec();
        expected.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        expected.extend_from_slice(&step.code.to_be_bytes());
        expected.extend(body);
        if let Some(nonce) = step.nonce {
            assert_eq!(command.len(), expected.len(), "random-nonce command size");
            let range = nonce.start + 10..nonce.end + 10;
            expected[range.clone()].copy_from_slice(&command[range]);
        }
        assert_eq!(command, expected, "TPM command {:#010x}", step.code);
        Ok(step.response)
    }
}

/// Exercise a Context and require every expected exchange, including teardown.
pub fn with_script<R>(
    script: Vec<Exchange>,
    exercise: impl FnOnce(&mut Context<Script<'_>>) -> R,
) -> R {
    let script = RefCell::new(script.into());
    let mut client = Context::with_tcti(Script(&script));
    let result = exercise(&mut client);
    drop(client);
    assert!(script.borrow().is_empty(), "unused TPM responses");
    result
}

/// A successful response with raw parameters and the requested password auths.
pub fn response(parameters: &[u8], passwords: usize) -> Vec<u8> {
    if passwords == 0 {
        pack_no_sessions(parameters.to_vec())
    } else {
        pack_sessions_params(parameters.to_vec(), passwords).unwrap()
    }
}
