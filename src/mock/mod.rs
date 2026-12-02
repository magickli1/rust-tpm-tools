//! Mock TPM response builders and a queued [`Tcti`] for CLI unit/integration tests.
//!
//! Built from public [`rust_tpm`] marshal APIs.

mod responses;
pub mod wire;

pub use responses::*;
pub use wire::{bytes, response, with_script, Exchange};

use rust_tpm::Tcti;

/// Queued-response [`Tcti`] for offline CLI tests.
pub struct MockTcti {
    responses: Vec<Vec<u8>>,
    i: usize,
}

impl MockTcti {
    /// Create a mock TCTI that returns `responses` in order.
    pub fn new(responses: Vec<Vec<u8>>) -> Self {
        Self { responses, i: 0 }
    }
}

impl Tcti for MockTcti {
    fn transmit(&mut self, _command: &[u8]) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
        let r = self
            .responses
            .get(self.i)
            .cloned()
            .expect("mock response exhausted");
        self.i += 1;
        Ok(r)
    }
}
