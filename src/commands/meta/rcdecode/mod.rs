//! Offline response-code decode.
//!
//! `run::run_rcdecode` takes a hex (`0x…`) or decimal code and prints one line
//! or a JSON object. A value that is not a number is an error string.

mod run;

pub use run::run_rcdecode;
