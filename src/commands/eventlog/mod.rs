//! Measured-boot event logs for callers of `run`.
//!
//! `run::run_eventlog` parses a log and prints events, a PCR replay, or a dry-run
//! plan, without a TPM. `verify::verify_eventlog_pcrs` compares that replay with
//! live PCR values and returns a report or an error string.

mod explain;
mod format;
mod run;
mod verify;

pub use explain::explain_eventlog_verify;
pub use format::EventLogCliFormat;
pub use run::run_eventlog;
pub use verify::verify_eventlog_pcrs;
