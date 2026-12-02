//! Event-log format selector passed to `run_eventlog`.
//!
//! `Auto` detects the bytes. The other variants force TCG, CEL, or IMA.

use rust_tpm::eventlog::EventLogFormat;

/// CLI format selector (includes auto).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliEventLogFormat {
    /// Detect from bytes.
    Auto,
    /// TCG binary.
    Tcg,
    /// CEL.
    Cel,
    /// IMA ascii.
    Ima,
}

impl CliEventLogFormat {
    pub(crate) fn to_lib(self) -> Option<EventLogFormat> {
        match self {
            Self::Auto => None,
            Self::Tcg => Some(EventLogFormat::TcgBinary),
            Self::Cel => Some(EventLogFormat::Cel),
            Self::Ima => Some(EventLogFormat::Ima),
        }
    }
}

pub use CliEventLogFormat as EventLogCliFormat;
