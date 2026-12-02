//! Shared arguments and native context files.
//!
//! [`args`] holds flag groups reused across commands: object passwords, handle or
//! context selectors, PCR lists, and wire-file paths. A `-c` / `--context` path
//! is this crate's [native context format](crate::formats::context), not an ESYS `.ctx` file.

pub mod args;
pub(crate) mod root_help;
