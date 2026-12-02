//! Dry-run text for event-log commands.
//!
//! These helpers describe the planned parse or PCR check and do not read the file or open a TPM.

use std::path::Path;

use super::format::CliEventLogFormat;

pub(crate) fn explain_eventlog(
    path: &Path,
    format: CliEventLogFormat,
    replay_pcrs: bool,
) -> String {
    format!(
        "{{\"command\":\"eventlog\",\"path\":\"{}\",\"format\":\"{:?}\",\"replay\":{}}}\n",
        path.display(),
        format,
        replay_pcrs
    )
}

/// Dry-run plan when `--verify-pcrs` is set (no file read, no TPM).
pub fn explain_eventlog_verify(
    path: &Path,
    format: CliEventLogFormat,
    replay_pcrs: bool,
) -> String {
    format!(
        "{{\"command\":\"eventlog\",\"path\":\"{}\",\"format\":\"{:?}\",\"replay\":{},\"verify_pcrs\":true}}\n",
        path.display(),
        format,
        replay_pcrs
    )
}
