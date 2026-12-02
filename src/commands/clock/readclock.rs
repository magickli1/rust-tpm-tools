//! `readclock` leaf.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::OutputFormat;

/// Reads the TPM clock and returns time, clock, reset count, restart count, and the safe flag as JSON or human text.
/// A TPM rejection is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, format: OutputFormat) -> TpmResult<String> {
    let c = client.read_clock()?;
    let info = &c.clock_info;
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"time\":{},\"clock_info\":{{\"clock\":{},\"reset_count\":{},\"restart_count\":{},\"safe\":{}}}}}\n",
            c.time, info.clock, info.reset_count, info.restart_count, info.safe
        )),
        OutputFormat::Human => Ok(format!("{c}\n")),
    }
}
