//! PCR selection flag (`-l` / `--pcrs`; parser lives in `crate::parse`).

use clap::Args;

/// `-l` / `--pcrs`: PCR list such as `0,1,2`, `sha256:0,1`, or `sha1:0+sha256:1`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct PcrListArg {
    /// PCR list (`0,1,2`, `sha384:0`, or `sha1:0+sha256:1`).
    #[arg(short = 'l', long = "pcrs", default_value = "0")]
    pub pcrs: String,
}
