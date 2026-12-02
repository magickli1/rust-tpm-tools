//! Shared mock TCTI + clap helpers for per-command tests.
//!
//! Response builders live in [`rust_tpm_tools::mock`] (`common/` free
//! functions such as [`run_argv`] plus capability-named `mock` fixtures).

use rust_tpm::{Context, Tcti};
use rust_tpm_tools::mock::wire::{with_script, Exchange};
use rust_tpm_tools::{run_with_context, try_parse_cli, Commands, OutputFormat};
use serde_json::Value;

pub use rust_tpm_tools::mock::MockTcti;

/// `Commands` fields are crate-private; assert values via Debug without field binding.
pub fn cmd_dbg(cmd: &Commands) -> String {
    format!("{cmd:?}")
}

/// Parse argv and run against an open context.
pub fn run_argv<T: Tcti>(
    client: &mut Context<T>,
    args: &[&str],
    format: OutputFormat,
) -> rust_tpm::Result<String> {
    let cli = try_parse_cli(args.iter().copied()).unwrap();
    run_with_context(client, &cli.cmd, format, false)
}

/// Parse argv and run against a `with_script` exchange list.
pub fn run_mock(
    args: &[&str],
    format: OutputFormat,
    script: Vec<Exchange>,
) -> rust_tpm::Result<String> {
    let cli = try_parse_cli(std::iter::once("rust-tpm-tool").chain(args.iter().copied())).unwrap();
    with_script(script, |client| {
        run_with_context(client, &cli.cmd, format, false)
    })
}

/// Mock run returning parsed JSON.
pub fn run_json(args: &[&str], exchange: Exchange) -> Value {
    serde_json::from_str(&run_mock(args, OutputFormat::Json, vec![exchange]).unwrap()).unwrap()
}
