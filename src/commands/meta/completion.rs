//! `completion` leaf — shell completion scripts.

use rust_tpm::Result as TpmResult;

/// Prints a completion script for `shell` (`bash`, `zsh`, `fish`, `elvish`, or `powershell`).
/// Any other shell name is an input error. This does not open a TPM.
pub fn run(shell: &str) -> TpmResult<String> {
    use crate::Cli;
    use clap::{CommandFactory, ValueEnum};
    use clap_complete::{generate, Shell};

    let shell = shell.to_owned();
    // Debug clap generation overflows the default test-thread stack.
    std::thread::Builder::new()
        .name("cli-completion".into())
        .stack_size(8 << 20)
        .spawn(move || {
            let sh = Shell::from_str(&shell, true).map_err(|_| rust_tpm::Error::InvalidInput {
                reason: "shell must be bash|zsh|fish|elvish|powershell",
            })?;
            let mut cmd = Cli::command();
            let mut buf = Vec::new();
            generate(sh, &mut cmd, "rust-tpm-tool", &mut buf);
            Ok(String::from_utf8_lossy(&buf).into_owned())
        })
        .expect("spawn cli-completion")
        .join()
        .expect("join cli-completion")
}
