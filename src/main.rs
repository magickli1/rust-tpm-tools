//! `rust-tpm-tool` binary entry.

fn main() -> std::process::ExitCode {
    // Clap's command tree for this CLI exceeds the default ~1 MiB Windows stack
    // (notably during `--help` / root help build).
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("rust-tpm-tool".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| rust_tpm_tools::main_entry(std::env::args_os()))
            .expect("spawn rust-tpm-tool main thread")
            .join()
            .unwrap_or(std::process::ExitCode::FAILURE)
    }
    #[cfg(not(windows))]
    {
        rust_tpm_tools::main_entry(std::env::args_os())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_completion_bash() {
        assert_eq!(
            rust_tpm_tools::main_entry(["rust-tpm-tool", "completion", "bash"]),
            std::process::ExitCode::SUCCESS
        );
    }
}
