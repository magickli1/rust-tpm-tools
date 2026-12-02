//! Wire-file flags: output file, digest, and key blob paths.

use std::path::PathBuf;

use clap::Args;
use rust_tpm::Result as TpmResult;

/// `-o` / `--output-file`: wire or product artifact written next to stdout JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct OutputFileArg {
    /// Write the wire artifact to this file.
    #[arg(short = 'o', long = "output-file")]
    pub output_file: Option<PathBuf>,
}

/// `-d` / `--digest-hex`: digest as hex.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct DigestHexArg {
    /// Digest as hex (32 bytes for the SHA-256 slice).
    #[arg(short = 'd', long = "digest-hex")]
    pub hex: Option<String>,
}

/// `-r` / `--private` and `-u` / `--public`: `TPM2B_PRIVATE` / `TPM2B_PUBLIC` wire files.
///
/// Input for `load`, output for `create`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct BlobFilesArg {
    /// Private blob (`TPM2B_PRIVATE` wire bytes).
    #[arg(short = 'r', long = "private")]
    pub private: Option<PathBuf>,
    /// Public blob (`TPM2B_PUBLIC` wire bytes).
    #[arg(short = 'u', long = "public")]
    pub public: Option<PathBuf>,
}

impl BlobFilesArg {
    /// Both paths, for commands that read them.
    pub fn require_both(&self) -> TpmResult<(&PathBuf, &PathBuf)> {
        match (&self.private, &self.public) {
            (Some(private), Some(public)) => Ok((private, public)),
            _ => Err(rust_tpm::Error::InvalidInput {
                reason: "--private and --public are required",
            }),
        }
    }
}
