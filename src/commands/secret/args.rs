//! Command-line arguments for `secret`.

use std::path::PathBuf;

use clap::Subcommand;

use crate::cli::args::pcr::PcrListArg;

/// `secret` — durable seal / unseal product files.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum SecretCmd {
    /// Seal plaintext to a durable product file, then cold-recover.
    Seal {
        /// Plaintext as hex.
        #[arg(long = "plaintext-hex")]
        plaintext_hex: String,
        /// Output path for the durable product.
        #[arg(long = "out")]
        out: PathBuf,
    },
    /// Recover plaintext from a durable seal product (cold path).
    Unseal {
        /// Product file from `secret seal`.
        #[arg(long = "product")]
        product: PathBuf,
        /// Write recovered plaintext bytes to stdout (explicit).
        #[arg(long = "stdout-bin", default_value_t = false)]
        stdout_bin: bool,
    },
    /// PCR-bound seal to a durable product file.
    PcrSeal {
        /// Plaintext as hex.
        #[arg(long = "plaintext-hex")]
        plaintext_hex: String,
        /// PCR list (`-l` / `--pcrs`).
        #[command(flatten)]
        pcrs: PcrListArg,
        /// Output path for the durable product.
        #[arg(long = "out")]
        out: PathBuf,
    },
    /// Recover PCR-bound sealed plaintext.
    ///
    /// Use the same PCRs and bank order as at seal time.
    PcrUnseal {
        /// Product file from `secret pcr-seal`.
        #[arg(long = "product")]
        product: PathBuf,
        /// PCR list (`-l` / `--pcrs`).
        #[command(flatten)]
        pcrs: PcrListArg,
        /// Write recovered plaintext bytes to stdout (explicit).
        #[arg(long = "stdout-bin", default_value_t = false)]
        stdout_bin: bool,
    },
}
