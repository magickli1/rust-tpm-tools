//! Command-line arguments for `cert`.

use std::path::PathBuf;

use clap::Subcommand;

use crate::cli::args::wire::OutputFileArg;

/// `cert` — certificate helpers per key kind, plus offline parse / verify.
///
/// Kinds use the library spec index. Custom templates are not supported.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum CertCmd {
    /// Endorsement certificate. The default index is the spec index. Custom templates are not supported.
    Ek {
        /// Certificate verb.
        #[command(subcommand)]
        verb: CertNvVerb,
    },
    /// Initial attestation certificate. The default index is the spec index. Custom templates are not supported.
    Iak {
        /// Certificate verb.
        #[command(subcommand)]
        verb: CertNvVerb,
    },
    /// Initial device identifier certificate. The default index is the spec index. Custom templates are not supported.
    Idevid {
        /// Certificate verb.
        #[command(subcommand)]
        verb: CertNvVerb,
    },
    /// Parse certificate file: subject/issuer/validity summary.
    Parse {
        /// Certificate file (PEM or DER).
        file: PathBuf,
    },
    /// Offline CA path validate.
    Verify {
        /// Leaf certificate file.
        #[arg(long = "leaf")]
        leaf: PathBuf,
        /// Trust-anchor PEM/DER files (comma-separated paths).
        #[arg(long = "anchor")]
        anchors: String,
        /// Optional intermediate PEM/DER files (comma-separated).
        #[arg(long = "intermediate", default_value = "")]
        intermediates: String,
        /// Verification time as Unix seconds (default: mid of leaf validity).
        #[arg(long = "time")]
        time: Option<i64>,
    },
}

/// Certificate verbs for `cert <ek|iak|idevid>`.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum CertNvVerb {
    /// Store a PEM or DER X.509 certificate. The default index is the spec index. Custom templates are not supported.
    NvWrite {
        /// Expert: override the spec index. The default index is the spec index. Custom templates are not supported.
        #[arg(long = "index", help_heading = "Expert")]
        index: Option<String>,
        /// PEM or DER X.509 certificate file.
        #[arg(long = "file")]
        file: PathBuf,
    },
    /// Print the certificate as PEM text. The default index is the spec index. Custom templates are not supported.
    NvRead {
        /// Expert: override the spec index. The default index is the spec index. Custom templates are not supported.
        #[arg(long = "index", help_heading = "Expert")]
        index: Option<String>,
        /// Print the certificate as PEM text (default when `-o` is omitted).
        #[arg(long = "text", default_value_t = false)]
        text: bool,
        /// Certificate bytes (`-o` / `--output-file`).
        #[command(flatten)]
        out: OutputFileArg,
        /// Print and write DER instead of PEM.
        #[arg(long = "der", default_value_t = false)]
        der: bool,
        /// Expert: print slot index, size, and attributes.
        #[arg(long = "show-nv", help_heading = "Expert", default_value_t = false)]
        show_nv: bool,
        /// Expert: print slot index, size, and attributes.
        #[arg(long = "verbose", help_heading = "Expert", default_value_t = false)]
        verbose: bool,
    },
    /// Delete the stored certificate (destructive; requires `--yes`). The default index is the spec index. Custom templates are not supported.
    NvDelete {
        /// Expert: override the spec index. The default index is the spec index. Custom templates are not supported.
        #[arg(long = "index", help_heading = "Expert")]
        index: Option<String>,
    },
}
