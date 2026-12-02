//! Command-line arguments for `key`.

use std::path::PathBuf;

use clap::Subcommand;

use crate::cli::args::context::ObjectArg;

/// `key <ek|iak|idevid>` — identity key lifecycle.
///
/// Kinds use the library spec templates only.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum KeyCmd {
    /// Endorsement key. The default index is the spec index. Custom templates are not supported.
    Ek {
        /// Verb to run on this key.
        #[command(subcommand)]
        verb: KeyVerb,
    },
    /// Initial attestation key. The default index is the spec index. Custom templates are not supported.
    Iak {
        /// Verb to run on this key.
        #[command(subcommand)]
        verb: KeyVerb,
    },
    /// Initial device identifier key. The default index is the spec index. Custom templates are not supported.
    Idevid {
        /// Verb to run on this key.
        #[command(subcommand)]
        verb: KeyVerb,
    },
}

impl KeyCmd {
    /// Kind string used by leaf helpers (`ek` | `iak` | `idevid`) and its verb.
    pub fn parts(&self) -> (&'static str, &KeyVerb) {
        match self {
            KeyCmd::Ek { verb } => ("ek", verb),
            KeyCmd::Iak { verb } => ("iak", verb),
            KeyCmd::Idevid { verb } => ("idevid", verb),
        }
    }
}

/// Verbs available on every `key` kind.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum KeyVerb {
    /// Create a temporary identity primary from the library spec template.
    ///
    /// The default index is the spec index. Custom templates are not supported.
    Create {
        /// Library spec template (`ecc-p256`). Custom templates are not supported.
        #[arg(long = "profile", default_value = "ecc-p256")]
        profile: String,
        /// Persist to the default persistent handle for this kind.
        #[arg(long, default_value_t = false)]
        persist: bool,
    },
    /// Read this key's public area.
    ///
    /// Uses the default persistent handle, or `-c`.
    #[command(mut_arg("context", |arg| arg.alias("handle")))]
    Readpublic {
        /// Object: handle or native context file (`-c` / `--context`).
        #[command(flatten)]
        object: ObjectArg,
    },
    /// Create + optional cert path-validate + optional persist.
    Prepare {
        /// Persist to the default persistent handle.
        #[arg(long, default_value_t = false)]
        persist: bool,
        /// Optional leaf certificate (PEM/DER) for path validation before persist.
        #[arg(long = "cert")]
        cert: Option<PathBuf>,
        /// Trust-anchor PEM/DER files (comma-separated); required when `--cert` is set.
        #[arg(long = "anchor", default_value = "")]
        anchors: String,
        /// Optional intermediate PEM/DER files (comma-separated).
        #[arg(long = "intermediate", default_value = "")]
        intermediates: String,
        /// Verification time as Unix seconds (default: mid of leaf validity, or 0).
        #[arg(long = "time")]
        time: Option<i64>,
    },
    /// Remove the default persistent handle (NV certificate untouched).
    Unpersist,
}
