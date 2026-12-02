//! Command families for callers of the leaf `run` functions.
//!
//! A `run` function takes that command's arguments and returns the text the CLI
//! would print. A rejected TPM command, a bad argument, or a file error is `Err`.
//! `key`, `secret`, `cert`, and `eventlog` are product commands and may stay offline.
#![allow(
    missing_docs,
    reason = "leaf run helpers are thin CLI wiring; documented at Commands variants"
)]

pub mod ac;
pub mod act;
pub mod asymmetric;
pub mod attest;
pub mod audit;
pub mod capability;
pub mod cert;
pub mod clock;
pub mod context_data;
pub mod da;
pub mod duplication;
pub mod eventlog;
pub mod field_upgrade;
pub mod hash_hmac;
pub mod hierarchy;
pub mod key;
pub mod meta;
pub mod nv;
pub mod object;
pub mod pcr;
pub mod policy;
pub mod random;
pub mod secret;
pub mod session;
pub mod startup;
pub mod symmetric;
pub mod testing;
