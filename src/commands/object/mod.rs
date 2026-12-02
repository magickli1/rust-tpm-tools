//! Ordinary TPM objects for callers of `run`.
//!
//! `createprimary::run` creates a named primary and can save a native context file.
//! `create::run` creates a child and can write private and public blobs.
//! `load::run` and `loadexternal::run` load those blobs and print the new handle.
//! `readpublic::run` prints the object name. `unseal::run` recovers sealed bytes.

pub mod create;
pub mod createprimary;
pub mod load;
pub mod loadexternal;
pub mod readpublic;
pub mod unseal;
