//! TPM random numbers.
//!
//! `getrandom::run` prints hex bytes. `stirrandom::run` mixes caller entropy in
//! and prints nothing. Bad hex or a rejected command is an error.

pub mod getrandom;
pub mod stirrandom;
