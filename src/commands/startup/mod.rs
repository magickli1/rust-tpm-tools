//! TPM startup and shutdown.
//!
//! `startup_cmd::run` starts the TPM clear. `shutdown::run` shuts it down clear.
//! Both print nothing on success.

pub mod shutdown;
pub mod startup_cmd;
