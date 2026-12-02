//! Policy-session updates for callers of `run`.
//!
//! `policyauthvalue::run` requires the object's auth value. `policypcr::run` binds
//! the session to the selected PCR values. `policycphash::run` binds it to a
//! command-parameter hash. All three print nothing on success.

pub mod policyauthvalue;
pub mod policycphash;
pub mod policypcr;
