//! Auth sessions for callers of `run`.
//!
//! `startauthsession::run` starts an unsalted HMAC or policy session and prints
//! its handle. `flushcontext::run` drops a loaded session or object and prints nothing.

pub mod flushcontext;
pub mod startauthsession;
