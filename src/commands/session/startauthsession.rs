//! Start an unsalted HMAC or policy session.
//!
//! [`run`] returns the new session handle.

use rust_tpm::{
    Context, HashingAlgorithm, Result as TpmResult, SessionType, SymmetricDefinition, Tcti,
};

use crate::OutputFormat;

/// Starts an unsalted session of `kind` (`hmac` or `policy`) and returns its handle as JSON or human text.
/// Any other kind is an input error before TPM traffic; a rejected start is a TPM error.
///
/// The session helpers generate `nonceCaller` internally; callers must not supply one.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    kind: &str,
    format: OutputFormat,
) -> TpmResult<String> {
    let session_type = match kind {
        "hmac" => SessionType::Hmac,
        "policy" => SessionType::Policy,
        _ => {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "session kind must be hmac|policy",
            });
        }
    };
    let r = client.start_auth_session(
        None,
        None,
        session_type,
        SymmetricDefinition::Null,
        HashingAlgorithm::Sha256,
    )?;
    let handle = r
        .session
        .handle()
        .ok_or(rust_tpm::Error::InvalidInput {
            reason: "expected a loaded session handle",
        })?
        .value();
    match format {
        OutputFormat::Json => Ok(format!("{{\"handle\":{}}}\n", handle)),
        OutputFormat::Human => Ok(format!("handle=0x{:08x}\n", handle)),
    }
}
