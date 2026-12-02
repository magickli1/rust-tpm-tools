//! Object / parent selection: handle or native context file.

use std::path::PathBuf;

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::formats::context;
use crate::parse::parse_handle;

/// What a `-c` / `-C` / positional selector resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectRef {
    /// Already-loaded (or persistent) handle.
    Handle(u32),
    /// Native context file to `ContextLoad`.
    ContextFile(PathBuf),
}

impl ObjectRef {
    /// `file:<path>` is a file; otherwise a parseable handle is a handle, anything else a file.
    pub fn parse(s: &str) -> Self {
        if let Some(path) = s.strip_prefix("file:") {
            return Self::ContextFile(PathBuf::from(path));
        }
        match parse_handle(s) {
            Ok(h) => Self::Handle(h),
            Err(_) => Self::ContextFile(PathBuf::from(s)),
        }
    }

    /// Exactly one of the flag value and the positional must be set.
    pub fn select(flag: Option<&str>, positional: Option<&str>) -> TpmResult<Self> {
        match (flag, positional) {
            (Some(_), Some(_)) => Err(rust_tpm::Error::InvalidInput {
                reason: "use either the context flag or a positional handle, not both",
            }),
            (Some(s), None) | (None, Some(s)) => Ok(Self::parse(s)),
            (None, None) => Err(rust_tpm::Error::InvalidInput {
                reason: "object required: pass a handle or a context flag",
            }),
        }
    }

    /// Handle value; loads the context file first when needed.
    pub fn resolve<T: Tcti>(&self, client: &mut Context<T>) -> TpmResult<u32> {
        match self {
            Self::Handle(h) => Ok(*h),
            Self::ContextFile(path) => context::load_object(client, path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handle_vs_file() {
        assert_eq!(
            ObjectRef::parse("0x80000001"),
            ObjectRef::Handle(0x8000_0001)
        );
        assert_eq!(ObjectRef::parse("42"), ObjectRef::Handle(42));
        assert_eq!(
            ObjectRef::parse("prim.ctx"),
            ObjectRef::ContextFile("prim.ctx".into())
        );
        assert_eq!(
            ObjectRef::parse("file:123"),
            ObjectRef::ContextFile("123".into())
        );
    }

    #[test]
    fn select_requires_exactly_one() {
        assert_eq!(
            ObjectRef::select(None, Some("0x1")).unwrap(),
            ObjectRef::Handle(1)
        );
        assert_eq!(
            ObjectRef::select(Some("a.ctx"), None).unwrap(),
            ObjectRef::ContextFile("a.ctx".into())
        );
        assert!(ObjectRef::select(Some("a.ctx"), Some("0x1")).is_err());
        assert!(ObjectRef::select(None, None).is_err());
    }
}
