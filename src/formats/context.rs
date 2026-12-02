//! Native context file: `magic | version | TPMS_CONTEXT` (this repo only; not ESYS `.ctx`).

use std::io::Write;
use std::path::Path;

use rust_tpm::{Context, Marshal, Result as TpmResult, SavedContext, Tcti, Unmarshal};

const MAGIC: [u8; 8] = *b"RTPMCTX\0";
const VERSION: u32 = 1;
const HEADER_LEN: usize = MAGIC.len() + 4;

/// Serialize `ctx` with the file header.
pub fn encode(ctx: &SavedContext) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&ctx.to_tpm_bytes());
    out
}

/// Parse a file produced by [`encode`].
pub fn decode(bytes: &[u8]) -> TpmResult<SavedContext> {
    let Some((header, payload)) = bytes.split_at_checked(HEADER_LEN) else {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "context file too short",
        });
    };
    if header[..MAGIC.len()] != MAGIC {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "not a rust-tpm context file",
        });
    }
    if header[MAGIC.len()..] != VERSION.to_be_bytes() {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "unsupported context file version",
        });
    }
    Ok(SavedContext::from_tpm_bytes(payload)?)
}

/// Write bytes to `path` with owner-only mode on Unix (create and overwrite).
pub(crate) fn write_owner_only(path: &Path, data: &[u8]) -> TpmResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    // OpenOptions::mode applies only on create; force 0o600 on truncate/overwrite too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = f
            .metadata()
            .map_err(|e| rust_tpm::Error::Tcti { source: e })?
            .permissions();
        perms.set_mode(0o600);
        f.set_permissions(perms)
            .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    }
    f.write_all(data)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })
}

/// Write `ctx` to `path` (owner-only on Unix).
pub fn write(path: &Path, ctx: &SavedContext) -> TpmResult<()> {
    write_owner_only(path, &encode(ctx))
}

/// Read a context file from `path`.
pub fn read(path: &Path) -> TpmResult<SavedContext> {
    decode(&std::fs::read(path).map_err(|e| rust_tpm::Error::Tcti { source: e })?)
}

/// `ContextSave` the object at `handle` into `path`.
pub fn save_object<T: Tcti>(client: &mut Context<T>, handle: u32, path: &Path) -> TpmResult<()> {
    let saved = client.context_save(rust_tpm::ObjectHandle::from(handle))?;
    write(path, &saved)
}

/// `ContextLoad` the file at `path`; the loaded handle is flushed when `client` drops.
pub fn load_object<T: Tcti>(client: &mut Context<T>, path: &Path) -> TpmResult<u32> {
    let saved = read(path)?;
    Ok(client.context_load(saved)?.loaded_handle.value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SavedContext {
        SavedContext {
            sequence: 7,
            saved_handle: 0x8000_0001,
            hierarchy: 0x4000_0001,
            context_blob: rust_tpm::types::ContextData::try_from(vec![1u8, 2, 3]).unwrap(),
        }
    }

    #[test]
    fn roundtrip_and_header() {
        let bytes = encode(&sample());
        assert_eq!(&bytes[..8], b"RTPMCTX\0");
        assert_eq!(&bytes[8..12], &1u32.to_be_bytes());
        assert_eq!(decode(&bytes).unwrap(), sample());
    }

    #[test]
    fn rejects_bad_magic_version_truncation_and_trailing() {
        let good = encode(&sample());
        assert!(decode(&good[..5]).is_err());

        let mut bad = good.clone();
        bad[0] ^= 0xff;
        assert!(decode(&bad).is_err());

        let mut bad = good.clone();
        bad[11] = 2;
        assert!(decode(&bad).is_err());

        assert!(decode(&good[..good.len() - 1]).is_err());

        let mut bad = good;
        bad.push(0);
        assert!(decode(&bad).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_read_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("obj.ctx");
        write(&path, &sample()).unwrap();
        assert_eq!(read(&path).unwrap(), sample());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn overwrite_forces_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("obj.ctx");
        std::fs::write(&path, b"stale").unwrap();
        let mut world = std::fs::metadata(&path).unwrap().permissions();
        world.set_mode(0o644);
        std::fs::set_permissions(&path, world).unwrap();
        write(&path, &sample()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
