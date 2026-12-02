//! Read an identity key's public area.
//!
//! [`run`] uses an explicit object or the kind's default persistent handle.

use rust_tpm::{Context, Result as TpmResult, Tcti};

use crate::cli::args::handle::ObjectRef;
use crate::commands::key::{default_persistent_handle, parse_identity_kind};
use crate::parse::hex_bytes;
use crate::OutputFormat;

/// Reads the public area of `object` when set, otherwise the default persistent handle for `kind`, and returns handle, name, and public blob.
/// Missing both selectors, a bad context, or a TPM rejection is an error.
pub fn run<T: Tcti>(
    client: &mut Context<T>,
    kind: &Option<String>,
    object: Option<&str>,
    format: OutputFormat,
) -> TpmResult<String> {
    let h = match (object, kind.as_deref()) {
        (Some(c), _) => ObjectRef::parse(c).resolve(client)?,
        (None, Some(k)) => default_persistent_handle(parse_identity_kind(k)?),
        (None, None) => {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "key readpublic requires a kind or -c/--context",
            });
        }
    };
    let pub_ = client.read_public(rust_tpm::ObjectHandle::from(h))?;
    let name = pub_.name.as_bytes();
    let out_public = pub_.out_public.to_tpm2b_bytes();
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"handle\":{},\"name\":\"{}\",\"public\":\"{}\"}}\n",
            h,
            hex_bytes(name),
            hex_bytes(&out_public)
        )),
        OutputFormat::Human => Ok(format!(
            "handle=0x{:08x} name={} public={}\n",
            h,
            hex_bytes(name),
            hex_bytes(&out_public)
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use rust_tpm::{Context, Marshal, PrimaryTemplate, SavedContext, Tcti};

    use super::run;
    use crate::OutputFormat;

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
        sent: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            command: &[u8],
        ) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
            self.sent.borrow_mut().push(command.to_vec());
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    fn no_sessions(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn command_code(cmd: &[u8]) -> u32 {
        u32::from_be_bytes(cmd[6..10].try_into().unwrap())
    }

    #[test]
    fn context_file_or_handle_selects_readpublic_object() {
        let public = PrimaryTemplate::EkEcc.to_public().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ek.ctx");
        let saved = SavedContext {
            sequence: 1,
            saved_handle: 0x8000_0001,
            hierarchy: 0x4000_0001,
            context_blob: rust_tpm::types::ContextData::try_from(vec![0x11; 4]).unwrap(),
        };
        crate::formats::context::write(&path, &saved).unwrap();

        let loaded = 0x8000_00AAu32;
        let sent = Rc::new(RefCell::new(Vec::new()));
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![
                no_sessions(&loaded.to_be_bytes()),
                crate::mock::read_public(&public).unwrap(),
                crate::mock::success_empty(),
            ],
            i: 0,
            sent: Rc::clone(&sent),
        });
        let out = run(
            &mut client,
            &Some("ek".into()),
            Some(path.to_str().unwrap()),
            OutputFormat::Json,
        )
        .unwrap();
        drop(client);
        assert!(out.contains("\"handle\":2147483818"), "{out}");
        let cmds = sent.borrow();
        assert_eq!(command_code(&cmds[0]), 0x161);
        assert!(cmds[0].ends_with(&saved.to_tpm_bytes()));
        assert_eq!(command_code(&cmds[1]), 0x173);
        assert_eq!(&cmds[1][10..14], &loaded.to_be_bytes());
        drop(cmds);

        let sent = Rc::new(RefCell::new(Vec::new()));
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![crate::mock::read_public(&public).unwrap()],
            i: 0,
            sent: Rc::clone(&sent),
        });
        let out = run(
            &mut client,
            &Some("ek".into()),
            Some("0x81010000"),
            OutputFormat::Json,
        )
        .unwrap();
        assert!(out.contains("\"handle\":2164326400"), "{out}");
        let cmds = sent.borrow();
        assert_eq!(cmds.len(), 1);
        assert_eq!(command_code(&cmds[0]), 0x173);
        assert_eq!(&cmds[0][10..14], &0x8101_0000u32.to_be_bytes());
    }
}
