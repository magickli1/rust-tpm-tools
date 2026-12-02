//! MockTcti createprimary → create → load → sign over native context files.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rust_tpm::{Context, Marshal, PrimaryTemplate, Private, SavedContext, Tcti};
use rust_tpm_tools::formats::context;
use rust_tpm_tools::{run_with_context, try_parse_cli, OutputFormat};

const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_CREATE: u32 = 0x153;
const CC_CONTEXT_LOAD: u32 = 0x161;
const CC_CONTEXT_SAVE: u32 = 0x162;
const CC_LOAD: u32 = 0x157;
const CC_SIGN: u32 = 0x15d;
const CC_FLUSH_CONTEXT: u32 = 0x165;

type Sent = Rc<RefCell<Vec<Vec<u8>>>>;

/// Paths for the createprimary → create → load → sign context-file chain.
pub struct Paths {
    pub prim_ctx: PathBuf,
    pub key_ctx: PathBuf,
    pub priv_path: PathBuf,
    pub pub_path: PathBuf,
    pub sig_path: PathBuf,
}

impl Paths {
    pub fn new(dir: &Path) -> Self {
        Self {
            prim_ctx: dir.join("prim.ctx"),
            key_ctx: dir.join("key.ctx"),
            priv_path: dir.join("k.priv"),
            pub_path: dir.join("k.pub"),
            sig_path: dir.join("sig.tpmt"),
        }
    }

    fn s(path: &Path) -> String {
        path.to_str().unwrap().to_owned()
    }
}

struct Recording {
    responses: Vec<Vec<u8>>,
    i: usize,
    sent: Sent,
}

impl Tcti for Recording {
    fn transmit(&mut self, command: &[u8]) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
        self.sent.borrow_mut().push(command.to_vec());
        let r = self.responses.get(self.i).cloned().expect("mock empty");
        self.i += 1;
        Ok(r)
    }
}

fn command_code(cmd: &[u8]) -> u32 {
    u32::from_be_bytes(cmd[6..10].try_into().unwrap())
}

fn no_sessions(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x8001u16.to_be_bytes());
    out.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn saved(handle: u32, blob: u8) -> SavedContext {
    SavedContext {
        sequence: 1,
        saved_handle: handle,
        hierarchy: 0x4000_0001,
        context_blob: rust_tpm::types::ContextData::try_from(vec![blob; 4]).unwrap(),
    }
}

fn client(mut responses: Vec<Vec<u8>>, drops: usize) -> (Context<Recording>, Sent) {
    for _ in 0..drops {
        responses.push(rust_tpm_tools::mock::success_empty());
    }
    let sent = Rc::new(RefCell::new(Vec::new()));
    let tcti = Recording {
        responses,
        i: 0,
        sent: Rc::clone(&sent),
    };
    (Context::with_tcti(tcti), sent)
}

fn run(client: &mut Context<Recording>, argv: &[&str]) -> String {
    let mut full = vec!["rust-tpm-tool"];
    full.extend_from_slice(argv);
    let cli = try_parse_cli(full).unwrap();
    run_with_context(client, &cli.cmd, OutputFormat::Json, false).unwrap()
}

fn codes(sent: &Sent) -> Vec<u32> {
    sent.borrow().iter().map(|c| command_code(c)).collect()
}

/// Run `body` on a thread with a large stack (clap + TPM marshal recursion).
pub fn with_large_stack(body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name("object-sign-flow".into())
        .stack_size(32 << 20)
        .spawn(body)
        .unwrap()
        .join()
        .unwrap();
}

/// `createprimary -c` writes a native context file and flushes the transient.
pub fn mock_createprimary(paths: &Paths) -> SavedContext {
    let public = PrimaryTemplate::EccStorage.to_public().unwrap();
    let prim_saved = saved(0x8000_0001, 0xa1);
    let (mut c, sent) = client(
        vec![
            rust_tpm_tools::mock::create_primary_sessions(0x8000_0001, &public).unwrap(),
            no_sessions(&prim_saved.to_tpm_bytes()),
        ],
        1,
    );
    let out = run(&mut c, &["createprimary", "-c", &Paths::s(&paths.prim_ctx)]);
    assert!(out.contains("\"handle\":2147483649"), "{out}");
    drop(c);
    assert_eq!(
        codes(&sent),
        vec![CC_CREATE_PRIMARY, CC_CONTEXT_SAVE, CC_FLUSH_CONTEXT]
    );
    assert_eq!(context::read(&paths.prim_ctx).unwrap(), prim_saved);
    prim_saved
}

/// `create -C prim.ctx -u -r` ContextLoads the parent, creates, and writes blobs.
pub fn mock_create(paths: &Paths, prim_saved: &SavedContext) {
    let public = PrimaryTemplate::EccStorage.to_public().unwrap();
    let expect_priv = Private::try_from(vec![1u8, 2]).unwrap().as_bytes().to_vec();
    let expect_pub = public.to_tpm2b_bytes();
    let (mut c, sent) = client(
        vec![
            no_sessions(&0x8000_0002u32.to_be_bytes()),
            rust_tpm_tools::mock::create_sessions(&public).unwrap(),
        ],
        1,
    );
    let out = run(
        &mut c,
        &[
            "create",
            "-C",
            &Paths::s(&paths.prim_ctx),
            "-u",
            &Paths::s(&paths.pub_path),
            "-r",
            &Paths::s(&paths.priv_path),
        ],
    );
    assert!(out.contains("\"private_len\""), "{out}");
    drop(c);
    let sent_cmds = sent.borrow().clone();
    assert_eq!(command_code(&sent_cmds[0]), CC_CONTEXT_LOAD);
    assert!(sent_cmds[0].ends_with(&prim_saved.to_tpm_bytes()));
    assert_eq!(command_code(&sent_cmds[1]), CC_CREATE);
    assert_eq!(command_code(&sent_cmds[2]), CC_FLUSH_CONTEXT);
    assert_eq!(std::fs::read(&paths.priv_path).unwrap(), expect_priv);
    assert_eq!(std::fs::read(&paths.pub_path).unwrap(), expect_pub);
}

/// `load -C -r -u -c` ContextLoads parent, loads object, saves key context.
pub fn mock_load(paths: &Paths, prim_saved: &SavedContext) -> SavedContext {
    let public = PrimaryTemplate::EccStorage.to_public().unwrap();
    let name = public.name().unwrap();
    let expect_priv = Private::try_from(vec![1u8, 2]).unwrap().as_bytes().to_vec();
    let key_saved = saved(0x8000_0010, 0xb2);
    let (mut c, sent) = client(
        vec![
            no_sessions(&0x8000_0002u32.to_be_bytes()),
            rust_tpm_tools::mock::load_sessions(0x8000_0010, &name).unwrap(),
            no_sessions(&key_saved.to_tpm_bytes()),
        ],
        2,
    );
    let out = run(
        &mut c,
        &[
            "load",
            "-C",
            &Paths::s(&paths.prim_ctx),
            "-r",
            &Paths::s(&paths.priv_path),
            "-u",
            &Paths::s(&paths.pub_path),
            "-c",
            &Paths::s(&paths.key_ctx),
        ],
    );
    assert!(out.contains("\"handle\":2147483664"), "{out}");
    drop(c);
    let sent_cmds = sent.borrow().clone();
    assert_eq!(command_code(&sent_cmds[0]), CC_CONTEXT_LOAD);
    let wire = prim_saved.to_tpm_bytes();
    assert!(
        sent_cmds[0].ends_with(&wire),
        "ContextLoad must carry the saved TPMS_CONTEXT"
    );
    assert_eq!(command_code(&sent_cmds[1]), CC_LOAD);
    assert!(sent_cmds[1]
        .windows(expect_priv.len())
        .any(|w| w == expect_priv));
    assert_eq!(command_code(&sent_cmds[2]), CC_CONTEXT_SAVE);
    assert_eq!(context::read(&paths.key_ctx).unwrap(), key_saved);
    key_saved
}

/// `sign -c key.ctx -o` ContextLoads the key and signs the digest.
pub fn mock_sign(paths: &Paths, key_saved: &SavedContext) {
    let sig = rust_tpm_tools::mock::ecdsa_sha256_signature();
    let (mut c, sent) = client(
        vec![
            no_sessions(&0x8000_0003u32.to_be_bytes()),
            rust_tpm_tools::mock::signature_sessions(&sig).unwrap(),
        ],
        1,
    );
    let dig = "22".repeat(32);
    let out = run(
        &mut c,
        &[
            "sign",
            "-c",
            &Paths::s(&paths.key_ctx),
            "-o",
            &Paths::s(&paths.sig_path),
            &dig,
        ],
    );
    drop(c);
    let sig_bytes = sig.to_tpm_bytes();
    let sig_hex: String = sig_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(out.contains(&sig_hex), "{out}");
    assert_eq!(std::fs::read(&paths.sig_path).unwrap(), sig_bytes);
    let sent_cmds = sent.borrow().clone();
    assert_eq!(command_code(&sent_cmds[0]), CC_CONTEXT_LOAD);
    assert!(sent_cmds[0].ends_with(&key_saved.to_tpm_bytes()));
    assert_eq!(command_code(&sent_cmds[1]), CC_SIGN);
    assert_eq!(&sent_cmds[1][10..14], &0x8000_0003u32.to_be_bytes());
}

/// Full createprimary → create → load → sign chain (one `Context` per process).
pub fn via_native_context_files() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let prim_saved = mock_createprimary(&paths);
    mock_create(&paths, &prim_saved);
    let key_saved = mock_load(&paths, &prim_saved);
    mock_sign(&paths, &key_saved);
}
