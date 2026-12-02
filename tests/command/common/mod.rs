#![allow(dead_code, reason = "shared by feature-gated / ignored e2e tests")]

mod loopback;
mod mock;
pub mod nv_cert;
pub mod object_sign_flow;
pub mod secret;

pub use loopback::exchange;
pub use mock::{cmd_dbg, run_argv, run_json, run_mock, MockTcti};

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Path to the built `rust-tpm-tool` binary.
pub fn rust_tpm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rust-tpm-tool"))
}

/// Run `rust-tpm-tool` with argv only (no TCTI / no simulator).
pub fn run_offline(args: &[&str]) -> Output {
    Command::new(rust_tpm_bin())
        .args(args)
        .output()
        .expect("spawn rust-tpm-tool")
}

/// True when live swtpm e2e should execute (feature or env gate).
pub fn live_enabled() -> bool {
    cfg!(feature = "integration-swtpm") || std::env::var_os("RUST_TPM_E2E_SWTPM").is_some()
}

/// Return `true` when the caller should skip (gates off). Panics if gated on but `swtpm` missing.
pub fn skip_unless_live() -> bool {
    if !live_enabled() {
        eprintln!("skip: enable --features integration-swtpm or RUST_TPM_E2E_SWTPM=1");
        return true;
    }
    if !Command::new("swtpm")
        .arg("--help")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        panic!("swtpm must be on PATH for live command e2e");
    }
    false
}

/// Pick an unused local TCP port.
pub fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

/// Even command port + companion = port+1 (tpm2-tss pairing).
pub fn even_command_port() -> u16 {
    for _ in 0..64 {
        let probe = free_tcp_port();
        let even = if probe.is_multiple_of(2) {
            probe
        } else {
            probe.saturating_sub(1).max(1024)
        };
        if even < 1024 {
            continue;
        }
        let Ok(cmd) = TcpListener::bind(("127.0.0.1", even)) else {
            continue;
        };
        let Ok(ctrl) = TcpListener::bind(("127.0.0.1", even + 1)) else {
            drop(cmd);
            continue;
        };
        drop(cmd);
        drop(ctrl);
        return even;
    }
    panic!("no free even TCP port pair for swtpm");
}

fn wait_for_tcp(addr: &str, child: &mut Child, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(addr).is_ok() {
            return;
        }
        match child.try_wait() {
            Ok(Some(status)) => panic!("{label} exited early: {status}"),
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label} wait failed: {e}");
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("{label} did not accept connections on {addr}");
}

/// Running swtpm child (`socket --tpm2 -p` + `--ctrl`).
pub struct SwtpmInstance {
    child: Child,
    state_dir: tempfile::TempDir,
    /// TPM command TCP port (`-p`).
    pub command_port: u16,
}

impl SwtpmInstance {
    /// Start swtpm the way tpm2-tss / tools_interop do.
    pub fn start() -> Self {
        let state_dir = tempfile::tempdir().expect("swtpm state dir");
        let command_port = even_command_port();
        let child = Self::spawn(state_dir.path(), command_port);
        Self {
            child,
            state_dir,
            command_port,
        }
    }

    /// Restart with the same persisted state after a TPM shutdown.
    pub fn restart(&mut self) {
        self.child.kill().expect("stop swtpm");
        self.child.wait().expect("wait for swtpm");
        self.child = Self::spawn(self.state_dir.path(), self.command_port);
    }

    fn spawn(state_dir: &Path, command_port: u16) -> Child {
        let control_port = command_port + 1;
        let ctrl = format!("type=tcp,port={control_port}");
        let mut child = Command::new("swtpm")
            .arg("socket")
            .arg("--tpm2")
            .arg("-p")
            .arg(command_port.to_string())
            .arg("--ctrl")
            .arg(&ctrl)
            .arg("--flags")
            .arg("not-need-init")
            .arg("--tpmstate")
            .arg(format!("dir={}", state_dir.display()))
            .arg("--locality")
            .arg("allow-set-locality")
            .current_dir(state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn swtpm (is it on PATH?)");

        let addr = format!("127.0.0.1:{command_port}");
        wait_for_tcp(&addr, &mut child, "swtpm");
        child
    }

    /// `swtpm:host=127.0.0.1,port=N` for `--tcti` / `TPM2TOOLS_TCTI`.
    pub fn tcti_conf(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.command_port)
    }
}

impl Drop for SwtpmInstance {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run `rust-tpm-tool` with an explicit `--tcti` and argv tail; return stdout.
pub fn run_rust_tpm(tcti: &str, args: &[&str]) -> Output {
    let mut cmd = Command::new(rust_tpm_bin());
    cmd.arg("--tcti").arg(tcti).args(args);
    cmd.output().expect("spawn rust-tpm-tool")
}

/// Run `rust-tpm-tool` with `TPM2TOOLS_TCTI` set (tpm2-tools env compat).
pub fn run_rust_tpm_env(tcti: &str, args: &[&str]) -> Output {
    let mut cmd = Command::new(rust_tpm_bin());
    cmd.env("TPM2TOOLS_TCTI", tcti)
        .env_remove("RUST_TPM_TCTI")
        .env_remove("TCTI")
        .args(args);
    cmd.output().expect("spawn rust-tpm-tool")
}

/// Assert process success; include stderr on failure.
pub fn assert_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Assert non-zero exit.
pub fn assert_fail(out: &Output, label: &str) {
    assert!(
        !out.status.success(),
        "{label} unexpectedly succeeded\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Assert a destructive leaf refuses without `--yes`.
pub fn assert_requires_yes(args: &[&str]) {
    let out = run_offline(args);
    assert_fail(&out, &format!("destructive {args:?}"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--yes"),
        "stderr should mention --yes for {args:?}: {err}"
    );
}

/// Assert `--dry-run` succeeds and prints an `explain:` plan.
pub fn assert_dry_run_explain(args: &[&str]) {
    let out = run_offline(args);
    assert_ok(&out, &format!("dry-run {args:?}"));
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("explain:"),
        "expected explain for {args:?}"
    );
}

/// Temp dir that removes itself on drop (even on panic).
pub struct TempWork {
    dir: PathBuf,
}

impl TempWork {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rust-tpm-e2e-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWork {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
