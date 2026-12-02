//! Object-auth flags shared by every command that authorizes with an object password.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use rust_tpm::Result as TpmResult;

/// Object auth source (script file or TTY prompt); at most one may be given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ObjectAuthArgs {
    /// Auth secret file (script path; does not use process stdin).
    #[arg(short = 'p', long = "object-auth-file", visible_alias = "auth-file")]
    pub file: Option<PathBuf>,
    /// Prompt on `/dev/tty` with echo disabled (interactive path; not stdin).
    #[arg(
        long = "object-auth-prompt",
        visible_alias = "auth-prompt",
        default_value_t = false
    )]
    pub prompt: bool,
}

impl ObjectAuthArgs {
    /// Resolve the secret bytes; empty when neither source is set.
    pub fn read_secret(&self) -> TpmResult<Vec<u8>> {
        if self.prompt && self.file.is_some() {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "use only one of --object-auth-file or --object-auth-prompt",
            });
        }
        if self.prompt {
            prompt_auth_tty("object auth: ")
        } else if let Some(path) = &self.file {
            read_auth_file(path)
        } else {
            Ok(Vec::new())
        }
    }
}

fn trim_trailing_newline(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    bytes
}

fn read_auth_file(path: &Path) -> TpmResult<Vec<u8>> {
    let mut f = std::fs::File::open(path).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let limit = rust_tpm::Auth::MAX_SIZE + 3;
    let mut buf = vec![0u8; limit];
    let n = f
        .read(&mut buf)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    if n == limit {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "auth file too large",
        });
    }
    buf.truncate(n);
    Ok(trim_trailing_newline(buf))
}

fn read_auth_line(reader: &mut dyn BufRead) -> TpmResult<Vec<u8>> {
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    Ok(trim_trailing_newline(line.into_bytes()))
}

fn prompt_auth_tty(prompt: &str) -> TpmResult<Vec<u8>> {
    #[cfg(unix)]
    {
        prompt_auth_tty_unix(prompt)
    }
    #[cfg(not(unix))]
    {
        let _ = prompt;
        Err(rust_tpm::Error::InvalidInput {
            reason: "interactive --auth-prompt requires a Unix TTY",
        })
    }
}

#[cfg(unix)]
fn prompt_auth_tty_unix(prompt: &str) -> TpmResult<Vec<u8>> {
    use std::os::fd::AsRawFd;

    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    write!(tty, "{prompt}").map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    tty.flush()
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;

    let fd = tty.as_raw_fd();
    let mut old = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `fd` is an open tty; `old` is written only by tcgetattr.
    if unsafe { libc::tcgetattr(fd, old.as_mut_ptr()) } != 0 {
        return Err(rust_tpm::Error::Tcti {
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: tcgetattr succeeded, so `old` is initialized.
    let old = unsafe { old.assume_init() };
    let mut neo = old;
    neo.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ECHONL);
    // SAFETY: `fd` remains the same open tty; `neo` is a valid termios value.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &neo) } != 0 {
        return Err(rust_tpm::Error::Tcti {
            source: std::io::Error::last_os_error(),
        });
    }

    let mut reader = std::io::BufReader::new(&tty);
    let result = read_auth_line(&mut reader);
    // SAFETY: restore prior attributes on the same open tty fd.
    let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
    let _ = writeln!(tty);
    result
}
