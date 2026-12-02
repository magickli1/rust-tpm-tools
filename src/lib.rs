//! Command-line crate as a library: leaf `run` functions, shared arguments, and native context files.
//!
//! [`commands`] performs one user action and returns the text the CLI would print.
//! [`cli`] is the shared flag vocabulary. Context files use the
//! [native context format](crate::formats::context), not an ESYS `.ctx` blob.
//! Offline commands (event log, certificate parse, response-code decode) do not open a TPM.

#![warn(missing_docs)]

pub mod cli;
pub mod commands;
pub mod formats;
/// Mock TPM response fixtures and queued TCTI for CLI tests (`tests/command/common`).
pub mod mock;
mod parse;

pub use commands::cert::{CertCmd, CertNvVerb};
pub use commands::key::{KeyCmd, KeyVerb};
pub use commands::secret::SecretCmd;
use parse::parse_hex;
pub use parse::try_parse_cli;

use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, Subcommand, ValueEnum};
use rust_tpm::{Context, Marshal, Result as TpmResult, SwtpmTcti, Tcti, TctiNameConf, Unmarshal};

/// Output format (JSON default for structured commands).
#[derive(Debug, Clone, ValueEnum, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Machine-readable JSON (default).
    #[default]
    Json,
    /// Human key=value / tables.
    Human,
}

/// Root CLI.
#[derive(Debug, Parser)]
#[command(
    name = "rust-tpm-tool",
    version,
    about = "Pure-Rust TPM 2.0 CLI",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// TCTI `name:conf` (`device:/dev/tpmrm0`, `swtpm:host=127.0.0.1,port=2321`, …).
    ///
    /// When omitted, env order is: `RUST_TPM_TCTI` (product), `TPM2TOOLS_TCTI`
    /// (tpm2-tools), then `TCTI`; else `device:/dev/tpmrm0`. Explicit `--tcti`
    /// always wins. tpm2-tss has no TCTI env var (`TSS2_TCTI` is not implemented).
    #[arg(long = "tcti")]
    pub tcti: Option<String>,

    /// Stdout presentation.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Json)]
    pub output: OutputFormat,

    /// Print a command summary only; do not send it.
    #[arg(long = "dry-run", default_value_t = false)]
    pub dry_run: bool,

    /// Confirm destructive operations (NV undefine, hierarchy disable, clear).
    #[arg(long = "yes", default_value_t = false)]
    pub yes: bool,

    /// Subcommand.
    #[command(subcommand)]
    pub cmd: Commands,
}

/// Subcommands (growing toward tpm2-tools domains).
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Commands {
    /// Print hex bytes.
    Getrandom {
        /// Number of random bytes.
        #[arg(default_value_t = 16)]
        bytes: u16,
    },
    /// Start the TPM (CLEAR).
    Startup,
    /// Hash data with SHA-256.
    Hash {
        /// Data to hash (UTF-8 string for the CLI skeleton).
        data: String,
    },
    /// Read PCR digests from the selected banks.
    Pcrread {
        /// PCR selection such as `0,1,2` (SHA-256) or `sha256:0+sha384:1`.
        #[arg(default_value = "0,1,2,3")]
        pcrs: String,
    },
    /// Extend a PCR with SHA-256.
    Pcrextend {
        /// PCR index (0..23).
        pcr: u8,
        /// Exactly 64 hex chars (32 bytes).
        digest_hex: String,
    },
    /// Reset a PCR.
    Pcrreset {
        /// PCR index (0..23).
        pcr: u8,
    },
    /// Extend a PCR with data.
    Pcrevent {
        /// PCR index (0..23).
        pcr: u8,
        /// Event data as hex.
        #[arg(long = "data-hex")]
        data_hex: String,
    },
    /// Run a self-test.
    Selftest {
        /// Full test when true.
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    /// Print time and clock.
    Readclock,
    /// Shut down the TPM (CLEAR).
    Shutdown,
    /// Drop a loaded context.
    Flushcontext {
        /// Handle to flush.
        handle: String,
    },
    /// Mix in extra entropy.
    Stirrandom {
        /// Entropy bytes as hex (even length).
        hex: String,
    },
    /// Show TPM properties.
    ///
    /// Asks for one property and does not follow extra pages.
    Getcap {
        /// Capability category (currently only `properties-fixed` → family).
        #[arg(default_value = "properties-fixed")]
        category: String,
    },
    /// Print a public key.
    Readpublic {
        /// Object handle (`0x…` or decimal).
        handle: String,
    },
    /// Create a primary key.
    Createprimary {
        /// Named profile: `ecc-storage` (default), `rsa-storage`, or `ecc-signing`.
        #[arg(long = "profile", default_value = "ecc-storage")]
        profile: String,
        /// Object auth source (`-p` file or prompt).
        #[command(flatten)]
        auth: cli::args::auth::ObjectAuthArgs,
        /// Native context file to write (`-c`).
        #[command(flatten)]
        context: cli::args::context::ContextOutArg,
    },
    /// Load a key under a parent.
    Load {
        /// Parent handle (or use `-C`).
        parent: Option<String>,
        /// Parent as handle or native context file (`-C`).
        #[command(flatten)]
        parent_context: cli::args::context::ParentArg,
        /// Private/public blob files (`-r` / `-u`).
        #[command(flatten)]
        blobs: cli::args::wire::BlobFilesArg,
        /// Native context file to write (`-c`).
        #[command(flatten)]
        context: cli::args::context::ContextOutArg,
    },
    /// Load an external key.
    Loadexternal {
        /// Hierarchy (`0x40000007` null default).
        #[arg(default_value = "0x40000007")]
        hierarchy: String,
        /// Path to public blob (TPM2B_PUBLIC wire bytes).
        #[arg(long = "public")]
        public: PathBuf,
        /// Optional sensitive/private blob.
        #[arg(long = "private")]
        private: Option<PathBuf>,
    },
    /// Create a child key.
    Create {
        /// Parent handle (or use `-C`).
        parent: Option<String>,
        /// Parent as handle or native context file (`-C`).
        #[command(flatten)]
        parent_context: cli::args::context::ParentArg,
        /// Private/public blob files (`-r` / `-u`).
        #[command(flatten)]
        blobs: cli::args::wire::BlobFilesArg,
    },
    /// Unseal a sealed object.
    Unseal {
        /// Loaded sealed-object handle.
        handle: String,
        /// Write raw plaintext to stdout (explicit opt-in).
        #[arg(long = "stdout-bin", default_value_t = false)]
        stdout_bin: bool,
    },
    /// Sign a digest.
    Sign {
        /// Key handle (or use `-c`; then the only positional is the digest).
        key: Option<String>,
        /// Digest as 64 hex chars (32 bytes); or use `-d`.
        digest_hex: Option<String>,
        /// Key as handle or native context file (`-c`).
        #[command(flatten)]
        object: cli::args::context::ObjectArg,
        /// Digest hex (`-d`).
        #[command(flatten)]
        digest: cli::args::wire::DigestHexArg,
        /// Signature wire file (`-o`).
        #[command(flatten)]
        out: cli::args::wire::OutputFileArg,
    },
    /// Verify a signature.
    Verifysignature {
        /// Key handle.
        key: String,
        /// Digest hex.
        #[arg(long = "digest-hex")]
        digest_hex: String,
        /// Signature wire bytes as hex.
        #[arg(long = "signature-hex")]
        signature_hex: String,
    },
    /// Encrypt with an RSA key.
    Rsaencrypt {
        /// Key handle.
        key: String,
        /// Message hex.
        #[arg(long = "message-hex")]
        message_hex: String,
    },
    /// Decrypt with an RSA key.
    Rsadecrypt {
        /// Key handle.
        key: String,
        /// Ciphertext hex.
        #[arg(long = "cipher-hex")]
        cipher_hex: String,
    },
    /// Quote PCR values.
    Quote {
        /// Key handle.
        key: String,
        /// Qualifying data / nonce as hex.
        #[arg(long = "nonce-hex", default_value = "")]
        nonce_hex: String,
        /// PCR list (`-l` / `--pcrs`).
        #[command(flatten)]
        pcrs: cli::args::pcr::PcrListArg,
    },
    /// Compute an HMAC.
    Hmac {
        /// Key handle.
        key: String,
        /// Message as hex.
        data_hex: String,
    },
    /// Print shell completions.
    #[command(name = "completion")]
    Completion {
        /// Shell name: bash | zsh | fish | elvish | powershell.
        shell: String,
    },
    /// Persist or drop a key.
    Evictcontrol {
        /// Object handle (transient or persistent).
        object: String,
        /// Persistent handle (same as object to unpersist).
        persistent: String,
    },
    /// Reset the lockout counter.
    Dictionaryattacklockreset,
    /// Enable or disable a hierarchy.
    Hierarchycontrol {
        /// Auth hierarchy handle.
        auth: String,
        /// Hierarchy to enable/disable.
        enable: String,
        /// `true`/`1` to enable, `false`/`0` to disable.
        state: String,
    },
    /// Clear the TPM (needs --yes).
    Clear {
        /// Auth hierarchy (lockout or platform).
        #[arg(default_value = "0x4000000A")]
        auth: String,
    },
    /// Seal and unseal data.
    ///
    /// Verbs: `seal`, `unseal`, `pcr-seal`, `pcr-unseal`.
    Secret {
        /// Secret verb.
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// Define an NV index.
    Nvdefine {
        /// NV index.
        index: String,
        /// Data size in bytes.
        size: u16,
    },
    /// Write an NV index.
    Nvwrite {
        /// NV index.
        index: String,
        /// Payload as hex.
        data_hex: String,
    },
    /// Read an NV index.
    Nvread {
        /// NV index.
        index: String,
        /// Bytes to read.
        size: u16,
    },
    /// Show NV index size.
    Nvreadpublic {
        /// NV index.
        index: String,
    },
    /// Delete an NV index.
    Nvundefine {
        /// NV index.
        index: String,
    },
    /// Manage identity keys.
    ///
    /// The default index is the spec index. Custom templates are not supported.
    Key {
        /// Key kind and verb.
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Prepare an endorsement key.
    ///
    /// Same path as `key ek prepare`. The default index is the spec index.
    /// Custom templates are not supported.
    #[command(name = "createek")]
    Createek {
        /// Persist to the default persistent handle.
        #[arg(long, default_value_t = false)]
        persist: bool,
        /// Optional leaf certificate (PEM/DER) for path validation before persist.
        #[arg(long = "cert")]
        cert: Option<PathBuf>,
        /// Trust-anchor PEM/DER files (comma-separated); required when `--cert` is set.
        #[arg(long = "anchor", default_value = "")]
        anchors: String,
        /// Optional intermediate PEM/DER files (comma-separated).
        #[arg(long = "intermediate", default_value = "")]
        intermediates: String,
        /// Verification time as Unix seconds (default: mid of leaf validity, or 0).
        #[arg(long = "time")]
        time: Option<i64>,
    },
    /// Prepare an attestation key.
    ///
    /// Same path as `key iak prepare`. The default index is the spec index.
    /// Custom templates are not supported.
    #[command(name = "createak")]
    Createak {
        /// Persist to the default persistent handle.
        #[arg(long, default_value_t = false)]
        persist: bool,
        /// Optional leaf certificate (PEM/DER) for path validation before persist.
        #[arg(long = "cert")]
        cert: Option<PathBuf>,
        /// Trust-anchor PEM/DER files (comma-separated); required when `--cert` is set.
        #[arg(long = "anchor", default_value = "")]
        anchors: String,
        /// Optional intermediate PEM/DER files (comma-separated).
        #[arg(long = "intermediate", default_value = "")]
        intermediates: String,
        /// Verification time as Unix seconds (default: mid of leaf validity, or 0).
        #[arg(long = "time")]
        time: Option<i64>,
    },
    /// Store and read certificates.
    ///
    /// `cert <ek|iak|idevid> nv-write|nv-read|nv-delete`, plus `parse` and `verify`.
    /// The default index is the spec index. Custom templates are not supported.
    Cert {
        /// Cert kind/verb or offline helper.
        #[command(subcommand)]
        cmd: CertCmd,
    },
    /// Start an auth session.
    Startauthsession {
        /// `hmac` or `policy`.
        #[arg(default_value = "hmac")]
        kind: String,
    },
    /// Bind PCRs into a policy.
    Policypcr {
        /// Policy session handle.
        session: String,
        /// PCR list (`0,1,2` or `sha256:0,1`).
        #[arg(long = "pcrs", default_value = "0")]
        pcrs: String,
    },
    /// Require a password in policy.
    Policyauthvalue {
        /// Policy session handle.
        session: String,
    },
    /// Bind a command hash.
    Policycphash {
        /// Policy session handle.
        session: String,
        /// Command-parameter hash as hex.
        #[arg(long = "cp-hash-hex")]
        cp_hash_hex: String,
    },
    /// Wrap a credential.
    Makecredential {
        /// EK / public handle.
        handle: String,
        /// Credential bytes as hex.
        #[arg(long = "credential-hex")]
        credential_hex: String,
        /// Object Name as hex.
        #[arg(long = "name-hex")]
        name_hex: String,
    },
    /// Unwrap a credential.
    Activatecredential {
        /// Activate handle.
        activate: String,
        /// Key handle.
        key: String,
        /// Credential blob hex.
        #[arg(long = "blob-hex")]
        blob_hex: String,
        /// Secret hex.
        #[arg(long = "secret-hex")]
        secret_hex: String,
    },
    /// Certify a loaded object.
    Certify {
        /// Object handle.
        object: String,
        /// Signing key handle.
        key: String,
        /// Qualifying data hex (optional).
        #[arg(long = "qualifying-hex", default_value = "")]
        qualifying_hex: String,
    },
    /// Encrypt or decrypt data.
    Encryptdecrypt {
        /// Symmetric key handle.
        key: String,
        /// Decrypt when set (default encrypt).
        #[arg(long, default_value_t = false)]
        decrypt: bool,
        /// Mode: `null` | `cfb` | `cbc` | `ctr` | `ofb` | `ecb`.
        #[arg(long = "mode", default_value = "null")]
        mode: String,
        /// IV as hex (empty allowed for ECB / null IV).
        #[arg(long = "iv-hex", default_value = "")]
        iv_hex: String,
        /// Input data as hex.
        #[arg(long = "data-hex")]
        data_hex: String,
    },
    /// Encrypt or decrypt, swapped inputs.
    Encryptdecrypt2 {
        /// Symmetric key handle.
        key: String,
        /// Decrypt when set (default encrypt).
        #[arg(long, default_value_t = false)]
        decrypt: bool,
        /// Mode: `null` | `cfb` | `cbc` | `ctr` | `ofb` | `ecb`.
        #[arg(long = "mode", default_value = "null")]
        mode: String,
        /// IV as hex.
        #[arg(long = "iv-hex", default_value = "")]
        iv_hex: String,
        /// Input data as hex.
        #[arg(long = "data-hex")]
        data_hex: String,
    },
    /// Read attached component info.
    Acgetcapability {
        /// Attached-component handle.
        ac: String,
        /// Capability selector (`TPM_AT` / vendor).
        #[arg(long, default_value_t = 0)]
        capability: u32,
        /// Max entries to return.
        #[arg(long, default_value_t = 1)]
        count: u32,
    },
    /// Send data to a component.
    Acsend {
        /// Object to send.
        #[arg(long = "send-object")]
        send_object: String,
        /// Auth handle (owner / platform / NV index).
        auth: String,
        /// Attached-component handle.
        ac: String,
        /// Payload as hex.
        #[arg(long = "data-hex", default_value = "")]
        data_hex: String,
    },
    /// Set a countdown timer.
    Actsettimeout {
        /// ACT handle.
        act: String,
        /// Start timeout value.
        #[arg(long = "start-timeout")]
        start_timeout: u32,
    },
    /// Choose commands to audit.
    Setcommandcodeauditstatus {
        /// Provision auth (`0x40000001` owner / `0x4000000C` platform).
        #[arg(default_value = "0x40000001")]
        auth: String,
        /// Command codes to set (comma-separated `0x…`).
        #[arg(long = "set", default_value = "")]
        set_list: String,
        /// Command codes to clear (comma-separated `0x…`).
        #[arg(long = "clear", default_value = "")]
        clear_list: String,
    },
    /// Change platform command auth.
    Ppcommands {
        /// Auth handle (typically platform).
        #[arg(default_value = "0x4000000C")]
        auth: String,
        /// Command codes to set (comma-separated).
        #[arg(long = "set", default_value = "")]
        set_list: String,
        /// Command codes to clear (comma-separated).
        #[arg(long = "clear", default_value = "")]
        clear_list: String,
    },
    /// Read the command audit.
    Getcommandauditdigest {
        /// Privacy admin handle (default endorsement).
        #[arg(default_value = "0x4000000B")]
        privacy: String,
        /// Signing key handle (`null` to omit).
        #[arg(long = "sign", default_value = "null")]
        sign: String,
        /// Qualifying data hex.
        #[arg(long = "qualifying-hex", default_value = "")]
        qualifying_hex: String,
    },
    /// Read a session audit.
    Getsessionauditdigest {
        /// Audit session handle.
        session: String,
        /// Privacy admin handle (default endorsement).
        #[arg(long = "privacy", default_value = "0x4000000B")]
        privacy: String,
        /// Signing key handle (`null` to omit).
        #[arg(long = "sign", default_value = "null")]
        sign: String,
        /// Qualifying data hex.
        #[arg(long = "qualifying-hex", default_value = "")]
        qualifying_hex: String,
    },
    /// Duplicate a key.
    Duplicate {
        /// Object to duplicate.
        object: String,
        /// New parent key (`null` = TPM_RH_NULL).
        #[arg(long = "new-parent", default_value = "null")]
        new_parent: String,
        /// Inner wrapper key hex (often empty).
        #[arg(long = "encryption-key-hex", default_value = "")]
        encryption_key_hex: String,
    },
    /// Import a duplicated key.
    Import {
        /// Parent key handle.
        parent: String,
        /// Inner wrapper key hex.
        #[arg(long = "encryption-key-hex", default_value = "")]
        encryption_key_hex: String,
        /// Path to `TPM2B_PUBLIC` wire bytes.
        #[arg(long = "public")]
        public: PathBuf,
        /// Duplicate private area as hex.
        #[arg(long = "duplicate-hex")]
        duplicate_hex: String,
        /// Symmetric seed as hex.
        #[arg(long = "sym-seed-hex", default_value = "")]
        sym_seed_hex: String,
    },
    /// Rewrap a duplicated key.
    Rewrap {
        /// Old parent (`null` = TPM_RH_NULL).
        #[arg(long = "old-parent", default_value = "null")]
        old_parent: String,
        /// New parent (`null` = TPM_RH_NULL).
        #[arg(long = "new-parent", default_value = "null")]
        new_parent: String,
        /// In-duplicate as hex.
        #[arg(long = "duplicate-hex")]
        duplicate_hex: String,
        /// Object Name as hex.
        #[arg(long = "name-hex")]
        name_hex: String,
        /// Symmetric seed as hex.
        #[arg(long = "sym-seed-hex", default_value = "")]
        sym_seed_hex: String,
    },
    /// Start a firmware update.
    Fieldupgradestart {
        /// Authorization handle.
        authorization: String,
        /// Signing key handle.
        key: String,
        /// Firmware upgrade digest hex.
        #[arg(long = "digest-hex")]
        digest_hex: String,
        /// Manifest signature wire bytes as hex.
        #[arg(long = "signature-hex")]
        signature_hex: String,
    },
    /// Send a firmware block.
    Fieldupgradedata {
        /// Firmware block as hex.
        #[arg(long = "data-hex")]
        data_hex: String,
    },
    /// Read a firmware block.
    Firmwareread {
        /// Sequence number.
        #[arg(long = "sequence", default_value_t = 0)]
        sequence_number: u32,
    },
    /// Decode a response code.
    ///
    /// Works without a TPM.
    Rcdecode {
        /// Hex `0x…` or decimal response code.
        code: String,
        /// Emit structured `DecodedResponseCode` JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Read a boot event log.
    ///
    /// Accepts TCG, CEL, and IMA logs.
    Eventlog {
        /// Event log file.
        path: PathBuf,
        /// `auto`, `tcg`, `cel`, or `ima`.
        #[arg(long = "format", default_value = "auto")]
        format: String,
        /// Print expected PCR digests from replay.
        #[arg(long, default_value_t = false)]
        replay: bool,
        /// Compare replayed digests to live `PCR_Read` values for those banks.
        #[arg(long = "verify-pcrs", default_value_t = false)]
        verify_pcrs: bool,
    },
}

/// Resolve TCTI conf from `--tcti`, then env, then device default.
///
/// Precedence: `--tcti` → `RUST_TPM_TCTI` → `TPM2TOOLS_TCTI` → `TCTI` →
/// `device:/dev/tpmrm0`. (`TPM2TOOLS_TCTI` / `TCTI` via
/// [`TctiNameConf::from_environment_variable`]; no `TSS2_TCTI` — not in tpm2-tss.)
pub fn resolve_tcti_conf(cli: &Cli) -> Result<TctiNameConf, String> {
    if let Some(ref s) = cli.tcti {
        return TctiNameConf::from_str(s).map_err(|e| e.to_string());
    }
    if let Ok(s) = std::env::var("RUST_TPM_TCTI") {
        if !s.is_empty() {
            return TctiNameConf::from_str(&s).map_err(|e| e.to_string());
        }
    }
    match TctiNameConf::from_environment_variable() {
        Ok(c) => Ok(c),
        Err(_) => Ok(TctiNameConf::Device {
            path: PathBuf::from("/dev/tpmrm0"),
        }),
    }
}

/// Open a transport from CLI flags (does not spawn simulators).
pub fn open_transport(cli: &Cli) -> Result<Box<dyn Tcti>, String> {
    resolve_tcti_conf(cli)?.open().map_err(|e| e.to_string())
}

fn run_cert_nv<T: Tcti>(
    client: &mut Context<T>,
    kind: &str,
    verb: &CertNvVerb,
    format: OutputFormat,
) -> TpmResult<String> {
    let kind = Some(kind.to_string());
    match verb {
        CertNvVerb::NvWrite { index, file } => {
            let idx = commands::cert::resolve_cert_nv_index(index, &kind)?;
            commands::cert::cert_nv_write::run(client, &idx, file)
        }
        CertNvVerb::NvRead {
            index,
            text,
            out,
            der,
            show_nv,
            verbose,
        } => {
            let idx = commands::cert::resolve_cert_nv_index(index, &kind)?;
            commands::cert::cert_nv_read::run(
                client,
                &idx,
                format,
                *text,
                out.output_file.as_deref(),
                *der,
                *show_nv || *verbose,
            )
        }
        CertNvVerb::NvDelete { index } => {
            let idx = commands::cert::resolve_cert_nv_index(index, &kind)?;
            commands::cert::cert_nv_delete::run(client, &idx)
        }
    }
}

/// Dry-run / explain summary with secrets redacted (no TCTI required).
pub(crate) fn format_explain(cmd: &Commands) -> String {
    match cmd {
        Commands::Secret {
            cmd: SecretCmd::Seal { out, .. },
        } => format!("explain: Seal {{ plaintext_hex: \"[REDACTED]\", out: {out:?} }}\n"),
        Commands::Secret {
            cmd: SecretCmd::PcrSeal { pcrs, out, .. },
        } => format!(
            "explain: PcrSeal {{ plaintext_hex: \"[REDACTED]\", pcrs: {pcrs:?}, out: {out:?} }}\n"
        ),
        other => format!("explain: {other:?}\n"),
    }
}

/// Run a parsed CLI against an already-open client.
pub fn run_with_context<T: Tcti>(
    client: &mut Context<T>,
    cmd: &Commands,
    format: OutputFormat,
    explain: bool,
) -> TpmResult<String> {
    if explain {
        return Ok(format_explain(cmd));
    }
    match cmd {
        Commands::Rcdecode { .. } | Commands::Eventlog { .. } => {
            Err(rust_tpm::Error::InvalidInput {
                reason: "offline command must not use run_with_context",
            })
        }
        Commands::Startup => commands::startup::startup_cmd::run(client),
        Commands::Getrandom { bytes } => commands::random::getrandom::run(client, *bytes, format),
        Commands::Hash { data } => commands::hash_hmac::hash::run(client, data, format),
        Commands::Pcrread { pcrs } => commands::pcr::pcrread::run(client, pcrs, format),
        Commands::Pcrextend { pcr, digest_hex } => {
            commands::pcr::pcrextend::run(client, *pcr, digest_hex)
        }
        Commands::Pcrreset { pcr } => commands::pcr::pcrreset::run(client, *pcr),
        Commands::Pcrevent { pcr, data_hex } => {
            commands::pcr::pcrevent::run(client, *pcr, data_hex, format)
        }
        Commands::Selftest { full } => commands::testing::selftest::run(client, *full),
        Commands::Readclock => commands::clock::readclock::run(client, format),
        Commands::Shutdown => commands::startup::shutdown::run(client),
        Commands::Flushcontext { handle } => commands::session::flushcontext::run(client, handle),
        Commands::Stirrandom { hex } => commands::random::stirrandom::run(client, hex),
        Commands::Getcap { category } => {
            commands::capability::getcap::run(client, category, format)
        }
        Commands::Readpublic { handle } => {
            commands::object::readpublic::run(client, handle, format)
        }
        Commands::Createprimary {
            profile,
            auth,
            context,
        } => commands::object::createprimary::run(
            client,
            profile,
            auth,
            context.context.as_ref(),
            format,
        ),
        Commands::Load {
            parent,
            parent_context,
            blobs,
            context,
        } => {
            let parent = cli::args::handle::ObjectRef::select(
                parent_context.parent_context.as_deref(),
                parent.as_deref(),
            )?;
            let (private, public) = blobs.require_both()?;
            commands::object::load::run(
                client,
                &parent,
                private,
                public,
                context.context.as_ref(),
                format,
            )
        }
        Commands::Loadexternal {
            hierarchy,
            public,
            private,
        } => {
            commands::object::loadexternal::run(client, hierarchy, public, private.as_ref(), format)
        }
        Commands::Create {
            parent,
            parent_context,
            blobs,
        } => {
            let parent = cli::args::handle::ObjectRef::select(
                parent_context.parent_context.as_deref(),
                parent.as_deref(),
            )?;
            commands::object::create::run(
                client,
                &parent,
                blobs.private.as_ref(),
                blobs.public.as_ref(),
                format,
            )
        }
        Commands::Unseal { handle, stdout_bin } => {
            commands::object::unseal::run(client, handle, *stdout_bin, format)
        }
        Commands::Sign {
            key,
            digest_hex,
            object,
            digest,
            out,
        } => {
            let (key, digest_hex) = commands::asymmetric::sign::resolve_args(
                object.context.as_deref(),
                key.as_deref(),
                digest_hex.as_deref(),
                digest.hex.as_deref(),
            )?;
            commands::asymmetric::sign::run(
                client,
                &key,
                &digest_hex,
                out.output_file.as_ref(),
                format,
            )
        }
        Commands::Verifysignature {
            key,
            digest_hex,
            signature_hex,
        } => commands::asymmetric::verifysignature::run(
            client,
            key,
            digest_hex,
            signature_hex,
            format,
        ),
        Commands::Rsaencrypt { key, message_hex } => {
            commands::asymmetric::rsaencrypt::run(client, key, message_hex, format)
        }
        Commands::Rsadecrypt { key, cipher_hex } => {
            commands::asymmetric::rsadecrypt::run(client, key, cipher_hex, format)
        }
        Commands::Quote {
            key,
            nonce_hex,
            pcrs,
        } => commands::attest::quote::run(client, key, nonce_hex, &pcrs.pcrs, format),
        Commands::Hmac { key, data_hex } => {
            commands::hash_hmac::hmac::run(client, key, data_hex, format)
        }
        Commands::Completion { shell } => commands::meta::completion::run(shell),
        Commands::Evictcontrol { object, persistent } => {
            commands::context_data::evictcontrol::run(client, object, persistent)
        }
        Commands::Dictionaryattacklockreset => commands::da::dictionaryattacklockreset::run(client),
        Commands::Hierarchycontrol {
            auth,
            enable,
            state,
        } => commands::hierarchy::hierarchycontrol::run(client, auth, enable, state),
        Commands::Clear { auth } => commands::hierarchy::clear::run(client, auth),
        Commands::Secret { cmd } => match cmd {
            SecretCmd::Seal { plaintext_hex, out } => {
                commands::secret::seal::run(client, plaintext_hex, out, format)
            }
            SecretCmd::Unseal {
                product,
                stdout_bin,
            } => commands::secret::unseal::run(client, product, *stdout_bin, format),
            SecretCmd::PcrSeal {
                plaintext_hex,
                pcrs,
                out,
            } => commands::secret::pcr_seal::run(client, plaintext_hex, &pcrs.pcrs, out, format),
            SecretCmd::PcrUnseal {
                product,
                pcrs,
                stdout_bin,
            } => {
                commands::secret::pcr_unseal::run(client, product, &pcrs.pcrs, *stdout_bin, format)
            }
        },
        Commands::Nvdefine { index, size } => commands::nv::nv_define::run(client, index, *size),
        Commands::Nvwrite { index, data_hex } => {
            commands::nv::nv_write::run(client, index, data_hex)
        }
        Commands::Nvread { index, size } => {
            commands::nv::nv_read::run(client, index, *size, format)
        }
        Commands::Nvreadpublic { index } => commands::nv::nv_readpublic::run(client, index, format),
        Commands::Nvundefine { index } => commands::nv::nv_undefine::run(client, index),
        Commands::Key { cmd } => {
            let (kind, verb) = cmd.parts();
            match verb {
                KeyVerb::Create { profile, persist } => {
                    commands::key::create::run(client, kind, profile, *persist, format)
                }
                KeyVerb::Readpublic { object } => commands::key::readpublic::run(
                    client,
                    &Some(kind.into()),
                    object.context.as_deref(),
                    format,
                ),
                KeyVerb::Prepare {
                    persist,
                    cert,
                    anchors,
                    intermediates,
                    time,
                } => commands::key::prepare::run(
                    client,
                    kind,
                    *persist,
                    cert,
                    anchors,
                    intermediates,
                    *time,
                    format,
                ),
                KeyVerb::Unpersist => commands::key::unpersist::run(client, kind),
            }
        }
        Commands::Createek {
            persist,
            cert,
            anchors,
            intermediates,
            time,
        } => commands::key::prepare::run(
            client,
            "ek",
            *persist,
            cert,
            anchors,
            intermediates,
            *time,
            format,
        ),
        Commands::Createak {
            persist,
            cert,
            anchors,
            intermediates,
            time,
        } => commands::key::prepare::run(
            client,
            "iak",
            *persist,
            cert,
            anchors,
            intermediates,
            *time,
            format,
        ),
        Commands::Cert { cmd } => match cmd {
            CertCmd::Ek { verb } => run_cert_nv(client, "ek", verb, format),
            CertCmd::Iak { verb } => run_cert_nv(client, "iak", verb, format),
            CertCmd::Idevid { verb } => run_cert_nv(client, "idevid", verb, format),
            CertCmd::Parse { file } => commands::cert::cert_parse::run(file, format),
            CertCmd::Verify {
                leaf,
                anchors,
                intermediates,
                time,
            } => commands::cert::cert_verify::run(leaf, anchors, intermediates, *time, format),
        },
        Commands::Startauthsession { kind } => {
            commands::session::startauthsession::run(client, kind, format)
        }
        Commands::Policypcr { session, pcrs } => {
            commands::policy::policypcr::run(client, session, pcrs)
        }
        Commands::Policyauthvalue { session } => {
            commands::policy::policyauthvalue::run(client, session)
        }
        Commands::Policycphash {
            session,
            cp_hash_hex,
        } => commands::policy::policycphash::run(client, session, cp_hash_hex),
        Commands::Makecredential {
            handle,
            credential_hex,
            name_hex,
        } => {
            commands::attest::makecredential::run(client, handle, credential_hex, name_hex, format)
        }
        Commands::Activatecredential {
            activate,
            key,
            blob_hex,
            secret_hex,
        } => commands::attest::activatecredential::run(
            client, activate, key, blob_hex, secret_hex, format,
        ),
        Commands::Certify {
            object,
            key,
            qualifying_hex,
        } => commands::attest::certify::run(client, object, key, qualifying_hex, format),
        Commands::Encryptdecrypt {
            key,
            decrypt,
            mode,
            iv_hex,
            data_hex,
        } => commands::symmetric::encryptdecrypt::run(
            client, key, *decrypt, mode, iv_hex, data_hex, format,
        ),
        Commands::Encryptdecrypt2 {
            key,
            decrypt,
            mode,
            iv_hex,
            data_hex,
        } => commands::symmetric::encryptdecrypt2::run(
            client, key, *decrypt, mode, iv_hex, data_hex, format,
        ),
        Commands::Acgetcapability {
            ac,
            capability,
            count,
        } => commands::ac::getcapability::run(client, ac, *capability, *count, format),
        Commands::Acsend {
            send_object,
            auth,
            ac,
            data_hex,
        } => commands::ac::send::run(client, send_object, auth, ac, data_hex, format),
        Commands::Actsettimeout { act, start_timeout } => {
            commands::act::actsettimeout::run(client, act, *start_timeout)
        }
        Commands::Setcommandcodeauditstatus {
            auth,
            set_list,
            clear_list,
        } => commands::audit::setcommandcodeauditstatus::run(client, auth, set_list, clear_list),
        Commands::Ppcommands {
            auth,
            set_list,
            clear_list,
        } => commands::audit::ppcommands::run(client, auth, set_list, clear_list),
        Commands::Getcommandauditdigest {
            privacy,
            sign,
            qualifying_hex,
        } => commands::audit::getcommandauditdigest::run(
            client,
            privacy,
            sign,
            qualifying_hex,
            format,
        ),
        Commands::Getsessionauditdigest {
            privacy,
            sign,
            session,
            qualifying_hex,
        } => commands::audit::getsessionauditdigest::run(
            client,
            privacy,
            sign,
            session,
            qualifying_hex,
            format,
        ),
        Commands::Duplicate {
            object,
            new_parent,
            encryption_key_hex,
        } => commands::duplication::duplicate::run(
            client,
            object,
            new_parent,
            encryption_key_hex,
            format,
        ),
        Commands::Import {
            parent,
            encryption_key_hex,
            public,
            duplicate_hex,
            sym_seed_hex,
        } => commands::duplication::import::run(
            client,
            parent,
            encryption_key_hex,
            public,
            duplicate_hex,
            sym_seed_hex,
            format,
        ),
        Commands::Rewrap {
            old_parent,
            new_parent,
            duplicate_hex,
            name_hex,
            sym_seed_hex,
        } => commands::duplication::rewrap::run(
            client,
            old_parent,
            new_parent,
            duplicate_hex,
            name_hex,
            sym_seed_hex,
            format,
        ),
        Commands::Fieldupgradestart {
            authorization,
            key,
            digest_hex,
            signature_hex,
        } => commands::field_upgrade::fieldupgradestart::run(
            client,
            authorization,
            key,
            digest_hex,
            signature_hex,
        ),
        Commands::Fieldupgradedata { data_hex } => {
            commands::field_upgrade::fieldupgradedata::run(client, data_hex, format)
        }
        Commands::Firmwareread { sequence_number } => {
            commands::field_upgrade::firmwareread::run(client, *sequence_number, format)
        }
    }
}

fn destructive_requires_yes(cmd: &Commands) -> bool {
    match cmd {
        Commands::Nvundefine { .. } | Commands::Clear { .. } => true,
        Commands::Key { cmd } => matches!(cmd.parts().1, KeyVerb::Unpersist),
        Commands::Cert {
            cmd: CertCmd::Ek { verb } | CertCmd::Iak { verb } | CertCmd::Idevid { verb },
        } => matches!(verb, CertNvVerb::NvDelete { .. }),
        Commands::Hierarchycontrol { state, .. } => {
            matches!(state.as_str(), "false" | "0" | "no")
        }
        // Evict (unpersist) when object handle equals persistent handle.
        Commands::Evictcontrol { object, persistent } => {
            match (parse::parse_handle(object), parse::parse_handle(persistent)) {
                (Ok(o), Ok(p)) => o == p,
                _ => object == persistent,
            }
        }
        _ => false,
    }
}

const SEAL_MAGIC: &[u8; 8] = b"RTPMSEAL";

pub(crate) fn write_seal_product(path: &PathBuf, product: &rust_tpm::SealProduct) -> TpmResult<()> {
    use std::io::Write;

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
    f.write_all(SEAL_MAGIC)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    write_len_bytes(&mut f, &product.parent_context.to_tpm_bytes())?;
    write_len_bytes(&mut f, &product.sealed_private.to_tpm_bytes())?;
    write_len_bytes(&mut f, &product.sealed_public.to_tpm_bytes())?;
    Ok(())
}

fn write_len_bytes(f: &mut std::fs::File, data: &[u8]) -> TpmResult<()> {
    use std::io::Write;
    let len = data.len() as u32;
    f.write_all(&len.to_be_bytes())
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    f.write_all(data)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    Ok(())
}

pub(crate) fn read_seal_product(path: &PathBuf) -> TpmResult<rust_tpm::SealProduct> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    if &magic != SEAL_MAGIC {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "bad seal product magic",
        });
    }
    let pc = read_len_bytes(&mut f)?;
    let sp = read_len_bytes(&mut f)?;
    let pub_b = read_len_bytes(&mut f)?;
    Ok(rust_tpm::SealProduct {
        parent_context: rust_tpm::SavedContext::from_tpm_bytes(&pc)?,
        sealed_private: rust_tpm::Private::from_tpm_bytes(&sp)?,
        sealed_public: rust_tpm::Public::from_tpm_bytes(&pub_b)?,
    })
}

/// Upper bound for a single length-prefixed seal-product field (TPM response max).
const SEAL_FIELD_MAX: usize = 65_536;

fn read_len_bytes(f: &mut std::fs::File) -> TpmResult<Vec<u8>> {
    use std::io::Read;
    let mut lb = [0u8; 4];
    f.read_exact(&mut lb)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    let n = u32::from_be_bytes(lb) as usize;
    if n > SEAL_FIELD_MAX {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "seal product field too large",
        });
    }
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| rust_tpm::Error::Tcti { source: e })?;
    Ok(buf)
}

fn parse_eventlog_format(s: &str) -> Result<commands::eventlog::EventLogCliFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(commands::eventlog::EventLogCliFormat::Auto),
        "tcg" => Ok(commands::eventlog::EventLogCliFormat::Tcg),
        "cel" => Ok(commands::eventlog::EventLogCliFormat::Cel),
        "ima" => Ok(commands::eventlog::EventLogCliFormat::Ima),
        other => Err(format!("unknown eventlog format: {other}")),
    }
}

fn print_help_text(rendered: Result<String, String>) -> std::process::ExitCode {
    match rendered {
        Ok(text) => {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rust-tpm-tool: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn exit_for_parse_error(args: &[std::ffi::OsString], err: clap::Error) -> std::process::ExitCode {
    use clap::error::ErrorKind;
    if err.kind() == ErrorKind::DisplayHelp && is_root_help_argv(args) {
        return print_help_text(cli::root_help::render(cli::root_help::HelpRequest::Root));
    }
    let _ = err.print();
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

/// Grouped help or the full name list, before clap parses.
///
/// Clap already owns `help <COMMAND>`. This catches the root overview and
/// `help --list` / `--list`, which clap's help subcommand does not.
fn early_help_request(args: &[std::ffi::OsString]) -> Option<cli::root_help::HelpRequest> {
    let mut saw_help = false;
    let mut rest = Vec::new();
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let text = arg.to_str()?;
        match text {
            "--help" | "-h" => saw_help = true,
            "--version" | "-V" | "--dry-run" | "--yes" => {}
            "--output" | "--tcti" => {
                iter.next()?;
            }
            other if other.starts_with("--output=") || other.starts_with("--tcti=") => {}
            other => rest.push(other),
        }
    }
    match rest.as_slice() {
        ["--list"] | ["help", "--list"] => Some(cli::root_help::HelpRequest::List),
        ["help"] => Some(cli::root_help::HelpRequest::Root),
        ["help", name] => Some(cli::root_help::HelpRequest::Command((*name).to_string())),
        [] if saw_help => Some(cli::root_help::HelpRequest::Root),
        _ => None,
    }
}

/// `--help` / `-h` on the root command, allowing global flags before it.
fn is_root_help_argv(args: &[std::ffi::OsString]) -> bool {
    let mut saw_help = false;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            return false;
        };
        match text {
            "--help" | "-h" => saw_help = true,
            "--version" | "-V" | "--dry-run" | "--yes" => {}
            "--output" | "--tcti" => {
                if iter.next().is_none() {
                    return false;
                }
            }
            other if other.starts_with("--output=") || other.starts_with("--tcti=") => {}
            other if other.starts_with('-') => return false,
            _ => return false,
        }
    }
    saw_help
}

/// Binary entry used by `main` (and tests): parse args, open transport, run command.
pub fn main_entry<I, T>(args: I) -> std::process::ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    if let Some(req) = early_help_request(&args) {
        return print_help_text(cli::root_help::render(req));
    }
    let cli = match try_parse_cli(args.clone()) {
        Ok(c) => c,
        Err(e) => return exit_for_parse_error(&args, e),
    };
    let explain = cli.dry_run;

    if let Commands::Rcdecode { code, json } = &cli.cmd {
        match commands::meta::rcdecode::run_rcdecode(code, cli.output, *json) {
            Ok(out) => {
                print!("{out}");
                return std::process::ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("rust-tpm-tool: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    if let Commands::Eventlog {
        path,
        format,
        replay,
        verify_pcrs,
    } = &cli.cmd
    {
        let fmt = match parse_eventlog_format(format) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("rust-tpm-tool: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        if explain && *verify_pcrs {
            print!(
                "{}",
                commands::eventlog::explain_eventlog_verify(path, fmt, *replay)
            );
            return std::process::ExitCode::SUCCESS;
        }
        if *verify_pcrs {
            let transport = match open_transport(&cli) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("rust-tpm-tool: open transport: {e}");
                    return std::process::ExitCode::FAILURE;
                }
            };
            let mut client = Context::with_tcti(transport);
            match commands::eventlog::verify_eventlog_pcrs(&mut client, path, fmt) {
                Ok(out) => {
                    print!("{out}");
                    return std::process::ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("rust-tpm-tool: {e}");
                    return std::process::ExitCode::FAILURE;
                }
            }
        }
        match commands::eventlog::run_eventlog(path, fmt, cli.output, *replay, explain) {
            Ok(out) => {
                print!("{out}");
                return std::process::ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("rust-tpm-tool: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    if let Commands::Completion { shell } = &cli.cmd {
        match commands::meta::completion::run(shell) {
            Ok(s) => {
                print!("{s}");
                return std::process::ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("rust-tpm-tool: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    if destructive_requires_yes(&cli.cmd) && !cli.yes {
        eprintln!("rust-tpm-tool: refusing destructive operation without --yes");
        return std::process::ExitCode::FAILURE;
    }

    // Dry-run never opens a TCTI (device or simulator).
    if explain {
        print!("{}", format_explain(&cli.cmd));
        return std::process::ExitCode::SUCCESS;
    }

    // Offline helpers do not need a live TPM.
    if matches!(
        cli.cmd,
        Commands::Cert {
            cmd: CertCmd::Parse { .. } | CertCmd::Verify { .. }
        }
    ) {
        // Dummy transport never used when explain=false paths only touch identity::* / fs.
        let mut client = Context::with_tcti(SwtpmTcti::new("127.0.0.1", 1));
        match run_with_context(&mut client, &cli.cmd, cli.output, false) {
            Ok(out) => {
                print!("{out}");
                return std::process::ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("rust-tpm-tool: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    let transport = match open_transport(&cli) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rust-tpm-tool: open transport: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut client = Context::with_tcti(transport);
    match run_with_context(&mut client, &cli.cmd, cli.output, false) {
        Ok(out) => {
            if let Some(hex) = out.strip_prefix("__STDOUT_BIN__") {
                match parse_hex(hex.trim_end()) {
                    Ok(bytes) => {
                        use std::io::Write;
                        let _ = std::io::stdout().write_all(&bytes);
                    }
                    Err(e) => {
                        eprintln!("rust-tpm-tool: {e}");
                        return std::process::ExitCode::FAILURE;
                    }
                }
            } else {
                print!("{out}");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rust-tpm-tool: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::auth::ObjectAuthArgs;
    use crate::cli::args::context::{ContextOutArg, ObjectArg, ParentArg};
    use crate::cli::args::pcr::PcrListArg;
    use crate::cli::args::wire::{BlobFilesArg, DigestHexArg, OutputFileArg};
    use crate::parse::{parse_handle, try_parse_cli};

    /// Large clap `Commands` / `main_entry` paths need more than the default stack.
    fn on_big_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::Builder::new()
            .name("tools-test-big-stack".into())
            .stack_size(16 << 20)
            .spawn(f)
            .expect("spawn tools-test-big-stack")
            .join()
            .expect("join tools-test-big-stack")
    }

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    #[test]
    fn parses_hash_and_pcrread() {
        let cli = try_parse_cli(["rust-tpm-tool", "hash", "abc"]).unwrap();
        assert_eq!(cli.cmd, Commands::Hash { data: "abc".into() });
        let cli = try_parse_cli(["rust-tpm-tool", "pcrread", "0,1"]).unwrap();
        assert_eq!(cli.cmd, Commands::Pcrread { pcrs: "0,1".into() });
        let cli = try_parse_cli(["rust-tpm-tool", "flushcontext", "0x80000001"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Flushcontext {
                handle: "0x80000001".into()
            }
        );
        assert_eq!(parse_handle("0x80000001").unwrap(), 0x8000_0001);
        assert_eq!(parse_hex("abcd").unwrap(), vec![0xab, 0xcd]);
        assert!(parse_hex("abc").is_err());
    }

    #[test]
    fn parses_tcti_flag_and_getrandom() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "--tcti",
            "swtpm:host=127.0.0.1,port=9",
            "getrandom",
            "4",
        ])
        .unwrap();
        assert_eq!(cli.tcti.as_deref(), Some("swtpm:host=127.0.0.1,port=9"));
        assert_eq!(cli.cmd, Commands::Getrandom { bytes: 4 });
        let conf = resolve_tcti_conf(&cli).unwrap();
        assert_eq!(
            conf,
            TctiNameConf::Swtpm {
                host: "127.0.0.1".into(),
                port: 9,
            }
        );
    }

    #[test]
    fn open_swtpm_ok_mssim_needs_live_sim() {
        // swtpm transport is connect-per-command (construction does not dial).
        let cli = try_parse_cli(["rust-tpm-tool", "--tcti", "swtpm", "startup"]).unwrap();
        open_transport(&cli).expect("swtpm transport");
        // mssim opens sockets immediately — without a simulator this must fail.
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "--tcti",
            "mssim:host=127.0.0.1,port=1",
            "startup",
        ])
        .unwrap();
        assert!(open_transport(&cli).is_err());
    }

    #[test]
    fn run_getrandom_and_startup_mock() {
        let ok = crate::mock::success_empty();
        let rnd = crate::mock::get_random(&[0xab, 0xcd]);
        let hash = crate::mock::hash_digest(&[0x11u8; 32]);
        let pcr = crate::mock::pcr_read_sha256(&[&[0x22u8; 32]]).unwrap();
        let clock = crate::mock::read_clock(10, 20);

        let mut client = Context::with_tcti(MockTcti {
            responses: vec![rnd, ok.clone(), hash, pcr, ok.clone(), clock, ok],
            i: 0,
        });
        let out = run_with_context(
            &mut client,
            &Commands::Getrandom { bytes: 2 },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert_eq!(out, "abcd\n");
        run_with_context(&mut client, &Commands::Startup, OutputFormat::Json, false).unwrap();
        let hout = run_with_context(
            &mut client,
            &Commands::Hash { data: "abc".into() },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert_eq!(hout.len(), 65);
        let pout = run_with_context(
            &mut client,
            &Commands::Pcrread { pcrs: "0".into() },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(pout.starts_with("pcr0: "));
        run_with_context(
            &mut client,
            &Commands::Selftest { full: false },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        let cout = run_with_context(
            &mut client,
            &Commands::Readclock,
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(cout.contains("time: 10"));
        let explained =
            run_with_context(&mut client, &Commands::Startup, OutputFormat::Json, true).unwrap();
        assert!(explained.starts_with("explain:"));
    }

    #[test]
    fn device_default_path_fails_without_tpm() {
        let cli =
            try_parse_cli(["rust-tpm-tool", "--tcti", "device:/dev/tpmrm0", "startup"]).unwrap();
        assert_eq!(cli.tcti.as_deref(), Some("device:/dev/tpmrm0"));
        assert!(open_transport(&cli).is_err());
    }

    /// Exclusive create under `target/` so env tests do not race across crates.
    fn with_tcti_env_lock<R>(f: impl FnOnce() -> R) -> R {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/rust-tpm-tcti-env-test.lock");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => {
                    struct Guard(PathBuf);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            let _ = std::fs::remove_file(&self.0);
                        }
                    }
                    let _g = Guard(path);
                    return f();
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: test-only; restores prior process env for this key.
            unsafe {
                match self.prev.take() {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }
    fn env_guard(key: &'static str) -> EnvGuard {
        EnvGuard {
            key,
            prev: std::env::var_os(key),
        }
    }

    #[test]
    fn resolve_tcti_env_precedence() {
        with_tcti_env_lock(|| {
            let _g_rust = env_guard("RUST_TPM_TCTI");
            let _g_tools = env_guard("TPM2TOOLS_TCTI");
            let _g_tcti = env_guard("TCTI");

            // `--tcti` wins over all env vars.
            // SAFETY: test-only env mutation; Drop guards restore.
            unsafe {
                std::env::set_var("RUST_TPM_TCTI", "swtpm:host=10.0.0.1,port=1111");
                std::env::set_var("TPM2TOOLS_TCTI", "swtpm:host=10.0.0.2,port=2222");
                std::env::set_var("TCTI", "swtpm:host=10.0.0.3,port=3333");
            }
            let cli = try_parse_cli([
                "rust-tpm-tool",
                "--tcti",
                "swtpm:host=127.0.0.1,port=9999",
                "startup",
            ])
            .unwrap();
            assert_eq!(
                resolve_tcti_conf(&cli).unwrap(),
                TctiNameConf::Swtpm {
                    host: "127.0.0.1".into(),
                    port: 9999,
                }
            );

            // Product `RUST_TPM_TCTI` before tpm2-tools.
            let cli = try_parse_cli(["rust-tpm-tool", "startup"]).unwrap();
            assert_eq!(
                resolve_tcti_conf(&cli).unwrap(),
                TctiNameConf::Swtpm {
                    host: "10.0.0.1".into(),
                    port: 1111,
                }
            );

            // `TPM2TOOLS_TCTI` when product unset.
            // SAFETY: test-only env mutation; Drop guards restore.
            unsafe {
                std::env::remove_var("RUST_TPM_TCTI");
            }
            let cli = try_parse_cli(["rust-tpm-tool", "startup"]).unwrap();
            assert_eq!(
                resolve_tcti_conf(&cli).unwrap(),
                TctiNameConf::Swtpm {
                    host: "10.0.0.2".into(),
                    port: 2222,
                }
            );

            // Generic `TCTI` last among env vars.
            // SAFETY: test-only env mutation; Drop guards restore.
            unsafe {
                std::env::remove_var("TPM2TOOLS_TCTI");
            }
            let cli = try_parse_cli(["rust-tpm-tool", "startup"]).unwrap();
            assert_eq!(
                resolve_tcti_conf(&cli).unwrap(),
                TctiNameConf::Swtpm {
                    host: "10.0.0.3".into(),
                    port: 3333,
                }
            );
        });
    }

    #[test]
    fn main_entry_open_transport_failure() {
        let code = main_entry(["rust-tpm-tool", "startup"]);
        assert_eq!(code, std::process::ExitCode::FAILURE);
    }

    #[test]
    fn dry_run_startup_succeeds_without_tcti() {
        // Default TCTI is device:/dev/tpmrm0; dry-run must not open it.
        let code = main_entry(["rust-tpm-tool", "--dry-run", "startup"]);
        assert_eq!(code, std::process::ExitCode::SUCCESS);
    }

    #[cfg(unix)]
    #[test]
    fn seal_product_write_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rust-tpm-seal-mode-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("product.bin");
        let product = rust_tpm::SealProduct {
            parent_context: rust_tpm::SavedContext {
                sequence: 1,
                saved_handle: 0x8000_0000,
                hierarchy: rust_tpm::Hierarchy::Owner as u32,
                context_blob: rust_tpm::types::ContextData::try_from(vec![9u8; 4])
                    .expect("context blob"),
            },
            sealed_private: rust_tpm::Private::try_from(vec![0x01, 0x02]).expect("private"),
            sealed_public: rust_tpm::PrimaryTemplate::EccStorage
                .to_public()
                .expect("public"),
        };
        write_seal_product(&path, &product).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_len_bytes_rejects_oversized_prefix() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("rust-tpm-seal-cap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("bad.bin");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(SEAL_MAGIC).unwrap();
            f.write_all(&(SEAL_FIELD_MAX as u32 + 1).to_be_bytes())
                .unwrap();
        }
        let err = read_seal_product(&path).unwrap_err();
        assert!(
            err.to_string().contains("too large") || err.to_string().contains("seal product"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_help_is_grouped_and_aliases_are_gone() {
        use clap::CommandFactory;

        let help = cli::root_help::render(cli::root_help::HelpRequest::Root).unwrap();
        for heading in [
            "Getting started:",
            "Random:",
            "PCR:",
            "Keys and objects:",
            "NV:",
            "Secret:",
            "Certificates:",
            "Event log:",
            "Session:",
            "Policy:",
            "Hierarchy:",
            "Symmetric:",
            "Attached components:",
            "Audit:",
            "Duplication:",
            "Field upgrade:",
        ] {
            assert!(help.contains(heading), "missing {heading}\n{help}");
        }
        let getting = help.find("Getting started:").unwrap();
        let random = help.find("Random:").unwrap();
        let pcr = help.find("PCR:").unwrap();
        let keys = help.find("Keys and objects:").unwrap();
        let event = help.find("Event log:").unwrap();
        let policy = help.find("Policy:").unwrap();
        let field = help.find("Field upgrade:").unwrap();
        assert!(getting < random && random < pcr && pcr < keys && keys < event);
        assert!(event < policy && policy < field);
        assert!(help.contains("Print hex bytes"));
        assert!(help.contains("Start the TPM (CLEAR)"));
        assert!(help.contains("Print time and clock"));
        assert!(!help.contains("TPM2_"), "{help}");
        assert!(!help.contains("tpm2_"), "{help}");
        assert!(help.contains("policypcr"), "{help}");
        assert!(help.contains("fieldupgradestart"), "{help}");
        assert!(help.contains("rust-tpm-tool help <COMMAND>"));
        assert!(help.contains("rust-tpm-tool help --list"));

        let list = cli::root_help::render(cli::root_help::HelpRequest::List).unwrap();
        assert!(list.lines().any(|line| line == "policypcr"));
        assert!(list.lines().any(|line| line == "getrandom"));
        assert!(list.lines().any(|line| line == "fieldupgradestart"));

        let cmd = Cli::command();
        for sub in cmd.get_subcommands() {
            let name = sub.get_name();
            assert!(
                help.lines()
                    .any(|line| line.split_whitespace().next() == Some(name)),
                "default help omits {name}\n{help}"
            );
            let about = sub.get_about().map(|s| s.to_string()).unwrap_or_default();
            assert!(!about.contains("TPM2_"), "{name}: {about}");
            assert!(!about.contains("tpm2_"), "{name}: {about}");
            for alias in sub.get_all_aliases() {
                assert!(!alias.starts_with("tpm2_"), "{alias}");
                assert_ne!(alias, "ima-log");
            }
        }

        let flags =
            cli::root_help::render(cli::root_help::HelpRequest::Command("getrandom".into()))
                .unwrap();
        assert!(flags.contains("getrandom"), "{flags}");
        assert!(flags.contains("Number of random bytes"), "{flags}");
        assert!(
            cli::root_help::render(cli::root_help::HelpRequest::Command("no-such".into())).is_err()
        );

        assert_eq!(
            main_entry(["rust-tpm-tool", "--help"]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            main_entry(["rust-tpm-tool", "help", "getrandom"]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            main_entry(["rust-tpm-tool", "--version"]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            main_entry(["rust-tpm-tool", "help", "--list"]),
            std::process::ExitCode::SUCCESS
        );
    }

    #[test]
    fn main_entry_swtpm_command_fails_without_server() {
        // Transport constructs, then Startup transmit fails → ExitCode::FAILURE.
        let code = main_entry([
            "rust-tpm-tool",
            "--tcti",
            "swtpm:host=127.0.0.1,port=59999",
            "startup",
        ]);
        assert_eq!(code, std::process::ExitCode::FAILURE);
    }

    #[test]
    fn completion_and_sign_hmac_quote_paths() {
        on_big_stack(|| {
            assert_eq!(
                main_entry(["rust-tpm-tool", "completion", "bash"]),
                std::process::ExitCode::SUCCESS
            );
            assert_eq!(
                main_entry(["rust-tpm-tool", "completion", "not-a-shell"]),
                std::process::ExitCode::FAILURE
            );

            let ok = crate::mock::success_empty();
            let public = rust_tpm::PrimaryTemplate::IakEcc.to_public().unwrap();
            let primary = crate::mock::create_primary_sessions(0x8000_0001, &public).unwrap();
            let sig = crate::mock::signature_sessions(&rust_tpm::Signature::Null).unwrap();
            let quote = crate::mock::quote_sessions(&rust_tpm::Signature::Null).unwrap();
            let hmac = crate::mock::hmac_out(&[1, 2]).unwrap();

            let mut client = Context::with_tcti(MockTcti {
                responses: vec![primary, sig, quote, hmac, ok],
                i: 0,
            });
            let out = run_with_context(
                &mut client,
                &Commands::Createprimary {
                    profile: "ecc-signing".into(),
                    auth: ObjectAuthArgs::default(),
                    context: ContextOutArg::default(),
                },
                OutputFormat::Json,
                false,
            )
            .unwrap();
            assert!(out.contains("ecc-signing"));
            let dig = "11".repeat(32);
            let _ = run_with_context(
                &mut client,
                &Commands::Sign {
                    key: Some("0x80000001".into()),
                    digest_hex: Some(dig.clone()),
                    object: ObjectArg::default(),
                    digest: DigestHexArg::default(),
                    out: OutputFileArg::default(),
                },
                OutputFormat::Human,
                false,
            )
            .unwrap();
            let _ = run_with_context(
                &mut client,
                &Commands::Quote {
                    key: "0x80000001".into(),
                    nonce_hex: "aa".into(),
                    pcrs: PcrListArg { pcrs: "0".into() },
                },
                OutputFormat::Json,
                false,
            )
            .unwrap();
            let _ = run_with_context(
                &mut client,
                &Commands::Hmac {
                    key: "0x80000001".into(),
                    data_hex: "dead".into(),
                },
                OutputFormat::Json,
                false,
            )
            .unwrap();
            assert!(run_with_context(
                &mut client,
                &Commands::Sign {
                    key: Some("1".into()),
                    digest_hex: Some("aa".into()),
                    object: ObjectArg::default(),
                    digest: DigestHexArg::default(),
                    out: OutputFileArg::default(),
                },
                OutputFormat::Json,
                false,
            )
            .is_err());
            let _ = run_with_context(
                &mut client,
                &Commands::Completion {
                    shell: "zsh".into(),
                },
                OutputFormat::Json,
                false,
            )
            .unwrap();
        });
    }

    #[test]
    fn seal_product_roundtrip_file_and_aliases() {
        let dir = std::env::temp_dir().join(format!("rust-tpm-seal-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("product.bin");
        let product = rust_tpm::SealProduct {
            parent_context: rust_tpm::SavedContext {
                sequence: 1,
                saved_handle: 0x8000_0000,
                hierarchy: rust_tpm::Hierarchy::Owner as u32,
                context_blob: rust_tpm::types::ContextData::try_from(vec![9u8; 20])
                    .expect("context blob"),
            },
            sealed_private: rust_tpm::Private::try_from(vec![0x01, 0x02]).expect("private"),
            sealed_public: rust_tpm::PrimaryTemplate::EccStorage
                .to_public()
                .expect("public"),
        };
        write_seal_product(&path, &product).unwrap();
        let got = read_seal_product(&path).unwrap();
        assert_eq!(got, product);
        assert!(read_seal_product(&dir.join("missing.bin")).is_err());
        let _ = std::fs::remove_dir_all(&dir);

        let cli = try_parse_cli(["rust-tpm-tool", "getrandom", "8"]).unwrap();
        assert!(matches!(cli.cmd, Commands::Getrandom { bytes: 8 }));
        let err = try_parse_cli(["rust-tpm-tool", "tpm2_getrandom", "8"]).unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
        let cli = try_parse_cli(["rust-tpm-tool", "--output", "human", "createprimary"]).unwrap();
        assert_eq!(cli.output, OutputFormat::Human);
        assert!(matches!(cli.cmd, Commands::Createprimary { .. }));
        let script = commands::meta::completion::run("bash").unwrap();
        assert!(script.contains("rust-tpm-tool"));
        assert!(script.contains("completion"));
        let cert = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/command/testdata/selfsigned.pem");
        let code = main_entry(["rust-tpm-tool", "cert", "parse", cert.to_str().unwrap()]);
        assert_eq!(code, std::process::ExitCode::SUCCESS);
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "secret",
            "seal",
            "--plaintext-hex",
            "ab",
            "--out",
            "/tmp/x.rtpmseal",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Commands::Secret {
                cmd: SecretCmd::Seal { .. }
            }
        ));
        let cli = try_parse_cli(["rust-tpm-tool", "createek", "--persist"]).unwrap();
        assert!(matches!(cli.cmd, Commands::Createek { persist: true, .. }));
        let cli = try_parse_cli(["rust-tpm-tool", "createak"]).unwrap();
        assert!(matches!(cli.cmd, Commands::Createak { persist: false, .. }));
        assert!(try_parse_cli(["rust-tpm-tool", "complete", "bash"]).is_err());
        assert!(try_parse_cli(["rust-tpm-tool", "--format", "human", "startup"]).is_err());
        assert!(try_parse_cli(["rust-tpm-tool", "--tpm", "swtpm", "startup"]).is_err());
    }

    #[test]
    fn run_domain_commands_mock() {
        let ok = crate::mock::success_empty();
        let sess = crate::mock::sessions_ok(1).unwrap();
        let public = rust_tpm::PrimaryTemplate::EccStorage.to_public().unwrap();
        let primary = crate::mock::create_primary_sessions(0x8000_0001, &public).unwrap();
        let evict = crate::mock::sessions_ok(1).unwrap();

        let mut client = Context::with_tcti(MockTcti {
            responses: vec![
                sess.clone(),
                primary,
                evict,
                sess.clone(),
                sess,
                ok.clone(),
                ok.clone(),
                ok,
            ],
            i: 0,
        });
        run_with_context(
            &mut client,
            &Commands::Pcrextend {
                pcr: 0,
                digest_hex: "11".repeat(32),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        let out = run_with_context(
            &mut client,
            &Commands::Createprimary {
                profile: "ecc-storage".into(),
                auth: ObjectAuthArgs::default(),
                context: ContextOutArg::default(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(out.contains("handle="));
        run_with_context(
            &mut client,
            &Commands::Evictcontrol {
                object: "0x80000001".into(),
                persistent: "0x81000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Dictionaryattacklockreset,
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Hierarchycontrol {
                auth: "0x40000001".into(),
                enable: "0x40000001".into(),
                state: "true".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(&mut client, &Commands::Shutdown, OutputFormat::Json, false).unwrap();
        run_with_context(
            &mut client,
            &Commands::Stirrandom {
                hex: "deadbeef".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
    }

    #[test]
    fn cert_offline_and_attestation_cli_paths() {
        let cert =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/command/testdata/selfsigned.pem");
        let ca = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/command/testdata/ca.pem");
        let leaf =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/command/testdata/leaf.pem");
        let mut dummy = Context::with_tcti(SwtpmTcti::new("127.0.0.1", 1));
        let parsed = run_with_context(
            &mut dummy,
            &Commands::Cert {
                cmd: CertCmd::Parse { file: cert.clone() },
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(parsed.contains("subject="));
        let verified = run_with_context(
            &mut dummy,
            &Commands::Cert {
                cmd: CertCmd::Verify {
                    leaf: leaf.clone(),
                    anchors: ca.display().to_string(),
                    intermediates: String::new(),
                    time: None,
                },
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        assert!(verified.contains("ok"));

        let sess = crate::mock::start_auth_session_response(0x0200_0001).unwrap();
        let make = crate::mock::make_credential_minimal().unwrap();
        let act = crate::mock::sessions_digest(2, &[0x08, 0x08]).unwrap();
        let sig = crate::mock::ecdsa_sha256_signature();
        let certify = crate::mock::certify_sessions(&sig).unwrap();
        let ok = crate::mock::success_empty();

        let mut client = Context::with_tcti(MockTcti {
            responses: vec![sess, make, act, certify, ok],
            i: 0,
        });
        let _ = run_with_context(
            &mut client,
            &Commands::Startauthsession {
                kind: "policy".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        let _ = run_with_context(
            &mut client,
            &Commands::Makecredential {
                handle: "1".into(),
                credential_hex: "aa".into(),
                name_hex: "bb".into(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        let _ = run_with_context(
            &mut client,
            &Commands::Activatecredential {
                activate: "1".into(),
                key: "2".into(),
                blob_hex: "cccc".into(),
                secret_hex: "dddd".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
    }

    #[test]
    fn destructive_requires_yes_and_nvundefine_main() {
        assert!(destructive_requires_yes(&Commands::Nvundefine {
            index: "1".into()
        }));
        assert!(!destructive_requires_yes(&Commands::Startup));
        assert!(destructive_requires_yes(&Commands::Hierarchycontrol {
            auth: "1".into(),
            enable: "1".into(),
            state: "false".into(),
        }));
        assert!(destructive_requires_yes(&Commands::Clear {
            auth: "0x4000000A".into()
        }));
        assert!(destructive_requires_yes(&Commands::Cert {
            cmd: CertCmd::Ek {
                verb: CertNvVerb::NvDelete {
                    index: Some("0x01c00002".into()),
                },
            },
        }));
        assert!(destructive_requires_yes(&Commands::Key {
            cmd: KeyCmd::Ek {
                verb: KeyVerb::Unpersist
            }
        }));
        assert!(!destructive_requires_yes(&Commands::Key {
            cmd: KeyCmd::Ek {
                verb: KeyVerb::Readpublic {
                    object: ObjectArg::default(),
                }
            }
        }));
        assert!(destructive_requires_yes(&Commands::Evictcontrol {
            object: "0x81000001".into(),
            persistent: "0x81000001".into(),
        }));
        assert!(!destructive_requires_yes(&Commands::Evictcontrol {
            object: "0x80000001".into(),
            persistent: "0x81000001".into(),
        }));
        assert_eq!(
            main_entry(["rust-tpm-tool", "nvundefine", "0x01000001"]),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            main_entry(["rust-tpm-tool", "clear"]),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            main_entry([
                "rust-tpm-tool",
                "cert",
                "iak",
                "nv-delete",
                "--index",
                "0x01c00002"
            ]),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            main_entry(["rust-tpm-tool", "key", "ek", "unpersist"]),
            std::process::ExitCode::FAILURE
        );
    }

    #[test]
    fn parses_p0_gap_leaves() {
        let cli = try_parse_cli(["rust-tpm-tool", "clear", "0x4000000A"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Clear {
                auth: "0x4000000A".into()
            }
        );
        let cli =
            try_parse_cli(["rust-tpm-tool", "loadexternal", "--public", "/tmp/pub.bin"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Loadexternal {
                hierarchy: "0x40000007".into(),
                public: PathBuf::from("/tmp/pub.bin"),
                private: None,
            }
        );
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "policycphash",
            "0x03000000",
            "--cp-hash-hex",
            "aabb",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Policycphash {
                session: "0x03000000".into(),
                cp_hash_hex: "aabb".into(),
            }
        );
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "cert",
            "iak",
            "nv-delete",
            "--index",
            "0x01c00002",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Cert {
                cmd: CertCmd::Iak {
                    verb: CertNvVerb::NvDelete {
                        index: Some("0x01c00002".into()),
                    }
                }
            }
        );
    }

    #[test]
    fn parses_key_create_and_readpublic() {
        let cli = try_parse_cli(["rust-tpm-tool", "key", "ek", "create", "--persist"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Create {
                        profile: "ecc-p256".into(),
                        persist: true,
                    }
                }
            }
        );
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "key",
            "iak",
            "create",
            "--profile",
            "ecc-p256",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Iak {
                    verb: KeyVerb::Create {
                        profile: "ecc-p256".into(),
                        persist: false,
                    }
                }
            }
        );
        let cli = try_parse_cli(["rust-tpm-tool", "key", "idevid", "readpublic"]).unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Idevid {
                    verb: KeyVerb::Readpublic {
                        object: ObjectArg::default(),
                    }
                }
            }
        );
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "key",
            "ek",
            "readpublic",
            "-c",
            "0x81010000",
        ])
        .unwrap();
        assert_eq!(
            cli.cmd,
            Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Readpublic {
                        object: ObjectArg {
                            context: Some("0x81010000".into()),
                        },
                    }
                }
            }
        );
        // Existing thin aliases remain.
        let cli = try_parse_cli(["rust-tpm-tool", "createek", "--persist"]).unwrap();
        assert!(matches!(cli.cmd, Commands::Createek { persist: true, .. }));
        let cli = try_parse_cli(["rust-tpm-tool", "createak"]).unwrap();
        assert!(matches!(cli.cmd, Commands::Createak { persist: false, .. }));
        assert!(try_parse_cli(["rust-tpm-tool", "key", "ek"]).is_err());
    }

    #[test]
    fn identity_create_and_readpublic_mock() {
        let public = rust_tpm::PrimaryTemplate::EkEcc.to_public().unwrap();
        let primary = crate::mock::create_primary_sessions(0x8000_00AA, &public).unwrap();
        let ok = crate::mock::success_empty();
        let rp = crate::mock::read_public(&public).unwrap();

        // create_primary → ReadPublic → Context Drop flush.
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![primary, rp, ok],
            i: 0,
        });
        let out = run_with_context(
            &mut client,
            &Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Create {
                        profile: "ecc-p256".into(),
                        persist: false,
                    },
                },
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        assert!(out.contains("\"handle\":"));
        assert!(out.contains("\"persisted\":false"));

        let out = run_with_context(
            &mut client,
            &Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Readpublic {
                        object: ObjectArg::default(),
                    },
                },
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(out.contains("handle=0x81010000"));
        assert!(out.contains("name="));
        assert!(out.contains("public="));

        let err = run_with_context(
            &mut client,
            &Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Create {
                        profile: "rsa-2048".into(),
                        persist: false,
                    },
                },
            },
            OutputFormat::Json,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("rsa-2048"));
    }

    #[test]
    fn secret_seal_cli_mock() {
        let dir = std::env::temp_dir().join(format!("rust-tpm-secret-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let product_path = dir.join("seal.bin");
        let product = rust_tpm::SealProduct {
            parent_context: rust_tpm::SavedContext {
                sequence: 1,
                saved_handle: 0x8000_0001,
                hierarchy: rust_tpm::Hierarchy::Owner as u32,
                context_blob: rust_tpm::types::ContextData::try_from(vec![1, 2, 3, 4])
                    .expect("context blob"),
            },
            sealed_private: rust_tpm::Private::try_from(vec![0, 2, 0xaa, 0xbb]).expect("private"),
            sealed_public: rust_tpm::PrimaryTemplate::EccStorage
                .to_public()
                .expect("public"),
        };
        write_seal_product(&product_path, &product).unwrap();
        let mut dummy = Context::with_tcti(SwtpmTcti::new("127.0.0.1", 1));
        // Recover will fail to connect; still exercises Secret Unseal file parse path.
        assert!(run_with_context(
            &mut dummy,
            &Commands::Secret {
                cmd: SecretCmd::Unseal {
                    product: product_path.clone(),
                    stdout_bin: false,
                },
            },
            OutputFormat::Json,
            false,
        )
        .is_err());
        let explained = run_with_context(
            &mut dummy,
            &Commands::Secret {
                cmd: SecretCmd::PcrSeal {
                    plaintext_hex: "abcd".into(),
                    pcrs: PcrListArg { pcrs: "0,1".into() },
                    out: product_path,
                },
            },
            OutputFormat::Human,
            true,
        )
        .unwrap();
        assert!(explained.contains("PcrSeal"));
        assert!(explained.contains("[REDACTED]"));
        assert!(!explained.contains("abcd"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn createprimary_auth_file_and_conflict() {
        let dir = std::env::temp_dir().join(format!("rust-tpm-auth-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let auth_path = dir.join("auth");
        std::fs::write(&auth_path, b"sekret\n").unwrap();

        let mut dummy = Context::with_tcti(SwtpmTcti::new("127.0.0.1", 1));
        let err = run_with_context(
            &mut dummy,
            &Commands::Createprimary {
                profile: "ecc-storage".into(),
                auth: ObjectAuthArgs {
                    file: Some(auth_path),
                    prompt: true,
                },
                context: ContextOutArg::default(),
            },
            OutputFormat::Json,
            false,
        )
        .expect_err("mutually exclusive auth flags");
        assert!(matches!(err, rust_tpm::Error::InvalidInput { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_remaining_commands_and_helpers() {
        let cases: &[&[&str]] = &[
            &["rust-tpm-tool", "pcrreset", "7"],
            &["rust-tpm-tool", "pcrevent", "1", "--data-hex", "aabb"],
            &["rust-tpm-tool", "getcap"],
            &["rust-tpm-tool", "readpublic", "0x80000001"],
            &[
                "rust-tpm-tool",
                "load",
                "0x80000001",
                "--private",
                "/tmp/p.bin",
                "--public",
                "/tmp/u.bin",
            ],
            &["rust-tpm-tool", "create", "0x80000001"],
            &["rust-tpm-tool", "unseal", "0x80000002", "--stdout-bin"],
            &[
                "rust-tpm-tool",
                "verifysignature",
                "0x80000001",
                "--digest-hex",
                "aa",
                "--signature-hex",
                "bb",
            ],
            &[
                "rust-tpm-tool",
                "rsaencrypt",
                "0x80000001",
                "--message-hex",
                "01",
            ],
            &[
                "rust-tpm-tool",
                "rsadecrypt",
                "0x80000001",
                "--cipher-hex",
                "02",
            ],
            &["rust-tpm-tool", "nvdefine", "0x01000001", "32"],
            &["rust-tpm-tool", "nvwrite", "0x01000001", "abcd"],
            &["rust-tpm-tool", "nvread", "0x01000001", "4"],
            &["rust-tpm-tool", "nvreadpublic", "0x01000001"],
            &["rust-tpm-tool", "key", "ek", "prepare", "--persist"],
            &["rust-tpm-tool", "key", "iak", "unpersist"],
            &[
                "rust-tpm-tool",
                "cert",
                "iak",
                "nv-write",
                "--index",
                "0x01c00002",
                "--file",
                "/tmp/c.pem",
            ],
            &[
                "rust-tpm-tool",
                "cert",
                "iak",
                "nv-read",
                "--index",
                "0x01c00002",
            ],
            &[
                "rust-tpm-tool",
                "cert",
                "verify",
                "--leaf",
                "/tmp/leaf.pem",
                "--anchor",
                "/tmp/ca.pem",
            ],
            &["rust-tpm-tool", "startauthsession", "policy"],
            &["rust-tpm-tool", "policypcr", "0x03000000", "--pcrs", "0,1"],
            &["rust-tpm-tool", "policyauthvalue", "0x03000000"],
            &[
                "rust-tpm-tool",
                "makecredential",
                "1",
                "--credential-hex",
                "aa",
                "--name-hex",
                "bb",
            ],
            &[
                "rust-tpm-tool",
                "activatecredential",
                "1",
                "2",
                "--blob-hex",
                "cc",
                "--secret-hex",
                "dd",
            ],
            &[
                "rust-tpm-tool",
                "certify",
                "1",
                "2",
                "--qualifying-hex",
                "ee",
            ],
            &["rust-tpm-tool", "rcdecode", "0x100"],
            &[
                "rust-tpm-tool",
                "eventlog",
                "/tmp/log.bin",
                "--format",
                "cel",
                "--replay",
            ],
            &[
                "rust-tpm-tool",
                "secret",
                "pcr-unseal",
                "--product",
                "/tmp/p.bin",
                "--pcrs",
                "0",
            ],
            &[
                "rust-tpm-tool",
                "secret",
                "unseal",
                "--product",
                "/tmp/p.bin",
            ],
        ];
        for args in cases {
            try_parse_cli(*args).unwrap_or_else(|e| panic!("parse {:?}: {e}", args));
        }

        assert_eq!(
            parse_eventlog_format("AUTO").unwrap(),
            commands::eventlog::EventLogCliFormat::Auto
        );
        assert_eq!(
            parse_eventlog_format("tcg").unwrap(),
            commands::eventlog::EventLogCliFormat::Tcg
        );
        assert_eq!(
            parse_eventlog_format("cel").unwrap(),
            commands::eventlog::EventLogCliFormat::Cel
        );
        assert_eq!(
            parse_eventlog_format("ima").unwrap(),
            commands::eventlog::EventLogCliFormat::Ima
        );
        assert!(parse_eventlog_format("nope").is_err());

        let mut dummy = Context::with_tcti(SwtpmTcti::new("127.0.0.1", 1));
        assert!(run_with_context(
            &mut dummy,
            &Commands::Rcdecode {
                code: "0x100".into(),
                json: false
            },
            OutputFormat::Human,
            false,
        )
        .is_err());
        assert_eq!(
            main_entry(["rust-tpm-tool", "rcdecode", "0x100"]),
            std::process::ExitCode::SUCCESS
        );
        let raw = rust_tpm::eventlog::synthetic_cel();
        let dir = std::env::temp_dir().join(format!("rust-tpm-el-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cel.bin");
        std::fs::write(&path, &raw).unwrap();
        assert_eq!(
            main_entry([
                "rust-tpm-tool",
                "eventlog",
                path.to_str().unwrap(),
                "--format",
                "cel",
                "--replay"
            ]),
            std::process::ExitCode::SUCCESS
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_remaining_cli_bridge_arms_mock() {
        let empty = crate::mock::success_empty();
        let sess = crate::mock::sessions_ok(1).unwrap();
        let public = rust_tpm::PrimaryTemplate::EccStorage.to_public().unwrap();
        let child = rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
        let created = crate::mock::create_sessions(&child).unwrap();
        let name = child.name().unwrap();
        let loaded = crate::mock::load_sessions(0x8000_0002, &name).unwrap();
        let unsealed = crate::mock::unseal_sessions(b"hi").unwrap();
        let rp = crate::mock::read_public(&public).unwrap();
        let family = crate::mock::get_capability(
            false,
            &rust_tpm::CapabilityData::TpmProperties(vec![rust_tpm::types::TaggedProperty {
                property: 0x100,
                value: 0x322E_3000,
            }]),
        );
        let digests = rust_tpm::DigestValues::new([(
            rust_tpm::HashingAlgorithm::Sha256,
            rust_tpm::Digest::try_from(vec![0x33u8; 32]).unwrap(),
        )])
        .unwrap();
        let event = crate::mock::pcr_event_sessions(&digests).unwrap();
        let rsa = crate::mock::rsa_message(&[1, 2]).unwrap();
        let rsa_d = crate::mock::rsa_decrypt_sessions(&[3, 4]).unwrap();
        let ticket = crate::mock::verify_signature_ticket();
        let nv_pub = rust_tpm::NvPublicBuilder::default()
            .with_nv_index(rust_tpm::NvIndexHandle::new(0x0100_0001).unwrap())
            .with_name_alg(rust_tpm::HashingAlgorithm::Sha256)
            .with_attributes(rust_tpm::NvIndexAttributes::owner_read_write())
            .with_data_size(2)
            .build()
            .unwrap();
        let nv_rp = crate::mock::nv_read_public(&nv_pub).unwrap();
        let nv_rd = crate::mock::nv_read_payload(&[9, 9]).unwrap();
        let external = crate::mock::load_external(0x8000_0003, &name);
        let sess_start = crate::mock::start_auth_session_response(0x0300_0001).unwrap();
        let ek = crate::mock::create_primary_sessions(
            0x8000_00aa,
            &rust_tpm::PrimaryTemplate::EkEcc.to_public().unwrap(),
        )
        .unwrap();

        let dir = std::env::temp_dir().join(format!("rust-tpm-arms-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let priv_path = dir.join("priv.bin");
        let pub_path = dir.join("pub.bin");
        std::fs::write(&priv_path, [0, 2, 1, 2]).unwrap();
        std::fs::write(&pub_path, child.to_tpm2b_bytes()).unwrap();

        // Owned: Load, StartAuthSession, IdentityPrepare, LoadExternal → Drop flushes.
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![
                sess.clone(),  // Pcrreset
                family,        // Getcap
                rp,            // Readpublic
                created,       // Create
                loaded,        // Load
                unsealed,      // Unseal
                event,         // Pcrevent
                rsa,           // Rsaencrypt
                rsa_d,         // Rsadecrypt
                ticket,        // Verifysignature
                sess.clone(),  // Nvdefine
                sess.clone(),  // Nvwrite
                nv_rd,         // Nvread
                nv_rp,         // Nvreadpublic
                sess.clone(),  // Nvundefine
                sess_start,    // Startauthsession → StartAuthSession
                empty.clone(), // Policypcr (no auth area)
                empty.clone(), // Policyauthvalue
                empty.clone(), // Policycphash
                ek,            // IdentityPrepare
                external,      // Loadexternal
                sess,          // Clear
                empty.clone(),
                empty.clone(),
                empty.clone(),
                empty,
            ],
            i: 0,
        });
        run_with_context(
            &mut client,
            &Commands::Pcrreset { pcr: 0 },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        assert!(run_with_context(
            &mut client,
            &Commands::Getcap {
                category: "properties-fixed".into(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap()
        .contains("TPM_PT_FAMILY_INDICATOR"));
        run_with_context(
            &mut client,
            &Commands::Readpublic {
                handle: "0x80000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Create {
                parent: Some("0x80000001".into()),
                parent_context: ParentArg::default(),
                blobs: BlobFilesArg::default(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Load {
                parent: Some("0x80000001".into()),
                parent_context: ParentArg::default(),
                blobs: BlobFilesArg {
                    private: Some(priv_path),
                    public: Some(pub_path.clone()),
                },
                context: ContextOutArg::default(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Unseal {
                handle: "0x80000002".into(),
                stdout_bin: false,
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Pcrevent {
                pcr: 0,
                data_hex: "aa".into(),
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Rsaencrypt {
                key: "0x80000001".into(),
                message_hex: "01".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Rsadecrypt {
                key: "0x80000001".into(),
                cipher_hex: "02".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Verifysignature {
                key: "0x80000001".into(),
                digest_hex: "11".repeat(32),
                signature_hex: rust_tpm::Signature::Null
                    .to_tpm_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvdefine {
                index: "0x01000001".into(),
                size: 2,
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvwrite {
                index: "0x01000001".into(),
                data_hex: "0909".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvread {
                index: "0x01000001".into(),
                size: 2,
            },
            OutputFormat::Human,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvreadpublic {
                index: "0x01000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Nvundefine {
                index: "0x01000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Startauthsession {
                kind: "hmac".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Policypcr {
                session: "0x03000001".into(),
                pcrs: "0".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Policyauthvalue {
                session: "0x03000001".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Policycphash {
                session: "0x03000001".into(),
                cp_hash_hex: "11".repeat(32),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Key {
                cmd: KeyCmd::Ek {
                    verb: KeyVerb::Prepare {
                        persist: false,
                        cert: None,
                        anchors: String::new(),
                        intermediates: String::new(),
                        time: None,
                    },
                },
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Loadexternal {
                hierarchy: "0x40000007".into(),
                public: pub_path,
                private: None,
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        run_with_context(
            &mut client,
            &Commands::Clear {
                auth: "0x4000000A".into(),
            },
            OutputFormat::Json,
            false,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
