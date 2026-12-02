# rust-tpm-tools

[![CI](https://github.com/magickli1/rust-tpm-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/magickli1/rust-tpm-tools/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage%20gate-%E2%89%A590%25-brightgreen)](https://github.com/magickli1/rust-tpm-tools/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-rustdoc-blue)](https://magickli1.github.io/rust-tpm-tools/)
[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.92-blue.svg)](Cargo.toml)

`rust-tpm-tool` is a pure-Rust TPM 2.0 command-line tool (tpm2-tools-oriented)
on top of [rust-tpm](https://github.com/magickli1/rust-tpm), a native Rust TSS2
software stack. The package name is `rust-tpm-tools` (crate `rust_tpm_tools`).
It talks to a Linux TPM 2.0 device or a software simulator without linking
`libtss2`.

The library dependency is package `rust-tpm` (crate `rust_tpm`), pinned by git
`rev` in `Cargo.toml` (not vendored). Command APIs are used via
`rust_tpm::command`. There is no Cargo workspace, no committed `docs/` tree,
and no `libtss2` dependency.

## Documentation

- CLI docs (GitHub Pages): https://magickli1.github.io/rust-tpm-tools/
- Library docs (`rust-tpm`): https://magickli1.github.io/rust-tpm/

Build locally:

```sh
cargo doc --no-deps --all-features -p rust-tpm-tools
```

## Build and run

`rust-version` is 1.92. The only binary is `rust-tpm-tool`. Cargo fetches
[rust-tpm](https://github.com/magickli1/rust-tpm) from the git `rev` in
`Cargo.toml` (override with a `[patch]` if you need a local checkout).

```sh
cargo build --bin rust-tpm-tool
./target/debug/rust-tpm-tool --help
./target/debug/rust-tpm-tool help getcap
./target/debug/rust-tpm-tool help --list
```

`rust-tpm-tool help <command>` prints flags for one subcommand. `rust-tpm-tool help --list`
prints every command name.

## Commands

Names match `rust-tpm-tool --help`. `rcdecode`, `eventlog`, and `cert parse` /
`cert verify` do not open a TPM.

### Getting started

- `startup` — Start the TPM (CLEAR).
- `shutdown` — Shut down the TPM (CLEAR).
- `selftest` — Run a self-test.
- `getcap` — Show TPM properties.
- `readclock` — Print time and clock.
- `hash` — Hash data with SHA-256.
- `clear` — Clear the TPM (needs `--yes`).
- `rcdecode` — Decode a response code.
- `completion` — Print shell completions.

### Random

- `getrandom` — Print hex bytes.
- `stirrandom` — Mix in extra entropy.

### PCR

- `pcrread` — Read PCR digests from the selected banks.
- `pcrextend` — Extend a PCR with SHA-256.
- `pcrreset` — Reset a PCR.
- `pcrevent` — Extend a PCR with data.

### Keys and objects

- `key` — Manage identity keys.
- `createek` — Prepare an endorsement key.
- `createak` — Prepare an attestation key.
- `createprimary` — Create a primary key.
- `create` — Create a child key.
- `load` — Load a key under a parent.
- `readpublic` — Print a public key.
- `sign` — Sign a digest.
- `unseal` — Unseal a sealed object.
- `quote` — Quote PCR values.
- `evictcontrol` — Persist or drop a key.
- `loadexternal` — Load an external key.
- `verifysignature` — Verify a signature.
- `rsaencrypt` — Encrypt with an RSA key.
- `rsadecrypt` — Decrypt with an RSA key.
- `hmac` — Compute an HMAC.
- `certify` — Certify a loaded object.
- `makecredential` — Wrap a credential.
- `activatecredential` — Unwrap a credential.

### NV

- `nvdefine` — Define an NV index.
- `nvwrite` — Write an NV index.
- `nvread` — Read an NV index.
- `nvreadpublic` — Show NV index size.
- `nvundefine` — Delete an NV index.

### Secret

- `secret` — Seal and unseal data.

### Certificates

- `cert` — Store and read certificates.

### Event log

- `eventlog` — Read a boot event log.

### Session

- `startauthsession` — Start an auth session.
- `flushcontext` — Drop a loaded context.

### Policy

- `policypcr` — Bind PCRs into a policy.
- `policyauthvalue` — Require a password in policy.
- `policycphash` — Bind a command hash.

### Hierarchy

- `hierarchycontrol` — Enable or disable a hierarchy.
- `dictionaryattacklockreset` — Reset the lockout counter.

### Symmetric

- `encryptdecrypt` — Encrypt or decrypt data.
- `encryptdecrypt2` — Encrypt or decrypt, swapped inputs.

### Attached components

- `acgetcapability` — Read attached component info.
- `acsend` — Send data to a component.
- `actsettimeout` — Set a countdown timer.

### Audit

- `setcommandcodeauditstatus` — Choose commands to audit.
- `ppcommands` — Change platform command auth.
- `getcommandauditdigest` — Read the command audit.
- `getsessionauditdigest` — Read a session audit.

### Duplication

- `duplicate` — Duplicate a key.
- `import` — Import a duplicated key.
- `rewrap` — Rewrap a duplicated key.

### Field upgrade

- `fieldupgradestart` — Start a firmware update.
- `fieldupgradedata` — Send a firmware block.
- `firmwareread` — Read a firmware block.

## TCTI

`--tcti <name:conf>` selects the transport (`device:/dev/tpmrm0`,
`swtpm:host=127.0.0.1,port=2321`). When it is omitted, the first non-empty
value wins:

1. `RUST_TPM_TCTI`
2. `TPM2TOOLS_TCTI`
3. `TCTI`

If none of those is set, the CLI uses `device:/dev/tpmrm0`.

## Tests and naming

Default `cargo test` covers unit and mock integration tests, plus offline
command e2e under `tests/command/` (one file per clap command token; shared
helpers in `tests/command/common/`). Internal `#[cfg(test)]` does not count as
public CLI coverage. See [CONTRIBUTING.md](CONTRIBUTING.md) for Testing layout,
Naming, CI gates, and commit rules.

Live swtpm command e2e is run by `.github/workflows/e2e.yml` (or locally):

```sh
cargo test --features integration-swtpm --test command
# or: RUST_TPM_E2E_SWTPM=1 cargo test --test command -- --ignored
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[BSD-2-Clause](LICENSE).
