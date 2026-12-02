# Contributing to rust-tpm-tools

Thanks for helping. Prefer small pull requests, keep CI green, and discuss on the PR.

## Development workflow

1. Fork (if needed) and create a topic branch from `main`.
2. Keep changes focused; avoid unrelated refactors.
3. Open a pull request against `main`. CI must pass before merge.

`Cargo.toml` depends on [rust-tpm](https://github.com/magickli1/rust-tpm) via a
git `rev` pin (runtime features only). Bump that `rev` when the library API
must move together. For a local library checkout, use a Cargo `[patch]`
pointing at your clone.

## Quality gates (CI)

From this package root (network needed once to fetch the git dependency).
Offline commands match `.github/workflows/ci.yml`. Live CLI simulator jobs are
in `.github/workflows/e2e.yml`.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
# Offline tests — default features only (default = []).
# Do NOT use cargo test --all-features here: that enables integration-swtpm /
# integration-mssim and expects a live swtpm (see e2e.yml).
RUSTFLAGS="-Dwarnings" cargo test
# --no-default-features skipped: default = [] (no distinct empty mode)
cargo hack check --feature-powerset
cargo test --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check   # advisories + yanked + licenses + bans (no separate cargo-audit)
# Coverage gate (CI fails under 90% line rate; not a live Codecov badge)
cargo llvm-cov --fail-under-lines 90
```

Live CLI e2e (needs `swtpm` on `PATH`; see `e2e.yml`):

```bash
cargo test --features integration-swtpm --test command
```

CI also runs multi-OS `test`, feature powerset (4 combos), MSRV (`rust-version` /
pinned `1.92.0`), docs/doctests, `deny`, coverage (fail-under 90), and
`no-tss-linkage` (rejects `libtss2*` / `tss-esapi*`). There is **no** miri job.
Pages deploy via `docs.yml`.

Skipped: commit-lint / git-cliff (not present); `cargo-semver-checks` (`0.0.0` /
`publish = false`); separate `cargo audit` (deny covers advisories + yanked).

Do not invent exotic gates beyond these workflows.

## Testing layout

- **`tests/command/`** — one file (or module) per shipped CLI command / scenario group for the `rust-tpm-tool` binary. Every clap subcommand that appears in `--help` must have a corresponding case under `tests/command/` (for example `tests/command/getrandom.rs`).
- **Shared helpers** — `tests/command/common/` (simulator helpers, scripted argv helpers such as `run_argv`, temp dirs). Do not duplicate that logic in each command file.
- **Same change** — every new clap subcommand lands with a `tests/command/<token>.rs` case in the same PR/change set.
- **Offline first** — prefer dry-run / scripted argv coverage by default; live swtpm e2e is feature-gated (`integration-swtpm`) and run from `e2e.yml`.
- **Internal `#[cfg(test)]`** — private helpers only; it does not satisfy public CLI coverage.
- **Deterministic fixtures** — fixed mock responses and checked-in inputs; no flaky timing-dependent asserts.

```bash
cargo test --features integration-swtpm --test command
# or: RUST_TPM_E2E_SWTPM=1 cargo test --test command -- --ignored
```

## Naming

Follow [Rust API guidelines](https://rust-lang.github.io/api-guidelines/naming.html) and this repo’s existing TPM / CLI vocabulary. Names must not be too broad, inaccurate, or against convention.

- **Precision** — prefer domain terms that say what the item is. Avoid bare file/module stems such as `data`, `output`, `util`, `helper`, `manager`, or `info` alone; do not use `common` as a **file** name inside a command folder (the shared helpers dir `tests/command/common/` is fine).
- **Accuracy** — the name must match what the item actually is (for example do not name an evict-only scenario `context_data`). Misleading names are defects.
- **Convention** — no novel jargon, no plan/milestone IDs (`M0`, `u3`, …), no non-idiomatic mixed styles.
- **Module path readability** — let directories scope meaning; do not restate the parent path in the file stem at the wrong level.
- **Abbreviations** — use only TPM-/CLI-standard short forms (`pcr`, `nv`, `tcti`, …).
- **Directories / files** — lowercase `snake_case`. Under `tests/command/`, one file (or module) per shipped CLI command token (`getrandom.rs`, `createprimary.rs`). Shared helpers live in `tests/command/common/`.
- **Types** — `UpperCamelCase` (`Commands`, `CliSession`).
- **Functions / methods / modules / variables** — `snake_case`. Boolean names should read as predicates when helpful.
- **Constants / statics** — `SCREAMING_SNAKE_CASE`.
- **Crates / packages** — package `rust-tpm-tools`, binary `rust-tpm-tool`. Library dependency: `rust_tpm` (`use rust_tpm::…`).
- **Public CLI surface** — subcommand names match clap tokens users see in `--help`.

## Errors and unsafe

- Prefer the CLI’s existing error / exit reporting; do not invent a parallel error style for the same layer.
- No bare `unwrap()` / `expect()` in non-test library-style modules unless an invariant is proven and commented.
- Do not link TSS (`libtss2*` / `tss-esapi*`); match the `rust-tpm` library’s no-TSS policy.
- Minimize `unsafe`; justify with `// SAFETY:` when unavoidable.

## Commits

- Short, why-focused messages.
- Include a human `Signed-off-by` line matching the commit author.
- Do not add tool/model attribution trailers unless maintainers explicitly require them for that change.

## Conduct and license

Participation follows the project code of conduct when present. Contributions are licensed under [BSD-2-Clause](LICENSE).
