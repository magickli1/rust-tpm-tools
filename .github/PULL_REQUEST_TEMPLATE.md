## Summary

<!-- What changed and why (package `rust-tpm-tools`, binary `rust-tpm-tool`; path-depends on sibling `../rust-tpm`) -->

## Test plan

- [ ] Sibling checkout: `../rust-tpm` present (matches CI dual-checkout of `magickli1/rust-tpm`)
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] Offline: `RUSTFLAGS=-Dwarnings cargo test` (default features; not `--all-features`)
- [ ] Live CLI e2e via `e2e.yml` / `cargo test --features integration-swtpm --test command` when applicable
- [ ] Coverage / deny as applicable

## Notes

<!-- Breaking CLI / flag changes, follow-ups -->
