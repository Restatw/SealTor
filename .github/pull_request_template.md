## What and why / 內容與原因

<!-- What does this change, and why? Link related issues. -->

## Checklist / 檢查清單

- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace` pass
- [ ] Protocol / authorization changes are reflected in `docs/PROTOCOL.md` (EN + 繁中)
- [ ] New `refuse!` rules have a test in `crates/core/src/e2ee/tests/rules.rs`
- [ ] Schema changes use a new migration
- [ ] New dependencies pass `cargo deny check`
- [ ] `CHANGELOG.md` updated (Unreleased) for user-visible changes
