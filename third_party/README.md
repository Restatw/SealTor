# Vendored crates

Patched copies of upstream crates, wired in with `[patch.crates-io]` in the
workspace `Cargo.toml`. Remove each one as soon as upstream no longer needs it.

| Crate | Why |
|---|---|
| `sysinfo-0.38.4` | Pulled in by Arti (`tor-memquota`, which requires 0.38). Its `open_files` calls `libc::proc_pidinfo`, which libc only defines for macOS, so the crate does not compile for iOS. Patch: return `None` there (`src/unix/apple/process.rs`). Benches/examples/tests removed. License: MIT (see its `LICENSE`). |
