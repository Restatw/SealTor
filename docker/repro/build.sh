#!/bin/sh
# Reproducible release build of the CLI, TUI and relay (Linux x86_64).
#
# Same inputs → same bytes: the pinned image (compiler, C toolchain, libc),
# only the committed source (git archive, so local edits cannot leak in),
# Cargo.lock (--locked), fixed build paths, timestamps from the commit.
# Prints the SHA-256 of each binary; two independent runs must match.
#
#   docker compose --profile repro run --rm repro
set -eu

src=/work
out=/out
build=/build/sealtor            # fixed path: it ends up in C objects (OpenSSL)
git config --global --add safe.directory "$src"   # bind mount owned by another uid
rev=$(git -C "$src" rev-parse HEAD)
export SOURCE_DATE_EPOCH="$(git -C "$src" log -1 --format=%ct)"
export CARGO_TARGET_DIR="$build/target"
export RUSTFLAGS="--remap-path-prefix=$build=/sealtor --remap-path-prefix=$CARGO_HOME=/cargo"
export CARGO_INCREMENTAL=0

rm -rf "$build" && mkdir -p "$build" "$out"
git -C "$src" archive "$rev" | tar -x -C "$build"
cd "$build"
cargo build --release --locked -p sealtor-cli -p sealtor-tui -p sealtor-relay

cp target/release/sealtor target/release/sealtor-tui target/release/sealtor-relay "$out/"
cd "$out" && sha256sum sealtor sealtor-tui sealtor-relay | tee SHA256SUMS
echo "commit $rev"
