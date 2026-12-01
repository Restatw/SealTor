#!/bin/sh
# Cross-builds SealTor for a platform. Used locally (docker `cross` service) and in CI.
#   build.sh windows   CLI, TUI and relay for x86_64-pc-windows-gnu
#   build.sh android   mobile library (sealtor-ffi, with Tor) for arm64-v8a and x86_64
set -eu
case "${1:-}" in
windows)
    cargo build --release --target x86_64-pc-windows-gnu -p sealtor-cli -p sealtor-tui -p sealtor-relay
    ls -l target/x86_64-pc-windows-gnu/release/*.exe
    ;;
android)
    cargo ndk -t arm64-v8a -t x86_64 --platform 26 build --release -p sealtor-ffi
    ls -l target/aarch64-linux-android/release/libsealtor_ffi.so target/x86_64-linux-android/release/libsealtor_ffi.so
    ;;
*)
    echo "usage: $0 windows|android" >&2
    exit 2
    ;;
esac
