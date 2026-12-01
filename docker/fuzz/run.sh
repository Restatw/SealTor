#!/bin/sh
# Runs every fuzz target for N seconds (default 60). Crashes land in
# fuzz/artifacts/<target>/ and fail the run; corpora grow in fuzz/corpus/.
set -eu
secs="${1:-60}"
cd /work/fuzz
for t in $(cargo +nightly fuzz list); do
    echo "=== $t (${secs}s)"
    cargo +nightly fuzz run "$t" -- -max_total_time="$secs" -max_len=8192 2>&1 \
        | grep -E "^#[0-9]+[[:space:]]+(INITED|DONE)|SUMMARY|panicked|ERROR|artifact" || true
    if ls "artifacts/$t"/crash-* >/dev/null 2>&1; then
        echo "!!! $t crashed: see fuzz/artifacts/$t/"
        exit 1
    fi
done
echo "all fuzz targets clean"
