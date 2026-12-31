#!/usr/bin/env bash
# Run one fuzz target for a fixed time, the way CI does.
#
#   fuzz/scripts/run-target.sh TARGET SECONDS [extra libFuzzer flags...]
#
# Expects the target already built (`cargo fuzz build` in fuzz/). New inputs
# go to fuzz/corpus-cache/TARGET (kept between CI runs); the committed seeds
# in fuzz/corpus/TARGET are read but never written. On a crash, leak,
# timeout or OOM the input is saved in fuzz/artifacts/TARGET/, a minimized
# copy is written next to it, and the script exits non-zero.
#
# Environment:
#   FUZZ_BIN_DIR       where the target binaries are
#                      (default fuzz/target/x86_64-unknown-linux-gnu/release)
#   FUZZ_WORK_DIR      parent of the growing corpora (default fuzz/corpus-cache)
#   FUZZ_ARTIFACT_DIR  parent of the artifact dirs (default fuzz/artifacts)
#   FUZZ_MERGE=1       after a clean run, shrink the grown corpus to the inputs
#                      that add coverage (keeps the CI cache small)
set -euo pipefail

target=${1:?usage: run-target.sh TARGET SECONDS [libFuzzer flags...]}
seconds=${2:?usage: run-target.sh TARGET SECONDS [libFuzzer flags...]}
shift 2

fuzz_dir=$(cd "$(dirname "$0")/.." && pwd)
bin_dir=${FUZZ_BIN_DIR:-$fuzz_dir/target/x86_64-unknown-linux-gnu/release}
bin=$bin_dir/$target
if [ ! -x "$bin" ]; then
    echo "error: $bin not found; run 'cargo fuzz build' in fuzz/ first" >&2
    exit 2
fi

# Config and request targets have seeds with full ML-KEM / ML-DSA keys.
case $target in
    config_toml | broker_config | enrollment_request | policy_file | revocation_file)
        max_len=65536 ;;
    *)
        max_len=16384 ;;
esac

work=${FUZZ_WORK_DIR:-$fuzz_dir/corpus-cache}/$target
seeds=$fuzz_dir/corpus/$target
artifacts=${FUZZ_ARTIFACT_DIR:-$fuzz_dir/artifacts}/$target
mkdir -p "$work" "$seeds" "$artifacts"

# Symbolized AddressSanitizer reports, if an llvm-symbolizer is installed.
if [ -z "${ASAN_SYMBOLIZER_PATH:-}" ]; then
    for s in llvm-symbolizer llvm-symbolizer-{21..14}; do
        if command -v "$s" > /dev/null; then
            ASAN_SYMBOLIZER_PATH=$(command -v "$s")
            export ASAN_SYMBOLIZER_PATH
            break
        fi
    done
fi

set +e
"$bin" "$work" "$seeds" \
    -max_total_time="$seconds" \
    -max_len="$max_len" \
    -timeout=60 \
    -rss_limit_mb=4096 \
    -print_final_stats=1 \
    -artifact_prefix="$artifacts/" \
    "$@" 2>&1 | tee "$artifacts/fuzz.log"
status=${PIPESTATUS[0]}
set -e

if [ "$status" -ne 0 ]; then
    echo "::error::fuzz target $target failed (exit $status)"
    shopt -s nullglob
    for input in "$artifacts"/crash-* "$artifacts"/leak-* "$artifacts"/timeout-* "$artifacts"/oom-*; do
        echo "--- $input (hex):"
        head -c 512 "$input" | od -An -tx1 | head -n 32
        echo "--- minimizing $(basename "$input")"
        "$bin" "$input" -minimize_crash=1 -max_total_time=120 -timeout=60 \
            -rss_limit_mb=4096 -exact_artifact_path="$input.minimized" 2>&1 | tail -n 40 || true
        if [ -s "$input.minimized" ]; then
            echo "--- minimized (hex):"
            head -c 512 "$input.minimized" | od -An -tx1 | head -n 32
        fi
    done
    exit "$status"
fi

if [ "${FUZZ_MERGE:-0}" = 1 ]; then
    merged=$(mktemp -d)
    "$bin" -merge=1 -max_len="$max_len" -timeout=60 -rss_limit_mb=4096 \
        "$merged" "$work" 2>&1 | tail -n 3
    rm -rf "$work"
    mv "$merged" "$work"
    echo "corpus: $(find "$work" -type f | wc -l) inputs after merge"
fi
