#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
seconds="${FUZZ_SECONDS:-60}"
case "$seconds" in 60|120) ;; *) echo "Invalid bounded fuzz duration"; exit 2;; esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/corpus" "$work/crash"
cp verification/fuzz/corpus/protocol/seed-* "$work/corpus/"
lock="$(sha256sum verification/fuzz/Cargo.lock)"
cargo +nightly-2026-12-20 metadata --locked --manifest-path verification/fuzz/Cargo.toml --format-version 1 >/dev/null
set +e
CARGO_NET_OFFLINE=true cargo +nightly-2026-12-20 fuzz run --fuzz-dir verification/fuzz protocol "$work/corpus" -- -max_total_time="$seconds" -max_len=4096 -rss_limit_mb=1024 -timeout=3 -jobs=1 -workers=1 -print_final_stats=1 -artifact_prefix="$work/crash/"
rc=$?
set -e
test "$(sha256sum verification/fuzz/Cargo.lock)" = "$lock" || { echo "Fuzz lock drift"; exit 2; }
if [ "$rc" -ne 0 ]; then
 mkdir -p verification/fuzz/artifacts/protocol
 find "$work/crash" -maxdepth 1 -type f -size -8193c -print | head -4 | while IFS= read -r f; do cp "$f" verification/fuzz/artifacts/protocol/; done
fi
exit "$rc"
