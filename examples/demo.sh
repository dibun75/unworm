#!/bin/bash
# A short demo on harmless fake worm traces, to record as a GIF.
# Works only inside a new temporary folder. Set PAUSE=0 to skip the waiting.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --quiet --bin unworm --example fake_worm
bin=$PWD/target/debug
cd "$(mktemp -d)"
"$bin/examples/fake_worm" demo > /dev/null
cd demo
step() {
  printf '\n\033[1m$ unworm %s\033[0m\n' "$1"
  sleep "${PAUSE:-2}"
}
where=(--home home --projects code)
step inventory
"$bin/unworm" inventory "${where[@]}"
step check
"$bin/unworm" check "${where[@]}" --advisories advisories || true
step respond
"$bin/unworm" respond "${where[@]}" --advisories advisories | head -30 || true
