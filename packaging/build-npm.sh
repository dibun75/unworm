#!/bin/bash
# Build the five binaries and assemble the npm package in target/npm. Publishes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
. packaging/env.sh
out=target/npm
rm -rf "$out" && mkdir -p "$out/bin"
cp packaging/npm/package.json LICENSE README.md "$out/"
cp packaging/npm/bin/unworm.js "$out/bin/"
while read -r target name; do
  cargo build --quiet --locked --release --target "$target"
  mkdir -p "$out/bin/$name"
  install -m 755 "target/$target/release/unworm" "$out/bin/$name/unworm"
done <<'T'
aarch64-apple-darwin darwin-arm64
x86_64-apple-darwin darwin-x64
aarch64-unknown-linux-musl linux-arm64
x86_64-unknown-linux-musl linux-x64
T
RUSTFLAGS="$windows_flags" cargo build --quiet --locked --release --target x86_64-pc-windows-gnu
mkdir -p "$out/bin/win32-x64"
cp target/x86_64-pc-windows-gnu/release/unworm.exe "$out/bin/win32-x64/"
