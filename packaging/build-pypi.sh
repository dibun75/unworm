#!/bin/bash
# Build the wheels and source package in target/pypi. Publishes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
. packaging/env.sh
src=target/pypi-src
out=$PWD/target/pypi
rm -rf "$src" "$out" && mkdir -p "$src"
cp -R src tests examples Cargo.toml Cargo.lock LICENSE README.md packaging/pypi/pyproject.toml "$src/"
cd "$src"
uvx 'maturin==1.17.3' sdist --out "$out"
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  uvx 'maturin==1.17.3' build --release --locked --target "$target" --out "$out"
done
for target in aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
  uvx 'maturin==1.17.3' build --release --locked --target "$target" --out "$out" \
    --compatibility manylinux2014 musllinux_1_2
done
RUSTFLAGS="$windows_flags" uvx 'maturin==1.17.3' build --release --locked \
  --target x86_64-pc-windows-gnu --out "$out"
