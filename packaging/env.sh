# Shared by the build scripts: rustup's stable toolchain and its bundled linker.
tc=$(dirname "$(rustup which --toolchain stable rustc)")
export PATH="$tc:$PATH"
lld=$(find "$tc/../lib/rustlib" -name rust-lld | head -1)
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$lld"
# Keep local folder names out of the published binaries.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build -Cstrip=symbols"
