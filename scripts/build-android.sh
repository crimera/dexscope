#!/usr/bin/env bash
# Cross-builds client-native for Termux (aarch64-linux-android, API 24) with the NDK clang directly.
# cargo-ndk is deliberately not used. Override the NDK location with ANDROID_NDK_BIN.
set -euo pipefail

TARGET=aarch64-linux-android
API=24
NDK_BIN="${ANDROID_NDK_BIN:-$HOME/Library/Android/sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64/bin}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CLANG="$NDK_BIN/${TARGET}${API}-clang"
AR="$NDK_BIN/llvm-ar"
for tool in "$CLANG" "$AR"; do
  if [[ ! -x "$tool" ]]; then
    echo "error: $tool not found. Install the Android NDK or set ANDROID_NDK_BIN to its toolchains/llvm/prebuilt/<host>/bin directory." >&2
    exit 1
  fi
done

# Use the toolchain pinned in client-native/rust-toolchain.toml. A cargo that ignores the pin (e.g. a
# Nix-provided one) fails on reseam's MSRV, so put the rustup toolchain first on PATH when it exists.
CHANNEL="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/client-native/rust-toolchain.toml")"
for dir in "${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$CHANNEL"-*/bin; do
  if [[ -x "$dir/cargo" ]]; then
    export PATH="$dir:$PATH"
    break
  fi
done
if [[ ! -d "$(rustc --print sysroot)/lib/rustlib/$TARGET" ]]; then
  if command -v rustup >/dev/null 2>&1; then
    rustup target add "$TARGET" --toolchain "$CHANNEL" >/dev/null
  else
    echo "error: Rust target $TARGET is not installed for $(rustc --version); run: rustup target add $TARGET --toolchain $CHANNEL" >&2
    exit 1
  fi
fi
echo "toolchain: $(cargo --version)"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export CC_aarch64_linux_android="$CLANG"
export AR_aarch64_linux_android="$AR"

cd "$ROOT/client-native"
cargo build --release --target "$TARGET"

ARTIFACT="$ROOT/client-native/target/$TARGET/release/client-native"
if [[ ! -f "$ARTIFACT" ]]; then
  echo "error: build finished but $ARTIFACT is missing" >&2
  exit 1
fi
echo "artifact: $ARTIFACT"
echo "size: $(wc -c <"$ARTIFACT" | tr -d ' ') bytes"
