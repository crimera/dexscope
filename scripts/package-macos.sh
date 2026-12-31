#!/usr/bin/env bash
# Builds dist/dexscope-macos-{arm64,x86_64}.tar.gz and dist/SHA256SUMS on macOS.
# Usage: scripts/package-macos.sh VERSION (without a leading "v")
set -euo pipefail

VERSION="${1:?usage: package-macos.sh VERSION}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"

export DEXSCOPE_VERSION="$VERSION"
export MACOSX_DEPLOYMENT_TARGET=11.0

cd "$ROOT"
./gradlew singleFileDist "-PreleaseVersion=$VERSION" --no-daemon --console=plain &
gradle_pid=$!

cd "$ROOT/client-native"
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --locked --target aarch64-apple-darwin --target x86_64-apple-darwin
wait "$gradle_pid"

rm -rf "$DIST"
mkdir -p "$DIST"
for arch in arm64 x86_64; do
  name="dexscope-macos-$arch"
  target="${arch/arm64/aarch64}-apple-darwin"
  mkdir "$DIST/$name"
  cp "$ROOT/client-native/target/$target/release/client-native" "$DIST/$name/dexscope"
  cp "$ROOT/build/distributions/dexscope" "$DIST/$name/dexscope-server"
  cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/README.md" "$DIST/$name/"
  codesign --force --sign - "$DIST/$name/dexscope"
  COPYFILE_DISABLE=1 tar -C "$DIST" -czf "$DIST/$name.tar.gz" "$name"
done

cd "$DIST"
shasum -a 256 ./*.tar.gz | sed 's|\./||' >SHA256SUMS

reported="$("$DIST/dexscope-macos-$(uname -m)/dexscope" --version)"
if [[ "$reported" != "dexscope $VERSION" ]]; then
  echo "error: built binary reports '$reported', expected 'dexscope $VERSION'" >&2
  exit 1
fi
cat SHA256SUMS
