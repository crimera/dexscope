#!/usr/bin/env bash
# Builds dist/dexscope-macos-arm64.tar.gz and dist/SHA256SUMS on an Apple Silicon Mac.
# Usage: scripts/package-macos.sh VERSION (without a leading "v")
set -euo pipefail

VERSION="${1:?usage: package-macos.sh VERSION}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: '$VERSION' is not a version such as 1.2.3" >&2
  exit 1
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
NAME=dexscope-macos-arm64
VERSION_FILE="$ROOT/blood/client/version.blood"

# Blood compiles for the CPU of the build machine by default. Every Apple Silicon Mac runs M1 code.
export BLOOD_CPU=apple-m1

original="$(mktemp)"
cp "$VERSION_FILE" "$original"
trap 'cp "$original" "$VERSION_FILE"; rm -f "$original"' EXIT
sed -i '' "s/^priv const VERSION: str = .*/priv const VERSION: str = \"$VERSION\"/" "$VERSION_FILE"

rm -rf "$DIST"
mkdir -p "$DIST/$NAME"
(cd "$ROOT/blood" && blood build dexscope.main --release -o "$DIST/$NAME/dexscope")
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/README.md" "$DIST/$NAME/"
codesign --force --sign - "$DIST/$NAME/dexscope"

reported="$("$DIST/$NAME/dexscope" --version)"
if [[ "$reported" != "dexscope $VERSION" ]]; then
  echo "error: built binary reports '$reported', expected 'dexscope $VERSION'" >&2
  exit 1
fi
python3 "$ROOT/blood/tests/client_smoke.py" "$DIST/$NAME/dexscope"

COPYFILE_DISABLE=1 tar -C "$DIST" -czf "$DIST/$NAME.tar.gz" "$NAME"
cd "$DIST"
shasum -a 256 "$NAME.tar.gz" | tee SHA256SUMS
