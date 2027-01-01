#!/usr/bin/env bash
# Round-trips APKs through the Blood DEX model and compares every class with baksmali.
# usage: verify.sh DEXSCOPE_JAR APK...
set -euo pipefail
cd "$(dirname "$0")/.."
jar=$1; shift
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for apk in "$@"; do
  echo "== $apk"
  build/dexrt "$apk" "$out/o.apk"
  java -cp "$jar" tests/CompareApks.java "$apk" "$out/o.apk"
done
