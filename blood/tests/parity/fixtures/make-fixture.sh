#!/usr/bin/env bash
# Rebuilds registers.apk, the small fixture behind the ${FIX} placeholder of the analyze_registers cases.
# Needs Java and the last Kotlin build of dexscope for dexlib2 (default blood/build/dexscope.jar, which git
# does not track).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
JAR="${DEXSCOPE_JAR:-$HERE/../../../build/dexscope.jar}"
[ -f "$JAR" ] || { echo "missing jar: $JAR (set DEXSCOPE_JAR to a jar with dexlib2)" >&2; exit 1; }
WORK="$(mktemp -d)"
java --class-path "$JAR" "$HERE/MakeRegisterFixture.java" "$WORK"
python3 -I "$HERE/zip-fixture.py" "$WORK" "$HERE/registers.apk"
rm -rf "$WORK"
