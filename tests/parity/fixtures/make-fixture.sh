#!/usr/bin/env bash
# Rebuilds registers.apk, the small fixture behind the ${FIX} placeholder of the analyze_registers cases.
# Needs the dexscope jar for dexlib2 (default build/libs/dexscope-0.1.0.jar).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
JAR="${DEXSCOPE_JAR:-$HERE/../../../build/libs/dexscope-0.1.0.jar}"
WORK="$(mktemp -d)"
java --class-path "$JAR" "$HERE/MakeRegisterFixture.java" "$WORK"
python3 -I "$HERE/zip-fixture.py" "$WORK" "$HERE/registers.apk"
rm -rf "$WORK"
