#!/usr/bin/env bash
# Rebuilds opcodes.apk, the fixture behind the ${FIX2} placeholder.
#   opcodes/main  -> classes.dex   (api 13 + odex opcodes: Color, Ops, Ops$1 with switches and throw-verification-error)
#   opcodes/api28 -> classes2.dex  (api 28: Values encoded values, Ann, Poly with invoke-polymorphic/custom, const-method-*)
# Needs a smali assembler jar directory in SMALI_LIB (a directory of jars, classpath wildcard), default is the
# Morphe patcher CLI install. The APK is zipped with fixed timestamps by zip-fixture.py, like registers.apk.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SMALI_LIB="${SMALI_LIB:-/Volumes/realme/Dev/morphe-patcher/cli/build/install/morphe-patcher-cli/lib}"
WORK="$(mktemp -d)"
java -cp "$SMALI_LIB/*" com.android.tools.smali.smali.Main assemble -a 13 --allow-odex-opcodes -o "$WORK/classes.dex" "$HERE/opcodes/main"
java -cp "$SMALI_LIB/*" com.android.tools.smali.smali.Main assemble -a 28 -o "$WORK/classes2.dex" "$HERE/opcodes/api28"
python3 -I "$HERE/zip-fixture.py" "$WORK" "$HERE/opcodes.apk"
rm -rf "$WORK"
