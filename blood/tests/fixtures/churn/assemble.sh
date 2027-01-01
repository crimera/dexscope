#!/usr/bin/env bash
# Rebuilds NAME.dex from base/*.smali plus NAME/*.smali. Needs Java, and smali 3.0.10 with its
# dependencies in the Gradle cache (~/.gradle/caches). Dexscope itself no longer uses Gradle, so any other project
# that depends on com.android.tools.smali:smali:3.0.10 has to put them there.
set -euo pipefail
cd "$(dirname "$0")"
cache=~/.gradle/caches/modules-2/files-2.1
find_jar() { find "$cache/$1" -name "$2" ! -name '*sources*' | sort | tail -1; }
cp=$(find_jar com.android.tools.smali/smali/3.0.10 'smali-3.0.10.jar'):$(find_jar com.android.tools.smali/smali-util/3.0.10 '*.jar'):$(find_jar com.android.tools.smali/smali-dexlib2/3.0.10 '*.jar')
for g in org.antlr/antlr-runtime com.google.guava/guava; do cp=$cp:$(find_jar "$g" '*.jar'); done
cp=$cp:$(find "$cache" -name 'jcommander-*.jar' ! -name '*sources*' | sort | tail -1)
for name in */; do
  name=${name%/}
  if [ "$name" = base ]; then inputs=(base); else inputs=(base "$name"); fi
  java -cp "$cp" com.android.tools.smali.smali.Main assemble -o "$name.dex" "${inputs[@]}"
done
ls -l ./*.dex
