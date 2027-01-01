#!/usr/bin/env bash
# Runs hook-diff in Blood and in Kotlin with the same arguments and compares JSON (minus
# duration_ms) and the compact text (minus the duration line).
#
# usage: hookdiff_parity.sh BASELINE CHURNED MAP PREFIX [EXCLUDES] [LIMIT]
#   BLOOD_BIN  the runner to test (default build/churnrt)
# Kotlin results are cached under build/ref, so only the first run of a case is slow.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.blood/bin:$PATH"
baseline=$1; churned=$2; map=$3; prefix=$4; excludes=${5:--}; limit=${6:-100}
bin=${BLOOD_BIN:-build/churnrt}
key=$(printf '%s|' "$baseline" "$churned" "$map" "$prefix" "$excludes" "$limit" | shasum | cut -c1-12)
ref=$PWD/build/ref/hdref-$key; mkdir -p build/ref
out=$(mktemp -d "${TMPDIR:-/tmp}/hookdiff.XXXXXX"); trap 'rm -rf "$out"' EXIT
if [ ! -f "$ref.txt" ]; then
  [ -f build/dexscope.jar ] || { echo "missing reference: blood/build/dexscope.jar (the last Kotlin build of dexscope, which git does not track)" >&2; exit 1; }
  java -Xmx4g -cp build/dexscope.jar tests/ChurnReference.java hook-diff "$baseline" "$churned" "$map" "$prefix" "$excludes" "$limit" > "$ref.$$.txt"
  mv "$ref.$$.txt" "$ref.txt"
fi
status=0
start=$(python3 -c 'import time;print(time.time())')
bin_status=0
"$bin" hook-diff "$baseline" "$churned" "$map" "$prefix" "$excludes" "$limit" > "$out/log" || bin_status=$?
if [ "$bin_status" -gt 1 ] || [ ! -s "$out/log" ]; then
  echo "blood failed with exit $bin_status"
  cat "$out/log"
  echo FAIL
  exit 1
fi
python3 -I - "$ref.txt" "$out/log" "$start" <<'P' || status=1
import json, re, sys, time, difflib
ref = open(sys.argv[1]).read()
got = open(sys.argv[2]).read()
ref_lines = ref.split('\n', 1)
got_lines = got.split('\n', 1)
ref_json_raw = ref_lines[0]
ref_json = json.loads(ref_json_raw)
ref_json.pop('duration_ms', None)
got_json_raw = got_lines[0]
try:
    got_json = json.loads(got_json_raw)
except Exception as e:
    print('blood JSON parse error:', e)
    print('first difference:', got_json_raw[:200])
    print('FAIL')
    sys.exit(1)
got_json.pop('duration_ms', None)
json_same = ref_json == got_json and list(ref_json) == list(got_json)
# exact serialized check apart from duration_ms
stripped = re.sub(r',"duration_ms":\d+(?=})', '', ref_json_raw)
exact_json = stripped == got_json_raw
ref_text = ref_lines[1] if len(ref_lines) > 1 else ''
got_text = got_lines[1] if len(got_lines) > 1 else ''
cut = ref_text.rfind('duration:')
if cut >= 0:
    ref_text = ref_text[:cut]
text_same = ref_text == got_text
print(f"time: blood {time.time() - float(sys.argv[3]):.2f}s")
print("json:", "same" if exact_json and json_same else "DIFFER")
if not (exact_json and json_same):
    if list(ref_json) != list(got_json):
        print('  key order:', list(ref_json), list(got_json))
    for k in ref_json:
        if ref_json[k] != got_json.get(k):
            print('  first difference at', k)
            print('    kotlin:', json.dumps(ref_json[k])[:500])
            print('    blood :', json.dumps(got_json.get(k))[:500])
            break
    if ref_json == got_json and not exact_json:
        a = difflib.SequenceMatcher(None, stripped, got_json_raw)
        m = next((op for op in a.get_opcodes() if op[0] != 'equal'), None)
        if m:
            print('  serialization differs at', m[0], repr(stripped[max(0,m[1]-60):m[2]+60]), 'vs', repr(got_json_raw[max(0,m[3]-60):m[4]+60]))
print("text:", "same" if text_same else "DIFFER")
if not text_same:
    diff = list(difflib.unified_diff(ref_text.splitlines(True), got_text.splitlines(True), 'kotlin', 'blood'))
    for line in diff[:20]:
        sys.stdout.write(line)
    if not diff:
        print('  lengths', len(ref_text), len(got_text), repr(ref_text[-80:]), repr(got_text[-80:]))
sys.exit(0 if (exact_json and json_same and text_same) else 1)
P
[ $status = 0 ] && echo PASS || echo FAIL
exit $status
