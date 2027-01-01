#!/usr/bin/env bash
# Runs churn in Blood and in Kotlin with the same arguments and compares every class and the map.
#
# usage: churn_parity.sh MODES [APK] [SCOPES] [TOUCHED_FROM] [REPACK_TO]     ("-" skips an argument)
#   BLOOD_BIN  the runner to test (default build/churnrt); build it with:
#              blood build churnrt.main --release -o build/churnrt
#   SEED       default 7.  SHOW  differing classes to print, default 2.
# Kotlin results are cached under build/ref, so only the first run of a case is slow.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.blood/bin:$PATH"
modes=$1; apk=${2:--}; scopes=${3:--}; touched=${4:--}; repack=${5:--}
[ "$apk" = - ] && apk=/Volumes/realme/Dev/morphe/downloads/youtube-music-8.51.51.apk
bin=${BLOOD_BIN:-build/churnrt}; seed=${SEED:-7}
[ -f build/dexscope.jar ] || { echo "missing reference: blood/build/dexscope.jar (the last Kotlin build of dexscope, which git does not track)" >&2; exit 1; }
key=$(printf '%s|' "$modes" "$apk" "$scopes" "$touched" "$repack" "$seed" | shasum | cut -c1-12)
ref=$PWD/build/ref/$key; mkdir -p build/ref
out=$(mktemp -d "${TMPDIR:-/tmp}/churn.XXXXXX"); trap 'rm -rf "$out"' EXIT
if [ ! -f "$ref.txt" ]; then
  java -Xmx4g -cp build/dexscope.jar tests/ChurnReference.java churn "$apk" "$ref.$$.apk" "$ref.$$.map" "$seed" "$modes" "$scopes" "$touched" "$repack" > "$ref.$$.txt"
  mv "$ref.$$.apk" "$ref.apk"; mv "$ref.$$.map" "$ref.map"; mv "$ref.$$.txt" "$ref.txt"
fi
status=0
start=$(python3 -c 'import time;print(time.time())')
"$bin" churn "$apk" "$out/o.apk" "$out/map" "$seed" "$modes" "$scopes" "$touched" "$repack" | tee "$out/log"
python3 -I - "$ref.txt" "$out/log" "$ref.map" "$out/map" "$start" <<'P' || status=1
import json, sys, time
ref = json.loads(open(sys.argv[1]).readline())
got = dict(p.split("=") for p in open(sys.argv[2]).read().split())
want = {"classes": ref["mutated_classes"], "methods": ref["mutated_methods"], **ref["counts"],
        "unresolved": ref["unresolved_references"], "invalid": ref["invalid_registers"]}
bad = {k: (v, got.get(k)) for k, v in want.items() if got.get(k) != str(v)}
print(f"time: blood {time.time() - float(sys.argv[5]):.2f}s, kotlin {ref['duration_ms'] / 1000:.2f}s")
print("counts:", "same" if not bad else f"DIFFER (kotlin, blood): {bad}")
a, b = (json.load(open(p)) for p in sys.argv[3:5])
diff = [k for k in a if a[k] != b.get(k)] + [k for k in b if k not in a]
print("map:", "same" if not diff else f"DIFFERS in {diff}")
for k in diff[:2]:
    x, y = a.get(k), b.get(k)
    if isinstance(x, dict) and isinstance(y, dict):
        ks = [q for q in {**x, **y} if x.get(q) != y.get(q)][:3]
        print("  ", k, len(x), len(y), {q: (x.get(q), y.get(q)) for q in ks})
    else:
        print("  ", k, str(x)[:300], "|", str(y)[:300])
sys.exit(bool(bad or diff))
P
java -Xmx4g -cp build/dexscope.jar tests/CompareApks.java --no-debug "$ref.apk" "$out/o.apk" "${SHOW:-2}" || status=1
[ $status = 0 ] && echo PASS || echo FAIL
exit $status
