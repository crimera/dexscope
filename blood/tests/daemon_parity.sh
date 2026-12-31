#!/usr/bin/env bash
# Compares the responses of the Rust daemon and the Blood daemon byte by byte.
#
# Known difference: the Rust daemon forwards jadx, churn, and hook_diff to a Java daemon. The Blood one
# has no jadx and answers that the client runs the other two. No case covers them.
#
# usage: daemon_parity.sh [--cases FILE]... [--filter TEXT]
#
#   RUST_BIN     the reference, the last Rust build (default blood/build/dexscope-rust, which git does not track)
#   BLOOD_BIN    the binary to test (default blood/build/dexscope; build one of your own to try a private copy)
#   SOCK_PREFIX  path prefix of the sockets (default: unique per run)
#   KEEP=1       leave the run's directory, with both daemon logs, in place

here="$(cd "$(dirname "$0")" && pwd)"
parity="$here/parity"
rust="${RUST_BIN:-$here/../build/dexscope-rust}"
blood="${BLOOD_BIN:-$here/../build/dexscope}"
prefix="${SOCK_PREFIX:-/tmp/dsb-$$}"
downloads=/Volumes/realme/Dev/morphe/downloads
run="$(mktemp -d "/tmp/dsb-run.XXXXXX")" || exit 1

[ -x "$rust" ] || { echo "missing reference: $rust (the last Rust build of dexscope; set RUST_BIN to use another copy)" >&2; exit 1; }
[ -x "$blood" ] || { echo "missing binary: $blood (build it, or set BLOOD_BIN)" >&2; exit 1; }

pids=()
cleanup() {
  status=$?
  trap - EXIT INT TERM
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    alive=0
    for pid in "${pids[@]}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
    [ "$alive" = 0 ] && break
    sleep 0.3
  done
  for pid in "${pids[@]}"; do kill -9 "$pid" 2>/dev/null; done
  # The Rust daemon's sidecar outlives it, if a case of your own started one.
  pkill -f -- "--socket $prefix-rust.sock.jvm" 2>/dev/null
  rm -f "$prefix"-rust.sock* "$prefix"-blood.sock*
  if [ -n "${KEEP:-}" ]; then echo "logs in $run" >&2; else rm -rf "$run"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start() { # NAME BINARY
  mkdir -p "$run/$1"
  env -u DEXSCOPE_SOCKET -u DEXSCOPE_JVM_SERVER HOME="$run/$1" \
    DEXSCOPE_INDEX_HOME="$run/$1/index" DEXSCOPE_INDEX_MAX_BYTES=1 \
    "$2" server --socket "$prefix-$1.sock" --persistent >"$run/$1.log" 2>&1 &
  pids+=($!)
}
start rust "$rust"
start blood "$blood"
for name in rust blood; do
  for _ in $(seq 100); do [ -S "$prefix-$name.sock" ] && break; sleep 0.05; done
  [ -S "$prefix-$name.sock" ] || { echo "the $name daemon did not start:" >&2; cat "$run/$name.log" >&2; exit 1; }
done

args=()
case " $* " in
  *" --cases"*) ;;
  *) for file in "$parity"/cases/*.jsonl; do args+=(--cases "$file"); done ;;
esac
python3 -I "$parity/parity.py" --jvm-socket "$prefix-rust.sock" --native-socket "$prefix-blood.sock" \
  --apk "YT=$downloads/youtube-20.51.39.apk" --apk "YTM=$downloads/youtube-music-8.51.51.apk" \
  --apk "YTMSPLIT=$downloads/youtube-music-8.47.56.apk" --apk "FIX=$parity/fixtures/registers.apk" \
  --apk "FIX2=$parity/fixtures/opcodes.apk" "${args[@]}" "$@" | sed -E 's/^( *)jvm(:| )/\1rust\2/'
status=${PIPESTATUS[0]}
kill -0 "${pids[1]}" 2>/dev/null || { echo "the Blood daemon died:" >&2; tail -5 "$run/blood.log" >&2; status=1; }
exit "$status"
