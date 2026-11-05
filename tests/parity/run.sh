#!/usr/bin/env bash
# Starts the JVM and native dexscope daemons on harness-owned sockets, runs
# parity.py against both, then shuts both down. Arguments are passed to
# parity.py (for example --filter SUBSTR or --cases FILE).
#
# Environment overrides:
#   DEXSCOPE_JAR  JVM daemon jar (default: build/libs/dexscope-0.1.0.jar)
#   NATIVE_BIN    native daemon binary (default: client-native/target/release/client-native)
#   DSP_SOCK_PREFIX  socket path prefix (default: /tmp/dsp), unique per concurrent run
#   NATIVE_CMD    shell command that starts the native daemon instead of NATIVE_BIN,
#                 e.g. 'java -Xmx4g -jar "$DEXSCOPE_JAR" server --socket /tmp/dsp-nat.sock --persistent'

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

# DSP_SOCK_PREFIX lets several harness runs share a machine: each run needs its own prefix,
# for example DSP_SOCK_PREFIX=/tmp/dsp-smali.
DSP_SOCK_PREFIX="${DSP_SOCK_PREFIX:-/tmp/dsp}"
JVM_SOCK="$DSP_SOCK_PREFIX-jvm.sock"
NAT_SOCK="$DSP_SOCK_PREFIX-nat.sock"
# The native daemon names its JVM sidecar socket "<--socket>.jvm".
NAT_SIDECAR_SOCK="$NAT_SOCK.jvm"
DEXSCOPE_JAR="${DEXSCOPE_JAR:-$REPO/build/libs/dexscope-0.1.0.jar}"
NATIVE_BIN="${NATIVE_BIN:-$REPO/client-native/target/release/client-native}"
YT_APK=/Volumes/realme/Dev/morphe/downloads/youtube-20.51.39.apk
YTM_APK=/Volumes/realme/Dev/morphe/downloads/youtube-music-8.51.51.apk
# youtube-music-8.47.56.apk is a split bundle with no DEX in the outer archive, so it answers NO_DEX.
# Cases that test that error row use ${YTMSPLIT}; ${YTM} is a full APK with classes*.dex.
YTMSPLIT_APK=/Volumes/realme/Dev/morphe/downloads/youtube-music-8.47.56.apk
# FIX is a tiny generated APK (see fixtures/make-fixture.sh) with Compose, Kotlin $default, wide-parameter and
# huge-frame methods that the YouTube APKs lack; the analyze_registers cases use it.
FIX_APK="$HERE/fixtures/registers.apk"
# FIX2 is fixtures/opcodes.apk (see fixtures/make-opcodes.sh): switches, enum switch maps, throw-verification-error and
# encoded static values. Its Lfix/Poly; class holds opcodes 0xfa-0xff, where native intentionally diverges from the JVM;
# no case may touch it.
FIX2_APK="$HERE/fixtures/opcodes.apk"

PING='{"id":"1","cmd":"ping"}'
SHUTDOWN='{"id":"1","cmd":"shutdown"}'

# rpc SOCKET LINE TIMEOUT_SECONDS: sends one request line, prints the response.
RPC_SRC='
import socket, sys
conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
conn.settimeout(float(sys.argv[3]))
conn.connect(sys.argv[1])
conn.sendall(sys.argv[2].encode("utf-8") + b"\n")
conn.shutdown(socket.SHUT_WR)
out = b""
chunk = conn.recv(65536)
while chunk:
    out += chunk
    chunk = conn.recv(65536)
sys.stdout.buffer.write(out)
'
rpc() {
  python3 -I -c "$RPC_SRC" "$1" "$2" "$3"
}

for path in "$YT_APK" "$YTM_APK" "$YTMSPLIT_APK" "$FIX_APK" "$FIX2_APK"; do
  if [ ! -f "$path" ]; then
    echo "missing APK: $path" >&2
    exit 1
  fi
done
if [ ! -f "$DEXSCOPE_JAR" ]; then
  echo "missing jar: $DEXSCOPE_JAR (set DEXSCOPE_JAR)" >&2
  exit 1
fi
if [ -z "${NATIVE_CMD:-}" ] && [ ! -x "$NATIVE_BIN" ]; then
  echo "missing native binary: $NATIVE_BIN (build it, or set NATIVE_BIN or NATIVE_CMD)" >&2
  exit 1
fi

# Refuse to touch a socket that something still answers on; remove stale ones.
for sock in "$JVM_SOCK" "$NAT_SOCK" "$NAT_SIDECAR_SOCK"; do
  if [ -e "$sock" ]; then
    if rpc "$sock" "$PING" 2 >/dev/null 2>&1; then
      echo "a daemon is already listening on $sock; stop it first" >&2
      exit 1
    fi
  fi
  rm -f "$sock" "$sock.lock"
done

# Fresh HOME so no user index or cache is touched.
TMP_ROOT="/private/tmp/claude-$(id -u)"
mkdir -p "$TMP_ROOT" || exit 1
RUN_DIR="$(mktemp -d "$TMP_ROOT/dsp-parity.XXXXXX")" || exit 1
# One HOME per daemon so the two never share an index or cache.
JVM_HOME="$RUN_DIR/home-jvm"
NAT_HOME="$RUN_DIR/home-nat"
mkdir -p "$JVM_HOME" "$NAT_HOME"
# Java ignores HOME for its cache, so the persistent index would leak in from ~/.cache/dexscope.
# A fresh index home plus a one-byte quota keeps every index build from completing, so the JVM
# always answers from its in-memory path and the reference output does not depend on cache state.
JVM_INDEX_HOME="$RUN_DIR/index-jvm"
NAT_INDEX_HOME="$RUN_DIR/index-nat"
mkdir -p "$JVM_INDEX_HOME" "$NAT_INDEX_HOME"

# The Rust daemon starts its JVM sidecar via DEXSCOPE_SERVER_BIN (or $HOME/.local/bin
# or $HOME/.cache, which are empty here), so point it at a wrapper around the jar.
SIDECAR_WRAPPER="$RUN_DIR/bin/dexscope-server"
mkdir -p "$RUN_DIR/bin"
cat > "$SIDECAR_WRAPPER" <<'EOF'
#!/bin/sh
exec java -Xmx4g -jar "$DEXSCOPE_JAR" "$@"
EOF
chmod +x "$SIDECAR_WRAPPER"

PIDS=""
JVM_PID=""
NAT_PID=""

stop_daemons() {
  for sock in "$JVM_SOCK" "$NAT_SOCK" "$NAT_SIDECAR_SOCK"; do
    if [ -S "$sock" ]; then
      rpc "$sock" "$SHUTDOWN" 10 >/dev/null 2>&1
    fi
  done
  local end=$((SECONDS + 15)) pid alive
  while [ "$SECONDS" -lt "$end" ]; do
    alive=0
    for pid in $PIDS; do
      if kill -0 "$pid" 2>/dev/null; then alive=1; fi
    done
    if [ "$alive" -eq 0 ]; then break; fi
    sleep 1
  done
  for pid in $PIDS; do kill "$pid" 2>/dev/null; done
  sleep 1
  for pid in $PIDS; do kill -9 "$pid" 2>/dev/null; done
  # Catch children such as a native-spawned sidecar that outlived its parent.
  for sock in "$JVM_SOCK" "$NAT_SOCK" "$NAT_SIDECAR_SOCK"; do
    pkill -f -- "--socket $sock" 2>/dev/null
  done
  rm -f "$JVM_SOCK" "$NAT_SOCK" "$NAT_SIDECAR_SOCK"
  rm -f "$JVM_SOCK.lock" "$NAT_SOCK.lock" "$NAT_SIDECAR_SOCK.lock"
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_daemons
  if [ "$status" -eq 0 ]; then
    rm -rf "$RUN_DIR"
  else
    echo "daemon logs kept in $RUN_DIR" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

env HOME="$JVM_HOME" DEXSCOPE_INDEX_HOME="$JVM_INDEX_HOME" DEXSCOPE_INDEX_MAX_BYTES=1 \
  java -Xmx4g -jar "$DEXSCOPE_JAR" server --socket "$JVM_SOCK" --persistent \
  >"$RUN_DIR/jvm.log" 2>&1 &
JVM_PID=$!
PIDS="$PIDS $JVM_PID"

(
  cd "$REPO" || exit 1
  export HOME="$NAT_HOME" DEXSCOPE_JAR
  # The native daemon's JVM sidecar gets the same no-index setup as the reference daemon.
  export DEXSCOPE_INDEX_HOME="$NAT_INDEX_HOME" DEXSCOPE_INDEX_MAX_BYTES=1
  export DEXSCOPE_SERVER_BIN="${DEXSCOPE_SERVER_BIN:-$SIDECAR_WRAPPER}"
  if [ -n "${NATIVE_CMD:-}" ]; then
    exec sh -c "$NATIVE_CMD"
  else
    exec "$NATIVE_BIN" server --socket "$NAT_SOCK" --persistent
  fi
) >"$RUN_DIR/native.log" 2>&1 &
NAT_PID=$!
PIDS="$PIDS $NAT_PID"

DEADLINE=$((SECONDS + 60))
ready=0
while [ "$SECONDS" -lt "$DEADLINE" ]; do
  if rpc "$JVM_SOCK" "$PING" 2 >/dev/null 2>&1 && rpc "$NAT_SOCK" "$PING" 2 >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$JVM_PID" 2>/dev/null; then
    echo "JVM daemon exited during startup; see $RUN_DIR/jvm.log" >&2
    exit 1
  fi
  if ! kill -0 "$NAT_PID" 2>/dev/null; then
    echo "native daemon exited during startup; see $RUN_DIR/native.log" >&2
    exit 1
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "timed out after 60s waiting for both daemons to answer ping" >&2
  exit 1
fi

PARITY_ARGS=(--jvm-socket "$JVM_SOCK" --native-socket "$NAT_SOCK" --apk "YT=$YT_APK" --apk "YTM=$YTM_APK" \
  --apk "YTMSPLIT=$YTMSPLIT_APK" --apk "FIX=$FIX_APK" --apk "FIX2=$FIX2_APK")
HAS_CASES=0
for arg in "$@"; do
  case "$arg" in
    --cases|--cases=*) HAS_CASES=1 ;;
  esac
done
if [ "$HAS_CASES" -eq 0 ]; then
  for file in "$HERE"/cases/*.jsonl; do
    PARITY_ARGS+=(--cases "$file")
  done
fi

python3 -I "$HERE/parity.py" "${PARITY_ARGS[@]}" "$@"
exit $?
