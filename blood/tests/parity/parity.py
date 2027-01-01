#!/usr/bin/env python3
"""Compares the replies of two dexscope daemons: the reference ("jvm") and the one to test ("native").

../daemon_parity.sh starts both and runs this. Today the reference is the last Rust build.
Each case is sent to both sockets in compact and json format and the raw
response bytes are compared. Run with `python3 -I` (stdlib only).
"""

import argparse
import difflib
import itertools
import json
import re
import socket
import sys
import time

TIMEOUT_SECONDS = 600
FORMATS = ("compact", "json")
PLACEHOLDER = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
DIFF_LINE_LIMIT = 40
CONTEXT_BYTES = 40


class UsageError(Exception):
    """A case file or argument is malformed; the run aborts with exit 2."""


class CaseError(Exception):
    """One case/format cannot be prepared; it is reported as a failure."""


def parse_apk_arg(value):
    name, separator, path = value.partition("=")
    if not separator or not re.fullmatch(r"[A-Za-z0-9_]+", name) or not path:
        raise argparse.ArgumentTypeError("expected NAME=PATH, NAME made of letters, digits, or underscores")
    return name, path


def load_cases(path):
    cases = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            text = line.strip()
            if not text:
                continue
            try:
                case = json.loads(text)
            except ValueError as error:
                raise UsageError(f"{path}:{number}: invalid JSON: {error}")
            if not isinstance(case, dict) or not isinstance(case.get("name"), str) \
                    or not (isinstance(case.get("request"), dict) != isinstance(case.get("raw"), str)):
                raise UsageError(f'{path}:{number}: each line needs "name" (string) and exactly one of '
                                 '"request" (object) or "raw" (string)')
            normalize = case.get("normalize", [])
            if not isinstance(normalize, list) or any(
                not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(s, str) for s in pair)
                for pair in normalize
            ):
                raise UsageError(f'{path}:{number}: "normalize" must be a list of [from, to] string pairs')
            cases.append(case)
    return cases


def substitute(value, apks):
    """Replaces ${NAME} placeholders in every string of the request."""
    if isinstance(value, str):
        def replace(match):
            name = match.group(1)
            if name not in apks:
                raise CaseError(f"unresolved placeholder ${{{name}}} (pass --apk {name}=PATH)")
            return apks[name]
        return PLACEHOLDER.sub(replace, value)
    if isinstance(value, list):
        return [substitute(item, apks) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, apks) for key, item in value.items()}
    return value


def apply_normalize(raw, pairs):
    for old, new in pairs:
        raw = raw.replace(old.encode("utf-8"), new.encode("utf-8"))
    return raw


def send(socket_path, payload):
    """Writes one request line, half-closes the socket, and reads to EOF."""
    started = time.monotonic()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(TIMEOUT_SECONDS)
        conn.connect(socket_path)
        conn.sendall(payload + b"\n")
        conn.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks), time.monotonic() - started


def parse_json(raw):
    """Returns (True, value) for a JSON document, otherwise (False, None)."""
    try:
        return True, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, None


def canonical(value, sort_keys):
    return json.dumps(value, sort_keys=sort_keys, separators=(",", ":"), ensure_ascii=False)


def json_note(jvm_raw, native_raw):
    jvm_ok, jvm_value = parse_json(jvm_raw)
    native_ok, native_value = parse_json(native_raw)
    if not (jvm_ok and native_ok):
        return "not valid JSON on one or both sides"
    if canonical(jvm_value, True) != canonical(native_value, True):
        return "structural difference"
    if canonical(jvm_value, False) != canonical(native_value, False):
        return "keys/values identical, key order differs"
    return "keys/values identical, formatting differs"


def display_lines(raw, fmt):
    text = raw.decode("utf-8", errors="backslashreplace")
    if fmt == "json":
        ok, value = parse_json(raw)
        if ok:
            text = json.dumps(value, indent=2, ensure_ascii=False)
    return text.splitlines()


def first_difference(jvm_raw, native_raw):
    limit = min(len(jvm_raw), len(native_raw))
    index = next((i for i in range(limit) if jvm_raw[i] != native_raw[i]), limit)
    start = max(0, index - CONTEXT_BYTES)
    end = index + CONTEXT_BYTES

    def excerpt(raw):
        return raw[start:end].decode("utf-8", errors="backslashreplace")

    return (
        f"first difference at byte {index} (jvm {len(jvm_raw)} bytes, native {len(native_raw)} bytes):\n"
        f"  jvm:    ...{excerpt(jvm_raw)!r}\n"
        f"  native: ...{excerpt(native_raw)!r}"
    )


REPEAT = re.compile(r"\$\{REPEAT:(.):(\d+)\}")


def raw_payload(raw, fmt, apks):
    """A "raw" case line is sent verbatim; only ${FORMAT}, ${REPEAT:c:n} and ${NAME} are expanded."""
    raw = raw.replace("${FORMAT}", fmt)
    raw = REPEAT.sub(lambda match: match.group(1) * int(match.group(2)), raw)
    return substitute(raw, apks).encode("utf-8")


def run_case(case, fmt, apks, jvm_socket, native_socket):
    if "raw" in case:
        payload = raw_payload(case["raw"], fmt, apks)
    else:
        request = substitute(case["request"], apks)
        request["format"] = fmt
        payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
    jvm_raw, jvm_time = send(jvm_socket, payload)
    # ${JVM_SOCK} and ${NAT_SOCK} in normalize pairs stand for this run's sockets (see DSP_SOCK_PREFIX).
    sockets = {"${JVM_SOCK}": jvm_socket, "${NAT_SOCK}": native_socket}
    pairs = [
        [sockets.get(old, old), sockets.get(new, new)] for old, new in case.get("normalize", [])
    ]
    jvm_raw = apply_normalize(jvm_raw, pairs)
    native_raw, native_time = send(native_socket, payload)
    return jvm_raw, native_raw, jvm_time, native_time


def check(case, fmt, apks, args):
    label = f"{case['name']} [{fmt}]"
    try:
        jvm_raw, native_raw, jvm_time, native_time = run_case(
            case, fmt, apks, args.jvm_socket, args.native_socket,
        )
    except CaseError as error:
        print(f"FAIL {label}  error: {error}", flush=True)
        return False
    except OSError as error:
        print(f"FAIL {label}  transport error: {error}", flush=True)
        return False

    timing = f"jvm {jvm_time:.2f}s  native {native_time:.2f}s"
    if not jvm_raw or not native_raw:
        empty = "jvm" if not jvm_raw else "native"
        print(f"FAIL {label}  {timing}  (empty response from {empty})", flush=True)
        return False
    if jvm_raw == native_raw:
        print(f"PASS {label}  {timing}", flush=True)
        return True

    print(f"FAIL {label}  {timing}  ({json_note(jvm_raw, native_raw) if fmt == 'json' else 'bytes differ'})",
          flush=True)
    print(first_difference(jvm_raw, native_raw), flush=True)
    diff = list(difflib.unified_diff(
        display_lines(jvm_raw, fmt), display_lines(native_raw, fmt), "jvm", "native", lineterm="",
    ))
    for line in itertools.islice(diff, DIFF_LINE_LIMIT):
        print(line, flush=True)
    if len(diff) > DIFF_LINE_LIMIT:
        print(f"... {len(diff) - DIFF_LINE_LIMIT} more diff lines not shown", flush=True)
    return False


def build_parser():
    parser = argparse.ArgumentParser(description="Compare the responses of two dexscope daemons byte for byte.")
    parser.add_argument("--jvm-socket", required=True, metavar="PATH", help="socket of the reference daemon")
    parser.add_argument("--native-socket", required=True, metavar="PATH", help="socket of the daemon to test")
    parser.add_argument("--cases", required=True, action="append", metavar="FILE",
                        help="JSON Lines case file; repeat to load several files")
    parser.add_argument("--filter", metavar="SUBSTR", help="only run cases whose name contains SUBSTR")
    parser.add_argument("--apk", action="append", default=[], type=parse_apk_arg, metavar="NAME=PATH",
                        help="value for ${NAME} placeholders in requests; repeatable")
    return parser


def main(argv=None):
    sys.stdout.reconfigure(line_buffering=True)
    args = build_parser().parse_args(argv)
    try:
        cases = [case for path in args.cases for case in load_cases(path)]
    except (UsageError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.filter is not None:
        cases = [case for case in cases if args.filter in case["name"]]
    if not cases:
        print("error: no cases selected", file=sys.stderr)
        return 2

    apks = dict(args.apk)
    print(f"jvm: {args.jvm_socket}  native: {args.native_socket}  cases: {len(cases)}  "
          f"formats: {', '.join(FORMATS)}", flush=True)
    passed = failed = 0
    for case in cases:
        for fmt in FORMATS:
            if check(case, fmt, apks, args):
                passed += 1
            else:
                failed += 1
    print(f"{passed} passed, {failed} failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
