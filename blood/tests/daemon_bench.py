#!/usr/bin/env python3
"""Times requests to the daemons of several binaries, taking turns, and checks that their answers match.

usage: daemon_bench.py [--runs N] APK OTHER_APK BIN [BIN ...]

Reports medians of start-up, small and large answers, twelve clients at once, and the memory of the whole daemon.
"""
import ctypes, json, os, shutil, socket, statistics, subprocess, sys, tempfile, threading, time

args = sys.argv[1:]
RUNS = int(args.pop(0)) if args[0] == "--runs" and args.pop(0) else 200
APK, OTHER, *BINS = args
root = os.path.realpath(tempfile.mkdtemp(prefix="dsb", dir="/tmp"))


def footprint(pid):
    """MB of memory macOS charges to a process and its children."""
    info = (ctypes.c_uint64 * 64)()
    ctypes.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage(pid, 0, ctypes.byref(info))
    children = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    return info[9] / 1e6 + sum(footprint(int(c)) for c in children)


def ask(sock, cmd, **a):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(sock)
        s.sendall(json.dumps({"id": "1", "cmd": cmd, "args": a}).encode() + b"\n")
        s.shutdown(socket.SHUT_WR)
        out = []
        while chunk := s.recv(1 << 20):
            out.append(chunk)
    return b"".join(out)


def start(binary, n):
    """Starts a daemon and returns it with the milliseconds until it answered its first request."""
    sock = f"{root}/{n}.sock"
    began = time.perf_counter()
    p = subprocess.Popen([binary, "server", "--socket", sock, "--persistent", "--max-cached-apks", "4"], env={"HOME": root, "PATH": "/usr/bin:/bin"},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while True:
        try:
            ask(sock, "ping")
            return p, sock, (time.perf_counter() - began) * 1e3
        except OSError:
            time.sleep(0.0005)


def stop(p, sock):
    ask(sock, "shutdown")
    p.wait(10)


def timed(f):
    began = time.perf_counter()
    out = f()
    return (time.perf_counter() - began) * 1e3, out


rows = {}
note = lambda name, b, value: rows.setdefault(name, {}).setdefault(b, []).append(value)
for _ in range(15):
    for n, b in enumerate(BINS):
        p, sock, ms = start(b, f"s{n}")
        note("start and first ping", b, ms)
        stop(p, sock)
live = [(b, *start(b, n)[:2]) for n, b in enumerate(BINS)]
try:
    time.sleep(0.3)
    for b, p, _ in live:
        note("MB idle", b, footprint(p.pid))
    # The big answers list 10,000 instructions of each APK.
    grep = {"package": "com.google", "pattern": "invoke", "limit": 10000}
    copies = [f"{root}/{i}.apk" for i in range(4)]
    for copy in copies:
        shutil.copyfile(OTHER, copy)
    cases = [
        ("ping", RUNS * 2, "ping", {}),
        ("small answer", RUNS * 2, "search_classes", {"apk": APK, "query": "FamilyActivity", "limit": 5}),
        ("one big answer", RUNS // 4, "grep_insns", {"apk": APK, **grep}),
        ("four big answers in one", RUNS // 8, "grep_insns", {"apks": copies, **grep}),
    ]
    for b, p, sock in live:
        note("first command", b, timed(lambda: ask(sock, cases[1][2], **cases[1][3]))[0])
    sizes = {}
    for name, runs, cmd, a in cases:
        for _ in range(runs):
            answers = set()
            for b, _, sock in live:
                ms, out = timed(lambda: ask(sock, cmd, **a))
                note(name, b, ms)
                answers.add(out)
                sizes[name] = len(out)
            if len(answers) != 1:
                raise SystemExit(f"{name}: answers differ: {[x[:200] for x in answers]}")
    for _ in range(10):
        for b, _, sock in live:
            def client():
                for _ in range(RUNS // 10):
                    ask(sock, cases[1][2], **cases[1][3])
            def together():
                ts = [threading.Thread(target=client) for _ in range(12)]
                [t.start() for t in ts]
                [t.join() for t in ts]
            note("12 clients, each request", b, timed(together)[0] / (RUNS // 10 * 12))
    for b, p, sock in live:
        ask(sock, "trim_cache")
        ask(sock, "search_classes", apk=APK, limit=1, query="a")
        ask(sock, "search_classes", apk=OTHER, limit=1, query="a")
        note("MB with two APKs", b, footprint(p.pid))
        ask(sock, "trim_cache")
        time.sleep(0.2)
        note("MB after trim", b, footprint(p.pid))
finally:
    for _, p, sock in live:
        stop(p, sock)
    shutil.rmtree(root, ignore_errors=True)
print("answers:", ", ".join(f"{n} {s} bytes" for n, s in sizes.items()))
for name, by in rows.items():
    print(f"{name:26}" + "".join(f"{statistics.median(by[b]):10.3f}" for b in BINS))
print("binaries:", *BINS)
