#!/usr/bin/env python3
"""Checks that the daemon gives memory back to macOS when it drops an APK, on a trim and when the cache is full.

usage: daemon_memory.py [BLOOD_BIN]

The APKs are made here: a fixture's DEX with 48 MB of data behind it, which is still a valid DEX file. Without
MallocLargeCache=0 (see `restart_without_block_cache`) macOS keeps every dropped buffer and each check fails.
The default binary is blood/build/dexscope.
"""
import ctypes, json, os, socket, subprocess, sys, tempfile, time, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../build/dexscope"))
FIXTURE = os.path.join(HERE, "parity/fixtures/opcodes.apk")
SIZE = 48  # MB of DEX data in each APK
SLACK = 16  # MB the daemon may hold on top of what is open
if sys.platform != "darwin":
    raise SystemExit("daemon_memory.py measures macOS memory; nothing to check here")


def footprint(pid):
    """MB of memory macOS charges to the daemon and its worker, from `proc_pid_rusage`."""
    workers = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    if len(workers) != 1:
        raise SystemExit(f"the daemon has {len(workers)} workers")
    return process_footprint(pid) + process_footprint(int(workers[0]))


def process_footprint(pid):
    info = (ctypes.c_uint64 * 64)()
    if ctypes.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage(pid, 0, ctypes.byref(info)) != 0:
        raise SystemExit("cannot read the daemon's memory")
    return info[9] / 1e6  # ri_phys_footprint, after the 16-byte UUID and seven counters


def ask(path, cmd, **args):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(path)
        s.sendall(json.dumps({"id": "1", "cmd": cmd, "format": "json", "args": args}).encode() + b"\n")
        s.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := s.recv(1 << 20):
            out += chunk
    reply = json.loads(out)
    if not reply["ok"]:
        raise SystemExit(f"{cmd} failed: {reply}")


with tempfile.TemporaryDirectory(prefix="dsm", dir="/tmp") as root:
    root = os.path.realpath(root)
    with zipfile.ZipFile(FIXTURE) as z:
        dex = z.read("classes.dex")
    apks = [f"{root}/{i}.apk" for i in range(3)]
    for apk in apks:
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", dex + os.urandom(SIZE * 1000000))
    sock = f"{root}/d.sock"
    env = {"PATH": "/usr/bin:/bin", "HOME": root, "USER": "u"}
    daemon = subprocess.Popen([BIN, "server", "--socket", sock, "--persistent", "--max-cached-apks", "2"], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    failed = 0
    try:
        for _ in range(100):
            try:
                ask(sock, "ping")
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise SystemExit("the daemon did not start")
        idle = footprint(daemon.pid)
        print(f"idle: {idle:.1f} MB")
        steps = [("one APK", apks[0], 1), ("two APKs", apks[1], 2), ("a third, one dropped", apks[2], 2), ("trim", None, 0),
                 ("an APK after the trim", apks[0], 1), ("second trim", None, 0), ("a map of two APKs", apks[:2], 2), ("third trim", None, 0)]
        for name, apk, cached in steps:
            if isinstance(apk, list):
                ask(sock, "map_classes", old_apk=apk[0], new_apk=apk[1], all=True)
            elif apk:
                ask(sock, "search_classes", apk=apk, limit=1, query="fix")
            else:
                ask(sock, "trim_cache")
            held = footprint(daemon.pid) - idle
            good = cached * SIZE - SLACK < held < cached * SIZE + SLACK
            failed += not good
            print(f"{'ok' if good else 'FAIL':4} {name}: {held:.0f} MB over idle, {cached * SIZE} MB of DEX data open")
    finally:
        daemon.kill()
        daemon.wait()
print(f"{len(steps) - failed} passed, {failed} failed")
sys.exit(1 if failed else 0)
