#!/usr/bin/env python3
"""Crashes the daemon's worker in many ways and checks that only the request to blame notices.

usage: daemon_crash.py [CRASHRT CLIENT] [-v] [-k TEXT]

CRASHRT is the daemon with commands that crash it (blood build crashrt.main --release -o build/crashrt), which the
release binary does not have. CLIENT is blood/build/dexscope. The APKs are the ones daemon_parity.sh uses.
"""
import glob, json, os, re, shutil, signal, socket, statistics, subprocess, sys, tempfile, threading, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
only = args[args.index("-k") + 1] if "-k" in args else ""
args = [a for a in (args[:args.index("-k")] if "-k" in args else args) if a != "-v"]
CRASHRT, CLIENT = [os.path.abspath(a) for a in args] or [os.path.join(HERE, "../build", n) for n in ("crashrt", "dexscope")]
YT, YTM = (f"/Volumes/realme/Dev/morphe/downloads/{n}.apk" for n in ("youtube-20.51.39", "youtube-music-8.51.51"))
BLAMED = b"ERR 500 INTERNAL_ERROR: Request failed unexpectedly: "
STALLED = b"ERR 400 UNKNOWN_COMMAND"
GREP = {"package": "com.google", "pattern": "invoke", "limit": 10000}
QUIET = [  # requests on two APKs, for the clients that have nothing to do with a crash
    ("search_classes", {"apk": a, "query": q, "limit": 20}) for a in (YT, YTM) for q in ("Activity", "Service")] + [
    ("grep_insns", {"apk": a, **GREP}) for a in (YT, YTM)] + [
    ("find_references", {"apk": a, "target": "Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;"}) for a in (YT, YTM)] + [
    ("manifest", {"apk": a, "type": "xml"}) for a in (YT, YTM)] + [("search_classes", {"apk": YT, "query": "Main", "limit": 5, "hints": True})]


class Daemon:
    def __init__(self, **env):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="dsc", dir="/tmp"))
        self.sock, self.log = f"{self.root}/s", f"{self.root}/log"
        self.env = {"HOME": self.root, "PATH": "/usr/bin:/bin", "USER": "u", "DEXSCOPE_SOCKET": self.sock}
        self.p = subprocess.Popen([CRASHRT, "server", "--socket", self.sock], env={**self.env, "MallocLargeCache": "0", **env},
                                  stdout=subprocess.DEVNULL, stderr=open(self.log, "w"))
        wait_for(lambda: os.path.exists(self.sock))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        died = re.findall(r"blood (?:trap|crash): .* in server:.*", self.text())
        if died and "-v" in sys.argv:
            print(*died, sep="\n")
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        try:
            wait_for(lambda: not self.processes(), 2)
        finally:
            for pid in self.processes():
                os.kill(pid, 9)
            shutil.rmtree(self.root, ignore_errors=True)

    def processes(self):
        out = subprocess.run(["pgrep", "-f", "--", self.sock], capture_output=True, text=True).stdout.split()
        return [int(p) for p in out]

    def worker(self):
        found = []
        wait_for(lambda: found.extend(p for p in self.processes() if p != self.p.pid) or found)
        return found[-1]

    def ask(self, cmd, a=None, fmt="compact", timeout=60, slowly=None):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            s.connect(self.sock)
            s.sendall(json.dumps({"id": "7", "cmd": cmd, "format": fmt, "args": a or {}}).encode() + b"\n")
            s.shutdown(socket.SHUT_WR)
            out = b""
            while chunk := s.recv(1 << 16):
                out += chunk
                if slowly and len(out) > 1500000:
                    slowly()
                    slowly = None
            return out

    def together(self, requests):
        """Sends all requests at once. Returns the answers and the seconds each took."""
        out, times = [None] * len(requests), [0] * len(requests)

        def one(i):
            began = time.time()
            out[i] = self.ask(*requests[i])
            times[i] = time.time() - began

        ts = [threading.Thread(target=one, args=(i,)) for i in range(len(requests))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        return out, times

    def text(self):
        with open(self.log) as f:
            return f.read()

    def deaths(self):
        return self.text().count("Dexscope worker ended: ")


def wait_for(ready, seconds=10):
    end = time.time() + seconds
    while not ready():
        assert time.time() < end, "waited too long"
        time.sleep(0.005)


def check(good, *what):
    assert good, " ".join(str(w)[:400] for w in what)


def blamed(answer, why):
    check(answer.startswith(BLAMED) and why in answer and answer.count(b"\n") == 2, "not blamed:", answer)


def alone():
    with Daemon() as d:
        for cmd, why in (("crash_index", b"index 11 out of bounds for len 1"), ("crash_overflow", b"integer_overflow"),
                         ("crash_assert", b"assertion_failed"), ("crash_stack", b"stack overflow"), ("crash_memory", b"out_of_memory")):
            before = d.deaths()
            blamed(d.ask(cmd), why)
            check(d.deaths() == before + 1, cmd, "ran more than once")
            reply = json.loads(d.ask(cmd, fmt="json"))
            check(reply["id"] == "7" and reply["status"] == 500 and reply["error"]["code"] == "INTERNAL_ERROR", reply)
            check(why.decode() in d.text() and f'"cmd": "{cmd}"' in d.text(), "not in the log")
            check(d.ask("ping") == b"OK 200\nRUNNING\n", "no ping")
        check("crashrt/main.blood:" in d.text(), "no location in the log")


def client():
    with Daemon(CRASH_ON_PING="1") as d:
        p = subprocess.run([CLIENT, "ping"], env=d.env, capture_output=True, text=True)
        check(p.returncode == 1 and "INTERNAL_ERROR" in p.stderr and "out of bounds" in p.stderr, p)
        p = subprocess.run([CLIENT, "ping", "--json"], env=d.env, capture_output=True, text=True)
        check(p.returncode == 1 and json.loads(p.stdout)["error"]["code"] == "INTERNAL_ERROR", p)
        p = subprocess.run([CLIENT, "search-classes", YTM, "--query", "Activity", "--limit", "1"], env=d.env, capture_output=True, text=True)
        check(p.returncode == 0 and "@1 L" in p.stdout, p)


def among_others():
    with Daemon() as d:
        want = [d.ask(*q) for q in QUIET]
        for crash in ("crash_index", "crash_stack"):
            for _ in range(3):
                got, _ = d.together([*QUIET[:6], (crash,), *QUIET[6:]])
                blamed(got.pop(6), b"")
                check(got == want, "answers differ after a crash")


def in_a_row():
    with Daemon() as d:
        want = d.ask(*QUIET[0])
        for _ in range(40):
            blamed(d.ask("crash_index"), b"")
        check(d.deaths() == 40, "not one crash each")
        got, _ = d.together([("crash_index",)] * 6 + [QUIET[0]] * 6)
        [blamed(g, b"") for g in got[:6]]
        check(got[6:] == [want] * 6, "answers differ")
        check(d.deaths() <= 40 + 1 + 6 + 5, "too many restarts:", d.deaths())


def during_load_and_trim():
    with Daemon() as d:
        want = [d.ask(*q) for q in QUIET[:4]]
        for _ in range(8):
            d.ask("trim_cache")
            got, _ = d.together([*QUIET[:4], ("crash_index",)])
            blamed(got.pop(), b"")
            check(got == want, "answers differ after a crash during a load")
            got, _ = d.together([QUIET[0], ("trim_cache",), ("crash_index",), ("trim_cache",)])
            blamed(got[2], b"")
            check(got[0] == want[0] and got[1] == got[3] == b"OK 200\nCACHE_CLEARED\n", got)


def during_shutdown():
    for command in ("crash_index", "crash_stack", "spin_300"):
        d = Daemon()
        with d:
            d.ask("ping")
            threads = [threading.Thread(target=lambda: quietly(lambda: d.ask(command))) for _ in range(4)]
            [t.start() for t in threads]
            check(d.ask("shutdown", timeout=5) == b"OK 200\nSHUTTING DOWN\n", "no goodbye")
            check(d.p.wait(3) == 0, "status")
            wait_for(lambda: not d.processes(), 1)
            check(not os.path.exists(d.sock), "the socket is still there")
            [t.join() for t in threads]


def quietly(f):
    try:
        f()
    except OSError:
        pass


def killed_worker():
    with Daemon() as d:
        want = [d.ask(*q) for q in QUIET]
        os.kill(d.worker(), signal.SIGKILL)
        check(d.ask(*QUIET[0]) == want[0], "idle worker")
        timer = threading.Timer(0.02, lambda: os.kill(d.worker(), signal.SIGKILL))
        timer.start()
        got, _ = d.together(QUIET)
        check(got == want, "busy worker")
        timer.join()
        d.ask("ping")  # starts a new worker if that one was killed after the last answer
        timer = threading.Timer(0.1, lambda: os.kill(d.worker(), signal.SIGKILL))
        timer.start()
        got = d.ask("spin_1500")
        check(got.startswith(STALLED), "a request that was alone runs again:", got)


def killed_front():
    # More endless commands than the machine has cores, so nothing in the worker's thread pool gets a turn.
    for cmds in ([], [("spin_9999999",)] * 12, [QUIET[4]] * 6):
        d = Daemon()
        with d:
            d.ask("ping")
            for c in cmds:
                threading.Thread(target=lambda c=c: quietly(lambda: d.ask(*c))).start()
            time.sleep(0.3 if cmds else 0)
            check(len(d.processes()) == 2, "processes:", d.processes())
            d.p.kill()
            d.p.wait()
            wait_for(lambda: not d.processes(), 1)


def signals():
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        d = Daemon()
        with d:
            d.ask("ping")
            threading.Thread(target=lambda: quietly(lambda: d.ask("spin_9999999"))).start()
            time.sleep(0.1)
            d.p.send_signal(sig)
            check(d.p.wait(3) == 0, "status")
            wait_for(lambda: not d.processes(), 1)


def half_sent():
    """The worker dies while a client has part of a big answer."""
    with Daemon() as d:
        apk = f"{d.root}/a.apk"
        shutil.copyfile(YTM, apk)
        q = ("grep_insns", {"apks": [YT, apk], **GREP})
        want = d.ask(*q)
        check(len(want) > 4000000, "answer too small:", len(want))

        def crash():
            before = d.deaths()
            crashes.append(threading.Thread(target=lambda: answers.append(d.ask("crash_index"))))
            crashes[0].start()
            wait_for(lambda: d.deaths() > before)

        crashes, answers = [], []
        check(d.ask(*q, slowly=crash) == want, "after a trap")
        crashes[0].join()
        blamed(answers[0], b"")
        check(d.ask(*q, slowly=lambda: os.kill(d.worker(), 9)) == want, "after a kill")

        # The second run gives another answer. The client must get nothing that does not follow from what it has.
        def swap():
            shutil.copyfile(YT, apk)
            os.kill(d.worker(), 9)

        got = d.ask(*q, slowly=swap)
        check(len(got) < len(want) and want.startswith(got), "mixed answers:", got[-300:])
        check(d.ask("ping") == b"OK 200\nRUNNING\n", "no ping")


def slow_others():
    """Slow requests next to a crash run again one by one, but control commands and the crash's answer do not wait long."""
    with Daemon() as d:
        slow = max(d.together([("spin_1000",)])[1])
        done = []
        t = threading.Thread(target=lambda: done.append(d.together([("spin_1000",)] * 4 + [("crash_index",)])))
        t.start()
        time.sleep(0.2)
        while t.is_alive():
            began = time.time()
            check(d.ask("ping") == b"OK 200\nRUNNING\n", "no ping")
            check(time.time() - began < 0.5, "a ping waited")
            time.sleep(0.02)
        (got, times), = done
        blamed(got.pop(), b"")
        check(all(g.startswith(STALLED) for g in got), got)
        check(max(times) < 7 * slow + 1, "took too long:", times)


def full_house():
    """As many requests at once as the daemon takes do not cost it a worker that is well."""
    with Daemon() as d:
        for _ in range(3):
            got, _ = d.together([("spin_300",)] * 12)
            check(all(g.startswith(STALLED) for g in got), got)
        check(d.deaths() == 0, "a worker was lost:", d.text())


def control():
    """Control requests are not blamed for the crashes of others that they run into."""
    with Daemon() as d:
        for crashes in ([("crash_index",)], [("crash_index",), ("crash_overflow",), ("crash_assert",)]):
            for _ in range(30):
                got, _ = d.together([*crashes, *[("trim_cache",), ("ping",)] * 3])
                check(all(g.startswith(BLAMED) for g in got[:len(crashes)]), got)
                check(all(g.startswith(b"OK 200") for g in got[len(crashes):]), got)


def no_start():
    with Daemon(CRASH_AT_START="1") as d:
        for cmd in ("ping", "search_classes", "trim_cache"):
            before = d.text().count("blood trap")
            began = time.time()
            got = d.ask(cmd)
            blamed(got, b"the analysis process did not start: bounds_check")
            check(time.time() - began < 1, "slow")
        check(d.ask("shutdown").startswith(BLAMED), "shutdown")
        check(d.p.wait(3) == 0, "the daemon did not stop")


def recovery():
    with Daemon() as d:
        q = QUIET[0]
        want, calm, after, crash = d.ask(*q), [], [], []
        for _ in range(15):
            for times, request in ((crash, ("crash_index",)), (after, q), (calm, q)):
                began = time.perf_counter()
                got = d.ask(*request)
                times.append((time.perf_counter() - began) * 1e3)
                check(request != q or got == want, "answer")
        m = statistics.median
        print(f"     crash answered in {m(crash):.1f} ms; next command, which opens the APK again, {m(after):.1f} ms; then {m(calm):.1f} ms")


failed = 0
tests = [alone, client, among_others, in_a_row, during_load_and_trim, during_shutdown, killed_worker, killed_front, signals,
         half_sent, slow_others, full_house, control, no_start, recovery]
old = set(glob.glob("/tmp/dexscope-*.sock"))
for test in tests:
    if only not in test.__name__:
        continue
    began = time.time()
    try:
        test()
        print(f"ok   {test.__name__} ({time.time() - began:.1f} s)", flush=True)
    except Exception:
        failed += 1
        print(f"FAIL {test.__name__}: {traceback.format_exc(limit=-3)}", flush=True)
left = {s for s in set(glob.glob("/tmp/dexscope-*.sock")) - old if re.fullmatch(r"/tmp/dexscope-[0-9a-f]{16}\.sock", s)}
if left:
    failed += 1
    print("FAIL sockets left behind:", left)
print(f"{failed} failed")
sys.exit(bool(failed))
