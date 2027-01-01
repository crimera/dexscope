#!/usr/bin/env python3
"""Sends a seeded batch of everyday queries about real apps to the Rust and Blood daemons and compares every byte.

usage: app_parity.py [--seed N] [--count N] [--patterns FILE] APK [OTHER_VERSION]

Targets come from the APK itself, so any app works. PATTERNS holds one regular expression per line.
RUST_BIN and BLOOD_BIN choose the binaries (default blood/build/dexscope-rust, the last
Rust build, which git does not track, and blood/build/dexscope).
"""
import argparse, collections, json, os, random, re, shutil, signal, socket, subprocess, sys, tempfile, time

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=1)
p.add_argument("--count", type=int, default=60)
p.add_argument("--patterns")
p.add_argument("apk")
p.add_argument("other", nargs="?")
o = p.parse_args()
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so that a time limit still stops the daemons
rng = random.Random(o.seed)
here = os.path.dirname(os.path.abspath(__file__))
root = os.path.realpath(tempfile.mkdtemp(prefix="dsa", dir="/tmp"))
bins = {"rust": os.environ.get("RUST_BIN", os.path.join(here, "../build/dexscope-rust")),
        "blood": os.environ.get("BLOOD_BIN", os.path.join(here, "../build/dexscope"))}
if not os.access(bins["rust"], os.X_OK):
    raise SystemExit(f"missing reference: {bins['rust']} (the last Rust build of dexscope; set RUST_BIN to use another copy)")
if not os.access(bins["blood"], os.X_OK):
    raise SystemExit(f"missing binary: {bins['blood']} (build it, or set BLOOD_BIN)")
procs, spent, slowest = {}, collections.Counter(), collections.defaultdict(lambda: [0, 0])


def start(name):
    home = os.path.join(root, name)
    os.mkdir(home)
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "USER": "u"}
    procs[name] = subprocess.Popen([bins[name], "server", "--socket", f"{root}/{name}.sock", "--persistent"], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            send(name, {"cmd": "ping"})
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"{name} did not start")


def send(name, request):
    began = time.monotonic()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(120)
        s.connect(f"{root}/{name}.sock")
        s.sendall(json.dumps(request).encode() + b"\n")
        s.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := s.recv(1 << 20):
            out += chunk
    return out, time.monotonic() - began


same, differ, errors = collections.Counter(), [], collections.Counter()


def ask(cmd, fmt="compact", **args):
    if "apks" not in args and "source_apk" not in args:
        args = {"apk": o.apk, **args}
    request = {"id": "1", "cmd": cmd, "format": fmt, "args": args}
    replies = {}
    for name in bins:
        try:
            reply, took = send(name, request)
        except OSError as e:
            reply, took = f"<{e}>".encode(), 0
        if procs[name].poll() is not None:
            raise SystemExit(f"{name} daemon DIED on {json.dumps(request)}")
        replies[name] = reply.replace(f"{root}/{name}.sock".encode(), b"SOCK")
        spent[name] += took
        slowest[cmd][name == "blood"] += took
    if replies["rust"] == replies["blood"] and replies["rust"]:
        same[cmd] += 1
        errors[cmd] += replies["rust"].startswith((b"ERR", b'{"id":"1","ok":false'))
    else:
        differ.append((request, replies))
    return replies["rust"].decode("utf-8", "replace")


def both(cmd, **args):
    ask(cmd, "json", **args)
    return ask(cmd, **args)


try:
    for name in bins:
        start(name)
    classes = []
    for offset in rng.sample(range(0, 30000), 8):
        classes += re.findall(r"(?:class|interface|enum) (L[^; ]+;)", ask("search_classes", query="/", offset=offset, limit=100))
    classes += re.findall(r"(L[^; ]+;)", ask("search_classes", query="Activity", limit=100))[:40]
    rng.shuffle(classes)
    methods, fields = [], []
    for c in classes[:o.count]:
        body = both("inspect_class", **{"class": c, "limit": 100})
        methods += [m if m.startswith("L") else f"{c}->{m}" for m in re.findall(r"((?:L[^;\s]+;->)?[\w$<>-]+\([^)\s]*\)\[*(?:[VZBSCIJFD]|L[^;\s]+;))", body)][:3]
        both("smali", **{"class": c})
        for cmd in ("introspect_data_class", "ctor_fields", "enum", "verify_class"):
            ask(cmd, rng.choice(["compact", "json"]), **{"class": c})
    rng.shuffle(methods)
    strings = set()
    for m in methods[:o.count]:
        body = both("inspect_method", method=m)
        strings.update(re.findall(r'const-string(?:/jumbo)? \w+, "([^"\\]{4,40})"', body))
        fields += re.findall(r"(L[^;\s]+;->[\w$]+):", body)[:1]
        both("find_references", target=m, direction="incoming", limit=20)
        ask("find_references", target=m, direction="outgoing", limit=20, hints=True)
        ask("find_references", "json", target=m, direction="incoming", depth=3)
        ask("analyze_registers", method=m)
        ask("analyze_registers", "json", method=m, mode="sound", liveness=True, exclude_registers=[], exclude_registers_raw=[])
        ask("verify_method", method=m)
        ask("verify_hook", method=m, expect=["invoke-.*", "return"])
        ask("trace_arg", method=m, register=0, at_index=2)
        if o.other:
            both("diff_methods", source_apk=o.apk, target_apk=o.other, source_method=m, target_method=m)
    for f in fields[:20]:
        both("find_references", target=f, kind="field", direction="incoming", limit=20)
    strings = rng.sample(sorted(strings), min(25, len(strings)))
    for s in strings:
        both("search_anchors", kind="string", anchor=s, limit=20)
        both("dry_run_fingerprint", apks=[o.apk] + ([o.other] if o.other else []), strings=[s], explain=True)
        ask("find_text", text=s)
        if o.other:
            ask("check_anchor_stability", anchor=s, kind="string", apks=[o.apk, o.other])
    for n in (0, 1, 255, 0x7f0b0001, 1000, -1):
        both("search_anchors", kind="integer", anchor=str(n), limit=20)
    for t in ("Log in", "Download", "follow", "Settings"):
        both("find_text", text=t)
    for color in ("#000000", "#FF1D9BF0", "#fff"):
        both("search_color", color=color, limit=20)
    for t in ("package", "activities", "services", "receivers", "schemes", "xml"):
        both("manifest", type=t)
    ids = re.findall(r"0x7f[0-9a-f]{6}", ask("find_text", text="a", limit=100))[:25]
    for i in ids:
        both("resolve_resource", queries=[i])
        ask("resolve_resource", operation="values", target=i, flatten=True)
        ask("resolve_resource", operation="refs", target=i)
    frames = "\n".join(f"\tat {m[1:m.index(';')].replace('/', '.')}.{m[m.index('->') + 2:m.index('(')]}(SourceFile:{rng.randint(1, 40)})" for m in methods[:30])
    both("stack", stack_trace="java.lang.X\n" + frames)
    both("dry_run_fingerprint", apks=[o.apk], return_type="V", parameters=["Landroid/os/Bundle;"], access_flags=["public", "final"], limit=50)
    if o.other:
        both("verify_diff", source_apk=o.apk, target_apk=o.other)
    packages = [c[1:c.rindex("/") + 1] for c in classes if "/" in c]
    for pattern in ([l.rstrip("\n") for l in open(o.patterns)] if o.patterns else ["const-string", "invoke-static.*Bundle"]):
        ask("grep_insns", package_prefix=rng.choice(packages) if packages else "com/", pattern=pattern, allow_broad=True, limit=20)
    # Blood's daemon has its APKs in a worker process.
    workers = {n: subprocess.run(["pgrep", "-P", str(procs[n].pid)], capture_output=True, text=True).stdout.split() for n in bins}
    memory = {n: sum(map(int, subprocess.run(["ps", "-o", "rss=", "-p", ",".join([str(procs[n].pid), *workers[n]])],
                                             capture_output=True, text=True).stdout.split())) / 1024 for n in bins}
    total = sum(same.values())
    print(f"{os.path.basename(o.apk)}: {total} of {total + len(differ)} identical "
          f"({sum(errors.values())} of them error answers); rust {spent['rust']:.1f}s {memory['rust']:.0f} MB, blood {spent['blood']:.1f}s {memory['blood']:.0f} MB")
    worse = [(c, a, b) for c, (a, b) in slowest.items() if b > a * 1.2 and b > 0.05]
    if worse:
        print("  slower in blood:", ", ".join(f"{c} {a:.2f}s -> {b:.2f}s" for c, a, b in worse))
    for request, r in differ[:6]:
        a, b = r["rust"], r["blood"]
        i = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
        print("  DIFF", json.dumps(request)[:260], f"\n    rust  {a[max(0, i - 60):i + 100]!r}\n    blood {b[max(0, i - 60):i + 100]!r}")
finally:
    for proc in procs.values():
        proc.terminate()
    for proc in procs.values():
        proc.wait(10)
    shutil.rmtree(root, ignore_errors=True)
raise SystemExit(bool(differ))
