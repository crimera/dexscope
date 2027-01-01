#!/usr/bin/env python3
"""Sends damaged APKs and odd arguments to a daemon and lists where its worker trapped.

usage: daemon_fuzz.py [--seconds N] [--seed N] [--bin BIN] [--out DIR] [APK ...]

Requests come from the cases of daemon_parity.sh that use the fixtures, and from a list for manifests and resources,
which needs small APKs with both, such as a split_config APK. One example of each trap goes to DIR. The status is 1
if there was a trap, a request without an answer, or one that took over ten seconds or 3 GB.
"""
import argparse, ctypes, glob, io, json, os, random, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
p = argparse.ArgumentParser()
p.add_argument("--seconds", type=int, default=50)
p.add_argument("--seed", type=int, default=1)
p.add_argument("--bin", default=os.path.join(HERE, "../build/dexscope"))
p.add_argument("--out")
p.add_argument("apks", nargs="*")
o = p.parse_args()
rng = random.Random(o.seed)
root = os.path.realpath(tempfile.mkdtemp(prefix="dsf", dir="/tmp"))
sock, target, other = f"{root}/s", f"{root}/t.apk", f"{root}/o.apk"


def entries(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return [(i.filename, z.read(i)) for i in z.infolist()]


def read(path):
    with open(path, "rb") as f:
        return f.read()


FIX, FIX2 = (entries(read(os.path.join(HERE, "parity/fixtures", n))) for n in ("registers.apk", "opcodes.apk"))
CODE, OWN = [], {"${FIX}": FIX, "${FIX2}": FIX2}
for path in glob.glob(os.path.join(HERE, "parity/cases/*.jsonl")):
    for line in open(path):
        if line.strip() and "${" in line:
            case = json.loads(line)
            r = case.get("request")
            used = set(re.findall(r"\$\{\w+\}", line))
            if isinstance(r, dict) and used and used <= set(OWN):
                CODE.append((sorted(used), json.dumps(r)))
DEX = [[("classes.dex", read(d))] for d in glob.glob(os.path.join(HERE, "fixtures/churn/*.dex"))]
TABLES = [[e for e in entries(read(a)) if e[0] in ("AndroidManifest.xml", "resources.arsc") or e[0].endswith((".xml", ".dex"))][:40] for a in o.apks]
CLASSES = sorted({c.decode() for fix in (FIX, FIX2, *DEX) for _, b in fix for c in re.findall(rb"L[a-zA-Z/$]{2,40};", b)})
MEMBERS = sorted({json.loads(r)["args"].get("target") or "" for _, r in CODE if isinstance(json.loads(r).get("args"), dict)} - {""}, key=str)
INTS = [0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff, 0xfffffffe, 0xfffffff0]


def damage(data):
    b = bytearray(data)
    if not b:
        return data
    for _ in range(rng.choice([1, 1, 1, 2, 3, 8])):
        at = rng.randrange(len(b)) if rng.random() < 0.7 else rng.randrange(min(len(b), 200))
        kind = rng.randrange(7)
        if kind == 0:
            b[at] = rng.randrange(256)
        elif kind == 1:
            b[at] ^= 1 << rng.randrange(8)
        elif kind in (2, 3):
            at &= ~3
            value = rng.choice(INTS + [len(b), len(b) - 1, len(b) - 4, rng.randrange(len(b))])
            b[at:at + 4] = struct.pack("<I", value & 0xffffffff)[:len(b) - at]
        elif kind == 4:
            at &= ~1
            b[at:at + 2] = struct.pack("<H", rng.choice(INTS) & 0xffff)[:len(b) - at]
        elif kind == 5 and rng.random() < 0.3:
            del b[at:]
        elif kind == 6:
            size = rng.choice([1, 4, 16, 64])
            source = rng.randrange(len(b))
            b[at:at + size] = b[source:source + size]
        if not b:
            break
    return bytes(b)


def write(path, files):
    files = [(n, d) for n, d in files]
    if rng.random() < 0.9:
        i = rng.randrange(len(files))
        tables = [k for k, f in enumerate(files) if f[0] in ("resources.arsc", "AndroidManifest.xml")]
        if tables and rng.random() < 0.8:
            i = rng.choice(tables)
        files[i] = (files[i][0], damage(files[i][1]))
        whole = None
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", rng.choice([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])) as z:
        for n, d in files:
            z.writestr(n, d)
    data = out.getvalue()
    if rng.random() < 0.07:
        data = damage(data)
    # A new file each time, so that no reader sees half of one.
    with open(path + ".new", "wb") as f:
        f.write(data)
    os.replace(path + ".new", path)


def odd(value):
    """Another value in place of an argument."""
    choices = [None, True, False, [], {}, "", " ", "é𝄞\u0000", "L", ";", "->", "La;->b", "[", "(", "[[[[", "*" * 300, -1, 0, 2**31, 2**32, 2**63 - 1, 2**63, 2**64, -2**63,
               1e308, 0.5, "0x", "0xffffffffffffffff", "v65535", "p99", "v99999999999", [value], [value] * 3, str(value) + "é", str(value)[:3],
               rng.choice(CLASSES), rng.choice(MEMBERS) if MEMBERS else "", "@0x7f010000", "#ffffffffff", "(a|b)*+?{2,1}", "\\", "a{99999}"]
    return rng.choice(choices)


def table_request():
    i = "0x%08x" % rng.choice([0x7f010000, 0x7f020000, 0x7f140000, 0x01010001, 0xffffffff, 0, 0x7f000000 | rng.randrange(20) << 16 | rng.randrange(30)])
    return rng.choice([
        ("manifest", {}), ("manifest", {"type": "xml"}), ("manifest", {"type": "activities"}), ("manifest", {"type": "package"}),
        ("resolve_resource", {"id": i}), ("resolve_resource", {"action": "values", "id": i}), ("resolve_resource", {"action": "refs", "id": i}),
        ("resolve_resource", {"action": "search", "query": rng.choice(["a", "#ffffffff", "e", "0x"])}),
        ("find_text", {"query": rng.choice(["a", "e", "the"])}), ("search_color", {"color": rng.choice(["#ff0000", "#ffffffff", "0xff000000"])}),
        ("inspect_class", {"class": rng.choice(CLASSES)}), ("index_stats", {})])


def request():
    """Writes the APKs of a request and returns its line."""
    roll = rng.random()
    if TABLES and roll < 0.4:
        write(target, rng.choice(TABLES))
        cmd, a = table_request()
        r = {"cmd": cmd, "args": {"apk": target, **a}}
    elif roll < 0.5:
        files = rng.choice(DEX)
        write(target, files)
        r = {"cmd": rng.choice(["smali", "verify_class", "inspect_class", "enum", "ctor_fields", "introspect_data_class"]),
             "args": {"apk": target, "class": rng.choice(CLASSES)}}
        if rng.random() < 0.2:
            write(other, files)
            r = {"cmd": "verify_diff", "args": {"source": target, "target": other}}
    else:
        used, text = rng.choice(CODE)
        for name, path in zip(used, (target, other)):
            write(path, OWN[name])
            text = text.replace(name, path)
        r = json.loads(text)
    a = r.get("args")
    if isinstance(a, dict) and a and rng.random() < 0.25:
        key = rng.choice(sorted(a))
        a[key] = odd(a[key])
    r["format"] = rng.choice(["json", "compact"])
    if rng.random() < 0.3 and isinstance(a, dict):
        a["hints"] = True
    line = json.dumps(r).encode()
    return damage(line) if rng.random() < 0.03 else line


def ask(line):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect(sock)
        s.sendall(line.replace(b"\n", b" ") + b"\n")
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # a line that is not UTF-8 is refused and the connection closed at once
        out = b""
        while chunk := s.recv(1 << 20):
            out += chunk
    return out


def watch_memory():
    """Kills a worker that takes too much, which the request then answers for."""
    info, lib = (ctypes.c_uint64 * 64)(), ctypes.CDLL("/usr/lib/libproc.dylib")
    while daemon.poll() is None:
        for pid in subprocess.run(["pgrep", "-P", str(daemon.pid)], capture_output=True, text=True).stdout.split():
            if lib.proc_pid_rusage(int(pid), 0, ctypes.byref(info)) == 0 and info[9] > 3e9:
                greedy.append(pid)
                os.kill(int(pid), 9)
        time.sleep(0.1)


greedy, found, sent = [], {}, 0
daemon = subprocess.Popen([o.bin, "server", "--socket", sock], env={"HOME": root, "PATH": "/usr/bin:/bin", "MallocLargeCache": "0"},
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    while not os.path.exists(sock):
        time.sleep(0.01)
    if sys.platform == "darwin":
        threading.Thread(target=watch_memory, daemon=True).start()
    end = time.time() + o.seconds
    while time.time() < end:
        line = request()
        began = time.time()
        try:
            got = ask(line)
        except OSError as e:
            got = f"no answer: {e}".encode()
        sent += 1
        what = None
        # Other internal errors come from checks in the commands.
        m = re.search(rb"unexpectedly: (\w+ in \S+ at \S+:\d+|SIG.*?overflow|the analysis process [^\"\n]*)", got)
        if m:
            what = m[1].decode()
        elif not got and line.strip() or got.startswith(b"no answer"):
            what = got.decode() or "empty answer"
        elif time.time() - began > 10:
            what = "slow"
        if what:
            first = what not in found
            found.setdefault(what, [0, line.decode("latin1")])[0] += 1
            if first and o.out:
                os.makedirs(o.out, exist_ok=True)
                name = f"{o.out}/{o.seed}-{len(found)}"
                with open(name + ".txt", "wb") as f:
                    f.write(what.encode() + b"\n" + line + b"\n" + got[:2000])
                for path in (target, other):
                    if os.path.exists(path):
                        shutil.copyfile(path, f"{name}-{os.path.basename(path)}")
        if daemon.poll() is not None:
            print("the front died:", daemon.returncode)
            break
finally:
    daemon.kill()
    daemon.wait()
    shutil.rmtree(root, ignore_errors=True)
for what, (count, line) in sorted(found.items(), key=lambda x: -x[1][0]):
    print(f"{count:5} {what}\n      {line[:220]}")
print(f"{sent} requests, {len(found)} kinds of failure, {len(greedy)} killed for memory")
sys.exit(bool(found))
