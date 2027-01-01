#!/usr/bin/env python3
"""Measures how often `dexscope map` is right.

usage: map_precision.py [APK] [--binary BLOOD_BIN]
       map_precision.py --versions OLD_APK NEW_APK [--runner MAPRT]

The first form churns APK (default X 12.46.1) twice, with other names for classes and members and with `stress`, and
compares the whole table with the exact map that churn writes. The second one hides every name in two real versions and
maps them by code alone, then compares the classes whose names say what is right. It needs the measuring program:
blood build maprt.main --release -o build/maprt

It fails when a `certain` answer is right less than 99.5% of the time, or a `likely` one less than 98%.
"""
import argparse, collections, concurrent.futures, json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = "/Volumes/realme/Dev/piko/apks/twitter/12.46.1-prod.01.apk"
LEAST = {"certain": 99.5, "likely": 98.0, "not_sure": 0.0}
p = argparse.ArgumentParser(usage=__doc__.split("usage: ")[1].split("\n\n")[0])
p.add_argument("apk", nargs="?", default=DEFAULT)
p.add_argument("--versions", nargs=2)
p.add_argument("--binary", default=os.path.join(HERE, "../build/dexscope"))
p.add_argument("--runner", default=os.path.join(HERE, "../build/maprt"))
args = p.parse_args()
failed = 0


def report(title, rows, total):
    """`rows` are (confidence, whether it is right)."""
    global failed
    print(f"{title}: {len(rows)} checked of {total}")
    for level, least in LEAST.items():
        right = [ok for l, ok in rows if l == level]
        if not right:
            continue
        share = 100 * sum(right) / len(right)
        good = share >= least
        failed += not good
        print(f"  {'ok' if good else 'FAIL':4} {level:8} {len(right):7} ({100 * len(right) / max(1, total):5.1f}%)  right {share:7.3f}%  wrong {len(right) - sum(right)}")


def churned(mode, root):
    """Churns the APK and maps the original to the result, with a daemon of its own."""
    out, names = f"{root}/{mode[0]}.apk", f"{root}/{mode[0]}.json"
    env = {"PATH": "/usr/bin:/bin", "HOME": root, "USER": "u", "DEXSCOPE_SOCKET": f"{root}/{mode[0]}.sock"}

    def run(*argv):
        r = subprocess.run([os.path.abspath(args.binary), *argv], capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
        # churn also fails for references that the input already could not resolve, and writes the APK all the same.
        if r.returncode and not (argv[0] == "churn" and os.path.exists(names)):
            raise SystemExit(f"{' '.join(argv[:2])} failed: {(r.stderr or r.stdout)[-500:]}")
        return r.stdout

    run("churn", args.apk, "-o", out, "--mode", mode, "--map", names)
    start = time.time()
    try:
        table = [l.split("\t") for l in run("map", args.apk, out, "--all").splitlines()[1:]]
    finally:
        run("daemon", "stop")
    return mode, json.load(open(names))["classes"], table, time.time() - start


def versions(old, new):
    """Pairs by name in one run, and by code alone in the other."""
    def pairs(hide):
        out = subprocess.run([args.runner, old, new, str(hide)], capture_output=True, text=True, check=True).stdout
        return [r for r in (l.split("\t") for l in out.splitlines()) if r[0] != "-"]

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        named, hidden = pool.map(pairs, (0, 100))
    truth = {r[0]: r[1] for r in named if r[1] != "-" and r[2] in ("kept", "name")}
    partners = set(truth.values())
    rows = [(r[-1], truth.get(r[0]) == r[1]) for r in hidden if r[1] != "-" and (r[0] in truth or r[1] in partners)]
    report("names hidden", rows, len(truth))


if args.versions:
    versions(*args.versions)
else:
    with tempfile.TemporaryDirectory(prefix="dsp", dir="/tmp") as root, concurrent.futures.ThreadPoolExecutor(2) as pool:
        for mode, names, table, took in pool.map(lambda m: churned(m, os.path.realpath(root)), ("names,members", "stress")):
            right = lambda r: names.get(r[0], r[0]) == r[1]
            kept = lambda r: r[2] != "-" or "kept its name" in r[4]
            print(f"{mode}: {took:.1f} s for the table")
            report("  all classes", [(r[3], right(r)) for r in table if r[1] != "-"], len(table))
            report("  without a name", [(r[3], right(r)) for r in table if r[1] != "-" and not kept(r)], sum(not kept(r) for r in table))
sys.exit(1 if failed else 0)
