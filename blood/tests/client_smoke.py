#!/usr/bin/env python3
"""Runs every command of the help text through the real client and a daemon of its own.

usage: client_smoke.py [BLOOD_BIN]

Each case runs with default options, with --no-hints, and with --json. It must end with the expected status and text,
and hints may only add handles and a `next:` line. The default binary is blood/build/dexscope. Cases for manifests and
resources that work need the YouTube APK that daemon_parity.sh uses too, and are skipped without it.
"""
import json, os, re, shutil, subprocess, sys, tempfile, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OPCODES = os.path.join(HERE, "parity/fixtures/opcodes.apk")
BASELINE, CHURNED, MAP = (os.path.join(HERE, "fixtures/clobbered", n) for n in ("baseline.apk", "churned.apk", "map.json"))
YT = "/Volumes/realme/Dev/morphe/downloads/youtube-20.51.39.apk"
CREATE = "Lcom/google/android/libraries/families/FamilyActivity;->onCreate(Landroid/os/Bundle;)V"
DRAW, CALL = "Lcom/x/Screen;->draw()V", "Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V"
# APK is made from a fixture. It and the other names in ROOT_FILES are files in the run's directory.
APK = "APK"
ROOT_FILES = ("APK", "LISTING", "TRACE", "OUT_APK", "OUT_MAP")

# Arguments, text the output must have, and the exit status.
CASES = [
    (["ping"], "RUNNING", 0),
    (["search-classes", APK, "--prefix", "com.x"], "Lcom/x/Screen;", 0),
    (["search-classes", "--apk", APK, "--apk", BASELINE, "--query", "Hook"], "Lapp/ext/Hook;", 0),
    (["search-classes", APK, "--name", "screen"], "Lcom/x/Screen;", 0),
    (["search-classes", "--apk", APK, "--apk", BASELINE, "--name", "Hook"], "Lapp/ext/Hook;", 0),
    (["search-classes", APK, "--name", "NoSuchName"], "0 matches\nnote: only some classes", 0),
    (["inspect-class", APK, "com.x.Screen"], "draw()V", 0),
    (["smali", APK, "com.x.Screen"], ".class public Lcom/x/Screen;", 0),
    (["dump-class", APK, "com.x.Screen"], ".class public Lcom/x/Screen;", 0),
    (["inspect-method", APK, DRAW], CALL, 0),
    (["inspect-method", APK, DRAW, "--liveness"], "mode=sound", 0),
    (["inspect-method", APK, DRAW, "--out", "LISTING"], "", 0),
    (["diff", APK, APK, DRAW], "# similarity: 1.0000", 0),
    (["diff", APK, BASELINE, CALL], "\n- invoke_virtual p1", 0),
    (["anchors", APK, "--string", "text"], DRAW, 0),
    (["anchors", APK, "--type", "java.lang.Object"], DRAW, 0),
    (["xref", APK, CALL], DRAW, 0),
    (["xref", APK, CALL, "--depth", "2"], DRAW, 0),
    (["check-stability", "text", APK, BASELINE], "PARTIAL_MATCH", 0),
    (["dry-run", APK, "--string", "text"], DRAW, 0),
    (["dry-run", APK, "--class", "com.x.a", "--explain"], "they differ by", 0),
    (["registers", APK, DRAW], DRAW, 0),
    (["enum", OPCODES, "fix.Color"], "GREEN", 0),
    (["trace-arg", APK, DRAW, "--at-index", "4", "--reg", "v1"], "text", 0),
    (["ctor-fields", APK, "com.x.b"], "a:Ljava/lang/String;", 0),
    (["grep-insns", APK, "--package", "com.x", "--pattern", "const-string"], DRAW, 0),
    (["data-class", APK, "com.x.b"], "toString()Ljava/lang/String;' was not found", 1),
    (["verify-hook", APK, DRAW, "--expect", "const-string"], "PASS", 0),
    (["verify-hook", APK, DRAW, "--expect", "zzz"], "FAIL", 1),
    (["stack", APK, "TRACE"], DRAW, 0),
    (["verify-method", APK, DRAW], DRAW, 0),
    (["verify-class", APK, "com.x.Screen"], "Lcom/x/Screen;", 0),
    (["verify-diff", APK, APK], "", 0),
    (["churn", APK, "-o", "OUT_APK", "--mode", "names", "--map", "OUT_MAP"], "churned", 0),
    (["map", APK, "OUT_APK", "com.x.Screen", DRAW], "Lcom/x/Screen;->draw()V  certain: ", 0),
    (["map", APK, "OUT_APK", "com.x.a", "--members"], "Lcom/x/a; -> Lcom/x/", 0),
    (["map", APK, "OUT_APK", "com.x.Nope"], "Lcom/x/Nope; -> ?  not found", 1),
    (["map", APK, "OUT_APK", "com.x.Screen->nope"], "not found: the old class has no such member", 1),
    (["map", APK, "OUT_APK", "--all", "--package", "com.x"], "Lcom/x/Screen;\tLcom/x/Screen;\t", 0),
    (["map", APK, "OUT_APK"], "map requires at least one class", 2),
    (["hook-diff", BASELINE, CHURNED, "--map", MAP, "--hook-prefix", "Lapp/ext/"], "FAILED:", 1),
    (["test-patch", "--patch", MAP, "--apk", APK], "no patch engine is installed", 1),
    (["manifest", APK], "AndroidManifest.xml is missing", 1),
    (["res", APK, "0x7f010000"], "NO_RESOURCES", 1),
    (["find", APK, "text"], "NO_RESOURCES", 1),
    (["color", APK, "#ff0000"], "NO_MATCH", 0),
    (["index", "stats"], "", 0),
    (["index", "list"], "", 0),
    (["index", "verify"], "", 0),
    (["index", "prewarm", "--apk", APK], "", 0),
    (["index", "gc", "--dry-run"], "", 0),
    (["daemon", "status"], "RUNNING", 0),
    (["daemon", "start"], "RUNNING", 0),
    (["daemon", "trim"], "CACHE_CLEARED", 0),
    (["daemon", "logs", "--tail", "5"], "", 0),
    (["daemon", "restart"], "RUNNING", 0),
    (["server", "--help"], "Usage", 0),
]
REAL = [
    (["manifest", YT], "package", 0),
    (["manifest", YT, "--activities", "--query", "FamilyActivity"], "FamilyActivity", 0),
    (["manifest", YT, "--xml"], "<manifest", 0),
    (["diff", YT, YT, CREATE], "# similarity: 1.0000", 0),
    (["find", YT, "Playback speed", "--limit", "3"], "string/", 0),
    (["res", YT, "0x7f140000"], "string", 0),
    (["res", "values", YT, "0x7f140000"], "string", 0),
    (["res", "refs", YT, "0x7f140000"], "", 0),
    (["res", "search", YT, "#ffffffff", "--type", "color"], "color", 0),
    (["color", YT, "#ff0000", "--limit", "3"], "", 0),
]


def commands(usage):
    """The commands of the help text."""
    listing = usage.split("Commands:\n")[1].split("\n\n")[0]
    return set(re.findall(r"^  ([a-z][a-z-]*)(?= |$)", listing, re.M))


def plain(text):
    """The text without what hints add and how long it took."""
    text = re.sub(r"duration: .*", "", text)
    text = re.sub(r"@\d+ (?=\[*L)", "", text)
    text = re.sub(r"(?<=;) ~\??[\w$.]+|(?<=[^ ]) ~\??[\w$]+(?= = |$)", "", text, flags=re.M)
    text = re.sub(r"\nnames: [^\n]*", "", text)
    return re.sub(r"\nnext: [^\n]*\n$", "\n", text)


def main():
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../build/dexscope"))
    if not os.access(binary, os.X_OK):
        raise SystemExit(f"missing binary: {binary}")
    root = os.path.realpath(tempfile.mkdtemp(prefix="dsm", dir="/tmp"))
    sock = os.path.join(root, "s.sock")
    env = {"PATH": "/usr/bin:/bin", "HOME": root, "USER": "u", "DEXSCOPE_SOCKET": sock, "DEXSCOPE_INDEX_HOME": os.path.join(root, "index")}
    names = {n: os.path.join(root, n) for n in ROOT_FILES}
    with open(names["TRACE"], "w") as f:
        f.write("java.lang.X: boom\n\tat com.x.Screen.draw(SourceFile:1)\n")
    with zipfile.ZipFile(names["APK"], "w") as z:
        z.write(os.path.join(HERE, "fixtures/churn/origins.dex"), "classes.dex")

    def run(argv):
        p = subprocess.run([binary, *(names.get(a, a) for a in argv)], capture_output=True, text=True, env=env, cwd=root, timeout=60)
        return p.returncode, p.stdout, p.stderr

    bad = []
    cases = CASES + (REAL if os.path.exists(YT) else [])
    if not os.path.exists(YT):
        print(f"skipped {len(REAL)} cases: no {YT}")
    try:
        missing = commands(run(["--help"])[1]) - {argv[0] for argv, _, _ in CASES}
        if missing:
            bad.append(f"no case for: {', '.join(sorted(missing))}")
        for argv, want, status in cases:
            out = {}
            for mode in ([], ["--no-hints"], ["--json"]):
                label = " ".join([*mode, *argv])
                # `server` reads its own options.
                got = run([*argv, *mode] if argv[0] != "server" else argv)
                out[" ".join(mode)] = got
                if got[0] != status:
                    bad.append(f"{label}: exit {got[0]}, not {status}: {(got[2] or got[1])[:300]}")
                elif mode == ["--json"] and argv[0] != "server" and "LISTING" not in argv and status != 2:
                    try:
                        reply = json.loads(got[1])
                        if reply.get("ok") and reply["result"] is None:
                            bad.append(f"{label}: no result")
                    except ValueError as e:
                        bad.append(f"{label}: not JSON: {e}: {got[1][:200]}")
                elif mode != ["--json"] and want not in got[1] + got[2]:
                    bad.append(f"{label}: no {want!r} in: {(got[1] + got[2])[:300]}")
            # A dry run with hints also says how the matches differ.
            if argv[0] != "dry-run" and plain(out[""][1]) != plain(out["--no-hints"][1]):
                bad.append(f"{' '.join(argv)}: hints change more than handles")
            if DRAW in out["--no-hints"][1] and "\nnext: " not in out[""][1]:
                bad.append(f"{' '.join(argv)}: no hints")
    finally:
        run(["daemon", "stop"])
        subprocess.run(["pkill", "-f", "--", f"--socket {sock}"])
        shutil.rmtree(root, ignore_errors=True)
    for line in bad:
        print("FAIL", line)
    print(f"{len(cases)} cases in 3 modes, {len(bad)} failed")
    return bool(bad)


sys.exit(main())
