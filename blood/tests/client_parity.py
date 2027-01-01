#!/usr/bin/env python3
"""Runs the Rust and Blood clients against a fake daemon and compares request, output, and status.

usage: client_parity.py [RUST_BIN BLOOD_BIN]

The defaults are blood/build/dexscope-rust, the last Rust build, which git does not track, and blood/build/dexscope.
"""
import json, os, random, re, socket, subprocess, sys, tempfile, threading

A, B, M, C = "/tmp/a.apk", "rel/../b.apk", "La/b/C;->run(I)V", "a.b.C"
FP = '{"name":"n","class":"Lcom.x.","params":["int","*"],"filters":[{"call":"->x()"},{"literal":4096},{"literal":1.5}],"strings":["é\\u0001\\"\\\\"]}'
OK = "OK 200\nbody line\n"
CASES = [([*c.split()], OK) for c in f"""
ping|ping x|--json ping|bogus|search-classes {A}|search-classes {A} --prefix La.b. --query q --super S --implements I --limit 5 --table
search-classes {A} --limit nope|search-classes --apk {A} --apk {B}|search-classes --apk {A} --apks {B}|search-classes|search-classes {A} --wat
search-classes {A} --limit|search-classes {A} --limit -5|search-classes {A} --limit --table|search-classes {A} --table=1|search-classes {A} --query=a=b
inspect-class {A} {C}|inspect-class {A} {C} --methods --filter f|inspect-class {A} {C} --methods --fields|inspect-class {A}|inspect_class {A} [[int
smali {A} {C}|dump-class {A} {C} --color always|smali {A} {C} --color never|smali {A} {C} --color blue|smali {A} {C} --color auto --color auto
--json smali {A} {C} --color always|smali {A} {C} x|smali --apk {A} --apk {B} {C}|manifest {A}|manifest {A} --xml|manifest {A} --xml --package
manifest {A} --activities --action x --scheme y --query z --table|inspect-method {A} {M}|inspect-method {A} a.b.C.run(I)V --all --enum-cases --table
inspect-method {A} {M} -p x|inspect-method {A} {M} --pattern x -C 9|inspect-method {A} {M} --filter x --context y|inspect-method {A} {M} --around-offset 0x2e
inspect-method {A} {M} --around-offset 2e|inspect-method {A} {M} --around-offset 0x|inspect-method {A} {M} --around-offset 99999999999999999999
inspect-method {A} {M} --mode sound --at-index 3|inspect-method {A} {M} --liveness|inspect-method {A} {M} --liveness --all|inspect-method {A} {M} --mode x
inspect-method {A} {M} --mode register_provider --simulate-alloc 2 --exclude-registers v1,v2,,v3 --at-offset 10|inspect-method {A} {M} --simulate-alloc 2
inspect-method {A} {M} --exclude-registers p1|inspect-method {A} {M} --at-index -1|inspect-method {A} {M} --simulate-alloc 0|inspect-method {A} {M} --exclude-registers v99999999999999999999
enum {A} {C}|enum {A} {C} x|ctor-fields {A} {C} --table|data-class {A} {C}|verify-class {A} {C}|verify-method {A} {M} --table|verify-method {A}
trace-arg {A} {M} --at-index 1 --reg v2|trace-arg {A} {M} --at-offset 1 --reg v2 --table|trace-arg {A} {M} --reg v2|trace-arg {A} {M} --at-index 1|trace-arg {A} {M} --at-index 1 --reg p0
grep-insns {A} --package a.b --pattern x --allow-broad --class-filter c --method-name m --limit 3|grep-insns {A} --package a|grep-insns {A} --pattern a|grep-insns {A} --package a --pattern b --limit 0
diff {A} {B} {M}|diff {A}|anchors {A} --string s|anchors {A} --method a.B->c()V --limit 3 --cursor 9|anchors {A} --int 5|anchors {A} --type a.B --table|anchors {A}|anchors {A} --int 5 --string s
find {A} hello --exact --limit 3|find {A} hello --limit x|find {A}|xref {A} {M}|xref {A} a.b.C --kind type --direction out|xref {A} str --kind string --package La.b;
xref {A} {M} --opcode a,b --offset 5 --limit 3 --depth 2 --table|xref {A} {M} --depth 7|xref {A} {M} --depth 2 --direction out|xref {A} {M} --direction up|xref {A} a.b.C|xref {A} plain
check-stability t {A} {B} --kind type|check-stability t|registers {A} {M}|registers {A} {M} --param 1 --value v --liveness|registers {A}
res {A} 0x7f01 0x7f02|res values {A} style/x --flatten|res refs {A} x|res references {A} x|res search {A} v --type color|res values {A} x --type color|res {A} x --flatten|res refs {A} x --flatten|res values {A} a b
color {A} #fff --limit 3|color {A}|verify-hook {A} {M} --expect a --expect b --at-index 2|verify-hook {A} {M}
verify-diff {A} {B} --table|verify-diff {A}|test-patch --patch p --apk {A}|test-patch --apk {A}|test-patch --patch p|index|index stats --apk {A}|index list|index list --apk {A}|index verify --apk {A} --scope s
index gc --dry-run|index prewarm --apk {A} --scope a --scope b|index prewarm|index nope|churn {A} -o o.apk --mode a,,b --mode c --scope s --seed -7 --repack-to r --map m --touched-from t|churn {A} -o x --mode ,
churn {A} --mode a|churn {A} -o x --mode a --seed z|churn -o x --mode a|hook-diff {A} {B} --map m --limit 5 --exclude-hook h|hook-diff {A} {B}|hook-diff {A} --map m|hook-diff {A} {B} --map m --limit 0
dry-run {A} --class com.x. --name n --return int --param int,L --param * --string s --access public,static --limit 0 --explain --table --called-by x|dry-run {A} --return *|dry-run {A} --param a,,b
dry-run {A} --opcode a,b --call c --literal 5 --field f --filter opcode=nop,string=a,b|dry-run {A} --filter opcode|dry-run {A} --filter x=1|dry-run {A} --filter location=first|dry-run {A} --filter call=a,method_call=b
dry-run|dry-run {A} --apk {B}|dry-run {A} --table --table|dry-run {A} --name a --name b|dry-run {A} --limit 0x10|dry-run {A} --limit many|dry-run {A} --limit 99999999999|dry-run --apk {A} --param [?
search-classes . |search-classes ..|search-classes -- {A}|--no-hints manifest {A}|MANIFEST {A}|xref @1|@99|xref {A} @1|daemon|daemon nope|--version|--help|server --help
""".strip().replace("\n", "|").split("|")]
CASES += [
    (["dry-run", A, "--fingerprint", FP, "--class", "x.Y"], OK), (["dry-run", A, "--fingerprint", "[]"], OK),
    (["dry-run", A, "--fingerprint", '{"colour":1}'], OK), (["dry-run", A, "--fingerprint", '{"name":5}'], OK),
    (["dry-run", A, "--fingerprint", '{"filters":[{"location":"x"}]}'], OK), (["dry-run", A, "--fingerprint", " "], OK),
    (["dry-run", A, "--fingerprint", "FPFILE"], OK), (["dry-run", A, "--fingerprint", "LINKDIR/fp.json"], OK),
    (["dry-run", A, "--fingerprint", "BIGFILE"], OK), (["dry-run", A, "--fingerprint", "DIR"], OK),
    (["find", A, "sp ace é \"q\" \t\\ \x01 😀"], OK), (["find", A, ""], OK), ([], OK), ([""], OK),
    (["inspect-method", A, M, "--out", "OUT"], OK), (["inspect-method", A, M, "--out=OUT", "--out", "x"], OK),
    (["inspect-method", A, M, "--out"], OK), (["inspect-method", A, M, "--out", " . "], OK),
    (["inspect-method", A, M, "--out", "/nonexistent-dir/x"], OK),
    (["stack", A, "STACK"], OK), (["stack", A], OK), (["stack", A, "-"], OK), (["stack", A, "/nope"], OK),
    (["stack", A, "BIGFILE"], OK), (["stack", A, "x", "y"], OK), (["stack", A, "BADUTF"], OK),
]
# Known difference: the Blood client has no `jadx`; the user's own jadx program does that (skills/jadx).
# Rust sends a request, Blood must refuse the command like any other it does not know.
JADX = [c.split() for c in (f"jadx {A} {C}", f"jadx {A} {C} --limit 9 --line-start 2 --around-line 3 --around-method m --table",
                            f"--json jadx {A} {C}", "jadx")]
# Known difference: only the Blood client has `search-classes --name`; Rust does not know it. The request is checked here.
NAME = ["search-classes", A, "--name", "x.Y"]
# Only Blood has `map`. Each case has the arguments of the request, or the refusal.
MAP = [
    (["map", A, B, C, M, "--members"], {"old_apk": A, "new_apk": "ROOT/b.apk", "classes": ["La/b/C;", M], "members": True, "hints": True}),
    (["--no-hints", "map", A, B, "La/b/C;->f"], {"old_apk": A, "new_apk": "ROOT/b.apk", "classes": ["La/b/C;->f"]}),
    (["--json", "map", A, B, "--all", "--package", "Lcom.x.", "--cursor", "5"],
     {"old_apk": A, "new_apk": "ROOT/b.apk", "all": True, "package_filter": "com/x/", "cursor": 5}),
    (["map", A, B, "--all"], {"old_apk": A, "new_apk": "ROOT/b.apk", "all": True, "hints": False, "cursor": 0, "limit": 40000}),
    (["map", A], "map requires the old APK and the new APK"), (["map", A, B], "map requires at least one class, or --all"),
    (["map", A, B, C, "--all"], "map --all takes no classes"), (["map", A, B, C, "--package", "x"], "map --package and --cursor require --all"),
    (["map", A, B, "--all", "--members"], "map --all and --members are mutually exclusive"),
    (["map", A, B, "--all", "--cursor", "5"], "map --cursor requires --json"),
]
PING = ["ping"]
for body in ["OK 200\n", "OK 200\nno newline", "OK 200", "ERR 404 not found here\nbody", "ERR 500\nonly body\n", "ERR 500\n", "OK x\ny",
             '{"ok":true,"r":1}\n', '{"ok":false,"error":{"message":"m"}}\n', '{"ok":false}', "plain\n\n", "OK 200\r\nx\n", "\n", "",
             "OK 200\n\u00e9\U0001f600\n", b"OK 200\n\xff\xfe"]:
    CASES += [(PING, body), (["--json", *PING], body)]
for cmd in (["verify-class", A, C], ["verify-hook", A, M, "--expect", "x"], ["churn", A, "-o", "o", "--mode", "names"], ["verify-diff", A, B]):
    for r in ["FAILED: x", "OK: x", "a: INVALID", "INVALID x\ny", "y\nINVALID", "FAIL x", "a\tFAIL\tb", "PASS"]:
        CASES.append((cmd, "OK 200\n" + r + "\n"))
    for r in [{"status": "INVALID"}, {"status": "VALID"}, {"invalid_methods": 2}, {"invalid_methods_count": 2}, {"result": {"passed": False}},
              {"result": {"passed": True}}, {"result": [{"result": {"passed": True}}, {"result": {"passed": False}}]},
              {"result": {"status": "OK"}}, {"result": {"status": "NO"}}, {}, [1]]:
        CASES.append((["--json", *cmd], json.dumps(r) + "\n"))
SMALI = '''.class public final La/b;
.super Ljava/lang/Object;
# comment "x"
.method public static f(I[JLx/Y;)V
    .registers 4
    const-string v0, "a \\" L; 'q' 1"
    const/16 p1, -0x1fL
    const v1, 1.5e-3f
    const v1, 1e
    const v2, .5
    invoke-virtual {v0, v12, vx, xv1}, Lé/B$c;->d-e(ILq;)[[I
    :cond_0
    if-eqz v0, :cond_0  # tail
    :sswitch-data.1 'c' '\\\\' 0x 0xg 12ab +7 -  Lopen
.end method
.field x:Z = true
nop
'''
CASES += [(["smali", A, C, "--color", "always"], "OK 200\n" + s) for s in (SMALI, SMALI.rstrip("\n"), "", "\n\n", "\u2028 L\u00a0;")]

PIECES = [".method", ".end method", ".end", " method", "\n", "\n", "\n    ", " ", " ", "\t", "\r", "\x0b", "\x1c", "\x85", "\u00a0", "\u2003", "\u3000",
          "#", '"', "'", "\\", ":", ".", "-", "+", "[", "L", ";", "/", "v", "p", "v1", "p0", "V", "I", "La/b;", "L\u00e9/B$c;", "0", "1", "9", "0x", "0X1f",
          "1.5", "e", "e-3", "E+", "f", "L", "d", "_", "$", "a", "z", "G", "\u00e9", "\u0660", "\u00b2", "\u4e2d", "\U0001f600", "\U00010400", "\u0301", ",", "{", "}",
          "move", "const/16", "invoke-virtual", ":cond_0", ">", "=", "`", "@", "\x00", "\x7f"]
rng = random.Random(7)
CASES += [(["smali", A, C, "--color", "always"], "OK 200\n" + "".join(rng.choices(PIECES, k=n))) for n in [3, 5, 8, 13] * 25 + [20000] * 10]


def run(binary, argv, reply, root):
    sock = os.path.join(root, "s.sock")
    if os.path.exists(sock):
        os.unlink(sock)
    server = socket.socket(socket.AF_UNIX)
    server.bind(sock)
    server.listen(8)
    seen = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            data = b""
            while chunk := conn.recv(65536):
                data += chunk
            if data:
                seen.append(data)
                conn.sendall(reply if isinstance(reply, bytes) else reply.encode())
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    out = os.path.join(root, "out.txt")
    if os.path.exists(out):
        os.unlink(out)
    env = {"PATH": "/usr/bin:/bin", "HOME": root, "USER": "u", "DEXSCOPE_SOCKET": sock, "DEXSCOPE_STARTUP_TIMEOUT": "0"}
    p = subprocess.run([binary, *argv], input=b"java.lang.X\n\tat a.b(C:1)\n", capture_output=True, env=env, cwd=root, timeout=20)
    server.shutdown(socket.SHUT_RDWR) if sys.platform != "darwin" else None
    server.close()
    requests = []
    for s in seen:
        requests.append(json.dumps(json.loads(s)))
    listing = open(out).read() if os.path.exists(out) else None
    return {"status": p.returncode, "stdout": p.stdout, "stderr": p.stderr, "requests": requests, "listing": listing}


def main():
    build = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../build")
    bins = sys.argv[1:] or [os.path.join(build, "dexscope-rust"), os.path.join(build, "dexscope")]
    if len(bins) != 2:
        raise SystemExit("usage: client_parity.py [RUST_BIN BLOOD_BIN]")
    rust, blood = map(os.path.abspath, bins)
    if not os.access(rust, os.X_OK):
        raise SystemExit(f"missing reference: {rust} (the last Rust build of dexscope)")
    if not os.access(blood, os.X_OK):
        raise SystemExit(f"missing binary: {blood}")
    root = os.path.realpath(tempfile.mkdtemp(prefix="dsc"))
    j = lambda n: os.path.join(root, n)
    open(j("fp.json"), "w").write(FP)
    open(j("big"), "w").write(" " * 600000)
    open(j("stack"), "w").write("java.lang.X: é\n")
    open(j("badutf"), "wb").write(b"\xff\xfe")
    open(j("s.sock.handles.tsv"), "w").write(f"1\tLold;\n1\t{M}\n12\tLq;\n")
    os.mkdir(j("dir"))
    os.symlink(root, j("link"))
    names = {"FPFILE": j("fp.json"), "LINKDIR/fp.json": j("link/fp.json"), "BIGFILE": j("big"), "DIR": j("dir"), "OUT": "out.txt",
             "--out=OUT": "--out=out.txt", "STACK": "stack", "BADUTF": "badutf"}
    bad = sent = local = 0
    for argv, reply in CASES:
        argv = [names.get(a, a) for a in argv]
        a = run(rust, argv, reply, root)
        if a["requests"] and {"churn", "hook-diff"} & set(argv):
            local += 1  # The Blood client runs these itself; churn_parity.sh and hookdiff_parity.sh cover them.
            continue
        b = run(blood, argv, reply, root)
        sent += len(a["requests"])
        # Part of the same difference: only the Rust usage text lists jadx.
        a["stdout"] = b"".join(l for l in a["stdout"].splitlines(True) if not l.startswith(b"  jadx APK CLASS "))
        # Part of the difference of --name: only the Blood usage text lists it.
        for k in ("stdout", "stderr"):
            b[k] = b[k].replace(b" [--name TEXT]", b"")
        # Only the Blood usage text lists map, in the lines before anchors.
        b["stdout"] = re.sub(rb"(?ms)^  map OLD_APK.*?(?=^  anchors )", b"", b["stdout"])
        if a != b:
            bad += 1
            print("DIFF", argv, repr(reply)[:80])
            for k in a:
                if a[k] != b[k]:
                    print(f"  {k}\n    rust  {str(a[k])[:400]}\n    blood {str(b[k])[:400]}")
    for argv in JADX:
        b = run(blood, argv, OK, root)
        want = {"status": 2, "stdout": b"", "stderr": b"dexscope: unsupported command 'jadx'\n", "requests": [], "listing": None}
        if b != want:
            bad += 1
            print("JADX not refused", argv, b)
    b = run(blood, NAME, OK, root)
    sent_args = json.loads(b["requests"][0])["args"] if len(b["requests"]) == 1 else {}
    if b["status"] != 0 or sent_args.get("real_name") != "x.Y":
        bad += 1
        print("NAME not sent", b)
    print("1 --name case checked against the request, not against Rust")
    for argv, want in MAP:
        b = run(blood, argv, "OK 200\nLa; -> Lb;\n" if "--json" not in argv else '{"ok":true,"result":{}}\n', root)
        if isinstance(want, str):
            good = b["status"] == 2 and b["stderr"].decode() == f"dexscope: {want}\n" and not b["requests"]
        else:
            got = json.loads(b["requests"][0]) if len(b["requests"]) == 1 else {}
            good = b["status"] == 0 and got.get("cmd") == "map_classes" and got.get("args") == json.loads(json.dumps(want).replace("ROOT", root))
        if not good:
            bad += 1
            print("MAP differs", argv, b)
    print(f"{len(MAP)} map cases checked against the requests they should send, not against Rust")
    print(f"{len(JADX)} jadx cases checked against the refusal, not against Rust")
    print(f"{len(CASES) - bad - local}/{len(CASES) - local} identical, {local} run locally and skipped, {sent} requests reached the daemon")
    return bad != 0 or sent == 0


sys.exit(main())
