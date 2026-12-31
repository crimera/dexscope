#!/usr/bin/env python3
"""Times clients against a fake daemon, alternating them, and checks that their output matches.

usage: client_bench.py [--runs N] BIN [BIN ...]
"""
import os, shutil, socket, statistics, subprocess, sys, tempfile, threading, time

args = sys.argv[1:]
runs = int(args.pop(1)) if args[0] == "--runs" and args.pop(0) else 40
root = tempfile.mkdtemp(prefix="dsb", dir="/tmp")
sock = os.path.join(root, "s")
BLOCK = (".method public f()V\n    .registers 4\n    invoke-virtual {v0, v1}, La/b/C;->run(ILq/R;)V # c\n"
         "    const-string v0, \"x y\"\n    const/16 v1, -0x1f\n    if-eqz v0, :cond_0\n    move-result-object v2\n"
         "    :cond_0\n    return-void\n.end method\n\n")
BODY = b"OK 200\n" + (BLOCK * 10000).encode()
server = socket.socket(socket.AF_UNIX)
server.bind(sock)
server.listen(16)


def serve():
    while True:
        conn, _ = server.accept()
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
        conn.sendall(BODY if b'"smali"' in data else b"OK 200\nPONG\n")
        conn.close()


threading.Thread(target=serve, daemon=True).start()
env = {"HOME": root, "DEXSCOPE_SOCKET": sock}
for name, argv in (("ping", ["ping"]), ("plain", ["smali", "/a", "a.B", "--color", "never"]), ("color", ["smali", "/a", "a.B", "--color", "always"])):
    times, outputs = {b: [] for b in args}, set()
    for _ in range(runs):
        for b in args:
            start = time.perf_counter()
            done = subprocess.run([b, *argv], env=env, capture_output=True, check=True)
            times[b].append((time.perf_counter() - start) * 1e3)
            outputs.add(done.stdout)
    assert len(outputs) == 1, f"{name}: outputs differ"
    for b in args:
        print(f"{name:6} median {statistics.median(times[b]):6.2f} ms  min {min(times[b]):6.2f} ms  {b}")
print(f"reply {len(BODY) / 1e6:.1f} MB")
shutil.rmtree(root)
