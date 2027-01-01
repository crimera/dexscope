# Blood port: performance notes

Measured 2026-12-31 with Blood 0.0.28 on an Apple silicon Mac with 10 cores and 16 GB of memory. "Kotlin" is the
JVM implementation, run without a daemon and with `-Xmx4g`.

## `churn` and `hook-diff`

Release build, before the work of 2026-12-31 and after it. `churn` runs with `--mode stress`, and `hook-diff` compares
a patched APK with its churned copy.

| | Peak before | Peak after | Time before | Time after |
|---|---|---|---|---|
| `churn`, X 12.45.1 | 2.84 GB | 1.20 GB | 13.2 s | 9.2 s |
| `churn`, Threads 457 | 2.31 GB | 0.90 GB | 5.5 s | 4.2 s |
| `churn`, YouTube Music 8.51.51 | 0.80 GB | 0.32 GB | 2.8 s | 2.0 s |
| `hook-diff`, X 12.45.1 | 3.1 GB | 0.25 GB | 5.4 s | 3.7 s |
| `hook-diff`, Threads 457 | 2.6 GB | 0.15 GB | 4.0 s | 2.5 s |
| `hook-diff`, YouTube 20.51.39 | 1.55 GB | 0.09 GB | 2.0 s | 1.3 s |

Kotlin peaked at 0.98 to 1.01 GB on the YouTube `hook-diff` with `-Xmx4g`, and took 2.1 s with JVM startup.

- `HookDiff` (`blood/churn/hookdiff.blood`) decodes one class at a time and keeps only the hook calls and the symbol table.
- `ApkDex` (`blood/client/apk_dex.blood`) reads the ZIP directory and then one DEX file at a time. It handles only plain
  archives that `zip` is sure to accept. Archives with comments, data descriptors, ZIP64, or any fault go to `zip`
  whole, so what is accepted and what the errors say stays the same. An APK that changes while it is read is an error.
- `churn` frees each DEX model once it is written, and checks its output one file at a time.
- Replacing an instruction with one of the same length does not recompute the method. This saved the most time.
- Opcode sizes, formats, and pools come from tables built at compile time.

Tried and dropped: writing three DEX files at once was about 9% faster on X, for 31 MB more and a `Tasks` requirement on
every caller. `hook-diff` scans DEX files on one core, since each adds to one symbol table whose order must not change.

## Daemon commands

Wall time of the whole command, client included (about 4 ms), before and after the same work. All but the first row are
repeated requests on an open APK.

| | Before | After |
|---|---|---|
| First command on X 12.46.1 / YouTube 20.51.39 | 290 / 112 ms | 51 / 26 ms |
| `verify-diff`, X 12.45.1 patched | 2197 ms | 159 ms |
| `dry-run`, two versions of X | 738 ms | 49 ms |
| `check-stability`, two versions of X | 698 ms | 6 ms |
| `grep-insns`, X, `com.twitter`, no match | 241 ms | 41 ms |
| `color`, YouTube | 240 ms | 23 ms |
| `find`, YouTube | 105 ms | 23 ms |
| `res search` / `res refs`, YouTube | 89 / 86 ms | 16 / 17 ms |
| `xref` / `xref --depth 2` of `StringBuilder.append`, X | 25 / 68 ms | 7 / 36 ms |
| `anchors --method` of the same, X | 16 ms | 11 ms |

`inspect-class`, `inspect-method`, `smali`, and `search-classes --prefix` take 4 ms, which is the start of the client.

## Daemon and full build

Client and daemon in one binary, against the same program in Rust:

| | Rust | Blood |
|---|---|---|
| Release build from scratch | about 50 s | 19.2 s |
| Release build after a one-line edit | 19.1 s | 1.7 s |
| Development build after a one-line edit | 1.5 s | 0.85 s |
| Type-check after a one-line edit | 0.6 s | 0.13 s |
| Release binary | 11.0 MB | 5.9 MB |

The Rust times come from touching `main.rs`, the Blood times from real edits to a server file.

`tests/daemon_parity.sh` runs every case of `tests/parity/cases` against the Rust daemon: 3,738 of 3,738 responses are
identical (1,869 cases, compact and JSON). `tests/client_smoke.py` runs every command through the real client, with hints,
with `--no-hints`, and with `--json`.

On macOS the daemon starts itself over once with `MallocLargeCache=0`. Without it, malloc keeps the memory of every APK
the daemon drops, even after `dexscope daemon trim`. macOS does not document the variable, so
`tests/daemon_memory.py` checks that it still works.

## Crashes

Blood 0.0.28 cannot contain a trap in an executable: it ends the process. So the daemon is two processes
(`blood/server/crew.blood` and `blood/server/worker.blood`):

- The **front** owns the socket, the lock file, the limits, signals, and the idle time. It passes requests and answers on
  without reading what they say. It only looks for `ping`, `shutdown`, and `trim_cache` in the line, so that these do not
  wait for others after a crash.
- The **worker** opens the APKs, runs every command, and writes the handle file. It ends when the front does.

When the worker dies, the front starts another one and runs the interrupted requests again, once and one at a time.
Meanwhile new requests wait. A request that was alone when the worker trapped is the one to blame. One that would have
to wait for more than 60 seconds after its arrival gets `INTERNAL_ERROR` too. A worker that does not start is an error
at once.

An answer over 1 MB goes to the client in pieces. If the worker dies halfway, the answer is made again and continues
where it stopped, after a check that it starts the same. If it does not, the connection is closed without more text.

The second process costs about 0.02 ms for a small answer, 2 ms for each MB of a large one, and 1 to 3 MB of memory.

`tests/daemon_crash.py` checks all this with `build/crashrt`, a daemon with commands that crash it.
`tests/daemon_fuzz.py` looks for input that traps.

## Known differences

- `diff` works with hints on, which is the default, and tags its output with handles. Rust rejects the `hints` argument.
- With hints on, compact output shows original names (`~Name`, and a `names:` line). Names that are costly or unclear
  are left out: large classes and class families, and lines of a comparison where the two APKs differ.
- A trap in a command (index out of range, overflow) ends the worker process, not the daemon. The request that caused it
  gets `INTERNAL_ERROR`, as in Rust, and the other requests run again. The open APKs are dropped, so the next command
  reads its APK again. See "Crashes".
- `stack` reads `DBG_START_LOCAL_EXTENDED` correctly. Rust's `line_events` reads five numbers where the DEX format has
  four, so it can give wrong lines for methods with generic locals in their debug info.
- `res`, `color`, and `find` read resource tables with several packages, as in X. Rust refuses them.
- `res` and `color` refuse a table in which a resource leads through more than 1,000 others.
- Unusual regular expressions (`\h`, a leading `{2}`, `[\d-z]`, `(?-u)`) can behave differently.
- The wording of errors for damaged APK and DEX files can differ.
