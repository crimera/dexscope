# Blood port: performance notes

Measured 2026-12-31 with Blood 0.0.28 on an Apple silicon Mac with 10 cores and 16 GB of memory. "Kotlin" is the
JVM implementation, run without a daemon and with `-Xmx4g`.

## `hook-diff`

`hook-diff` against a copy churned with `--mode stress`, release build, before and after the change below:

| Baseline | Peak before | Peak after | Time before | Time after |
|---|---|---|---|---|
| YouTube 20.51.39, patched | 1.55 GB | **0.54 GB** | 2.04 s | 1.58 s |
| YouTube Music 8.51.51, patched | 0.95 GB | 0.24 GB | 1.45 s | 1.17 s |
| X 12.45.1, patched | 3.04 GB | 0.71 GB | 5.3 s | 3.9 s |
| Instagram 448, not patched | 3.24 GB | 0.78 GB | 9.4 s | 8.3 s |

The YouTube copy is a full APK. The other copies hold only the DEX files, so a full copy would add to their peak.
Instagram used `Landroid/content/` as its hook prefix. The times come from a slower session than the 1.16 s measured
earlier for the YouTube comparison, so compare them only with each other.

Kotlin was first measured at 0.58 GB on YouTube, which was the goal. Repeated in this session with `-Xmx4g`, it peaked
at 0.98 to 1.01 GB and took 2.1 s, JVM startup included.

What used the memory, from `blood profile --alloc` and `--heap-live` on the YouTube pair:

- Every class of both APKs was held at once in the editable model, though only one is looked at at a time. The live heap
  peaked at 934 MiB. The largest parts were methods (252 MiB allocated), debug items (75), code units (67), and fields (67).
- Each APK was in memory twice while it was opened: the file, and the copy of every entry that `zip` makes.
- The macOS allocator kept the first APK's file buffer after it was freed, and the second APK was too large to reuse it.
  Live heap was down to 438 MiB while the process still peaked at 720 MB.

`HookDiff` (`blood/churn/hookdiff.blood`) now scans each DEX file as it is added. It decodes one class at a time with the
reader `churn` uses and keeps only the hook calls and the symbol table. One file buffer serves both APKs. It does not use
`blood/view`, which would skip debug items and annotations and so accept damaged files that are an error today.

Most of what is left is the opened APK, held twice. `zip` always copies the entries, and mapping the file instead would
crash the command if the file shrank while being read. DEX files are still scanned on one core.

## `churn`

`churn --mode stress` on YouTube Music 8.51.51: 3.1 s and 0.88 GB in Blood; Kotlin reported 8.3 s, without JVM startup.
`churn` needs the editable model, but it also reads its own output back in full to check it, which adds to the peak.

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

## Known differences

- `diff` works with hints on, which is the default, and tags its output with handles. Rust rejects the `hints` argument.
- A trap in a command (index out of range, overflow) ends the whole Blood daemon. Rust answers `INTERNAL_ERROR` and keeps
  running. The client starts a new daemon on the next command.
- `stack` reads `DBG_START_LOCAL_EXTENDED` correctly. Rust's `line_events` reads five numbers where the DEX format has
  four, so it can give wrong lines for methods with generic locals in their debug info.
- Unusual regular expressions (`\h`, a leading `{2}`, `[\d-z]`, `(?-u)`) can behave differently.
- The wording of errors for damaged APK and DEX files can differ.
