# Blood port: performance notes

Measured 2026-12-31 with Blood 0.0.28 on an Apple silicon Mac with 10 cores and 16 GB of memory. "Kotlin" is the
JVM implementation, run without a daemon and with `-Xmx4g`.

## Open: `hook-diff` memory use

`hook-diff` on the patched YouTube 20.51.39 APK against its churned copy:

| | Blood | Kotlin |
|---|---|---|
| Peak memory | **1.57 GB** | 0.58 GB |
| Whole command | 1.16 s | 1.48 s |
| Comparison only, without JVM startup | 1.14 s | 0.97 s |

Blood uses about 1 GB more, and Kotlin's comparison itself is slightly faster. Not addressed yet.

Why, from reading the code rather than from a profile:

- `Unit.read` (`blood/churn/core.blood`) parses each DEX completely into the editable model of `blood/dex/model.blood`.
  Every string, annotation, debug item, and method body is its own allocation. `hook-diff` only reads, and dexlib2
  decodes from the original bytes on demand.
- Both APKs are fully in memory at once, plus the raw bytes of every DEX and a copy of the symbol table for the second APK.
- Everything runs on one core. Kotlin scans DEX files in parallel.

Ideas, most promising first:

1. Scan from a read-only view over the DEX bytes, and keep the editable model for `churn`.
2. Do not keep `raw` for APKs that are only read, and load methods without debug info and annotations.
3. Scan the baseline, keep only its calls, and free it before loading the churned APK.
4. Scan DEX files in parallel with `std.tasks`, after the memory work, since it multiplies peak use.

Profile first (`blood profile --alloc`, `--heap-live`); the causes above are not measured.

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
identical (1,869 cases, compact and JSON).

## Known differences

- A trap in a command (index out of range, overflow) ends the whole Blood daemon. Rust answers `INTERNAL_ERROR` and keeps
  running. The client starts a new daemon on the next command.
- `stack` reads `DBG_START_LOCAL_EXTENDED` correctly. Rust's `line_events` reads five numbers where the DEX format has
  four, so it can give wrong lines for methods with generic locals in their debug info.
- Unusual regular expressions (`\h`, a leading `{2}`, `[\d-z]`, `(?-u)`) can behave differently.
- The wording of errors for damaged APK and DEX files can differ.
