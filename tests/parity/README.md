# Parity harness

Compares the native dexscope daemon against the JVM daemon, byte for byte, for every ported command.

Prerequisites: the JVM jar at `build/libs/dexscope-0.1.0.jar` (override with `DEXSCOPE_JAR`), the native binary at `client-native/target/release/client-native` (override with `NATIVE_BIN`), and the APKs under `/Volumes/realme/Dev/morphe/downloads`.

Run all cases with `tests/parity/run.sh`. Pass `--filter SUBSTR` or `--cases FILE` (repeatable) to narrow the run; extra arguments go straight to `parity.py`.

Start the native side with a different command, for example a JVM-vs-JVM sanity check (this proves the cases are deterministic):

    NATIVE_CMD='java -Xmx4g -jar "$DEXSCOPE_JAR" server --socket /tmp/dsp-nat.sock --persistent' tests/parity/run.sh

`run.sh` starts both daemons on `/tmp/dsp-jvm.sock` and `/tmp/dsp-nat.sock`, each with its own HOME under `/private/tmp/claude-$(id -u)/`, waits up to 60s for both to answer `ping`, runs `parity.py`, then sends `shutdown` and removes any leftovers. Daemon logs are kept in the temp run directory when a run fails.

Both daemons run with `DEXSCOPE_INDEX_HOME` set to a fresh directory under the run dir and `DEXSCOPE_INDEX_MAX_BYTES=1`, so the persistent index never completes and results always come from the in-memory path. Java ignores `HOME` for its cache, so without this the shared `~/.cache/dexscope` index would leak into the output.

Cases are JSON Lines in `cases/*.jsonl`: `{"name": ..., "request": {...}, "normalize": [[from, to], ...]}`. `${YT}`, `${YTM}`, `${YTMSPLIT}`, `${FIX}`, and `${FIX2}` are replaced with the `--apk` paths (`YTMSPLIT` is the no-DEX split bundle; `FIX` is `fixtures/registers.apk`, a tiny generated APK with Compose, Kotlin `$default`, wide-parameter, huge-frame, abstract/native, and duplicate-class methods, rebuilt by `fixtures/make-fixture.sh`; `FIX2` is `fixtures/opcodes.apk`, assembled from `fixtures/opcodes/*/*.smali` by `fixtures/make-opcodes.sh`: enum switches through a `$SwitchMap$` class, `throw-verification-error`, encoded static values, and `Lfix/Poly;` with opcodes 0xfa-0xff, which no case may touch because native diverges from the JVM there; the whole-APK index also fails on the JVM for this APK, so incoming `find_references` and string search are not covered). `parity.py` sets `format` itself, so each case runs in both compact and json.

A case may carry `"raw": "<line>"` instead of `request`: the string is sent verbatim as the request line, so it can be malformed or not an object (see `cases/request_errors.jsonl`). That file covers every request-parse failure whose JVM text the native daemon reproduces; plain JSON syntax errors (stray characters, bad numbers, missing colons) are not covered because the native detail text is serde's, not Jackson's (the code, status and recovery are identical; a unit test in `wire.rs` checks them). `parity.py` does not set `format` for a raw case; write `${FORMAT}` where the case's format should go (it expands to `compact` or `json`). `${REPEAT:c:n}` expands to the character `c` repeated `n` times (for oversized strings and numbers) and `${NAME}` placeholders still work.

Output is one `PASS`/`FAIL name [format]` line per case and format, with timing per side. A failure prints the first differing byte and up to 40 diff lines. The exit code is 1 if anything fails.
