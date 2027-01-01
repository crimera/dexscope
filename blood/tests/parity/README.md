# Daemon parity cases

`../daemon_parity.sh` starts two daemons on sockets of its own, sends every case to both, and compares the replies byte for byte.
The reference is the last Rust build of dexscope, `blood/build/dexscope-rust`. The cases were first written to compare that build with
the Kotlin daemon before it, so `parity.py` still calls the reference `jvm` and the daemon to test `native`.

It needs the reference and the build to test in `blood/build` (or `RUST_BIN` and `BLOOD_BIN`), and the APKs in
`/Volumes/realme/Dev/morphe/downloads`. `--filter TEXT` and `--cases FILE` (repeatable) narrow the run. `KEEP=1` keeps the daemon logs.

## Cases

Cases are JSON Lines in `cases/*.jsonl`: `{"name": ..., "request": {...}, "normalize": [[from, to], ...]}`. Each runs in compact and
JSON format. `normalize` replaces text in the reference's reply. These placeholders become paths:

- `${YT}`, `${YTM}`: full APKs. `${YTMSPLIT}`: a split bundle without DEX files of its own.
- `${FIX}`: `fixtures/registers.apk`, with Compose, Kotlin `$default`, wide-parameter, huge-frame, abstract, native, and duplicate-class
  methods.
- `${FIX2}`: `fixtures/opcodes.apk`, with enum switches through a `$SwitchMap$` class, `throw-verification-error`, encoded static values,
  and opcodes 0xfa-0xff.

A case may carry `"raw": "<line>"` instead of `request`. The line is sent as it is, so it can be malformed. In it, `${FORMAT}` becomes
`compact` or `json`, and `${REPEAT:c:n}` becomes the character `c`, `n` times.

The output has a `PASS` or `FAIL` line per case and format. A failure shows the first differing byte and up to 40 lines of diff. The exit
status is 1 if anything fails.

## Rebuilding the fixtures

The APKs are in git, so this is only needed to change them. Both scripts need Java.

- `fixtures/make-fixture.sh` needs dexlib2, by default from the last Kotlin build, `blood/build/dexscope.jar`.
- `fixtures/make-opcodes.sh` needs a directory with the smali jars in `SMALI_LIB`.
