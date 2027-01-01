---
name: android-apk-analysis
description: Android APK and Dalvik bytecode analysis, class inspection, cross-reference tracing, and fingerprint validation through the local dexscope CLI. Use when analyzing APKs, locating obfuscated classes, comparing versions, or validating patches.
---

# Android APK Analysis Skill

`dexscope` is one native binary, usually at `~/.local/bin/dexscope`. It needs no Java and runs on Apple Silicon Macs.

- **Client**: every command sends one request to a local daemon over a UNIX socket (`/tmp/dexscope-$USER.sock`,
  or `DEXSCOPE_SOCKET`) and prints the reply.
- **Daemon**: the same binary, run as `dexscope server`. The first command that needs it starts it, and it stops
  after 30 idle minutes. It keeps opened APKs and the indexes built from them in memory. There is no index
  on disk. It shows as two processes: one that talks to clients and one that does the work.
- **`churn` and `hook-diff`** run in the client process, without the daemon.

To install it, build it from source: see "Install" in the repository's `README.md`.

Single-APK commands also accept repeated `--apk PATH` (or `--apks PATH`) to
process up to 10 APK versions in one sequential request. This is preferred to
shell loops when the same class, method, anchor, resource, manifest, or xref
query must be checked across releases:

```bash
dexscope inspect-class --apk /data/a.apk --apk /data/b.apk \
  'Lcom/example/Screen;' --methods
dexscope inspect-method --apk /data/a.apk --apk /data/b.apk \
  'Lcom/example/Screen;->render()V' --limit 24
```

Batch compact output is separated and labeled with `# apk:`; `--json` returns
one result object per APK. Requests run sequentially to limit peak memory.

## Memory and speed

The daemon keeps the last **2** APKs open, so an old-vs-new comparison does not reload them. An APK that changed on
disk is opened again. A multi-APK request runs one APK at a time.

- `DEXSCOPE_MAX_CACHED_APKS=1..4` (default 2): raise it to 3-4 for sweeps across 3+ versions. It takes effect after
  `dexscope daemon restart`. `dexscope server --max-cached-apks N` does the same for a daemon you start yourself.
- On a 10-core Apple Silicon Mac, the first command on YouTube 20.51.39 (171 MB) took 0.03 s and on X 12.46.1
  (150,000 classes) 0.05 s. Most later ones take 4-25 ms, and `verify-diff` of two X builds 0.2 s. Two open X
  versions take about 320 MB; `dexscope daemon trim` gives that back.
- There is nothing to prepare before a session.

## Token-preservation rules

1. **Always pipe potentially large output** before it reaches context. Use `grep`, `head`, `sed`, or `awk`; a safe default is `| head -n 20`.
2. **Never dump an entire class, method, or cross-reference list** unless the exact full output is required. Start with `inspect-class`, `xref`, or `search-classes` and narrow the result first.
3. **Prefer an anchor or prefix over a broad class search**. Add `--limit` to searches and method inspection when exploring unfamiliar code.
4. **Use compact text for agent turns**. Add `--json` only when a script specifically needs structured fields; pipe JSON through `jq` and select only the fields needed for the next decision.
5. **Class descriptors are forgiving**: `com.example.Foo`, `com/example/Foo`, and `Lcom/example/Foo;` are all accepted. Prefer canonical smali descriptors in notes and patch fingerprints.

## Explicit APK Paths

Every analysis command takes an explicit APK/container path. Relative paths are
resolved by the client against the caller's current working directory before
the request crosses the daemon socket, so the daemon does not need a project
checkout or workspace directory.

You can inspect **any** readable APK file on the filesystem:

```bash
dexscope search-classes /tmp/patched-sample.apk --prefix Lcom/example/ | head -n 10
dexscope inspect-class ./build/app.apk "Lcom/example/app/MainActivity;"
dexscope smali /tmp/patched-sample.apk "Lcom/example/Loader;" | head -n 30
```

## CLI Cheat Sheet

### 1. Classes
```bash
# Search classes by package prefix or query
dexscope search-classes /data/sample_1.2.3.apk --prefix Lcom/example/ | head -n 20
dexscope search-classes /data/sample_1.2.3.apk --query SampleView | head -n 20

# Find an obfuscated class by its original name (`~Name` in rows, `~?` if less sure). Only some classes have one.
dexscope search-classes /data/sample_1.2.3.apk --name PrerollContent

# Filter classes by superclass or implemented interface (supports smali, dot notation, or simple name)
dexscope search-classes /data/sample_1.2.3.apk --super Activity | head -n 20
dexscope search-classes /data/sample_1.2.3.apk --implements Runnable | head -n 20

# Inspect class declaration & member list
dexscope inspect-class /data/sample_1.2.3.apk com.example.models.Item \
  | grep -E '^(\[methods\]|.*render|.*copy)' | head -n 20

# Dump a complete class disassembly to a standalone smali file
dexscope smali /data/sample_1.2.3.apk 'Lcom/example/models/Item;' > Item.smali
# `dump-class` is an alias; --color auto highlights only when stdout is a terminal
dexscope dump-class /data/sample_1.2.3.apk 'Lcom/example/models/Item;' --color always
```

`--color auto|always|never` defaults to terminal-only highlighting, so redirected
or piped output remains valid, uncolored smali. JSON output is always uncolored;
`--color always` cannot be combined with `--json`.

### 2. AndroidManifest Inspection
```bash
# Reads the binary AndroidManifest.xml directly; no apktool needed
dexscope manifest /data/sample_1.2.3.apk --activities | head -n 20
dexscope manifest /data/sample_1.2.3.apk --services | head -n 20
dexscope manifest /data/sample_1.2.3.apk --schemes | head -n 20

# Filter intent-filters by deep-link action or URL scheme
dexscope manifest /data/sample_1.2.3.apk --action android.intent.action.VIEW --scheme https

# Inspect raw decoded AndroidManifest.xml
dexscope manifest /data/sample_1.2.3.apk --xml | head -n 30
```

### 3. Method Bytecode & Registers
```bash
# Disassemble method bytecode
dexscope inspect-method /data/sample_1.2.3.apk \
  'Lcom/example/Screen;->render(ZZ)Z' --around-offset 0x48 --limit 24 \
  | grep -E 'invoke|sget|return|const' | head -n 20

# Analyze register scratch safety for patch injection
dexscope registers /data/sample_1.2.3.apk 'Lcom/example/Loader;->getValue()I'

# Sound liveness at an insertion edge (per-index LiveIn/LiveOut, 4/8-bit safe sets)
dexscope inspect-method /data/sample_1.2.3.apk \
  'Lcom/example/Screen;->render(ZZ)Z' --mode sound --at-index 5 --liveness | head -n 20

# Provider compatibility check before injecting instructions
# (first-write scan, branch intersection, pop-then-check 4-bit behavior)
dexscope inspect-method /data/sample_1.2.3.apk \
  'Lcom/example/Screen;->render(ZZ)Z' --mode register_provider \
  --at-index 5 --exclude-registers v1,v4 --simulate-alloc 2 | head -n 20
```

Two modes, never interchangeable: `sound` proves injection safety (real CFG
fixpoint, exception/switch edges, wide pairs, format-specific 4/8-bit checks);
`register_provider` predicts the compatibility allocator result (behavioral
compatibility only, not a safety proof). `--at-index N` is the edge *before* instruction N; `--at-offset` takes
DEX code-unit hex. Insertion-point analysis replaces Gradle-probe debugging for
`No free registers available` failures.

### 4. Anchors, Cross-References & Stability
```bash
# Find anchors (strings, method calls, types, integer constants)
dexscope anchors /data/sample_1.2.3.apk --string 'sample_anchor' --limit 10 | head -n 10
dexscope anchors /data/sample_1.2.3.apk --int 0x7f040001 | head -n 10

# Cross-references (callers/callees across all multidex files)
dexscope xref /data/sample_1.2.3.apk 'Lcom/example/Item;->VALUE' --direction in --kind field | head -n 20
dexscope xref /data/sample_1.2.3.apk 'Lcom/example/Loader;->load(Landroid/content/Context;)Lcom/example/Result;' --direction out | head -n 20

# Check anchor uniqueness and stability across APK releases
dexscope check-stability --kind string 'sample_anchor' \
  /data/a.apk /data/b.apk | head -n 20

# Dry-run a method fingerprint across releases to verify cardinality
dexscope dry-run --class Lcom/example/ --param Landroid/content/Context; \
  /data/a.apk /data/b.apk | head -n 30
```

### 5. Porting to another release: map, then diff
**A descriptor that exists in both versions is usually another class in the new one.** R8 reuses old names: between
X 12.46.1 and 12.54.3, 65,000 classes changed name, and nearly all of their old names now mean something else. Never
carry an obfuscated descriptor over by hand. Ask `map`:

```bash
# What is this class, field or method called in the new version?
dexscope map /data/old.apk /data/new.apk 'Lcom/example/j3;' 'Lcom/example/b7;->a'
dexscope map /data/old.apk /data/new.apk 'Lcom/example/j3;' --members | head -n 40

# All classes of a package, tab-separated: old, new, original name, confidence, reason
dexscope map /data/old.apk /data/new.apk --all --package com/example/ > map.tsv
```

- `certain`: use it. `likely`: compare both with `inspect-method` first. `not sure`: there is no answer, only candidates;
  do not pick the first one without checking it. Exits 1 if something you asked for was not mapped.
- `(j3 in the new version is another class)` is the trap above, caught.
- R8 moves static methods to unrelated classes. If a class is `not sure`, ask for the method itself
  (`'Lcom/example/a;->c'`): it is followed through its callers.
- Patches should still find their targets by strings and shape (`dry-run`), not by the names `map` returns.
- See `docs/cli/MAP.md` for what each reason means.

```bash
# Compare bytecode and instructions across versions
dexscope diff /data/a.apk /data/b.apk \
  'Lcom/example/Loader;->load(Landroid/content/Context;)Lcom/example/Result;' | head -n 40
```

### 6. Bytecode Verification & Post-Patch Diff
```bash
# Verify a single method's Dalvik bytecode flow and register types
dexscope verify-method /data/patched.apk 'Lcom/example/Target;->calculate()V'

# Verify all methods in a class
dexscope verify-class /data/patched.apk 'Lcom/example/Target;'

# Rapidly verify all modified and newly added methods across two APKs
dexscope verify-diff /data/original.apk /data/patched.apk
```

Verification commands exit with status code `1` when verification fails (`INVALID`), enabling fail-fast gating in patch and build scripts before running `adb install`.

#### R8 churn testing
```bash
# Patch the original first, then churn only the methods the patches modified and their direct callees
dexscope churn /data/app.apk -o /tmp/churned.apk --mode strict --touched-from /tmp/app-patched.apk --map /tmp/map.json

# Or choose the scope by hand
dexscope churn /data/app.apk -o /tmp/churned.apk --mode names --scope Lcom/example/ --map /tmp/map.json

# Patch the copy, then compare hooks; exits 1 on missing calls, cleared-register reads, or changed arguments
dexscope hook-diff /tmp/app-patched.apk /tmp/churned-patched.apk --map /tmp/map.json
```

Modes: `names`, `members`, `repack`, `append-i`, `prepend-param`, `swap`, `hoist`, `decoy`, `nop`, `outline`; combine with commas.
Presets: `strict` = `names,append-i,hoist,decoy,outline`; `stress` = `strict,swap,prepend-param`.
`--scope` narrows `--touched-from` when both are given.
`append-i` puts the `I` before the last mask of a composable that has `$changed` and `$default`.
`prepend-param` adds a leading `Z` to static helpers and lambda constructors, which breaks matchers that
compare exact parameter lists or read a parameter by index. It skips `<init>(I)` and `<init>(B)`, which are
R8 merged-class dispatchers rather than lambda captures.

Reading `hook-diff` output:
- `MISSING`: calls lost, grouped by extension class. "lost all" often means the patch failed loudly; a partial
  loss points to a silent drop.
- `ARGUMENT`: the hook is there but gets a value from another parameter, field, constant, or call.
- `CLOBBERED`: patch code reads an argument register after `hoist` cleared it.

Patches that failed loudly also lose their hooks. To see only silent failures, leave them out of the
baseline too, or pass `--exclude-hook PREFIX`. See `docs/cli/CHURN.md`.

### 7. Resources & Java
Dexscope does not decompile. For Java, use the `jadx` skill (`skills/jadx/SKILL.md`), which decompiles single classes.

```bash
# Batch resolve Android resource IDs (hex, decimal, or name) in a single command & socket round-trip
dexscope res /data/sample_1.2.3.apk 0x7f040001 0x7f040002 0x7f140451 0x7f14044d

# Inspect Kotlin data class copy/toString parameter mappings
dexscope data-class /data/sample_1.2.3.apk 'Lcom/example/Item;'
```

### 8. Index Commands
There is no index on disk, so these only report on or fill the daemon's memory. You rarely need them.
```bash
dexscope index list                          # APKs open in the daemon
dexscope index stats --apk /data/sample.apk  # whether it is open, with DEX and class counts
dexscope index prewarm --apk /data/sample.apk  # open it now; --scope is accepted and ignored
```
`index gc` and `index verify` have nothing to do and say so.

### 9. Daemon Control and Troubleshooting
```bash
dexscope daemon status   # RUNNING or STOPPED; never starts a daemon
dexscope daemon restart  # Needed after an upgrade or a change of environment variables
dexscope daemon stop
dexscope daemon trim     # Forgets the open APKs
dexscope daemon logs     # Last 200 lines of ~/.dexscope/daemon.log (--tail N)
```

- The client waits 120 s for a reply (`DEXSCOPE_REQUEST_TIMEOUT`, in seconds) and 25 s for a new daemon to start
  (`DEXSCOPE_STARTUP_TIMEOUT`).
- A command that crashes answers `INTERNAL_ERROR` with the place of the fault, and exits 1. Other commands still get
  their answers, and there is no need to restart the daemon. Repeating the same command crashes again.
- To run the daemon yourself, use `dexscope server`. `--persistent` turns the idle limit off,
  `--idle-timeout MINUTES` changes it, and `--socket PATH` sets the socket.

### 10. Values, Colours, Enums & Data Flow
```bash
# Integer literals: a 32-bit query matches BOTH sign-extended (const) and zero-extended (const-wide) forms
dexscope anchors /data/sample.apk --int 0xff0c1014

# Every form of a colour: narrow/wide literals, Compose packed (argb shl 32 + store target),
# parseColor strings, array payloads, color resources per config (aliases resolved), style items
dexscope color /data/sample.apk '#0C1014'

# Resource values per config, reverse references, value search
dexscope res values /data/sample.apk style/Theme.App --flatten   # items + per-config parents
dexscope res refs   /data/sample.apk color/brand_black
dexscope res search /data/sample.apk '#ff0c1014' --type color

# Enum constants and enum-labelled switch cases
dexscope enum /data/sample.apk 'LX/0SPi;'
dexscope inspect-method /data/sample.apk 'LX/0Zie;->AcO(Ljava/lang/Object;Z)I' --enum-cases

# Where does a register's value come from (wide-aware, all reaching definitions)
dexscope trace-arg /data/sample.apk 'LX/Foo;->bar(I)V' --at-offset 0x12e --reg v11

# Constructor parameter -> field map
dexscope ctor-fields /data/sample.apk 'LX/02WI;'

# Scoped instruction-text search (prefix required; no whole-APK sweeps)
dexscope grep-insns /data/sample.apk --package Lcom/example/theme --method-name '<clinit>' --pattern 'ff0c1014'
```

### 11. Patched APKs & Runtime Traces
```bash
# Full listings (no 400-instruction cap, full switch payloads); offsets accept 0x.. hex or decimal
dexscope inspect-method /data/patched.apk 'LX/Foo;->bar()V' --all --out /tmp/bar.smali

# Pass/fail check that a hook landed (non-zero exit on failure); pair with `diff` for original vs patched
dexscope verify-hook /data/patched.apk 'LX/Foo;->bar()V' --expect 'invoke-static .*Hooks;->onBar' --at-index 0

# Deobfuscate R8 logcat frames: "at X.0D83.A01(Unknown Source:302)" -> full descriptor + instruction at dex pc
adb logcat -d MyTag:E '*:S' | dexscope stack /data/sample.apk -
```

### 12. Navigation: handles, find, caller trees, fingerprint disambiguation
```bash
# UI text -> string resources -> layouts/menus using them -> methods loading those ids, plus const-string hits
dexscope find /data/sample.apk "Playback speed" --limit 5      # --exact = case-sensitive equality

# Caller tree (direction in, method or field target, depth 2-6), labelled entry points
dexscope xref /data/sample.apk @2 --depth 3 --limit 40

# Ambiguous fingerprint -> which features separate the matches, plus a pasteable flag per candidate
dexscope dry-run /data/sample.apk --return Z --string download
dexscope dry-run /data/sample.apk --return Z --string download --called-by 'Lofm;->onClick(Landroid/view/View;)V'
```

- **Handles.** Compact output tags member descriptors and a line's leading class with `@N`
  (`@4 Lm4/e;->h(...)V`). Pass `@N` anywhere a descriptor is expected: `inspect-method APK @4`, `xref APK @4`,
  `--called-by @4`. The same descriptor always gets the same N; the table lives beside the daemon socket
  (`<socket>.handles.tsv`) and stops growing at 200k entries (delete the file to reset). Unknown handle: exit 2.
- **`next:`** ends compact output with the obvious follow-up (`inspect-method @N | xref @N --depth 3`,
  `xref @N --kind field`, `inspect-class @N`). The APK is omitted: it's the one you just used.
- **`~Name`** is the original name of a renamed class or field, as far as the code still has it: after the descriptor
  on lines about a class and after `name:type` in `inspect-class`, with other classes listed in a `names:` line.
  `~?` is less certain. It is a hint only: always use the descriptor as an argument. A missing name means nothing.
- Turn all of these off with `--no-hints` or `DEXSCOPE_HINTS=0`. `--json`, smali/dump-class, `manifest --xml`
  and `inspect-method --out` are never annotated. Quoted descriptors stay untagged so suggestions paste cleanly.
- **`find`**: case-insensitive substring over `@string` values in all configs. It reports `loads @string/x`,
  `loads @id/x` for views/menu items that use the string, and `inflates layout/x`. It skips plurals/arrays and
  literal (non-reference) `android:text`. For split containers it reads resources from `base.apk` and skips code;
  run it on the inner APK for code. No hit usually means server-side or runtime-built text.
- **`xref --depth`** prints a tree with `[insn-index] opcode`. Leaves are labelled `entry: click listener |
  lifecycle | receiver | provider | callback` or `no callers`. A method with no direct callers expands through the
  overridden supertype method (`via Lsuper;->m()V`); DI providers/interfaces can make this wide, so keep `--limit`
  small. `(cycle)` and `(see above)` stop repeats. Calls through a subclass reference to an inherited method are
  not followed.
- **`dry-run` disambiguation** (2-8 matches, on by default with hints, or `--explain`): `they differ by: …`, then
  `to pick X: --string … or --called-by '…'`. Prefer `--string` and framework `--call` suggestions: obfuscated
  `--called-by`/`--class` values change between versions, so re-check across every APK. `--called-by METHOD`
  (repeatable, exact reference) keeps methods that METHOD invokes.

## Playbook: "why is this surface still colour X?"
1. `dexscope color APK '#RRGGBB'` first. It covers resources AND code; resource edits never reach Compose,
   whose palettes are usually hard-coded constants (`const-wide 0x00000000AARRGGBB` then `shl-long 32`).
2. For resource hits, `res refs` / `res values --flatten` show which styles carry it per config; day/night wrapper
   styles change parent under `(night)`. Find where a style is applied with `anchors --int <style id>` and look for
   `Resources$Theme;->applyStyle(IZ)V` call sites.
3. If static analysis does not settle it, instrument instead of guessing: log the painting call with a stack trace at
   `Log.e` (some OEM ROMs drop `Log.d` from third-party apps), then feed the log to `dexscope stack`.
4. From the stack frame, `trace-arg` the colour argument back to its source, and `ctor-fields` to map scheme slots.
