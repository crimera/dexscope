# R8 churn testing

`churn` rewrites an APK the way an R8 upgrade might. `hook-diff` then compares the
hooks a patch set inserted into the original with those it inserted into the churned
copy. Together they find patches that report success but hook nothing, or hook with
the wrong registers.

```bash
dexscope churn app.apk -o churned.apk --mode names --scope Lcom/x/ --map map.json
# Patch app.apk and churned.apk with the same patch set, then:
dexscope hook-diff app-patched.apk churned-patched.apk --map map.json
```

Both commands need Java and run in the JVM sidecar.

## churn

```text
dexscope churn APK -o OUT_APK --mode MODE[,MODE...] [--mode MODE ...]
               [--scope PREFIX ...] [--seed N] [--repack-to PACKAGE] [--map FILE]
```

| Mode | Change |
|---|---|
| `names` | Permutes minified class names inside each package |
| `members` | Permutes minified field and static method names inside each class |
| `repack` | Moves minified classes to one package, except where that breaks package access |
| `append-i` | Adds a trailing `I` to static methods that already take one, and updates callers |
| `swap` | Swaps two adjacent reference parameters of static methods, and updates callers |
| `hoist` | Copies arguments to locals at entry, then zeroes the registers they arrived in |
| `decoy` | Adds a sibling class per package and interface list, with stub bodies |
| `nop` | Inserts `nop`s to change the distance between instructions |

- Modes compose. `repack` wins over `names` for a class that both would rename.
- `--scope` is a descriptor prefix and may be repeated. Without it, every class is in scope.
- `--seed` defaults to 42. The same input, options, and seed give identical DEX files.
- `--repack-to` defaults to `r8repacked/` inside the first scope.
- `--map` records the renames and prototype edits. `hook-diff` needs it.

`append-i` and `swap` skip a method when a caller cannot be re-encoded; the summary
counts these as `skipped_prototypes`. The command exits 1 if the output has references
that the churn broke or registers out of range.

Start `hoist` with a narrow `--scope`. When a shared patch dependency breaks, everything
that depends on it fails loudly and hides the silent failures you are looking for.

The output is unsigned and meant for patch tooling, not for running. Class names inside
strings, such as generic signatures and reflection targets, are not updated.

## hook-diff

```text
dexscope hook-diff BASELINE_PATCHED_APK CHURNED_PATCHED_APK --map FILE
                   [--hook-prefix PREFIX] [--exclude-hook PREFIX ...] [--limit N]
```

A hook is a call from app code to a class under `--hook-prefix`, which defaults to
`Lapp/morphe/extension/`. Methods are matched through the map and reported under their
original names.

- `MISSING`: a method has fewer calls to a hook than in the baseline.
- `CLOBBERED`: after `hoist`, code added by a patch reads an argument register that
  the prologue already zeroed. Control flow is followed, so a register that was written
  again on every path is not reported.
- `NEW`: a method has more calls than in the baseline. This is informational.

The command exits 1 when anything is `MISSING` or `CLOBBERED`. `--limit` caps each list
(default 100); the totals always cover everything.

A patch that failed with an error also loses its hooks. `hook-diff` cannot tell that from
a silent failure, so leave patches that failed on the churned APK out of the baseline as
well, or skip their extension classes with `--exclude-hook`.

Changes a patch makes without calling the extension, such as replacing a constant, are
only covered by the `CLOBBERED` check.
