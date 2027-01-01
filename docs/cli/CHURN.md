# R8 churn testing

`churn` rewrites an APK the way an R8 upgrade might. `hook-diff` then compares the
hooks a patch set inserted into the original with those it inserted into the churned
copy, and where their arguments come from. Together they find patches that report
success but hook nothing, or pass the wrong value.

```bash
# Patch app.apk first. Its patched copy tells churn which code matters.
dexscope churn app.apk -o churned.apk --mode strict --touched-from app-patched.apk --map map.json
# Patch churned.apk with the same patch set, then:
dexscope hook-diff app-patched.apk churned-patched.apk --map map.json
```

Both commands run in the client process and do not use the daemon.

## churn

```text
dexscope churn APK -o OUT_APK --mode MODE[,MODE...] [--mode MODE ...]
               [--touched-from BASELINE_PATCHED_APK] [--scope PREFIX ...]
               [--seed N] [--repack-to PACKAGE] [--map FILE]
```

| Mode | Change |
|---|---|
| `names` | Permutes minified class names inside each package |
| `members` | Permutes minified field and static method names inside each class |
| `repack` | Moves minified classes to one package, except where that breaks package access |
| `append-i` | Adds an `I` to static methods that already take one, and updates callers |
| `prepend-param` | Adds a leading `Z` to static methods and lambda constructors, and updates callers |
| `swap` | Swaps two adjacent reference parameters of static methods, and updates callers |
| `hoist` | Copies arguments to locals at entry, then zeroes the registers they arrived in |
| `decoy` | Adds a sibling class per package and interface list, with stub bodies |
| `nop` | Inserts `nop`s to change the distance between instructions |
| `outline` | Moves runs of `append` calls in `toString()` methods to shared static helpers |

| Preset | Modes |
|---|---|
| `strict` | `names`, `append-i`, `hoist`, `decoy`, `outline`: changes most R8 upgrades make |
| `stress` | `strict` plus `swap` and `prepend-param` |

- Modes compose, and presets can be combined with modes. `repack` wins over `names` for a class that both would rename.
- `--touched-from` limits the churn to what a patch set depends on. See below.
- `--scope` is a descriptor prefix and may be repeated. Without it, every class is in scope.
  With `--touched-from`, it narrows what was found.
- `--seed` defaults to 42. The same input, options, and seed give identical DEX files.
- `--repack-to` defaults to `r8repacked/` inside the first scope.
- `--map` records the renames, prototype edits, and touched methods. `hook-diff` needs it.

### --touched-from

Pass the patched copy of the same APK. `churn` compares the two and picks the modified
classes and methods, plus every app method they call directly, wherever R8 put it. Calls
that a patch added count too.

- `names`, `members`, `repack`, and `decoy` apply to the classes of those methods. A class
  that is alone in its package trades names with a neighbor, or takes a free name.
- `outline` ignores it and covers every `toString()` in `--scope`, because patches read labels from
  models that they neither change nor call.
- The other modes apply to those methods only, not to the rest of their classes.

The summary counts `modified_classes`, `modified_methods`, and `direct_callees`. The command
fails with `NOTHING_TOUCHED` when the two APKs do not differ within the scope. Code a patch
matches but neither changes nor calls is not covered; add a `--scope` run for that.

### Outlining

R8 moves code that repeats across the app to shared helpers, and what repeats changes with every
build. `outline` imitates the case that patches notice most: finding a model field through the label
in front of it in `toString()`. A run of two to four appends starts at a random place, so a label can
stay in the method while its value moves to the helper, or the other way round. Another `--seed`
splits other labels.

Methods that branch, or that would need more than 16 registers, are left alone. A DEX can name 65,536
methods, and some are almost full. There, runs share the helpers that take only objects and strings,
and `outline_runs_without_room` counts the runs that had to stay inline. Other kinds of code are not
outlined.

### Prototype edits

`append-i`, `prepend-param`, and `swap` skip a method when it or a caller cannot be
re-encoded, or when the new signature is already taken; the summary counts these as
`skipped_prototypes`. The command exits 1 if the output has references
that the churn broke or registers out of range.

`append-i` normally adds the `I` at the end. A composable with both `$changed` and
`$default`, meaning at least two ints and nothing else after `Composer`, gets it before the
last `I`, where the Compose compiler puts `$changed1`. A composable with two change masks and
no `$default` looks the same and is treated the same.

`prepend-param` simulates a new captured variable or feature flag. It edits:

- Static methods with a minified name. Kept names are left alone, because something outside
  the DEX may look them up.
- The constructor of a class that implements `kotlin.jvm.functions.Function*` or is marked
  synthetic, when the class has exactly one. The new parameter follows `this`. A constructor
  that takes only an `I` or only a `B` is left alone: R8 class merging creates these to pass a
  switch id, not a captured variable.

Existing parameters move up by one, and every call passes `false`. It breaks matchers that
compare a whole parameter list or read a parameter by index. The summary counts
`prepended_static_methods` and `prepended_constructors`.

Start `hoist` with `--touched-from` or a narrow `--scope`. When a shared patch dependency breaks, everything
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

- `MISSING`: a method has fewer calls to a hook than in the baseline. These are grouped by
  extension class. A class that lost every call often means its patch failed loudly; one that
  kept some calls points to a silent drop.
- `ARGUMENT`: the call is there, but an argument comes from somewhere else. See below.
- `CLOBBERED`: after `hoist`, code added by a patch reads an argument register that
  the prologue already zeroed. Control flow is followed, so a register that was written
  again on every path is not reported.
- `NEW`: a method has more calls than in the baseline. This is informational.

The command exits 1 when anything is `MISSING`, `ARGUMENT`, or `CLOBBERED`. `--limit` caps each list
(default 100); the totals always cover everything.

### Argument origins

Each argument is traced back through moves and casts, on every path, to a parameter, field,
constant, or call result. The map turns the names and parameter positions back into those of
the input APK, so the same origin reads the same on both sides:

```text
ARGUMENT 0 of Lapp/ext/Hook;->on(Ljava/lang/Object;)V in Lcom/x/a;->a(...)V @0
  baseline: parameter 2 (Ljava/lang/Object;)
  churned:  parameter 1 (Ljava/lang/String;)
```

Parameters count from 0 without the receiver, which is `this`. `parameter added by churn` is
the extra `I` or `Z`. Values joined with `or` arrive on different paths. Fields and calls are
followed three levels deep, and `...` marks where that stopped. A difference further down is
not reported. When a method calls a hook more than once, calls that agree are paired first and
the rest in code order.

A read of a cleared register is listed once, as `CLOBBERED`.

### Limits

A patch that failed with an error also loses its hooks. `hook-diff` cannot tell that from
a silent failure, so leave patches that failed on the churned APK out of the baseline as
well, or skip their extension classes with `--exclude-hook`.

Changes a patch makes without calling the extension, such as replacing a constant, are
only covered by the `CLOBBERED` check.
