# Bytecode exploration commands

## Enum constants and switch cases

List an enum's constructor name, ordinal, and (possibly R8-renamed) field:

```sh
dexscope enum app.apk 'LX/0SPi;'
```

`inspect-method --enum-cases` annotates packed- and sparse-switch keys when
they can be tied to enum ordinals directly, through a trivial `ordinal()`
helper, or through a Java/Kotlin `$SwitchMap$…` array:

```sh
dexscope inspect-method app.apk 'LX/0Zie;->AcO(Ljava/lang/Object;Z)I' --enum-cases
```

The flag is opt-in; without it, existing disassembly is unchanged. Case labels
include annotations such as `6 (BannerBackground) -> :pswitch_0`.

## Trace a register backward

`trace-arg` starts immediately before the selected instruction. `--at-offset`
uses a hexadecimal DEX code-unit offset; `--at-index` is a zero-based
instruction index. `--reg` takes a physical register (`vN`), not a parameter
alias. The trace follows moves and all CFG predecessor paths, keeps wide pairs
together, and reports reaching definitions such as constants, field reads,
parameters, object creation, and invoke results:

```sh
dexscope trace-arg app.apk 'LX/0D83;->A01(...)V' --at-offset 0x48 --reg v7
dexscope trace-arg app.apk 'LX/0D83;->A01(...)V' --at-index 42 --reg v7 --json
```

When a value has different definitions on two branches, each path is listed.
The reported live-register set is produced by the shared sound CFG/liveness
analysis.

## Constructor parameter-to-field map

```sh
dexscope ctor-fields app.apk 'LX/02WI;'
```

The command maps each constructor parameter alias to instance fields written
from that parameter, following register moves. Wide values use both parameter
aliases, for example `p1..p2:J -> A0v:J`.

## Scoped instruction search

```sh
dexscope grep-insns app.apk \
  --package Lcom/instagram/compose/core/theme \
  --method-name '<clinit>' --pattern 'ff0c1014'
```

`--package` is required. `--class-filter` is a case-insensitive substring,
`--method-name` is an exact method name, and `--pattern` is a case-insensitive
regular expression over the same rendered instruction text as
`inspect-method`. `--limit` defaults to 100 and caps at 10,000. Empty or broad
prefixes (including `L` and `LX/`) are refused; use a narrower package/class
prefix or explicitly pass `--allow-broad` when a broad scan is intentional.
