# CLI output, verification, and stack traces

## Complete method listings

`inspect-method` keeps its bounded, paged output by default. Use `--all` to
return every instruction, or `--out FILE` to write the complete listing to a
file and print only a short confirmation. `--out` implies `--all`.

```bash
dexscope inspect-method app.apk 'Lexample/Screen;->render()V' --all
dexscope inspect-method app.apk 'Lexample/Screen;->render()V' --out /tmp/render.txt
```

Switch payloads retain their bounded display in ordinary listings. `--all`
prints each complete switch key-to-label mapping. `--json` includes the full
`instruction_details[*].operands.payload.key_to_label` mapping and every
switch element whenever that payload is in the selected page; use `--all` to
include every instruction. The existing `instructions` field keeps its
compact string representation.

Offset options accept decimal values and `0x`-prefixed hexadecimal values.
Legacy bare hexadecimal values containing `a`–`f` remain accepted for
`--at-offset`; a digits-only value is decimal. Offsets are DEX code-unit
offsets. For example, `--around-offset 133` and `--around-offset 0x85` select
the same offset.

`jadx --limit` accepts 10 through 10,000 lines. Continue paged source output
with `--line-start` or center it with `--around-line` / `--around-method`.

In human output, empty class, anchor, and xref searches report `0 matches`;
their JSON result lists remain empty. `--table` keeps its table format.

## Hook verification

`verify-hook` checks that every expected regular expression matches at least
one rendered instruction in a patched method. Repeat `--expect` for multiple
checks; `--at-index` restricts all checks to that instruction index. A failed
check prints `FAIL` and exits non-zero.

```bash
dexscope verify-hook patched.apk 'Lexample/Screen;->render()V' \
  --expect 'invoke-static.*Lexample/Hook;->apply' \
  --expect 'const-string.*patched' --at-index 12
```

Use `diff ORIGINAL.apk PATCHED.apk METHOD` as the companion when the expected
change should also be compared against the original method.

## Runtime stack traces

`stack APK [FILE|-]` resolves obfuscated Java stack frames against the DEX.
When `FILE` is omitted or `-`, it reads from stdin. Non-frame lines are passed
through. For each frame it prints method candidates and marks overloads as
ambiguous. `Unknown Source:N` is checked against the method's DEX debug-line
table first; if no line maps and `N` is an instruction boundary, it is treated
as a DEX pc (code-unit offset). The selected interpretation is printed. When
either mapping succeeds, the instruction offset and `inspect-method` text are
shown.

```bash
dexscope stack patched.apk crash.log
cat crash.log | dexscope stack patched.apk -
```
