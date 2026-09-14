# Register analysis specification

Dexscope exposes two deliberately different results for a bytecode injection
point:

1. `register_provider`: a compatibility-oriented first-write register scan.
2. `sound`: conservative liveness and encoding-safety analysis.

The results must never be labeled interchangeably. The provider mode is useful
for reproducing a narrow allocation policy; it is not a liveness proof.

## 1. Provider mode

Inputs are the decoded method implementation, its register count, an inclusive
start index, a positive requested count `K`, and a list of excluded physical
registers. Frame metadata is reported but does not affect the provider scan.

The insertion edge is **before the existing instruction at index `N`**. The
scan starts at `N`, so that instruction is included.

The provider uses this path-local algorithm:

```text
used = set(exclude_registers)
free = ordered set
scan(start, depth, used):
  for i from start through the instruction list:
    regs = provider_registers_used(i)
    dest = provider_write_register(i)
    if dest exists and dest not in used and count(dest in regs) <= 1:
      add dest to free
      if depth == 0 and count(r in free where r < 16) >= K: return free
    used += regs                         # after candidate detection
    if return/throw: return free + (all v registers - used)
    if switch: return free               # do not follow payload or cases
    if goto: return free + scan(target, depth, copy(used))
    if if: return free +
      (scan(target, depth + 1, copy(used)) intersect
       scan(i + 1, depth + 1, copy(used)))
  raise start-outside-normal-control-flow
```

Required details:

- The result is neither `LiveIn` nor `LiveOut`. A register is found at its first
  recognized write before any earlier mention on that path.
- Exclusions are exact physical register numbers and seed the used set.
- Conditional branches analyze target and fall-through and intersect their free
  sets. `goto`, `goto/16`, and `goto/32` follow their targets.
- Packed and sparse switches stop immediately. Returns and throws terminate
  with the complement of the used set.
- The revisit cache is keyed only by instruction index. It prevents unbounded
  recursion but is not a CFG fixpoint.
- Register operands retain their decoded interface shape. Wide operands are
  not expanded into pairs.
- Only recognized write opcodes can produce candidates. A recognized write must
  expose one destination register; ambiguous shapes fail instead of guessing.
- Offsets are DEX code units, not bytes. Payload entries retain their list
  position, use offset `-1`, and do not advance the running offset.
- Candidates retain discovery order within each bucket, with registers below
  `16` placed before higher registers.
- `K` is a root-only early-return threshold. A terminal or branch may return
  fewer than `K` candidates.
- `getFreeRegister4Bit` removes exactly one first candidate before checking the
  four-bit limit. A rejected high register is still recorded as consumed.

`RegisterInsnMapper` converts dexlib2 instructions into the provider's compact
instruction model. It preserves list order, payload positions, branch offsets,
register shapes, and format-derived widths.

## 2. Sound analysis

This mode answers whether a proposed injected instruction sequence is safe.

- Build basic blocks and a CFG with fall-through, goto/if edges, every switch
  case and default edge, and conservative exceptional edges from protected
  potentially-throwing instructions to matching handlers.
- Iterate backwards to a fixpoint, including loops:

  ```text
  LiveIn(I) = Use(I) union (LiveOut(I) - Def(I))
  LiveOut(I) = union of LiveIn(successors(I))
  ```

- Use semantic definitions and uses. A wide value occupies `v_n` and `v_n+1`;
  a safe wide scratch pair requires both words to be available on every
  relevant successor.
- Validate the actual instruction format. Four-bit, eight-bit, and `/range`
  constraints are reported separately.
- For insertion before `I_N`, a one-word scratch is safe only when it is not
  excluded and is not in `LiveIn(I_N)`. A wide scratch requires that condition
  for both words.

## 3. CLI and request contract

```text
dexscope inspect-method APK METHOD --mode register_provider \
  --at-index N --exclude-registers v1,v4 --simulate-alloc K --json
dexscope inspect-method APK METHOD --mode sound \
  --at-offset 0x002e --liveness --json
```

`registers` remains an alias for the register-analysis request.

| Option | Contract |
|---|---|
| `--mode <register_provider\|sound>` | Explicit mode. Default is `sound`; allocation simulation requires `register_provider`. |
| `--at-index N` | Zero-based original instruction index and insertion edge. |
| `--at-offset HEX` | Exact DEX code-unit offset of the original non-payload instruction. |
| `--exclude-registers vN,vM` | Repeatable, comma-separated physical register numbers. |
| `--simulate-alloc K` | Construct the provider with `K`, then record each sequential four-bit pop. |
| `--liveness` | Emit the sound per-instruction `LiveIn`/`LiveOut` trace. |
| `--json` | Emit the structured schema. |

When both focus flags are present, `--at-index` is authoritative and the
offset must resolve to the same instruction. If only the offset is present,
resolve the exact non-payload instruction by code units.

## 4. JSON schema

Frame metadata remains in the response even though provider mode consumes only
the register count:

```json
{
  "method": "Lx/Foo;->bar(J)V",
  "mode": "register_provider",
  "registers": {
    "registers_size": 8,
    "ins_size": 3,
    "outs_size": 4,
    "locals": 5,
    "p_to_v": {"p0": [5], "p1": [6, 7]},
    "wide_spans": [[6, 7]]
  },
  "focus": {
    "at_index": 3,
    "at_offset_code_units": 7,
    "edge": "before_instruction"
  },
  "exclude_registers": [1, 5],
  "register_provider": {
    "requested_count": 3,
    "threshold_4bit_count": 2,
    "constructor": {
      "status": "SUCCESS",
      "candidate_queue": [0, 2, 16]
    },
    "pops": [
      {"api": "getFreeRegister4Bit", "register": 0, "accepted": true},
      {"api": "getFreeRegister4Bit", "register": 2, "accepted": true},
      {
        "api": "getFreeRegister4Bit",
        "register": 16,
        "accepted": false,
        "exception": {
          "type": "IllegalStateException",
          "message": "Lowest free register is: 16"
        }
      }
    ],
    "allocated_registers": [0, 2, 16],
    "status": "ALLOCATION_FAILED"
  },
  "sound": null
}
```

`p_to_v` maps every parameter alias to its physical register-word span.
`wide_spans` includes every two-word span relevant to the response.
`outs_size` is read from the encoded method metadata. Inactive mode details are
`null`, while the provider constructor and pop results remain distinct.

## 5. Failure contract

Construction failures and allocation failures remain distinct. Each failure
contains a type and message.

| Condition | Result |
|---|---|
| Missing implementation, invalid start, non-positive `K`, invalid branch index, or ambiguous write shape | `IllegalStateException` |
| Empty search, empty switch result, or empty branch intersection | `IllegalArgumentException` |
| Search leaves normal control flow | `IllegalArgumentException` |
| Branch target has no exact code-unit instruction | `IllegalArgumentException` |
| Allocation after deque exhaustion | `IllegalStateException("No free registers available")` |
| Four-bit allocation pops `v >= 16` | `IllegalStateException("Lowest free register is: v")` after the pop |

## 6. Wiring

- Parse register-analysis options in
  `src/main/kotlin/app/dexscope/analysis/DexscopeClient.kt`.
- Send requests through the `analyze_registers` daemon operation.
- Validate and dispatch fields in
  `src/main/kotlin/app/dexscope/analysis/daemon/DaemonServer.kt`.
- Keep ordinary method inspection separate from register-analysis payloads.

## 7. Required vectors

Fixtures should include decoded instruction lists, payload entries, frame
metadata, focus index/offset, exclusions, requested count, expected JSON, and
expected exception classes where applicable.

Required shapes:

- loop with a backward branch and provider revisit behavior;
- nested protected ranges with typed and catch-all handlers;
- packed and sparse switches with case and default targets;
- wide definitions and uses;
- four-bit, eight-bit, and `/range` format constraints.

Provider vectors compare candidate order, constructor status, every deque pop,
allocation state, and direct exception type/message. Sound vectors compare
fixpoint liveness, exceptional and switch reachability, wide spans, and format
checks.
