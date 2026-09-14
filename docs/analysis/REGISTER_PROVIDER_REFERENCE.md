# Register-provider behavior reference

This document records the deliberately narrow register-allocation compatibility
behavior exposed by `register_provider` mode. It is separate from the sound
liveness analysis described in [REGISTER_ANALYSIS_SPEC.md](REGISTER_ANALYSIS_SPEC.md).

## Scope

The provider observes a decoded method implementation and a one-word view of
each instruction. It does not build a conventional data-flow model.

| Concern | Behavior |
|---|---|
| Insertion point | `startIndex` includes the instruction at that index and represents the edge immediately before it. |
| Exclusions | `excludeRegisters` seeds the used-register set. Values are physical register numbers. |
| Operand width | Each observed register is one word. Wide operands are not expanded into pairs. |
| Instruction width | Code-unit offsets come from the decoded opcode format. Payload entries have offset `-1` and do not advance the running offset. |
| Branches | `goto` follows its target. Conditional branches analyze target and fall-through, then intersect their free sets. |
| Switches | A switch ends the scan; payload entries and switch cases are not followed. |
| Returns | A return or throw adds every register not used on the path to the free set. |
| Loops | An index-only revisit cache prevents unbounded recursion; it is not a fixed-point liveness calculation. |
| Ordering | Registers discovered below `16` retain discovery order and precede registers `16` and above. |
| Allocation | `getFreeRegister4Bit` removes the first candidate, then checks the four-bit limit. A rejected high register is still recorded as consumed. |

## Instruction mapping

`RegisterInsnMapper` converts dexlib2 instructions into `ProviderInsn` values.
The mapper preserves instruction-list order, payload positions, branch offsets,
register-interface shapes, and format-derived code-unit widths.

Only the provider's recognized write-opcode set supplies candidates. A write
instruction is accepted only when it exposes a single destination register;
multi-register shapes fail rather than being guessed.

## Search algorithm

1. Validate the start index and requested allocation count.
2. Build the code-unit offset array while leaving payload entries at `-1`.
3. Scan forward from the requested index.
4. Before marking an instruction's operands used, add a destination whose first
   recognized mention is a write and whose operand shape is one-register.
5. Stop at returns, throws, or switches.
6. Follow `goto` and recursively analyze both paths for conditionals.
7. Keep the stable discovery order and move four-bit candidates to the front.

The root scan may stop once it has found the requested number of four-bit
candidates. Recursive scans continue to their control-flow boundary so that
branch intersections remain deterministic.

## Failure behavior

Construction failures and allocation failures remain distinct in the result.
Each failure contains a type and message. An empty queue reports
`No free registers available`; an out-of-range four-bit candidate reports
`Lowest free register is: N` after consuming that candidate.

Branch targets must resolve to an exact non-payload code-unit offset. A branch
at index zero is rejected because it cannot be resolved by the provider's
normal target path.

## Relationship to sound analysis

`register_provider` is a compatibility-oriented, forward scan. `sound` is the
conservative analysis mode: it models definitions, uses, exception edges,
wide pairs, and format-specific register constraints. Results from the two
modes must not be presented as interchangeable.
