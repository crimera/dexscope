# Dexscope roadmap

This document tracks planned CLI, analysis, performance, and security work.

## 1. Fingerprint CLI coverage

The analysis engine supports method names, return types, repeated parameters,
string anchors, access flags, opcode filters, and JSON fingerprint input. Keep
the command-line and daemon contracts aligned as new filters are added.

## 2. Register-analysis usability

- Keep `--param` and `--value` available for the legacy register-analysis
  request.
- Keep compact output useful by exposing parameter mappings, safe scratch
  registers, warnings, and injection recipes within bounded output limits.
- Preserve bounded analysis time for large, branch-heavy methods.

## 3. Patch validation

Patch application is intentionally unsupported in this release. The existing
`test-patch` operation validates paths and returns a structured unsupported
response without modifying an input artifact.

Future work may add an isolated patch engine, dry-run execution, fingerprint
diagnostics, and compilation checks before an artifact is rebuilt.

## 4. Static bytecode verification

The verifier reports register-type mismatches, invalid register indexes, and
unsupported semantics before deployment. Conservative `INCONCLUSIVE` results
are preferable to claiming equivalence with a device runtime.

## 5. CLI ergonomics

- Keep cross-command hints clear when an option belongs to another operation.
- Clamp or clearly validate supported output limits.
- Provide table output and stable grouping for multi-artifact comparisons.

## 6. Security follow-up

Maintain fail-closed input limits, bounded parser work, no-follow path checks,
private cache permissions, and atomic index publication. Any future patch
engine must reopen and revalidate inputs after validation rather than trusting a
previous path lookup.
