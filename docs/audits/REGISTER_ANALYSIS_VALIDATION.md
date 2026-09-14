# Register-analysis validation

This report records the completed validation of the register-analysis pipeline.
It is intentionally limited to repository behavior and does not identify any
external source tree or local checkout.

## Scope

- provider-mode first-write scanning, branch intersections, switch stops, loop
  revisits, candidate ordering, and allocation failures;
- sound liveness fixpoints, exception edges, switch targets, wide values, and
  format-specific safety checks;
- CLI parsing, daemon dispatch, response shape, focus resolution, exclusions,
  and legacy request handling;
- decoded instruction mapping, payload offsets, and method frame metadata.

## Validation result

The implementation uses decoded instruction data in both analysis modes. Provider
and sound results remain separate at the daemon boundary and in the JSON
response. Payload entries retain their list positions, while sound analysis
includes the control-flow edges required for conservative results.

The test suite contains both model-level vectors and decoded DEX fixtures. The
fixtures cover straight-line methods, branches, loops, switches, protected
ranges, wide values, invalid focus inputs, allocation exhaustion, and high
register rejection.

## Reproduction

```text
./gradlew clean test --no-daemon
```

The native client is validated separately with:

```text
cargo test --manifest-path client-native/Cargo.toml
```

## Maintenance rules

- Keep the provider and sound modes behaviorally distinct.
- Add decoded fixtures when changing instruction mapping or branch handling.
- Keep error types and allocation timing stable unless the request contract
  changes intentionally.
- Do not record machine-specific paths, credentials, or external checkout
  details in validation notes.
