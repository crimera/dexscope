# Documentation

Dexscope is one Blood program, in [`blood/`](../blood). Pages marked *(earlier
version)* were written for the Kotlin and Rust programs it replaced. They record
why things were designed as they were, not how Dexscope works today.

## Architecture

- [System architecture](architecture/SPEC.md) *(earlier version)*
- [Single entry point](architecture/SINGLE_BINARY_ARCHITECTURE_SPEC.md) *(earlier version)*
- [Path-first analysis](architecture/CATALOG_REMOVAL_SPEC.md) *(earlier version)*

## Analysis

- [Register analysis](analysis/REGISTER_ANALYSIS_SPEC.md)
- [Register-provider behavior](analysis/REGISTER_PROVIDER_REFERENCE.md)

## CLI and features

- [Resource inspection](cli/RESOURCES.md)
- [Output paging, hook verification, and stack traces](cli/OUTPUT_AND_STACK.md)
- [Bytecode exploration](cli/BYTECODE_EXPLORATION.md)
- [Mapping classes between versions](cli/MAP.md)
- [R8 churn testing](cli/CHURN.md)
- [Integer literals and color search](cli/LITERALS_AND_COLOR.md)
- [CLI and engine enhancements](cli/CLI_ENHANCEMENTS_SPEC.md) *(earlier version)*
- [Feature gap solutions](cli/GAP_SOLUTIONS_SPEC.md) *(earlier version)*

## Storage

- [Index storage V3](storage/INDEX_STORAGE_V3_SPEC.md) *(earlier version)*

## Performance

- [Warm-query latency](performance/WARM_QUERY_LATENCY.md) *(earlier version)*
- [Blood port](performance/BLOOD_PORT.md)

## Validation

- [Register-analysis validation](audits/REGISTER_ANALYSIS_VALIDATION.md) *(earlier version)*

## Planning

- [Roadmap](planning/ROADMAP.md)
