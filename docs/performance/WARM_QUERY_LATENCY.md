# Warm-query latency investigation (2026-09-13)

## Symptoms

During NewX patch development (Twitter 12.26 vs 12.27, ~120MB APKs, ~100k
classes / ~530k methods), `xref` felt slow:

| query | before | after |
|---|---|---|
| first `xref` per APK (cold) | ~21–25s | ~20s (unchanged, inherent) |
| repeat `xref`, same APK+scope (warm) | **~18s** | **~1s** |
| alternating A/B APKs (RAM cache 1) | every query cold | A/B/A: 10s / 9s / 1s |
| first warm query per scope | ~10s | ~10s (once per daemon lifetime) |
| high-fanout symbol (`List.isEmpty`) | ~12s+ | ~4s |

(Client JVM startup alone is ~1s, measured via `dexscope ping`, so ~1s total
means the query itself is milliseconds.)

## Root causes (ranked by impact)

### 1. Every warm open re-validated gigabytes (~10s, single core)

`V3IndexStore.tryOpenCompletedScope` → `tryReadUsableManifest` →
`validateManifestFiles` ran on **every request**: full SHA-256 of each bundle
file (catalog 68MB + pool 131MB + idx 43MB + shards), `PRAGMA integrity_check`
on the catalog and every shard, `COUNT(*)` over 500k-row tables, and a full
posting-block walk. jstack during a 29-row warm query showed the worker
burning one core in `validateShardBlocks` via `V3PoolReader.readIndex`.

Fix (`c5dafbd`): cache the validation outcome per bundle generation
(`sha|createdAt|scope`). The manifest is still re-read per request, so
replacement, deletion, or shard extension (which keeps `createdAt` but changes
the file set) always misses cache and revalidates. To keep the fail-closed
guarantee (enforced by
`immutableBundleMutationIsRejectedAfterAnEarlierWarmValidation`, which flips
one bit in `pool.bin` and demands rejection), the cache key also stamps every
validated file with size + mtime + first/last 8 bytes — a few dozen preads
instead of hundreds of MB of hashing. Only an attacker preserving all of
those escapes detection until restart, inside the already-documented residual
risk for same-user races.

### 2. Pool candidate lookups were linear scans

`referenceCandidates`, `anchorValueIds`, and `classesByDescriptor` used
`pool.values(kind) { … }`, decoding all ~1.7M pool entries per query, despite
`V3PoolReader` offering binary-search `findExact` / `prefixValues` on the
byte-sorted index. Exact-descriptor targets (the common `xref` case) now
resolve each alias with `findExact`; prefix targets (method name without
params, `kind=all` type queries) use `prefixValues`. True substring searches
(`anchors --query`) keep the linear scan — no index exists for those.

### 3. Lookup order doubled first-touch cost on some bundles

`referenceLookupScopes` probed `references_all` before the
operation-specific shard. Bundles without the union shard (e.g. the 12.26
bundle) paid a second full validation just to rediscover the miss — on every
query. Now tries the specific scope first (identical postings either way; a
hit on either path returns before any extension build is scheduled) and
caches scope misses keyed by the manifest file set, so a later build that
adds the missing shard invalidates the miss.

### 4. RAM cache held 1 APK; diffs alternate 2

`DEFAULT_MAX_CACHED_APKS` 1 → 2. The transcript pattern (query 12.27, query
12.26, repeat) evicted on every switch. Two Twitter-size APKs measure a few
hundred MB against the 3g default heap, so 2 is safe; 3–4 remains opt-in via
`DEXSCOPE_MAX_CACHED_APKS` (hard cap 4) plus `DEXSCOPE_MAX_HEAP`.

## Confounders found while measuring

- **Background scope builds**: a query landing mid-publish (extension build
  rewriting the manifest) misses validation and can fall back to a ~40s cold
  load. Settles on its own; steady-state numbers above were taken idle.
- **Duplicate daemons**: daemon startup (GC over ~2GB index, ~50s to socket)
  exceeds the client spawn timeout, so restarts can birth two servers fighting
  over one socket. Check with `ps`, keep one, `dexscope daemon stop` the rest.
- **Sibling-session load**: the daemon is shared; concurrent agents skew any
  benchmark. An isolated daemon (`dexscope server --socket /tmp/….sock` +
  `DEXSCOPE_SOCKET=…`) gives clean numbers.

## Still slow by design

- Cold APK (~20s DEX parse + parallel index scan) when no SQLite scope exists.
- First warm query per scope per daemon lifetime (~10s, one validation).
- High-fanout postings walks and daemon startup (~50s). See open items below.

## Open items (not fixed)

- Daemon startup slower than client spawn timeout → duplicate daemons.
- `incomingReferencePage` walks all postings for total count; no early-out.
- Per-row `opcodeName` does a 256-entry enum scan; `methodLookup` is one
  SQLite round-trip per uncached method.
