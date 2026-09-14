
# Dexscope Index Storage V3

**Status:** Proposed implementation specification
**Date:** 2026-09-11
**Scope:** Persistent APK metadata, anchor, class, and reference indexes

This document supersedes the storage, size, temporary-file, and retention
assumptions in the earlier architecture notes. It is authoritative for V3
on-disk layout, encoding, publication, quota, cleanup, and migration. This
file is a design specification only; it does not authorize or perform a cache
migration.

## 1. Problem statement and completed investigation

The current cache grew for two independent reasons:

1. V2 writes one SQLite database per scope and repeats the class/method/field
   catalog in every database. Its anchor and reference rows also repeat long
   TEXT values and maintain several SQLite B-tree indexes over those values.
2. There is no disk-level retention policy. The bounded V2 executor limits
   active and queued builds, but not the lifetime or total size of completed
   files. V2 cleanup only examines temporary files for the exact requested V2
   hash and scope. close() and daemon trim clear process state, not persistent
   indexes. V1 files were not migrated or globally collected.

The read-only snapshot taken during the investigation was:

| Category | Files | Bytes | Interpretation |
| --- | ---: | ---: | --- |
| V2 completed scope databases | 23 | 9.38 GiB | Six APK content hashes, eight scope kinds represented |
| V1 completed database | 1 | 3.06 GiB | Same content hash as one V2 APK; redundant legacy copy |
| V1 abandoned temporary databases and journals | 6 | 5.39 GiB | Four .tmp databases and two -journal sidecars; no open handles observed |
| Lock files | 29 | 0 | Not a size contributor; several are stale markers |
| **Total** | **59** | **17.82 GiB** | du reported approximately 18 GB |

Additional evidence:

- Five V2 references_method databases account for about 5.01 GiB.
- One 1,076,047,872-byte V2 references_method database contains 2,606,872
  reference rows. SQLite dbstat attributes 918,802,432 bytes to the references
  table, its primary-key auto-index, and the lookup index. The rows have an
  average symbol length of 80 bytes and a maximum of 6,077 bytes.
- One APK with six completed V2 scopes occupies about 3.05 GiB. Its V2
  anchors_method and references_method scopes are each approximately 1 GiB.
- The inspected V2 metadata records are marked complete, have the expected
  SHA-256, size, schema, and tool version, and have zero freelist pages. A
  representative V2 database passed SQLite integrity and foreign-key checks.
  The dominant space is live table/index content, not free-page fragmentation.
- The earlier architecture notes predicted approximately 30–35 MB for a complete index of the
  measured multidex APK and specified a 1.5 GB default disk quota. The current
  V2 schema does not implement that integer-pool layout or that quota, so those
  numbers are not a valid V2 expectation.

The direct design response is to build one shared immutable base per APK,
reference it from compact scope shards, and enforce storage accounting at
publication time rather than after the cache has grown.

## 2. Goals, non-goals, and invariants

### 2.1 Goals

V3 MUST:

- publish one immutable per-APK catalog containing class, method, field,
  interface, and DEX metadata;
- publish one immutable canonical string/value pool shared by the catalog and
  every V3 scope shard for that APK;
- store scope-specific anchors, references, class search/member data as dense
  integer IDs and packed/delta-encoded postings, not repeated query-visible
  TEXT values;
- preserve the exact current query and output contract, including aliases,
  exact/prefix/substring/regex behavior where supported, method-prefix
  resolution, package filters, ordering, pagination, cursors, opcode filters,
  source lines, offsets, and access flags;
- remain an optional warm accelerator. A missing, rejected, over-quota, or
  still-building scope MUST take the existing operation-specific cold fallback
  and MUST NOT block the current request on a full build;
- use bounded external sorting and bounded build memory;
- publish atomically and recover safely from process, machine, or disk-full
  interruption;
- enforce a strict byte quota including temporary files, SQLite sidecars, and
  build reservations;
- provide LRU retention, active leases, startup garbage collection, legacy V1
  and V2 cleanup, and diagnostics sufficient to explain every retained byte;
- store no raw DEX, APK, instruction stream, decompiled source, or source
  archive in the index.

### 2.2 Non-goals

V3 does not replace the APK, dexlib2, exact bytecode inspection, register
analysis, JADX, resource decoding, or the in-memory lazy analysis model. It does
not promise that every query is answered from SQLite, and it does not make IDs
stable between different APK content hashes.

### 2.3 Invariants

1. The full APK byte SHA-256 is the content identity. Path, filename, mtime,
   and size are diagnostic metadata only.
2. A catalog, pool, and shard are immutable after publication. Query access
   updates external usage metadata, never the data files.
3. A V3 reader accepts a bundle only after validating its manifest, checksums,
   schema tuple, content identity, completion state, and cross-file counts.
4. No reader exposes an internal class, method, field, or value ID. IDs are
   resolved through the same catalog/pool before formatting output.
5. A GC operation cannot remove a bundle, build directory, sidecar, or legacy
   file protected by an active OS lock or live lease.
6. Quota accounting is conservative: a build is refused before it starts if
   its reservation cannot fit, and a build that exceeds its reservation is
   aborted rather than allowed to exceed the quota.

## 3. V3 on-disk layout

The configured root remains DEXSCOPE_INDEX_HOME, defaulting to
~/.cache/dexscope/index. V3 data is isolated from flat V1/V2 files:

~~~text
<index-home>/
  v3/
    quota.lock
    usage.sqlite
    staging/
      <content-sha256>-<build-id>.tmp/
    bundles/
      <content-sha256>/
        manifest.json
        catalog.sqlite
        pool.bin
        pool.idx
        pool.ngram
        shards/
          class_headers.sqlite
          class_members.sqlite
          anchors_string.sqlite
          anchors_type.sqlite
          anchors_method.sqlite
          anchors_integer.sqlite
          references_method.sqlite
          references_field.sqlite
          references_type.sqlite
          references_all.sqlite       # normally a logical union, not a copy
        leases/
          <pid>-<nonce>.lease
~~~

The exact final directory name is the content SHA-256. There is at most one
published V3 bundle for a content hash and compatible V3 format tuple. If an
incompatible format is introduced, it uses a new format directory below the
hash, for example <sha>/format-3.1/; it never overwrites a bundle that a
previous reader can validate.

manifest.json, usage.sqlite, and lease files are metadata, not part of the
immutable catalog. catalog.sqlite, pool.*, and each published shard are
read-only data artifacts. A deployment MAY replace pool.* with a single
read-only container, but the logical interfaces and checksums remain the same.

V1/V2 flat files may coexist temporarily during rollout. They are never
considered V3 data merely because their filename contains a matching hash.

## 4. Identity, versioning, and manifest

### 4.1 Identity

Before a build, read the APK and compute SHA-256 over all bytes. Record the
observed byte size and normalized path. Re-hash and re-check size immediately
before publication. If either changes, discard the build and report a
retryable APK_CHANGED_DURING_INDEX_BUILD condition.

The manifest MUST contain at least:

~~~json
{
  "format": "dexscope-index-v3",
  "format_major": 3,
  "catalog_schema": 300,
  "pool_schema": 300,
  "shard_schema": 300,
  "query_semantics": 1,
  "encoding": "varint-delta-v1",
  "tool_compatibility": "0.3.x",
  "apk_sha256": "<64 lowercase hex characters>",
  "apk_size": 123641860,
  "apk_path_at_build": "/diagnostic/path.apk",
  "created_at": "2026-09-11T00:00:00Z",
  "counts": {
    "dex_entries": 11,
    "classes": 104627,
    "methods": 534099,
    "fields": 339224
  },
  "files": {
    "catalog.sqlite": { "bytes": 0, "sha256": "..." },
    "pool.bin": { "bytes": 0, "sha256": "..." },
    "pool.idx": { "bytes": 0, "sha256": "..." },
    "pool.ngram": { "bytes": 0, "sha256": "..." }
  },
  "state": "COMPLETE"
}
~~~

The real manifest MUST be generated canonically (stable key order and UTF-8),
must not include secrets or APK contents, and MUST list every published shard,
its scope, byte count, SHA-256, row/posting count, and required catalog/pool
schema. state=COMPLETE is the last logical write. A manifest with any missing
or mismatched file is unusable.

tool_compatibility permits patch releases that preserve all reader-visible
semantics. Any change to IDs, normalization, sort order, binary encoding,
schema, or query semantics increments the relevant version and creates a new
bundle generation.

### 4.2 Catalog SQLite schema

catalog.sqlite uses a V3 application magic and PRAGMA user_version = 300. It
is opened read-only after publication. A representative logical schema is:

~~~sql
CREATE TABLE index_meta(
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE TABLE dex_files(
    dex_id INTEGER PRIMARY KEY,
    dex_ordinal INTEGER NOT NULL UNIQUE,
    name_value_id INTEGER NOT NULL,
    byte_size INTEGER NOT NULL,
    dex_sha256 BLOB NOT NULL,
    class_count INTEGER NOT NULL,
    method_count INTEGER NOT NULL,
    field_count INTEGER NOT NULL
);

CREATE TABLE classes(
    class_id INTEGER PRIMARY KEY,
    dex_id INTEGER NOT NULL,
    class_def_index INTEGER NOT NULL,
    descriptor_value_id INTEGER NOT NULL,
    superclass_value_id INTEGER,
    source_file_value_id INTEGER,
    access_flags INTEGER NOT NULL,
    class_order INTEGER NOT NULL UNIQUE,
    FOREIGN KEY(dex_id) REFERENCES dex_files(dex_id),
    UNIQUE(dex_id, class_def_index)
);

CREATE TABLE class_interfaces(
    class_id INTEGER NOT NULL,
    interface_order INTEGER NOT NULL,
    interface_value_id INTEGER NOT NULL,
    PRIMARY KEY(class_id, interface_order),
    FOREIGN KEY(class_id) REFERENCES classes(class_id)
);

CREATE TABLE methods(
    method_id INTEGER PRIMARY KEY,
    class_id INTEGER NOT NULL,
    member_order INTEGER NOT NULL,
    name_value_id INTEGER NOT NULL,
    signature_value_id INTEGER NOT NULL,
    access_flags INTEGER NOT NULL,
    register_count INTEGER,
    instruction_count INTEGER,
    code_units INTEGER,
    has_implementation INTEGER NOT NULL,
    is_direct INTEGER NOT NULL,
    FOREIGN KEY(class_id) REFERENCES classes(class_id),
    UNIQUE(class_id, signature_value_id)
);

CREATE TABLE fields(
    field_id INTEGER PRIMARY KEY,
    class_id INTEGER NOT NULL,
    member_order INTEGER NOT NULL,
    name_value_id INTEGER NOT NULL,
    type_value_id INTEGER NOT NULL,
    access_flags INTEGER NOT NULL,
    is_static INTEGER NOT NULL,
    compact_initial_value_id INTEGER,
    FOREIGN KEY(class_id) REFERENCES classes(class_id),
    UNIQUE(class_id, name_value_id, type_value_id)
);

CREATE INDEX classes_descriptor_order ON classes(class_order);
CREATE INDEX classes_superclass ON classes(superclass_value_id);
CREATE INDEX methods_class_order ON methods(class_id, member_order);
CREATE INDEX fields_class_order ON fields(class_id, member_order);
CREATE INDEX class_interfaces_lookup ON class_interfaces(interface_value_id, class_id);
~~~

The schema is illustrative but normative in its data boundary: repeated
descriptors, names, signatures, symbols, and literal values are IDs, not
copied TEXT columns. index_meta may contain fixed textual labels. Values refer
to the bundle-local pool namespace and are validated against the pool count and
kind table.

IDs MUST be dense enough for compact encoding and deterministic within a bundle,
but they MUST NOT be treated as stable across APKs. class_order and
member_order are explicit because reproducing the current SQL/in-memory
ordering is more important than assuming insertion order is stable.

DEX metadata is limited to structural information required by existing output
and diagnostics: DEX ordinal/name, sizes/checksums, class-def index, and
counts. It does not contain DEX bytes, instruction arrays, code payloads, or
source.

## 5. Canonical value pool

### 5.1 Namespace and canonicalization

The pool is per APK bundle and is shared by the catalog and all shards. A value
key is (value_kind, canonical_bytes), not just text. This prevents a string
literal, a type descriptor, a method symbol, and an integer with the same
spelling from colliding.

Required kinds include:

~~~text
CLASS_DESCRIPTOR, SUPERCLASS_DESCRIPTOR, INTERFACE_DESCRIPTOR,
SOURCE_FILE, MEMBER_NAME, METHOD_SIGNATURE, FIELD_TYPE,
STRING_ANCHOR, TYPE_ANCHOR, METHOD_ANCHOR, FIELD_REFERENCE,
METHOD_REFERENCE, TYPE_REFERENCE, INTEGER_ANCHOR, DEX_ENTRY_NAME,
COMPACT_INITIAL_VALUE
~~~

Canonical bytes MUST represent exactly the query-visible value produced by the
current implementation. Text values use the same decoded DEX/Kotlin string
semantics and normalized descriptor spellings used by the existing commands;
the pool retains the original value needed for output. Integer anchors use a
canonical signed 64-bit encoding, including the existing decimal/hex and
negative parsing behavior. Fixed opcode and enum IDs come from a versioned
table and do not need pool entries.

Assign value_id by sorting unique (kind, canonical_bytes) keys with a versioned
binary collation. The assignment is complete before any shard is published. A
scope build may not append to an already published pool.

### 5.2 Binary layout

pool.bin is a read-only binary file:

~~~text
header:
  magic[8] = "DXPOOL3\0"
  schema:u32
  value_count:u64
  content_sha256[32]
  records_offset:u64

record[value_id]:
  kind:u8
  byte_length:uvarint
  canonical_bytes[byte_length]
~~~

pool.idx contains fixed-width entries sorted by (kind, canonical_bytes):

~~~text
value_id:u64, kind:u8, byte_offset:u64, byte_length:u64
~~~

The fixed-width index supports binary-search exact and prefix ranges without
duplicating the value in every shard. pool.ngram is an optional compact
substring candidate index. It maps UTF-16 search trigrams to delta-encoded
value_id lists. Values or queries shorter than the trigram size use a direct
pool scan. Every candidate is decoded and verified with the exact current
contains operation before a posting is returned; the n-gram index is never
allowed to produce false positives or false negatives.

The pool resolver MUST implement:

- exact value lookup;
- lower/upper-bound prefix lookup;
- substring candidate lookup followed by exact verification;
- descriptor aliases accepted by the CLI (smali, slash, dot, and the current
  L...; forms);
- method-prefix and member-prefix resolution, including the existing fallback
  behavior when an exact method anchor is absent;
- regex candidate enumeration followed by the existing regex engine when a
  command supports regex matching.

For class search, the resolver must test the same descriptor, internal slash,
and dot representations as the current contains, prefix, and exact match modes.
A prefix index is an optimization only; it must not silently change alias
handling or case sensitivity.

## 6. Scope shards

The catalog and pool are mandatory base data. A shard contains only derived
data for one operation and references catalog/pool IDs. It does not copy
classes, methods, fields, descriptors, signatures, or symbols.

### 6.1 Common shard schema

Each shard is a read-only SQLite database with user_version = 300:

~~~sql
CREATE TABLE shard_meta(
    scope TEXT PRIMARY KEY,
    catalog_schema INTEGER NOT NULL,
    pool_schema INTEGER NOT NULL,
    posting_encoding TEXT NOT NULL,
    posting_count INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    completion_marker TEXT NOT NULL
);

CREATE TABLE posting_blocks(
    key_kind INTEGER NOT NULL,
    value_id INTEGER NOT NULL,
    block_no INTEGER NOT NULL,
    first_order BLOB NOT NULL,
    last_order BLOB NOT NULL,
    row_count INTEGER NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY(key_kind, value_id, block_no)
);

CREATE INDEX posting_key ON posting_blocks(key_kind, value_id, block_no);
~~~

key_kind is fixed for a single-kind shard and is required for
references_all. first_order and last_order are compact encoded bounds used to
skip blocks; they are not user-visible values. Blocks have a bounded maximum
decoded row count, such as 4,096, so a small page does not require loading an
entire high-cardinality value list.

### 6.2 Posting encodings

All postings are sorted before encoding. Unsigned IDs and non-negative
positions use unsigned LEB128 varints. Signed deltas use zig-zag varints. Each
block starts with absolute values and subsequent rows store deltas.

An anchor posting payload contains:

~~~text
method_id_delta:uvarint
code_offset_delta:uvarint
instruction_index_delta:uvarint
anchor_ordinal_delta:uvarint
opcode_id:uvarint
~~~

The block key is (anchor_kind, value_id). The value itself is not stored in the
payload. method_id resolves through catalog.sqlite to the enclosing class and
method signature.

A reference posting contains:

~~~text
method_id_delta:uvarint
code_offset_delta:uvarint
instruction_index_delta:uvarint
opcode_id:uvarint
source_line_delta:zigzag-varint-or-null
~~~

The block key is (reference_kind, target_value_id). references_all uses the
kind in the key and is normally a logical union of the method, field, and type
shards; it MUST NOT copy all three posting sets merely to make an all query
available. If an implementation materializes it for performance, its manifest
must make that explicit and quota accounting must count the duplicate bytes.

The class scopes are deliberately thin:

- class_headers stores a packed, descriptor-ordered class ID stream and integer
  lookup postings for superclass/interface filters. Class rows remain only in
  the catalog.
- class_members stores packed member IDs or name-value-ID postings needed to
  enumerate/filter methods and fields. Member metadata remains only in the
  catalog.

The builder may omit a thin derived index when the catalog can answer the
operation with a bounded scan. In that case the manifest records the scope as
catalog-backed rather than silently creating a second catalog.

### 6.3 Ordering and exact semantics

The reader must reproduce current result order, not merely return the same set.
The builder records the required order ranks or emits postings in the exact sort
order. The reader performs a k-way merge when one query resolves multiple pool
IDs.

Required ordering includes:

- class search: descriptor order and existing pagination;
- class members: current static/direct, name/signature/type, and ID tie-breaks;
- anchors: class descriptor, method signature, access flags, method ID, code
  offset, instruction index, and anchor ordinal;
- incoming references: kind order, symbol order, method ID, code offset, and
  instruction index;
- outgoing references: method ID, code offset, and instruction index.

The implementation must compare canonical values using the same binary/text
collation as the existing reader. IDs alone are not a valid substitute for an
output order unless the assignment was explicitly generated for that order.

Package filters, opcode filters, source lines, cursor validity, limit, and
offset are applied with the same edge cases as the current implementation. For
substring and prefix queries, the resolver obtains candidate value IDs, then
performs exact verification against pool bytes before reading postings.

For method anchors, preserve the current sequence: try an exact anchor first;
if absent, apply the existing prefix/contains interpretation. A pool index may
reduce candidate work but may not turn an unsound approximation into a query
answer.

## 7. Build pipeline and bounded memory

### 7.1 Two-phase base build

The first V3 request for an APK may schedule a base build, but the cold request
still uses the existing in-memory fallback. The base build has two phases:

1. **Extract:** stream DEX entries one at a time. Emit catalog records and
   canonical value records to bounded binary run files. Extract structural
   metadata and query-visible values only; never write an instruction stream or
   source text.
2. **Finalize:** externally sort and deduplicate value records, assign pool
   IDs, write pool.bin/pool.idx/pool.ngram, then write catalog rows with those
   IDs. Validate counts and references before marking the base complete.

The base pool must contain values needed by any future anchor/reference scope.
It cannot be extended by a later lazy shard build. A later scope build may
re-scan the APK or consume compact intermediate records, but it must reference
the already published pool.

### 7.2 Scope build

For each requested scope:

1. Verify the base catalog/pool generation and content hash.
2. Stream only the required operation facts from the APK or bounded
   intermediate runs.
3. Resolve each value to a pool ID by binary search or a bounded lookup map.
4. Externally sort postings by shard key and exact result order.
5. Delta/varint encode blocks and bulk-load the shard.
6. Build only indexes needed by that shard and validate row/posting counts.

External sort memory is configurable with a default finite budget, for example
256 MiB per builder. A run contains fixed-size records; when the budget is
reached it is sorted and flushed. A bounded merge heap combines runs. Only one
APK/Dex reader, one active builder, and one pending build may be retained by
the default daemon. The builder MUST not retain a complete LoadedApk graph for
every queued request.

Run files live below the staging directory, use mode 0600, are included in the
build reservation, and are deleted after their phase. Their names include the
content hash and build ID, not user-controlled path text.

## 8. Atomic publication and crash recovery

### 8.1 Publication protocol

All staging and final directories must be on the same filesystem:

1. Resolve the content hash and acquire the per-content build lock.
2. Re-check for an already complete compatible bundle.
3. Acquire the global quota lock and obtain a durable byte reservation.
4. Create <content-sha>-<build-id>.tmp under v3/staging with mode 0700.
5. Write data files using restrictive permissions. SQLite builds use
   journal_mode=DELETE unless a benchmark proves WAL is needed; any WAL, SHM,
   or journal is charged to the reservation and closed before publish.
6. Close all database handles, fsync every final data file, calculate SHA-256
   and byte counts, and write the manifest with state=COMPLETE last.
7. Fsync the staging directory, then atomically rename the staging directory
   to the final content-hash directory. Fsync the parent directory.
8. Register the immutable bundle in usage.sqlite, release the reservation, and
   run quota GC while still respecting active leases.

The destination must not be replaced if it is already a valid compatible bundle.
A duplicate build is discarded after its handles and sidecars are closed. On
filesystems without directory ATOMIC_MOVE, hold the publication lock and
expose only a final directory whose complete manifest and all checksums
validate; readers must never accept an incomplete directory.

### 8.2 Recovery rules

At startup and before a build, scan recursively for:

~~~text
*.tmp, *.tmp-*, *.db-journal, *.sqlite-journal,
*.db-wal, *.sqlite-wal, *.db-shm, *.sqlite-shm,
orphan manifests, and unrecognized V1/V2/V3 lock/reservation files
~~~

A staging directory or sidecar is usable only when an active lease/OS lock
proves it belongs to a running builder or reader. Otherwise, after the
configured crash grace period, it is reclaimable. A final directory without a
valid complete manifest is never opened as a warm index and is reclaimable or
quarantined according to the GC mode.

Recovery MUST be global, not scoped to the next requested hash or scope. It
must account for sidecars whose base database was already removed. SQLite
should not be opened read-write merely to test an orphan; inspect headers and
lock state first, then remove only after ownership is ruled out.

## 9. Leases, locks, and active readers

V3 uses both OS advisory locks and inspectable leases:

- v3/quota.lock: exclusive lock for accounting, reservation changes, and GC
  decisions;
- per-content build lock: exclusive lock preventing duplicate base/shard
  builders;
- bundle read lease: shared OS lock held for the entire query and a small
  0600 lease record containing content hash, PID, process start identity,
  bundle generation, start time, and heartbeat;
- bundle GC lock: exclusive lock required before removing a bundle or any of
  its sidecars.

A zero-byte lock file is only a lock namespace. Its existence never proves
activity. To reclaim a lease, check the OS lock, PID/process start identity,
and heartbeat age. PID reuse, a missing process, or an expired heartbeat is not
sufficient if the OS lock is still held. Builders renew their lease at a
bounded interval and readers release it in finally blocks.

GC uses a grace period longer than the heartbeat interval and rechecks the
exclusive lock immediately before rename/delete. A reader that has acquired a
lease always wins over eviction. The same rules protect active V1/V2 readers
during rollout.

## 10. Quota, reservations, and LRU retention

### 10.1 Quota definition

The default strict maximum is **4.0 GiB (4,294,967,296 bytes)**, configurable
with DEXSCOPE_INDEX_MAX_BYTES and a CLI option --max-index-bytes. The existing
--max-cache-size spelling may remain as a compatibility alias, but it must mean
persistent index bytes, not live DEX heap.

Quota usage includes:

- all published V3 catalog, pool, shard, manifest, and sidecar bytes;
- retained V1/V2 database and lock/journal/WAL/SHM bytes during migration;
- staging databases, external-sort runs, and every SQLite sidecar;
- durable active build reservations.

usage.sqlite is tiny but is included in accounting. Bytes are measured from the
filesystem, not estimated from row counts. A periodic rescan reconciles the
usage table with reality.

### 10.2 Reservations

Before scanning, a builder estimates a conservative high-water bound from
catalog counts, pool bytes, posting counts, SQLite page/index overhead, and
external-sort runs. It then reserves that many bytes under quota.lock.

The reservation record contains build ID, content hash, scope/base phase, owner
identity, estimated bytes, actual bytes, heartbeat, and expiration. If the
build needs more than its reservation, it must first extend the reservation
under the quota lock. If extension cannot fit after eligible GC, abort and
remove the staging directory. A builder may not temporarily exceed the quota
and rely on post-build cleanup.

If a reservation cannot be granted, the request is answered through the cold
fallback and the reason is logged as INDEX_QUOTA_EXCEEDED; ordinary queries do
not fail solely because warm storage is full. Explicit prewarm/index commands
may return a clear non-success status instead.

### 10.3 LRU policy

The data bundle remains immutable. Usage is recorded in usage.sqlite:

~~~sql
CREATE TABLE bundle_usage(
    content_sha256 BLOB NOT NULL,
    format_major INTEGER NOT NULL,
    bundle_path TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    last_access_epoch_ms INTEGER NOT NULL,
    last_verified_epoch_ms INTEGER,
    pinned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(content_sha256, format_major)
);
~~~

Warm reads update the small usage database, not the bundle. The eviction unit is
normally the entire APK bundle so the shared catalog/pool never becomes an
orphan. Under pressure, an implementation may evict cold optional shards first
while retaining the catalog/pool, but it must record that the shard is absent
and must not count it as warm. The default policy is whole-bundle eviction for
simple, auditable accounting.

Eviction order is:

1. expired unleased staging directories and orphan sidecars;
2. unleased V1/V2 artifacts no longer needed by an enabled compatibility reader;
3. oldest unpinned, unleased V3 bundles by last_access_epoch_ms;
4. optional cold V3 shards if shard-level retention is enabled.

Pinned or actively leased data is never evicted automatically. If enough bytes
cannot be reclaimed, no new build starts. The invariant after every successful
publication and GC is:

~~~text
measured_bytes + live_reservations <= quota
~~~

## 11. V1/V2 migration and cleanup

V1 and V2 are cache formats, not user source data. V3 MUST NOT depend on either
format for correctness. There is no in-place SQLite conversion because V1 and
V2 lack the shared immutable catalog/pool boundary and V2 postings contain
duplicated TEXT; converting them would preserve the wrong layout and can
require more disk than a direct rebuild.

Migration is therefore lazy and content-addressed:

1. Detect and classify all flat V1/V2 files, including completed databases,
   locks, temporary databases, -journal, -wal, and -shm sidecars.
2. If a validated V3 bundle exists for the same full APK SHA-256, mark matching
   V1/V2 files legacy and make them eligible for cleanup after active leases
   end.
3. Otherwise build V3 directly from the APK when a quota reservation fits. The
   cold path remains available while the build runs.
4. After V3 base and required shards pass validation, an explicit or automatic
   legacy cleanup may remove the old artifacts. It must not assume that a
   matching filename alone proves identity.

Under low disk, GC may remove stale legacy/temp/sidecar data before attempting
the V3 reservation, provided no active lock/lease protects it. If the only way
to fit a new V3 bundle is to remove a still-valid V2 warm scope, that removal is
allowed only under the configured legacy policy and must be reported. If the
reservation still cannot fit, skip persistence and use cold fallback.

The migration tool MUST support --dry-run, show exact paths/bytes/reasons, and
refuse unknown files by default. A separate --force-unknown is required for
administrator-directed cleanup of files that are not recognized as dexscope
artifacts.

## 12. What can and cannot be shared across APK versions

### 12.1 Safe sharing

- Identical full APK bytes have the same content SHA-256 and may share one
  complete V3 bundle.
- The versioned opcode table, encoding implementation, and schema definitions
  are code/static data and are shared by all bundles.
- Optional content-addressed pool chunks may be physically deduplicated across
  bundles when their exact (pool_schema, value_kind, canonical_bytes) digest
  matches. The bundle still owns a manifest and a local ID-to-chunk mapping.
- Identical immutable catalog/pool/shard files may be hard-linked or stored as
  one content-addressed object only after their complete SHA-256 and manifest
  identity match.

### 12.2 Unsafe sharing

The following are APK-specific and MUST NOT be shared merely because text looks
the same or paths have the same filename:

- class, method, field, and value IDs;
- class hierarchy, implemented-interface rows, access flags, member metrics,
  DEX ordinals, class-def/member indexes, and counts;
- method code offsets, instruction indexes, source-line mappings, and opcode
  postings;
- anchor/reference postings and their output-order ranks;
- pool IDs unless the exact pool schema, ordering, content digest, and local
  mapping are validated;
- APK path, mtime, size, or first-4-MB fingerprints as content identity.

An APK version can reuse a physical value chunk containing the same string, but
its catalog and postings must still refer to that version's own IDs and DEX
locations. This is the boundary that permits deduplication without
cross-version false references.

## 13. Observability and CLI

Add a persistent-index diagnostics surface separate from daemon trim:

~~~text
dexscope index stats [--json]
dexscope index list [--json]
dexscope index verify [--apk PATH] [--scope SCOPE]
dexscope index gc --dry-run
dexscope index gc [--legacy] [--stale-temp]
dexscope index prewarm --apk PATH [--scope SCOPE ...]
~~~

Required stats fields:

- quota, measured bytes, reserved bytes, reclaimable bytes, and available
  build bytes;
- bundle count and per-content total bytes;
- catalog, pool, each shard, staging, V1, V2, lock, journal, WAL, and SHM
  counts/bytes;
- oldest/newest access, largest bundles, incomplete bundles, and orphan
  sidecars;
- active leases/builds, reservation estimates, queue depth, and last GC result.

Each build log/metric records build ID, content hash prefix, base/scope,
reserved and final bytes, pool bytes, posting count, run-file high-water bytes,
elapsed time, peak builder memory, result (published, duplicate, skipped,
quota, changed, corrupt, or failed), and a bounded diagnostic. Do not log
literal strings, full APK paths by default, or DEX/source contents.

The UI/CLI must distinguish:

- live memory cleared by daemon trim;
- a warm scope hit;
- a cold fallback because a scope is absent;
- persistence skipped because of quota or active-build limits;
- stale/legacy bytes eligible for GC.

## 14. Security and data hygiene

- Create the index root, staging directories, leases, manifests, SQLite files,
  and run files with mode 0700/0600 as appropriate. Refuse a cache root that is
  not owned by the current user or is writable by group/other unless an
  explicit administrator mode exists.
- Treat APK paths and manifest fields as untrusted. Do not use path text as a
  filename, follow symlinks while scanning, or allow .. to escape the index
  root. Require regular files and same-filesystem publication targets.
- Validate every file checksum and size before use. A checksum failure causes
  warm rejection and cold fallback; it does not trigger a write to the live
  bundle.
- Lease/lock rechecks must be race-resistant immediately before cleanup.
- Pool values can contain sensitive APK literals. Restrictive permissions and
  redacted diagnostics are required; V3 does not claim encryption at rest.
- External-sort runs and orphan sidecars receive the same permissions and
  cleanup treatment as final data. No raw DEX/source may be copied into them.

Implementation limits and residual races: the default bounded builder accepts
at most 64 DEX entries, 1,000,000 classes, 5,000,000 methods, 5,000,000
fields, 100,000 methods/fields per class, 65,536 interfaces per class,
1,000,000 instructions/debug items/array elements per method, 4,096 run
files, 100,000,000 posting facts, and 10,000,000 pool values. These are
configurable downward with `DEXSCOPE_INDEX_MAX_*` variables, and the writer,
manifest reader, catalog reader, pool merge, posting queue, and staging state
enforce them. Exceeding a limit fails with structured
`INDEX_INPUT_TOO_LARGE`; data is never silently truncated and no incomplete
bundle is published.

Register/verifier load deadlines use a same-thread, synchronous parser path:
remaining-time preflight is 256 KiB/ms (64 KiB floor, 1 GiB ceiling), with
deadline/interruption checks before and after `DexFileFactory` and before cache
publication. This design creates no load executor and returns retryable
`REGISTER_ANALYSIS_TIMEOUT` or `VERIFIER_TIMEOUT` after an over-deadline load.
Because dexlib2 exposes an opaque path-based parser call, a parser that never
returns cannot be interrupted portably; a hard wall-clock kill would require
process isolation and is a documented residual risk.

APK/fingerprint paths reject user-controlled symlink components and recheck
no-follow regular-file identity, size, and modification time around reads;
patch validation uses the same resolver. V3 directory creation is component
wise and no-follow. The remaining TOCTOU boundary is that the JVM DEX, ZipFile,
JDBC SQLite, and UNIX-domain socket APIs open by pathname, and stale socket
cleanup is check-then-delete. A same-user writer able to race a writable parent
can replace a name after validation; rehash/checksum validation rejects most
changed content, but same-byte replacement cannot be distinguished. A future
patch engine must reopen/revalidate its input rather than trust the validation
path. Root-owned system aliases (`/tmp`, `/var` on macOS) remain allowed for
normal operation and socket path-length compatibility.

## 15. Tests and validation

### 15.1 Format and semantic tests

Use a deterministic fixture plus the measured large multidex APK. Compare V3
against the existing in-memory implementation for:

1. class exact, prefix, contains, regex, dot/slash/smali aliases, package
   filters, inner-class handling, ordering, offsets, limits, and pagination;
2. class headers and member enumeration, including static/direct ordering and
   all displayed metrics;
3. exact string/type/integer anchors;
4. method-anchor exact, prefix, and contains resolution;
5. incoming method/field/type/all references, including method-prefix target
   resolution, package/opcode filters, source lines, and result ordering;
6. outgoing references and every output field; and
7. JSON and compact output byte-for-byte where the current contract requires
   it, with IDs never appearing in output.

### 15.2 Lifecycle, safety, and quota tests

Test in an isolated DEXSCOPE_INDEX_HOME (never the user's live cache):

- interrupted extraction, external sort, SQLite write, fsync, and rename;
- truncated catalog/pool/shard, mismatched manifest/checksum, wrong content
  hash, wrong schema, and wrong query-semantics version;
- duplicate concurrent base/shard requests and duplicate publication;
- reader leases versus GC, stale PID/heartbeat, PID reuse, and active build
  lock behavior;
- startup recovery of every recognized temp, journal, WAL, SHM, incomplete
  manifest, and old-version naming pattern, including sidecars without a base;
- exact quota accounting for final files, sidecars, run files, and reservations;
- reservation extension, disk-full abort, LRU ordering, pinned data, and cold
  fallback when no space is available;
- V1/V2 classification and low-disk legacy cleanup with --dry-run;
- permissions, symlink/path traversal defenses, and unknown-file refusal;
- daemon restart, daemon trim, multi-APK sequencing, and warm reuse; and
- bounded heap/RSS and queue size while building several APKs.

### 15.3 Benchmarks and acceptance targets

Benchmark at least the six-APK cache shape observed in the investigation and a
single APK with 11 DEX entries, approximately 104,627 classes, 534,099 methods,
and 2,606,872 method references. Report bytes in both decimal and MiB/GiB, and
report catalog, pool, each shard, staging high-water, and total bundle sizes
separately.

Initial V3 acceptance targets for the measured single APK are:

| Artifact | Target |
| --- | ---: |
| Catalog plus pool and resolver indexes | <= 80 MiB |
| class_headers plus class_members | <= 64 MiB |
| Any one 2.6M-posting anchor/reference shard | <= 192 MiB |
| Six scopes corresponding to the observed 3.05 GiB V2 APK | <= 384 MiB |
| All standard V3 scopes for that APK | <= 512 MiB |
| Default external-sort memory per builder | <= 256 MiB |
| Default concurrent builders / pending builds | 1 / 1 |

These are engineering targets, not permission to weaken semantics or silently
drop postings. If a benchmark misses a target, record the row counts, encoding,
index pages, and query impact, then revise the target explicitly. The former
30–35 MB estimate must not be reused without a benchmark of the actual V3
complete-scope set.

Measure cold latency independently from background build time, warm latency
after daemon restart, peak RSS, build high-water bytes, and output equivalence.
Persistence must never increase cold query correctness or make a cold request
wait for unrelated scope work.

## 16. Implementation order

1. Freeze this format contract: identity, version tuple, manifest, pool kinds,
   collation, ID rules, posting encoding, and result-order keys.
2. Implement isolated format readers/writers and manifest/checksum validation in
   a test-only or alternate package; establish golden output tests first.
3. Implement the bounded extraction and external-sort pipeline for the shared
   catalog and pool. Validate that no raw DEX/source bytes enter staging.
4. Implement packed class, anchor, and reference shards one scope at a time;
   initially keep V3 behind an explicit feature flag and compare every warm
   result with the cold implementation.
5. Add bundle leases, build locks, directory publication, fsync/recovery, and
   startup inventory before enabling background publication.
6. Add quota accounting, durable reservations, LRU, sidecar sweep, and
   stats/list/verify/gc --dry-run. Exercise them only in isolated test roots.
7. Add lazy routing and explicit prewarm. A missing or quota-rejected scope
   must continue to use the current operation-specific cold fallback.
8. Add V1/V2 classification and cleanup. Publish and validate a V3 bundle before
   removing matching legacy artifacts; make low-disk behavior visible.
9. Run the large-APK benchmarks, tune block/varint/run sizes, update the
   architecture notes, README.md, and the analysis skill to point at this
   document, then perform a staged rollout.

The first implementation milestone is a read-only V3 reader plus a fixture
bundle. No live-cache deletion, automatic migration, or source-code change is
part of this specification file itself.
