# Dexscope CLI + Skill Architecture Specification

**Version:** 1.0-draft  
**Target:** High-throughput, token-efficient Dalvik reverse engineering and bytecode patch development for AI agents (Codex, Claude, Pi, Gemini).

---

## 1. Executive Problem Statement & Motivation

During live empirical testing on large multi-dex Android APKs:
- **MCP Token Consumption**: Large sessions consumed excessive context because tool responses were not pipeable.
- **Context Exhaustion**: Context windows were exhausted quickly due to un-piped JSON payloads and repeated introspection dumps.
- **Tool Gaps**: Rigid JSON schemas caused frequent retry loops (e.g., `diff_methods` descriptor syntax, `dry_run_fingerprint` 5-APK limit), while lack of on-demand decompilation forced agents to execute **11+ external shell Jadx scripts** on temporary builds in `/tmp`.

### Why MCP is Bloated for Bytecode Analysis
1. **Schema Tax**: Loading 12+ large JSON schemas into the LLM system prompt consumes 5,000–10,000 tokens *on every turn*, even when the agent is simply editing Kotlin code or reading git logs.
2. **Lack of Shell Composability**: Agents cannot pipe MCP outputs before they enter LLM context. If `inspect_class` returns 60 methods, all 60 methods enter the prompt. With a CLI, an agent pipes `dexscope inspect ... | grep onResume` or `... | head -n 15`, reducing context consumption by 90–98%.
3. **Rigid Schema Failures**: Any minor key mismatch (`source_class` vs `source_class_descriptor`) causes an error turn and complete prompt re-generation.

### Why a Fresh JVM Per Command Fails
- A pure CLI that launches a new JVM process per command takes **3 to 7 seconds** to parse multidex APKs (10 `classes.dex` files, ~150MB). Sequential agent commands would suffer unendurable latency.

### The Solution: One `dexscope` Entry Point + Skill
- **`dexscope`**: One installed JVM application/fat JAR. Client mode sends requests, while `dexscope server` runs the long-lived socket service that keeps dexlib2 ASTs, unified multidex namespaces, and inverted indexes in memory.
- **`android-apk-analysis` (Skill)**: Zero base-prompt tax. Loaded on-demand. Teaches the agent command grammar and UNIX pipeline idioms.

```
 ┌──────────────────────────────────────────────────────────────┐
 │ Agent (Codex, Claude, Pi, Gemini, etc.)                      │
 │ Guided by: SKILL.md (compact command cheat sheet)            │
 └──────────────────────────────┬───────────────────────────────┘
                                │ standard bash pipelines
                                │ (e.g. dexscope search ... | grep ... | head)
                                ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ dexscope executable / fat JAR (client or server mode)         │
 └──────────────────────────────┬───────────────────────────────┘
                                │ UNIX Domain Socket (/tmp/dexscope-$USER.sock)
                                ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ dexscope server (Persistent JVM process)                     │
 │ ├─ Socket Server (Virtual Threads / Coroutines)             │
 │ ├─ Concurrency: Stateless request workers                    │
 │ ├─ In-Memory: Immutable LoadedApk + AnchorIndex              │
 │ ├─ On-Disk Cache: ~/.cache/dexscope/indexes/<apk_hash>.idx   │
 │ ├─ Embedded jadx-core (on-demand single-class decompile)     │
 │ └─ Bytecode Patch Validator / Dry-Runner                     │
 └──────────────────────────────────────────────────────────────┘
```

---

## 2. Daemon Architecture (inside `dexscope`)

### 2.1 Process Lifecycle & Rendezvous
- **Socket Path**: `/tmp/dexscope-${USER}.sock` (fallback: `/tmp/dexscope.sock`); `DEXSCOPE_SOCKET` may override it.
- **PID / Lock File**: `~/.dexscope/daemon.pid`.
- **Auto-Start**:
  When `dexscope <cmd>` runs, the CLI tests connection to the socket. If connection fails:
  1. The CLI acquires a file lock on `daemon.pid`.
  2. Spawns the installed `dexscope` executable (or its current fat JAR) with `server` in the background. The single-file release launcher extracts its fat JAR to a hash-keyed cache before starting it.
  3. Redirects the child output to `~/.dexscope/daemon.log` and polls the socket until it accepts connections.
  4. Once open, forwards the request.
- **Idle Shutdown**:
  The daemon maintains an inactivity timer (default: 30 minutes). If no requests are received for 30 minutes, it writes out all dirty indexes and cleanly exits to free system RAM. A flag `--idle-timeout <minutes>` or `--persistent` overrides this.

### 2.2 Wire Protocol
- **Transport**: Streaming JSON-Lines or Netstring over UNIX domain socket.
- **Request Format**:
  ```json
  {
    "id": "req-101",
    "cmd": "inspect_method",
    "apk": "/data/sample_1.2.3.apk",
    "args": {
      "method": "Lcom/example/Loader;->load(Landroid/content/Context;)Lcom/example/Result;",
      "around_offset": 120,
      "limit": 40
    },
    "format": "compact"
  }
  ```
- **Response Format**:
  Streamed directly to the socket stdout:
  - If output is formatted as `compact` (default), plain UTF-8 text is streamed directly to stdout with exit code header.
  - If requested with `--json`, raw JSON is emitted.
  - Exit code header: `OK 200` or `ERR 400 <diagnostic>`.

---

## 3. Multi-Session Concurrency Model

### 3.1 The Problem
When running multiple agents in parallel, both can execute commands simultaneously against the same daemon.

### 3.2 Threading & Request Isolation
- **Stateless Request Processing**:
  The daemon stores **no per-client or per-session state**. Every request is self-contained (`apk`, `symbol`, `filters`).
- **Worker Execution (JDK Virtual Threads)**:
  Every incoming UNIX socket connection is dispatched to an unbounded virtual thread executor:
  ```kotlin
  val executor = Executors.newVirtualThreadPerTaskExecutor()
  while (running) {
      val socket = serverChannel.accept()
      executor.submit { handleConnection(socket) }
  }
  ```
- **Zero Lock Contention**:
  Multiple client threads can execute queries simultaneously against the same or different APKs without blocking each other.

---

## 4. In-Memory vs. On-Disk Indexing & Immutability

### 4.1 In-Memory Immutability (Read-Only)
- **Rule: APK Analysis Models Are Strictly Immutable.**
- Once an APK is parsed into `LoadedApk`, its `ClassDef` lists, `AnchorIndex`, and `ReferenceIndex` are **frozen and read-only**.
- No thread ever mutates an in-memory `LoadedApk`.
- Multiple concurrent Codex sessions can read classes, instructions, and inverted indices simultaneously without acquiring a single lock.

### 4.2 On-Disk Index Persistence (`~/.cache/dexscope/indexes/`)
Currently, the previous MCP server re-parses DEX bytes and reconstructs memory indexes upon every cold start. For large APKs, this takes 4–7 seconds.

#### Cache Key & Validation
```
apk_identity = hash(
    file_size_bytes +
    file_mtime_epoch +
    sha256(first_4mb_of_apk)
)
```
- Checking `size + mtime + first_4MB` takes **< 3ms**.
- If a patched APK in `/tmp/patched-sample.apk` is re-compiled by an agent, its mtime and header hash immediately change, invalidating the cache.

#### Storage Architecture: Embedded SQLite / LMDB
Instead of dumping giant JSON or Java serialization blobs, the on-disk index uses a lightweight embedded SQLite or LMDB database per APK:
`~/.cache/dexscope/indexes/<apk_identity>.db`

#### Storage Architecture & Normalization: Embedded SQLite / LMDB
To guarantee that the on-disk index remains **lightweight (25MB–45MB per 150MB APK)** and never bloats into gigabytes, string descriptors are dictionary-encoded (interned) rather than repeated:

```sql
-- Global string pool (descriptors, names, literals stored once)
CREATE TABLE string_pool (
    id INTEGER PRIMARY KEY,
    val TEXT UNIQUE
);

-- Fast symbol and metadata lookup
CREATE TABLE classes (
    descriptor_id INTEGER PRIMARY KEY,
    dex_entry TEXT,
    access_flags INTEGER,
    superclass_id INTEGER,
    interfaces_ids TEXT
);

-- Exact anchor index (stores 4-byte integer IDs instead of multi-byte strings)
CREATE TABLE anchors (
    kind INTEGER,          -- 0=STRING, 1=TYPE, 2=METHOD, 3=INT
    value_id INTEGER,      -- pointer to string_pool
    class_id INTEGER,
    method_id INTEGER,
    code_offset INTEGER,
    opcode_id INTEGER
);
CREATE INDEX idx_anchors_lookup ON anchors(kind, value_id);

-- Cross-reference index (incoming references: ~16 bytes per posting)
CREATE TABLE xrefs (
    target_id INTEGER,
    caller_class_id INTEGER,
    caller_method_id INTEGER,
    code_offset INTEGER,
    opcode_id INTEGER
);
CREATE INDEX idx_xrefs_lookup ON xrefs(target_id);
```

#### Size Footprint & Storage Guarantees
- **Never Stores Raw Bytecode**: Method instructions and bytecode payloads are **never duplicated** into SQLite; they stay in the compressed APK on disk and are read on demand.
- **Concrete Storage Numbers (measured on a large multi-dex APK with 11 `classes.dex`, 107MB uncompressed DEX)**:
  - String pool (~80,000 unique symbols): ~6 MB
  - Anchor postings table + B-Tree index: ~12 MB
  - Cross-reference postings table + B-Tree index: ~15 MB
  - **Total index DB size**: **~30MB to 35MB per APK**.
- **10 Full APK Versions**: ~350MB total.
- **LRU Disk Eviction & Cache Cap**:
  - The cache maintains a strict size quota (default: `1.5 GB` or `--max-cache-size 2GB`).
  - When the quota is exceeded, the least-recently-accessed `.db` files (based on access timestamps) are pruned automatically.
  - Ephemeral `/tmp/*.apk` indexes are placed in a volatile scratch subfolder (`~/.cache/dexscope/indexes/tmp/`) and automatically wiped upon daemon shutdown.

#### Read / Write Flow
1. **Cold Hit (First time an APK is seen)**:
   - Daemon parses the APK with `dexlib2`.
   - Populates in-memory `LoadedApk`.
   - In a background worker, builds and writes `<apk_identity>.db` in 1–2 seconds.
2. **Warm Hit (Subsequent runs / parallel sessions / post-daemon restart)**:
   - Daemon detects `<apk_identity>.db`.
   - Anchor searches and reference lookups query SQLite directly via memory-mapped I/O (taking **< 5ms** and consuming almost zero JVM heap memory).
   - Only individual method bytecodes are loaded from the APK on-demand.

---

## 5. Addressing Tool Gaps from MCP Testing

### 5.1 Embedded Single-Class Jadx Decompiler
- **MCP Gap**: `inspect_source_jadx` failed on un-decompiled or temporary APKs, forcing Codex to write 11 shell scripts with `mktemp` and `jadx -q -r -s`.
- **Solution**: Embed `jadx-core` directly in the installed `dexscope` artifact.
  - When the agent calls `dexscope jadx <apk> <class_descriptor>`, the daemon decompiles that single class in-process in **< 150ms**.
  - Output is returned directly to stdout or sliced with `--line-start` and `--limit`.
  - Works on any readable APK/container path, including ephemeral patched builds in `/tmp`.

### 5.2 Universal Path Handling
- Every analysis command accepts an explicit absolute or relative APK/container path, such as `/tmp/patched-sample.apk` or `./build/outputs/app.apk`.
- The client normalizes relative paths before sending them to `dexscope server`, so the server's detached working directory is irrelevant.

### 5.3 Forgiving, Polymorphic Descriptor Syntax
- **MCP Gap**: Strict schema errors on `diff_methods` and `dry_run_fingerprint`.
- **Solution**: The CLI / Daemon accepts any natural representation:
  - Combined smali syntax: `Lclass;->method(args)ret`
  - Split syntax: `--class Lclass; --method "method(args)ret"`
  - Java dot syntax: `com.example.models.Item` or `Item.class` (auto-canonicalized to `Lcom/example/models/Item;`).

### 5.4 Bytecode Patch Dry-Run Validator
- Command: `dexscope test-patch --patch <path-to-patch.kt> --apk <path-to-apk>`
- Runs the bytecode patcher in memory against the target APK and reports:
  - Fingerprint resolution status (MATCH_UNIQUE, NO_MATCH, MULTIPLE_MATCHES).
  - Register allocation safety.
  - Injected bytecode diff without writing the full patched APK to disk.

---

## 6. CLI Command Specification (`dexscope`)

All CLI commands are designed for **terminal composability** and **token preservation**. Output defaults to compact text without markdown or JSON fluff.

### 6.1 Core Commands (100% MCP Parity + Extensions)

| CLI Command | Equivalent MCP Tool | Description | Example UNIX Pipe |
| :--- | :--- | :--- | :--- |
| `dexscope search-classes` | `search_classes` | Search classes by package/prefix/query/hierarchy | `dexscope search-classes /data/app.apk --prefix Lcom/example/ \| head -n 20` |
| `dexscope inspect-class` | `inspect_class` | Show class declaration, fields, methods (compact) | `dexscope inspect-class /data/app.apk Lcom/example/Item;` |
| `dexscope inspect-method` | `inspect_method` | Bytecode disassembly around offsets or full method | `dexscope inspect-method /data/app.apk "Lcom/example/Loader;->load" \| grep invoke` |
| `dexscope diff` | `diff_methods` | Side-by-side instruction diff across 2 APK versions | `dexscope diff /data/app-old.apk /data/app-new.apk "Lcom/example/Loader;->load"` |
| `dexscope anchors` | `search_anchors` | Inverted search for strings, ints, methods, types | `dexscope anchors /data/app.apk --string "sample_anchor"` |
| `dexscope xref` | `find_references` | Fast incoming/outgoing symbol cross-references | `dexscope xref /data/app.apk "Lcom/example/Item;->VALUE"` |
| `dexscope check-stability` | `check_anchor_stability` | Test if an anchor/symbol is stable across explicit APK paths | `dexscope check-stability --kind string "sample_anchor" /data/app-old.apk /data/app-new.apk` |
| `dexscope dry-run` | `dry_run_fingerprint` | Dry-run a method fingerprint across explicit APK paths | `dexscope dry-run --class Lcom/example/ --param Landroid/content/Context; /data/app.apk` |
| `dexscope registers` | `analyze_registers` | Register allocation, param layout, Kotlin defaults | `dexscope registers /data/app.apk "Lcom/example/Loader;->load(Landroid/content/Context;)V"` |
| `dexscope data-class` | `introspect_data_class` | Inspect Kotlin data class copy/componentN/params | `dexscope data-class /data/app.apk "Lcom/example/Item;"` |
| `dexscope res` | `resolve_resource` | Resolve Android resource IDs, names, or XML | `dexscope res /data/app.apk 0x7f0b0123` |
| `dexscope jadx` | *(Replaces `inspect_source_jadx`)* | **NEW**: On-demand in-process single-class decompile | `dexscope jadx /data/app.apk Lcom/example/Item; \| sed -n '1,50p'` |
| `dexscope test-patch` | *(New capability)* | **NEW**: In-memory bytecode patch test | `dexscope test-patch --patch Patch.kt --apk /data/app.apk` |
| `dexscope daemon` | *(Daemon control)* | Manage the embedded server lifecycle | `dexscope daemon status \| stop \| restart` |

### 6.2 Output Format Examples

#### `dexscope inspect-class /data/app.apk Lcom/example/Item;`
```
# class Lcom/example/Item; (public abstract interface)
# super: Ljava/lang/Object;
# dex: classes2.dex
[fields]
  public static final value:Lcom/example/Value;
[methods]
  public abstract load(Landroid/content/Context;)Lcom/example/Result;
  public abstract save(Lcom/example/Result;)V;
  public abstract value()Ljava/lang/String;
```
*(Total tokens: ~70 vs. ~950 tokens in verbose JSON)*

#### `dexscope xref /data/app.apk "Lcom/example/Item;->VALUE"`
```
TARGET: Lcom/example/Item;->VALUE:Ljava/lang/String; (field)
INCOMING REFERENCES: 3
  Lcom/example/Caller;->read()V @ 0x01a2 (sget-object)
  Lcom/example/Screen;->render()V @ 0x0048 (sget-object)
  Lcom/example/Repository;->save(Lcom/example/Item;)V @ 0x0012 (sget-object)
```

---

## 7. Agent Skill Specification (`SKILL.md`)

```markdown
---
name: android-apk-analysis
description: Android APK and Dalvik bytecode analysis, class inspection, and fingerprint validation using the high-speed local dexscope CLI. Use whenever analyzing APKs, finding obfuscated classes, checking xrefs, or validating bytecode patches.
---

# Android APK Analysis Skill

Use the installed `dexscope` command to inspect Dalvik bytecode, search symbols, and dry-run fingerprints. Client mode connects to the local persistent server started by the same executable when needed. Every analysis command receives an explicit APK path.

## Rules for Token Preservation
1. **Always pipe output**: Never dump entire classes or large reference lists directly to stdout. Use `grep`, `head -n 20`, or `sed` to filter output before it enters your context.
2. **Use specific subcommands**:
  - To inspect Java source on the fly: `dexscope jadx <apk> <class>`
   - To check if a method or field is called: `dexscope xref <apk> "<target>"`
   - To compare bytecode between two APKs: `dexscope diff <apk1> <apk2> "<method>"`

## Common Patterns

### 1. Finding an Obfuscated Class by String / Anchor
```bash
dexscope anchors /data/app.apk --string "sample_anchor" | head -n 10
```

### 2. Tracing Callers / References
```bash
dexscope xref /data/app.apk "Lcom/example/Item;->VALUE"
```

### 3. Decompiling a Single Class On-The-Fly
```bash
dexscope jadx /data/app.apk Lcom/example/Screen; | sed -n '30,90p'
```

### 4. Comparing Bytecode Changes Across Versions
```bash
dexscope diff /data/app-old.apk /data/app-new.apk "Lcom/example/Loader;->load(Landroid/content/Context;)Lcom/example/Result;"
```

### 5. Inspecting Patched APKs in /tmp
```bash
dexscope inspect-class /tmp/patched-sample.apk "Lcom/example/media/ThumbnailLoader;"
```
```

---

## 8. Migration Plan & Next Steps

1. **Keep the analysis core in the JVM application**:
   `DexRepository`, `AnchorIndex`, `ReferenceIndex`, and `DryRunFingerprint` remain shared by all commands in the long-lived server process.
2. **Keep the shipped runtime self-contained**:
   `singleFileDist` produces one `dexscope` launcher containing the application fat JAR and a Java 17+ guard; `jlinkDist` remains available when the target machine must not have a system JVM.
3. **Exercise both entry-point modes**:
   Verify `dexscope --version`, `dexscope --help`, client auto-start, `dexscope server`, and daemon lifecycle commands from outside the source checkout.
4. **Install `android-apk-analysis` Skill**:
   Deploy `SKILL.md` to `~/.agents/skills/android-apk-analysis/` or repository `.agents/skills/`.
