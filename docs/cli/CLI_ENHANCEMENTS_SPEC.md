# Dexscope APK Analysis Engine: CLI & Engine Enhancements Specification

This specification addresses operational bottlenecks, CLI gaps, and token waste identified during real-world Android APK reverse-engineering sessions.

---

## 1. Identified Issues & Empirical Evidence

1. **Strict Container Rejection (`.apkm`, `.xapk`, `.zip`)**:
   - *Problem*: `DexRepository` and `ResolveResource` previously enforced `!apk.endsWith(".apk")`. When analyzing split bundles or APKM archives (e.g., `/data/sample_1.2.0.apkm`), `dexscope` rejected a valid explicit path.
   - *Workaround used by agents*: Forced to manually run `cp target.apkm target.apk` before analysis could proceed.
   - *Fix*: Accept `.apk`, `.apkm`, `.xapk`, and `.zip` for file paths, treating all zip-compatible archives natively via `DexFileFactory` and `ApkModule`.

2. **Inflexible Method Signatures in `inspect-method`**:
   - *Problem*: `dexscope inspect-method` requires an exact, complete descriptor: `Lclass;->method(arg1;arg2;...)return`. When agents inspect heavily obfuscated code or large Compose methods with 10-15 parameters, they often only know the method name (e.g. `Lcom/example/video/Tab;->render`). Passing an incomplete descriptor causes a hard rejection: `INVALID_ARGUMENT: method_signature must use name(params)return format`.
   - *Fix*: Allow simple method names (e.g. `->e` or `e`). If unambiguous (1 matching method in class), disassemble it directly. If overloaded (>1 methods), output a clean list of candidate method signatures.

3. **Late Request Validation**:
   - *Problem*: `InspectMethod` and `DaemonServer` invoke `dexRepository.load(apk)` before validating syntax. On an unloaded APK, a syntax typo in the method signature causes a 30-40 second delay while 16 multidex files are parsed before the syntax error is returned.
   - *Fix*: Validate method arguments and syntax before triggering APK loading.

4. **Token Waste in Bytecode Inspection**:
   - *Problem*: Agents frequently need to inspect instructions around a specific string, field access, or opcode (e.g. `rg -n -C 16 'hide_post_reply_bar|composer/minimal|foundation/layout'`). To do this, agents run `dexscope inspect-method ... --limit 400 | rg ...`, dumping hundreds of lines of Dalvik opcodes into the shell pipeline and context.
   - *Fix*: Add in-engine instruction filtering directly to `inspect-method`: `--filter <regex>` or `--pattern <string>` with `--context <lines>` (default 5).

5. **No Member Slicing in `inspect-class`**:
   - *Problem*: Agents wanting just method lists must dump the entire class block and run `sed -n '/\[methods\]/,$p' | head -n 40`.
   - *Fix*: Expose `--methods` (methods only), `--fields` (fields only), and `--filter <query>` (member name filter) in `dexscope inspect-class`.

6. **Single-Threaded Reference Scanning Bottleneck in `dexscope xref`**:
   - *Problem*: `ReferenceIndex.ensureInitialized()` scans every instruction of all ~150,000 classes sequentially on a single thread. In large APKs, this takes 45-60 seconds without socket progress, triggering client 30-second timeouts.
   - *Fix*: Parallelize the class indexing scan across available CPU cores using a worker pool or parallel stream.

---

## 2. Technical Specifications

### Feature 1: Container Normalization & Early Validation

#### `DexRepository.kt`, `ResolveResource.kt`, and `ApkPathResolver`
- Define supported extensions:
  ```kotlin
  val SUPPORTED_CONTAINER_EXTENSIONS = setOf("apk", "apkm", "xapk", "zip")
  ```
- Normalize every explicit path against the caller's working directory before it crosses the socket.
- Require a regular, readable file when it is opened; do not infer a directory, project, or archive namespace from a basename.
- Accept known container extensions case-insensitively and let the archive parser report authoritative failures for other explicit readable extensions.
- In `InspectMethod.kt`:
  - Run `validateRequest(request)` before `dexRepository.load(request.apk)`.

---

### Feature 2: Flexible Method Resolution & Overload Listing

#### `InspectMethod.kt` & `DaemonServer.kt`
- Extend `Request` and `isValidMethodSignature`:
  - A method signature can be either:
    1. Full signature: `methodName(parameterDescriptors)returnDescriptor`
    2. Simple name: `methodName` (contains no `(`)
- In `resolveMethod(classDef: ClassDef, request: Request)`:
  - If `request.methodSignature.contains('(')`:
    - Match exact canonical signature.
  - If `!request.methodSignature.contains('(')`:
    - Match by `method.name == request.methodSignature`.
    - If `matches.size == 1`: return `matches.single()`.
    - If `matches.size > 1`: throw structured `OVERLOADED_METHOD` failure containing the candidate signatures:
      ```
      OVERLOADED_METHOD: Method 'name' in 'Lclass;' is overloaded with N candidates. Specify exact signature:
        Lclass;->name(arg1)V
        Lclass;->name(arg1, arg2)V
      ```
    - If `matches.isEmpty()`: throw `METHOD_NOT_FOUND`.
- In `bin/dexscope`:
  - `dexscope inspect-method <apk> <method_spec>` accepts `Lclass;->name` as well as `Lclass;->name(args)ret`.

---

### Feature 3: In-Engine Bytecode Pattern Filtering (`--filter` / `--pattern`)

#### `InspectMethod.kt`
- Add to `Request`:
  ```kotlin
  val pattern: String? = null,
  val contextLines: Int = 5,
  ```
- When `pattern` is provided:
  - Compile `Regex(pattern, RegexOption.IGNORE_CASE)`.
  - Filter located instructions to those where opcode, operands, or comments match the regex, plus `contextLines` before and after each match.
  - Return matching instruction slices with slice separators (`---`).
- In `bin/dexscope`:
  - Add `--pattern / -p` or `--filter` and `--context / -C` (default 5) to `inspect-method`.

---

### Feature 4: Member Slicing in `inspect-class` (`--methods`, `--fields`, `--filter`)

#### `InspectClass.kt` & `DaemonServer.kt`
- Add to `Request`:
  ```kotlin
  val memberFilter: String? = null,
  ```
- In `bin/dexscope`:
  - Add `--methods` (sets `includeFields = false, includeMethods = true`).
  - Add `--fields` (sets `includeFields = true, includeMethods = false`).
  - Add `--filter <query>` (filters both fields and methods by name substring/regex).

---

### Feature 5: Multi-Threaded Parallel `ReferenceIndex` Scanning

#### `FindReferences.kt`
- In `ReferenceIndex.ensureInitialized(kind: ReferenceKind)`:
  - Partition or chunk `classes` across available CPU cores:
    ```kotlin
    val parallelism = Runtime.getRuntime().availableProcessors().coerceIn(2, 16)
    ```
  - Use an `ExecutorService` or parallel chunks to scan instructions and collect reference postings concurrently.
  - Merge worker builder maps into the final sorted posting lists.
  - Reduces cold indexing time on 16-dex APKs from ~45 seconds down to ~4-8 seconds.

---

## 3. Work Distribution for Codex Agents

### Worker 1 (`feat/inspect-core` in the project checkout):
- **Scope**: Features 1, 2, and 3.
  - Container normalization (`.apkm`, `.xapk`, `.zip`, `.apk`) in `DexRepository.kt` and `ResolveResource.kt`.
  - Early request validation before `load()` in `InspectMethod.kt`.
  - Flexible method signature resolution (`->methodName` auto-resolution & overload listing).
  - In-engine bytecode pattern filtering (`--filter` / `--pattern`, `--context`) in `InspectMethod.kt`.
  - Expose in `DaemonServer.kt` and the single `dexscope` entry point.
  - CRITICAL: Never create test files.

### Worker 2 (`feat/xref-class` in its worker checkout):
- **Scope**: Features 4 and 5.
  - Member slicing in `InspectClass.kt` (`--methods`, `--fields`, `--filter`).
  - Fast multi-threaded parallel scanning in `FindReferences.kt` (`ReferenceIndex.ensureInitialized`).
  - Expose in `DaemonServer.kt` and the single `dexscope` entry point.
  - CRITICAL: Never create test files.

---

## 4. Verification Plan

1. Verify `./gradlew compileKotlin && ./gradlew installDist` passes cleanly.
2. Verify container loading on an `.apkm` file directly:
   `dexscope inspect-class /data/sample_1.2.0.apkm 'Lcom/example/media/Viewer;'` without renaming to `.apk`.
3. Verify method name-only resolution:
   `dexscope inspect-method /data/sample_1.2.3.apk 'Lcom/example/video/Tab;->render'` resolves directly without parameter types.
4. Verify bytecode pattern filtering:
   `dexscope inspect-method /data/sample_1.2.3.apk 'Lcom/example/video/Tab;->render' --pattern 'actionbar' --context 3`
5. Verify member slicing:
   `dexscope inspect-class /data/sample_1.2.3.apk 'Lcom/example/video/Tab;' --methods --filter render`
6. Verify fast `dexscope xref`:
   `dexscope xref /data/sample_1.2.1.apk 'Lcom/example/video/Tab;->render' --direction in` completes in <10 seconds.
7. Merge both branches into `master` and update skill documentation.

---

## 4. Multi-APK Requests and Memory Controls

Single-APK analysis commands accept repeated `--apk PATH` (or `--apks PATH`)
options. The daemon processes up to 10 paths sequentially and labels each
compact result with its APK; JSON responses contain one result object per APK.
This avoids spawning a client process for every version in a comparison loop.

The default DEX/resource cache retains one APK. `DEXSCOPE_MAX_CACHED_APKS`
can raise that limit, `DEXSCOPE_MAX_HEAP` bounds the heap of auto-started
daemons, and `dexscope daemon trim` releases retained analysis state and
requests garbage collection.
