# Dexscope Path-First APK Analysis Specification

**Status:** Proposed implementation plan
**Scope:** Remove catalog, workspace-root, and implicit decompilation coupling

## 1. Goal

Make every analysis request identify its APK/container by an explicit path.
Dexscope should analyze arbitrary APKs from any working directory without a
catalog workspace, `apks/` directory, configured analysis root, or daemon
restart when changing projects.

Examples:

```bash
dexscope inspect-class /data/apks/sample.apk 'Lcom/example/Main;'
dexscope xref ./patched.apk 'Lcom/example/Loader;->load()V'
dexscope check-stability /data/a.apk /data/b.apk --kind string --target anchor
```

The daemon may cache parsed APKs by normalized absolute path, but the cache is
an implementation detail and must not define a catalog identity.

## 2. Remove Catalog Concepts

Remove these concepts from the public API, CLI, daemon state, and docs:

- `ApkCatalog` and `list_apks`;
- `ROOT/apks/<filename>` implicit resolution;
- `-r` / `--root` and `DEXSCOPE_ANALYSIS_ROOT`;
- catalog membership validation in stability checks;
- `decomps/` lookup based on APK basename;
- `has_smali` and `has_jadx` catalog metadata;
- recovery instructions that require calling `list_apks`.

The old `list` command should be removed unless it is explicitly redesigned as
a local, non-daemon directory listing command. It must not become an implicit
APK namespace.

## 3. Path Semantics

### 3.1 Client normalization

The client should resolve each APK argument against the caller's current
working directory before sending the request. Relative paths must therefore
work even though the daemon is detached with a different working directory.
The request should contain a normalized absolute path whenever practical.

For multi-APK commands, normalize every entry independently.

### 3.2 Daemon validation

Centralize path validation in one reusable resolver:

1. Reject blank values, `.` and `..` as APK identities.
2. Resolve relative paths using the request's already-normalized path, or the
   daemon's current directory only for direct API callers.
3. Require a regular, readable file.
4. Accept `.apk`, `.apkm`, `.xapk`, and `.zip` by extension for diagnostics,
   while allowing explicit readable paths whose extension is nonstandard so
   the archive parser can produce the authoritative failure.
5. Normalize the path and use that path as the cache key.
6. Never rewrite a path into an `apks/` directory or accept a bare catalog
   filename.

All DEX, manifest, and resource readers must use this resolver. A path outside
any project directory is valid if it is readable and contains supported data.

### 3.3 Security

Do not reintroduce unrestricted path handling through source or artifact
fallbacks. Source paths returned to callers must be normalized, bounded to the
explicit source root when one is supplied, and never derived from untrusted
APK entry names without validation.

## 4. Service Changes

### `DexRepository`

- Remove the configured `apkDirectory` constructor dependency.
- Resolve/load an explicit path per request.
- Keep the synchronized bounded in-memory cache keyed by normalized path.
- Preserve supported container parsing and structured failures.

### `ResolveResource` and `InspectManifest`

- Remove configured catalog directory parameters.
- Open the explicit request path through the shared resolver.

### `CheckAnchorStability` and `DryRunFingerprint`

- Treat `apks` as explicit paths.
- Remove catalog pre-validation.
- Report the supplied path in diagnostics and results.
- Keep duplicate-path and request-count validation.

### `InspectSourceJadx` / `jadx`

- Remove implicit `decomps/<version>/` lookup.
- Use the in-process Jadx reader against the explicit APK path.
- If pre-decompiled source support is retained, require an explicit per-call
  source root; it must not be inferred from a catalog or APK basename.
- Prefer direct in-process Jadx output so `jadx` works for arbitrary APKs.

### `DaemonServer`

- Remove `analysisRoot`, `normalizedAnalysisRoot`, and catalog construction.
- Remove `--analysis-root` parsing and root reporting from `ping`/status.
- Keep socket, idle-timeout, lifecycle, request routing, and permission logic.
- Make daemon startup independent of its current working directory.

## 5. CLI Changes

- Remove global `-r` / `--root`.
- Remove root environment setup and checkout-relative analysis behavior.
- Convert relative APK arguments to absolute paths before building wire
  requests.
- Update help, errors, skill docs, and examples to use paths.
- Keep command names and analysis flags otherwise stable.

## 6. Migration Examples

| Old | New |
| --- | --- |
| `dexscope list` then `dexscope inspect-class app.apk ...` | `dexscope inspect-class ./apks/app.apk ...` |
| `dexscope -r /workspace inspect-method app.apk ...` | `dexscope inspect-method /workspace/apks/app.apk ...` |
| `check-stability ... a.apk b.apk` from catalog | `check-stability ... /data/a.apk /data/b.apk` |
| implicit `decomps/app/sources` | in-process `jadx /data/app.apk Class` |

## 7. Verification

1. No source or tracked documentation references `ApkCatalog`, `list_apks`,
   `DEXSCOPE_ANALYSIS_ROOT`, `--analysis-root`, or implicit `apks/` lookup.
2. Analysis commands work from a directory unrelated to the APK location.
3. Relative and absolute APK paths produce the same normalized identity.
4. Two APKs with the same basename in different directories remain distinct.
5. Stability and dry-run commands accept explicit path lists without catalog
   setup.
6. Manifest, resource, DEX, and Jadx operations all use the same path rules.
7. Missing, unreadable, directory, and malformed-container paths return clear
   structured errors.
8. The daemon starts with no analysis-root environment variable and no
   project checkout.
9. Existing permission, cache, and pipe-friendly output behavior remains
   covered by tests.

## 8. Non-goals

- Do not add recursive filesystem discovery.
- Do not silently scan a directory for candidate APKs during analysis.
- Do not add a new global catalog or project database as a replacement.
- Do not change bytecode analysis semantics unrelated to path resolution.
