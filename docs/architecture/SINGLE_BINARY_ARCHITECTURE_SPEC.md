# Dexscope Single-Entry-Point Architecture Specification

**Status:** Implemented (single-file JVM launcher and optional jlink distribution)
**Scope:** Runtime launch, client/server packaging, installation, and lifecycle

## 1. Goal

Ship one `dexscope` executable/entry point. The same program must support both
roles:

```text
dexscope                 # client mode: send one request, print one response
dexscope server           # daemon mode: own the socket and retain APK state
```

The client starts `dexscope server` from its own executable when no daemon is
available. There must be no separate globally installed Python client,
`dexscoped` command, Gradle-wrapper fallback, or project-checkout dependency in
the release workflow.

This follows the Herdr model: one shipped program, one socket-backed runtime,
and explicit server mode for the detached process.

## 2. Current Problems

- The Python client and JVM daemon are separate runtime artifacts.
- Auto-start locates a repository build or invokes Gradle.
- The daemon entry point and client entry point have different launch paths.
- A client invocation can accidentally depend on the source checkout that
  installed it.
- Catalog-root state is coupled to daemon startup; see
  `CATALOG_REMOVAL_SPEC.md`.

## 3. Target Runtime Model

### 3.1 One executable, two modes

Introduce a single application main entry point (for example,
`app.dexscope.analysis.DexscopeMainKt`) that:

1. Parses global options and the command.
2. Runs the daemon when the command is `server`.
3. Otherwise sends a request to the daemon and emits compact or JSON output.
4. Implements daemon lifecycle commands through the same client path.

The daemon implementation may remain in `DaemonServer`, but its argument
parsing and startup must be callable from the shared main entry point without
duplicating process logic.

### 3.2 Auto-start

Client mode must:

1. Probe the configured/default UNIX socket.
2. Acquire the existing per-user startup lock.
3. Spawn the current executable with `server` and the required socket/options.
4. Detach the child and redirect its standard streams to the daemon log.
5. Poll until the socket accepts connections, then send the request.

The child command must be derived from the installed executable location or
the current runtime artifact. It must not invoke `gradlew`, search a source
checkout, or require a working directory containing project files.

### 3.3 Options and environment

Keep the daemon-specific options that remain useful:

```text
dexscope server [--socket PATH] [--idle-timeout MINUTES] [--persistent]
```

`DEXSCOPE_SOCKET` may override the default socket for both client probing and
daemon startup. `DEXSCOPE_REQUEST_TIMEOUT` and
`DEXSCOPE_STARTUP_TIMEOUT` remain client controls. Remove analysis-root
options and environment variables as specified by the catalog-removal spec.

### 3.4 Process and permission behavior

Retain the existing hardening:

- `~/.dexscope` is `0700`.
- PID and log files are `0600`.
- The UNIX socket is `0600`.
- The daemon owns cleanup of its socket and shutdown hook.

## 4. Packaging

### Required release artifact

Produce one runnable `dexscope` file for the target platform. The
`singleFileDist` Gradle task creates `build/distributions/dexscope`, a
self-extracting POSIX shell launcher containing the application fat JAR. It
extracts the JAR into a hash-keyed user cache and runs it with Java 17 or newer.
Ship this one file when a system JVM is acceptable.

For machines without a system JVM, `jlinkDist` creates
`build/install/dexscope-jlink/` containing a bundled Java runtime, the
application fat JAR, and a launcher. That distribution must be shipped as one
directory tree rather than as one file.

The release path must not require Python, Gradle, the source repository, or a
second daemon executable.

### Development workflow

`./gradlew run` may remain available for development and tests, but production
auto-start must never select it. `installDist`, `singleFileDist`, `jlinkDist`,
and the packaged fat JAR must exercise the same main entry point and dependency
set.

## 5. CLI Compatibility

Preserve existing analysis commands and wire format unless a command is
removed by `CATALOG_REMOVAL_SPEC.md`. Preserve:

- compact output as the default;
- `--json` output;
- pipe-friendly stdout and diagnostics on stderr;
- daemon lifecycle commands;
- bounded request validation and structured errors.

The old Python implementation may be used as a behavior reference during the
port, but it must not remain a required runtime dependency or installed
compatibility executable.

## 6. Verification

The implementation is complete when all of the following pass:

1. `./gradlew clean compileKotlin installDist singleFileDist jlinkDist` succeeds.
2. The single-file `dexscope --version` and `dexscope --help` work outside the
   repository with Java 17 or newer.
3. Running `dexscope ping` with no daemon starts the same installed artifact
   in server mode and succeeds.
4. `dexscope daemon status`, `restart`, `stop`, and `logs` work through the
   single entry point.
5. A client launched from an unrelated working directory can analyze an
   explicit APK path.
6. No auto-start path invokes `gradlew`, Python, or a checkout-relative daemon.
7. A clean install exposes only the canonical `dexscope` command and server
   launcher; deprecated aliases are not installed.
8. Socket, PID, and log permission checks remain enforced.
9. Existing analysis behavior has focused regression coverage for at least
   `inspect-class`, `inspect-method`, `xref`, `res`, `jadx`, and stability
   checks.

## 7. Non-goals

- Native-image compilation is not required for this change.
- Persistent on-disk index caching is not required for this change.
- Catalog/root behavior is not redesigned here; it is removed separately.
