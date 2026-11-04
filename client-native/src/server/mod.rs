//! The native daemon behind `dexscope server`.
//!
//! It answers the commands ported to Rust and forwards every other request
//! line, unchanged, to the JVM sidecar at `<socket>.jvm`. Startup follows
//! `DaemonServer.kt`: the socket path is validated, a lock file serializes
//! servers for one socket, and a stale socket is removed only when nothing
//! answers on it.

// The apk and wire helpers are used by command handlers that land in follow-up tasks.
#[allow(dead_code)]
pub mod apk;
pub mod commands;
pub mod handles;
pub mod index;
pub mod proxy;
#[allow(dead_code)]
pub mod wire;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use wire::{DispatchResult, Failure, Format, Request};

const DEFAULT_IDLE_MINUTES: u64 = 30;
const MAX_CONNECTIONS: usize = 12;
const ANALYSIS_PERMITS: usize = 4;
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_CHECK_PERIOD: Duration = Duration::from_secs(60);
/// One byte past the request limit, so an oversized line is detected without buffering it.
const MAX_LINE_READ: u64 = wire::MAX_REQUEST_LINE_BYTES as u64 + 1;
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

static RUNNING: AtomicBool = AtomicBool::new(true);
static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_REQUESTS: AtomicUsize = AtomicUsize::new(0);
static LAST_ACTIVITY: Mutex<Option<Instant>> = Mutex::new(None);
static ANALYSIS: Semaphore = Semaphore::new(ANALYSIS_PERMITS);

pub struct Ctx {
    pub repo: apk::Repository,
    pub socket_path: PathBuf,
    pub jvm: proxy::Sidecar,
    pub handles: handles::Table,
}

struct Options {
    socket: PathBuf,
    /// `None` when `--persistent` disables the idle timeout.
    idle: Option<Duration>,
    max_cached: usize,
    max_index_bytes: Option<u64>,
}

/// Runs the native daemon and returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    let options = match parse_options(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("dexscope server: {message}");
            return 2;
        }
    };
    let socket = options.socket;
    let (lock, listener) = match start(&socket) {
        Ok(started) => started,
        Err(message) => {
            eprintln!("{message}");
            return 1;
        }
    };

    let jvm_args = options
        .max_index_bytes
        .map(|bytes| vec!["--max-index-bytes".to_string(), bytes.to_string()])
        .unwrap_or_default();
    let jvm = proxy::Sidecar::new(&socket, jvm_args);
    let ctx = Arc::new(Ctx {
        repo: apk::Repository::new(options.max_cached),
        handles: handles::Table::load(&socket),
        socket_path: socket,
        jvm,
    });

    // Block before any thread exists so that every thread inherits the mask.
    let signals = block_stop_signals();
    spawn_signal_watch(Arc::clone(&ctx), signals);
    touch();
    if let Some(timeout) = options.idle {
        spawn_idle_watch(Arc::clone(&ctx), timeout);
    }
    eprintln!("Dexscope native daemon listening on {}", ctx.socket_path.display());

    accept_loop(&ctx, &listener);
    drop(listener);
    cleanup(&ctx);
    drop(lock);
    0
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut socket = None;
    let mut idle = Some(Duration::from_secs(DEFAULT_IDLE_MINUTES * 60));
    let mut max_cached = None;
    let mut max_index_bytes = None;
    let mut index = 0;
    while index < args.len() {
        let option = args[index].as_str();
        match option {
            "--socket" => socket = Some(PathBuf::from(option_value(args, &mut index)?)),
            "--idle-timeout" => {
                let minutes = positive_integer(option_value(args, &mut index)?, option)?;
                let seconds = minutes.checked_mul(60).ok_or_else(|| format!("{option} is too large"))?;
                idle = Some(Duration::from_secs(seconds));
            }
            "--persistent" => idle = None,
            "--max-cached-apks" => {
                let count = option_value(args, &mut index)?
                    .parse::<usize>()
                    .ok()
                    .filter(|count| (1..=apk::MAX_CACHED_APKS).contains(count));
                max_cached = Some(count.ok_or_else(|| {
                    format!("{option} must be between 1 and {}", apk::MAX_CACHED_APKS)
                })?);
            }
            "--max-index-bytes" => {
                max_index_bytes = Some(positive_integer(option_value(args, &mut index)?, option)?);
            }
            _ => return Err(format!("unknown server option '{option}'")),
        }
        index += 1;
    }
    Ok(Options {
        socket: socket.unwrap_or_else(default_socket),
        idle,
        max_cached: max_cached.unwrap_or_else(apk::Repository::configured_max_cached),
        max_index_bytes,
    })
}

fn option_value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, String> {
    let option = args[*index].as_str();
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| format!("{option} requires a value"))
}

fn positive_integer(value: &str, option: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| format!("{option} must be a positive integer"))
}

fn default_socket() -> PathBuf {
    if let Ok(configured) = env::var("DEXSCOPE_SOCKET") {
        let trimmed = configured.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let dir = socket_dir();
    match env::var("USER") {
        Ok(user) if !user.trim().is_empty() && !user.contains(['/', '\\']) => {
            dir.join(format!("dexscope-{user}.sock"))
        }
        _ => dir.join("dexscope.sock"),
    }
}

/// The directory default sockets live in. Android apps such as Termux cannot write to `/tmp`, so
/// there the app's own `$TMPDIR` is used; everywhere else it stays `/tmp`, which the JVM launcher
/// and older clients also use.
pub fn socket_dir() -> PathBuf {
    if cfg!(target_os = "android") {
        if let Ok(dir) = env::var("TMPDIR") {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        return PathBuf::from("/data/data/com.termux/files/usr/tmp");
    }
    PathBuf::from("/tmp")
}

/// Validates the socket location, takes the lock, and binds the listener.
fn start(socket: &Path) -> Result<(File, UnixListener), String> {
    check_socket_path(socket)?;
    if let Some(parent) = socket.parent() {
        ensure_socket_directory(parent)?;
    }
    let lock = acquire_lock(socket)?;
    prepare_socket_path(socket)?;
    let listener = UnixListener::bind(socket)
        .map_err(|error| format!("cannot bind {}: {error}", socket.display()))?;
    if let Err(error) = fs::set_permissions(socket, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(socket);
        return Err(format!("cannot restrict permissions on {}: {error}", socket.display()));
    }
    Ok((lock, listener))
}

/// Rejects relative socket paths and any symlink component other than a trusted system alias.
fn check_socket_path(socket: &Path) -> Result<(), String> {
    if !socket.is_absolute() {
        return Err(format!("socket path must be absolute: {}", socket.display()));
    }
    let mut current = PathBuf::from("/");
    for part in socket.components().filter(|c| matches!(c, Component::Normal(_))) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() && !apk::is_trusted_system_alias(&current) => {
                return Err(format!("refusing socket path through a symlink: {}", current.display()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect {}: {error}", current.display())),
        }
    }
    Ok(())
}

/// Creates missing socket directories and rejects components that are not directories.
fn ensure_socket_directory(dir: &Path) -> Result<(), String> {
    let mut current = PathBuf::from("/");
    for part in dir.components().filter(|c| matches!(c, Component::Normal(_))) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => match fs::create_dir(&current) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("cannot create {}: {error}", current.display())),
            },
            Err(error) => return Err(format!("cannot inspect {}: {error}", current.display())),
        }
        // `metadata` follows trusted system aliases such as /tmp -> /private/tmp.
        if !fs::metadata(&current).map(|m| m.is_dir()).unwrap_or(false) {
            return Err(format!("daemon socket path traverses an unsafe directory: {}", current.display()));
        }
    }
    Ok(())
}

/// Holds an exclusive lock on `<socket>.lock` for the life of the daemon.
fn acquire_lock(socket: &Path) -> Result<File, String> {
    let mut lock_name = socket.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|error| format!("cannot open lock file {}: {error}", lock_path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("cannot restrict permissions on {}: {error}", lock_path.display()))?;
    // SAFETY: the descriptor belongs to `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == ErrorKind::WouldBlock {
            format!("Dexscope daemon is already running for socket {}", socket.display())
        } else {
            format!("cannot lock {}: {error}", lock_path.display())
        });
    }
    Ok(file)
}

/// Removes a dead socket left at the path. Anything else at the path is refused.
fn prepare_socket_path(socket: &Path) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(socket) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", socket.display())),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
        return Err(format!("refusing to replace a non-socket daemon path: {}", socket.display()));
    }
    if UnixStream::connect(socket).is_ok() {
        return Err(format!("Dexscope daemon socket is already in use: {}", socket.display()));
    }
    fs::remove_file(socket).map_err(|error| format!("cannot remove stale socket {}: {error}", socket.display()))
}

/// Opens `~/.dexscope/<name>` for appending, creating the directory 0700 and the file 0600.
pub fn open_dexscope_log(name: &str) -> io::Result<File> {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(home).join(".dexscope");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    OpenOptions::new().create(true).append(true).mode(0o600).open(dir.join(name))
}

/// Blocks the stop signals in the calling thread and returns the set for `spawn_signal_watch`.
fn block_stop_signals() -> libc::sigset_t {
    // SAFETY: sigset_t is plain data, and sigemptyset initializes it before use.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        for signal in STOP_SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        // SIG_BLOCK with a valid set cannot fail.
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    set
}

fn spawn_signal_watch(ctx: Arc<Ctx>, set: libc::sigset_t) {
    thread::spawn(move || {
        loop {
            let mut signal: libc::c_int = 0;
            // SAFETY: `set` and `signal` stay valid for the duration of the call.
            if unsafe { libc::sigwait(&set, &mut signal) } != 0 {
                return;
            }
            stop(&ctx);
        }
    });
}

fn spawn_idle_watch(ctx: Arc<Ctx>, timeout: Duration) {
    let period = timeout.min(IDLE_CHECK_PERIOD);
    thread::spawn(move || {
        loop {
            thread::sleep(period);
            if !RUNNING.load(Ordering::SeqCst) {
                return;
            }
            if ACTIVE_REQUESTS.load(Ordering::SeqCst) == 0 && idle_for() >= timeout {
                eprintln!("Dexscope native daemon idle timeout reached; shutting down");
                stop(&ctx);
                return;
            }
        }
    });
}

/// Clears the running flag and connects once so a blocked `accept` returns.
fn stop(ctx: &Ctx) {
    RUNNING.store(false, Ordering::SeqCst);
    let _ = UnixStream::connect(&ctx.socket_path);
}

fn accept_loop(ctx: &Arc<Ctx>, listener: &UnixListener) {
    while RUNNING.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) => {
                if RUNNING.load(Ordering::SeqCst) {
                    eprintln!("UNIX socket accept failed: {error}");
                }
                break;
            }
        };
        if !RUNNING.load(Ordering::SeqCst) {
            break;
        }
        if CONNECTIONS.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let slot = ConnectionSlot;
        let ctx = Arc::clone(ctx);
        let spawned = thread::Builder::new()
            .name("dexscope-native-connection".to_string())
            .spawn(move || {
                let _slot = slot;
                serve_connection(&ctx, stream);
            });
        if let Err(error) = spawned {
            eprintln!("cannot start connection thread: {error}");
        }
    }
}

/// Serves request lines until EOF, a wire violation, a write failure, or a shutdown request.
fn serve_connection(ctx: &Ctx, mut stream: UnixStream) {
    if stream.set_read_timeout(Some(CONNECTION_READ_TIMEOUT)).is_err() {
        return;
    }
    if stream.set_write_timeout(Some(CONNECTION_READ_TIMEOUT)).is_err() {
        return;
    }
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    loop {
        let mut raw = Vec::new();
        match (&mut reader).take(MAX_LINE_READ).read_until(b'\n', &mut raw) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let terminated = raw.last() == Some(&b'\n');
        let content_len = raw.len() - usize::from(terminated);
        if content_len > wire::MAX_REQUEST_LINE_BYTES {
            reject(
                &mut stream,
                Failure::new(
                    "REQUEST_TOO_LARGE",
                    format!("Request line exceeds the maximum of {} bytes.", wire::MAX_REQUEST_LINE_BYTES),
                    format!("Send one JSON request no larger than {} bytes.", wire::MAX_REQUEST_LINE_BYTES),
                )
                .status(413),
            );
            return;
        }
        let line = match std::str::from_utf8(&raw[..content_len]) {
            Ok(line) => line,
            Err(_) => {
                reject(
                    &mut stream,
                    Failure::new("INVALID_JSON", "Request is not valid UTF-8.", "Send UTF-8 JSON, one object per line.")
                        .status(400),
                );
                return;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let (payload, shutdown) = handle_line(ctx, line);
        if write_response(&mut stream, payload).is_err() {
            return;
        }
        if shutdown {
            stop(ctx);
            return;
        }
    }
}

fn reject(stream: &mut UnixStream, failure: Failure) {
    let payload = wire::encode_failure(&Value::Null, Format::Compact, &failure);
    let _ = write_response(stream, payload);
}

fn write_response(stream: &mut UnixStream, payload: String) -> io::Result<()> {
    let mut text = wire::bound_response(payload);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    stream.write_all(text.as_bytes())?;
    stream.flush()
}

/// Answers one request line. Returns the encoded response and whether the daemon should stop.
pub fn handle_line(ctx: &Ctx, line: &str) -> (String, bool) {
    let _activity = Activity::begin();
    let request = wire::parse_request(line);
    let hints = request.as_ref().is_some_and(wants_hints);
    // The JVM sidecar never sees the opt-in flag.
    let forwarded = if hints { strip_hints(line) } else { line.to_string() };
    let (payload, shutdown) = dispatch_line(ctx, &forwarded, request.as_ref());
    if hints {
        return (annotate_response(ctx, payload), shutdown);
    }
    (payload, shutdown)
}

/// True when the request opted in with `args.hints == true` and asked for compact output of a command whose
/// output is not meant to stay machine-valid (source listings, raw XML).
fn wants_hints(request: &Request) -> bool {
    if request.format != Format::Compact || request.args.get("hints") != Some(&Value::Bool(true)) {
        return false;
    }
    let command = wire::canonical_command(&request.command);
    if matches!(command.as_str(), "smali" | "dump_class" | "jadx") {
        return false;
    }
    !(command == "manifest" && request.args.get("type").and_then(Value::as_str) == Some("xml"))
}

/// Removes `args.hints` from a request line. A line that cannot be re-parsed is returned unchanged.
fn strip_hints(line: &str) -> String {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(line) else { return line.to_string() };
    if let Some(Value::Object(args)) = root.get_mut("args") {
        args.shift_remove("hints");
    }
    serde_json::to_string(&Value::Object(root)).unwrap_or_else(|_| line.to_string())
}

fn annotate_response(ctx: &Ctx, payload: String) -> String {
    match payload.strip_prefix("OK 200\n") {
        Some(body) => format!("OK 200\n{}", ctx.handles.annotate(body)),
        None => payload,
    }
}

fn dispatch_line(ctx: &Ctx, line: &str, request: Option<&Request>) -> (String, bool) {
    let Some(request) = request else {
        let format = if line.contains("\"format\":\"json\"") { Format::Json } else { Format::Compact };
        return (forward_or_unavailable(ctx, line, &Value::Null, format), false);
    };
    let command = wire::canonical_command(&request.command);
    let outcome = match command.as_str() {
        "ping" => Ok(DispatchResult::new(
            json!({"status": "RUNNING", "socket": ctx.socket_path.to_string_lossy()}),
            "RUNNING",
        )),
        "shutdown" => Ok(DispatchResult {
            structured: json!("SHUTTING DOWN"),
            compact: "SHUTTING DOWN".to_string(),
            shutdown: true,
        }),
        "trim_cache" => {
            ctx.repo.clear();
            if ctx.jvm.is_live() {
                let _ = ctx.jvm.forward(line);
            }
            Ok(DispatchResult::new(json!({"status": "CACHE_CLEARED"}), "CACHE_CLEARED"))
        }
        name if index::is_index_command(name) => run_guarded(|| index::run(ctx, name, &request.args)),
        _ => match commands::lookup_whole(&command) {
            Some(op) => run_whole(ctx, request, op),
            None => match commands::lookup(&command) {
                Some(op) => run_native(ctx, request, op),
                None if proxy::NOT_YET_NATIVE.contains(&command.as_str())
                    || proxy::JVM_ONLY.contains(&command.as_str()) =>
                {
                    return (forward_or_unavailable(ctx, line, &request.id, request.format), false);
                }
                None => Err(Failure::new(
                    "UNKNOWN_COMMAND",
                    format!("Unsupported command '{}'.", request.command),
                    "Use an analysis command, verify_method, verify_class, index_stats, index_list, index_verify, index_gc, index_prewarm, trim_cache, ping, or shutdown.",
                )),
            },
        },
    };
    // The analysis permit was released by `run_guarded`, so the JVM answer does not hold it.
    if matches!(&outcome, Err(failure) if failure.is_forward()) {
        return (forward_or_unavailable(ctx, line, &request.id, request.format), false);
    }
    let shutdown = matches!(&outcome, Ok(result) if result.shutdown);
    (encode(request, outcome), shutdown)
}

/// Runs a native command under the analysis semaphore, converting a panic into `INTERNAL_ERROR`.
fn run_native(ctx: &Ctx, request: &Request, op: commands::Op) -> wire::CommandResult {
    run_guarded(|| wire::dispatch_for_apks(&request.args, apk::normalize, |args| op(ctx, args)))
}

/// Runs a native command that answers the whole request itself, without `dispatch_for_apks`.
fn run_whole(ctx: &Ctx, request: &Request, op: commands::Op) -> wire::CommandResult {
    run_guarded(|| op(ctx, &request.args))
}

/// Runs `work` under the analysis semaphore, converting a panic into `INTERNAL_ERROR`.
fn run_guarded(work: impl FnOnce() -> wire::CommandResult) -> wire::CommandResult {
    let _permit = ANALYSIS.acquire();
    let outcome = panic::catch_unwind(AssertUnwindSafe(work));
    outcome.unwrap_or_else(|payload| {
        let detail = payload
            .downcast_ref::<&str>()
            .map(|text| text.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string());
        Err(Failure::new(
            "INTERNAL_ERROR",
            format!("Request failed unexpectedly: {detail}"),
            "Retry the request; if it persists, inspect the daemon log.",
        )
        .status(500))
    })
}

fn encode(request: &Request, outcome: wire::CommandResult) -> String {
    match outcome {
        Ok(result) => wire::encode_success(&request.id, request.format, &result),
        Err(failure) => wire::encode_failure(&request.id, request.format, &failure),
    }
}

fn forward_or_unavailable(ctx: &Ctx, line: &str, id: &Value, format: Format) -> String {
    ctx.jvm.forward(line).unwrap_or_else(|message| {
        let is_jadx = wire::parse_request(line).is_some_and(|r| wire::canonical_command(&r.command) == "jadx");
        let message = if is_jadx && message.starts_with(proxy::NO_JVM_PREFIX) {
            "jadx needs Java: install a JDK and dexscope-server (or set DEXSCOPE_SERVER_BIN)".to_string()
        } else {
            message
        };
        jvm_unavailable(id, format, &message)
    })
}

fn jvm_unavailable(id: &Value, format: Format, message: &str) -> String {
    let failure = Failure::new(
        "JVM_UNAVAILABLE",
        wire::safe_message(message),
        "Install dexscope-server or set DEXSCOPE_SERVER_BIN.",
    )
    .status(503);
    wire::encode_failure(id, format, &failure)
}

fn cleanup(ctx: &Ctx) {
    // The listener is already closed, so a successful connect means another server answers.
    let is_socket = fs::symlink_metadata(&ctx.socket_path).is_ok_and(|m| m.file_type().is_socket());
    if is_socket && UnixStream::connect(&ctx.socket_path).is_err() {
        let _ = fs::remove_file(&ctx.socket_path);
    }
    ctx.jvm.shutdown();
}

/// Marks a request as active for the idle timer. Dropping it records the end of the request.
struct Activity;

impl Activity {
    fn begin() -> Self {
        ACTIVE_REQUESTS.fetch_add(1, Ordering::SeqCst);
        touch();
        Activity
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        touch();
        ACTIVE_REQUESTS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn touch() {
    *LAST_ACTIVITY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
}

fn idle_for() -> Duration {
    let last = *LAST_ACTIVITY.lock().unwrap_or_else(PoisonError::into_inner);
    last.map_or(Duration::ZERO, |at| at.elapsed())
}

/// Holds one of the connection slots and releases it when the handler ends, even on panic.
struct ConnectionSlot;

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Counting semaphore that bounds concurrent native analysis.
struct Semaphore {
    permits: Mutex<usize>,
    released: Condvar,
}

impl Semaphore {
    const fn new(permits: usize) -> Self {
        Self { permits: Mutex::new(permits), released: Condvar::new() }
    }

    fn acquire(&self) -> Permit<'_> {
        let mut available = self.permits.lock().unwrap_or_else(PoisonError::into_inner);
        while *available == 0 {
            available = self.released.wait(available).unwrap_or_else(PoisonError::into_inner);
        }
        *available -= 1;
        Permit(self)
    }
}

struct Permit<'a>(&'a Semaphore);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.permits.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.0.released.notify_one();
    }
}
