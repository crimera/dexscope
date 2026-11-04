//! The JVM sidecar: a `dexscope server` process started on demand and reached
//! over `<public socket>.jvm`. Requests the native daemon does not answer are
//! forwarded to it verbatim.

use std::env;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Canonical wire names still answered by the JVM sidecar. Entries are removed as their ports land;
/// a command that is neither native nor listed here or in `JVM_ONLY` is answered `UNKNOWN_COMMAND`.
pub const NOT_YET_NATIVE: &[&str] = &[
    "smali",
    "resolve_resource",
    "search_color",
    "stack",
    "verify_hook",
    "diff_methods",
    "analyze_registers",
    "verify_method",
    "verify_class",
    "verify_diff",
    "test_patch",
    "introspect_data_class",
];

/// Commands that stay on the JVM permanently (`jadx` depends on a JVM-only library).
/// Kept apart from `NOT_YET_NATIVE` so porting work never removes them.
pub const JVM_ONLY: &[&str] = &["jadx"];

/// Start of the error `forward` returns when no JVM could start.
pub const NO_JVM_PREFIX: &str = "no JVM available";

/// How long a failed availability check is remembered.
const NEGATIVE_CACHE: Duration = Duration::from_secs(30);

static UNAVAILABLE_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

/// True when `java` is under `$JAVA_HOME/bin` or on PATH.
fn java_present() -> bool {
    if env::var_os("JAVA_HOME").is_some_and(|home| Path::new(&home).join("bin/java").is_file()) {
        return true;
    }
    env::var_os("PATH").is_some_and(|path| env::split_paths(&path).any(|dir| dir.join("java").is_file()))
}

/// Checks that a sidecar could plausibly start: java plus a resolvable server command. A failure is
/// remembered for about 30 seconds so repeated calls stay instant.
fn plausible() -> bool {
    let mut guard = UNAVAILABLE_UNTIL.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.is_some_and(|until| Instant::now() < until) {
        return false;
    }
    if java_present() && crate::get_server_command().is_some() {
        *guard = None;
        return true;
    }
    *guard = Some(Instant::now() + NEGATIVE_CACHE);
    false
}

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 600;
const DEFAULT_STARTUP_TIMEOUT_SECS: u64 = 25;
const DEFAULT_JVM_IDLE_MINUTES: u64 = 5;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_REQUEST: &str = r#"{"id":"1","cmd":"shutdown","format":"compact"}"#;

pub struct Sidecar {
    socket: PathBuf,
    spawn_lock: Mutex<()>,
    extra_args: Vec<String>,
}

impl Sidecar {
    /// The sidecar listens beside the public socket, at `<socket>.jvm`.
    pub fn new(public_socket: &Path, extra_args: Vec<String>) -> Self {
        let mut socket = public_socket.as_os_str().to_os_string();
        socket.push(".jvm");
        Self { socket: PathBuf::from(socket), spawn_lock: Mutex::new(()), extra_args }
    }

    /// Sends one request line and returns the sidecar's reply without its trailing newline.
    /// Starts the sidecar first when nothing is listening.
    pub fn forward(&self, line: &str) -> Result<String, String> {
        if !self.is_live() && !plausible() {
            return Err(format!(
                "{NO_JVM_PREFIX}: install a JDK and dexscope-server (or set DEXSCOPE_SERVER_BIN)"
            ));
        }
        let stream = match UnixStream::connect(&self.socket) {
            Ok(stream) => stream,
            Err(_) => {
                self.spawn()?;
                UnixStream::connect(&self.socket).map_err(|error| {
                    format!("cannot connect to JVM sidecar at {}: {error}", self.socket.display())
                })?
            }
        };
        exchange(stream, line, request_timeout())
    }

    pub fn is_live(&self) -> bool {
        UnixStream::connect(&self.socket).is_ok()
    }

    /// Asks a live sidecar to stop. Errors are ignored because the sidecar also exits on its idle timer.
    pub fn shutdown(&self) {
        if let Ok(stream) = UnixStream::connect(&self.socket) {
            let _ = exchange(stream, SHUTDOWN_REQUEST, SHUTDOWN_TIMEOUT);
        }
    }

    /// Starts the sidecar unless another caller already did, and waits until its socket accepts connections.
    fn spawn(&self) -> Result<(), String> {
        let _guard = self.spawn_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_live() {
            return Ok(());
        }
        let mut command = crate::get_server_command().ok_or_else(|| {
            "cannot locate dexscope-server executable or cached jar to start the JVM sidecar".to_string()
        })?;
        let idle_minutes = env_positive("DEXSCOPE_JVM_IDLE_MINUTES", DEFAULT_JVM_IDLE_MINUTES);
        let log_error = |error: std::io::Error| format!("cannot open ~/.dexscope/daemon-jvm.log: {error}");
        let log = crate::server::open_dexscope_log("daemon-jvm.log").map_err(log_error)?;
        let log_copy = log.try_clone().map_err(log_error)?;
        command
            .arg("server")
            .arg("--socket")
            .arg(&self.socket)
            .arg("--idle-timeout")
            .arg(idle_minutes.to_string())
            .args(&self.extra_args)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log_copy);

        // SAFETY: the closure only calls setsid, which is async-signal-safe, before exec.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        command
            .spawn()
            .map_err(|error| format!("failed to start JVM sidecar: {error}"))?;

        let startup = Duration::from_secs(env_positive("DEXSCOPE_STARTUP_TIMEOUT", DEFAULT_STARTUP_TIMEOUT_SECS));
        let deadline = Instant::now() + startup;
        while Instant::now() < deadline {
            if self.is_live() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(format!(
            "JVM sidecar did not open {} within the startup timeout; see ~/.dexscope/daemon-jvm.log",
            self.socket.display()
        ))
    }
}

/// Writes one request line, half-closes the connection, and reads the reply to end of stream.
fn exchange(mut stream: UnixStream, line: &str, timeout: Duration) -> Result<String, String> {
    stream.set_read_timeout(Some(timeout)).map_err(|error| error.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|error| error.to_string())?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|error| format!("cannot write to JVM sidecar: {error}"))?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|error| format!("cannot finish request to JVM sidecar: {error}"))?;
    let mut response = Vec::new();
    stream
        .take(super::wire::MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut response)
        .map_err(|error| format!("JVM sidecar did not complete its response: {error}"))?;
    if response.len() > super::wire::MAX_RESPONSE_BYTES {
        return Err(format!(
            "JVM sidecar response exceeds the maximum supported wire size of {} bytes",
            super::wire::MAX_RESPONSE_BYTES,
        ));
    }
    let mut text = String::from_utf8(response).map_err(|_| "JVM sidecar returned non-UTF-8 output".to_string())?;
    if text.ends_with('\n') {
        text.pop();
    }
    if text.trim().is_empty() {
        return Err("JVM sidecar returned an empty response".to_string());
    }
    Ok(text)
}

fn request_timeout() -> Duration {
    Duration::from_secs(env_positive("DEXSCOPE_REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT_SECS))
}

fn env_positive(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}
