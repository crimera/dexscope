//! Wire types shared by the native daemon and its command handlers.
//!
//! The encoding mirrors `DaemonServer.kt` byte for byte: compact responses are
//! `OK 200[\n<body>]` / `ERR <status> <code>: <message>[\n<recovery>]`, and JSON
//! responses are one `{"id","ok","status","result","error"}` envelope.

use serde::Serialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::ser::{CharEscape, CompactFormatter, Formatter};
use serde_json::{Map, Value, json};
use std::fmt;
use std::io;

pub const MAX_REQUEST_LINE_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_JSON_OBJECT_FIELDS: usize = 128;
const MAX_JSON_ARRAY_ITEMS: usize = 256;
const MAX_JSON_STRING_CHARS: usize = 16 * 1024;
const MAX_JSON_NUMBER_CHARS: usize = 128;
pub const MAX_BATCH_APKS: usize = 10;
pub const MAX_DIAGNOSTIC_LENGTH: usize = 500;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_CHARS: usize = (MAX_RESPONSE_BYTES - 1) / 4;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Compact,
    Json,
}

/// A request failure. `DaemonFailure` and `DexAnalysisFailure` both map here.
#[derive(Debug, Clone)]
pub struct Failure {
    pub code: String,
    pub message: String,
    pub recovery: String,
    pub status: u16,
    pub retryable: bool,
    pub diagnostics: Option<Value>,
}

impl Failure {
    pub fn new(code: &str, message: impl Into<String>, recovery: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            recovery: recovery.into(),
            status: 400,
            retryable: false,
            diagnostics: None,
        }
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new("INVALID_ARGUMENT", message, "Correct the command arguments and retry.")
    }

    pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    pub fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn diagnostics(mut self, diagnostics: Value) -> Self {
        self.diagnostics = Some(diagnostics);
        self
    }

    fn error_object(&self, with_status: bool) -> Value {
        let mut error = Map::new();
        error.insert("code".into(), json!(self.code));
        error.insert("message".into(), json!(self.message));
        error.insert("recovery".into(), json!(self.recovery));
        if with_status {
            error.insert("status".into(), json!(self.status));
        }
        error.insert("retryable".into(), json!(self.retryable));
        error.insert("diagnostics".into(), self.diagnostics.clone().unwrap_or(Value::Null));
        Value::Object(error)
    }
}

/// Truncates an error message the way `safeMessage` does in the Kotlin daemon.
pub fn safe_message(message: &str) -> String {
    let truncated: String = message.chars().take(MAX_DIAGNOSTIC_LENGTH).collect();
    if truncated.is_empty() { "Error".to_string() } else { truncated }
}

pub struct DispatchResult {
    pub structured: Value,
    pub compact: String,
    pub shutdown: bool,
}

impl DispatchResult {
    pub fn new(structured: Value, compact: impl Into<String>) -> Self {
        Self { structured, compact: compact.into(), shutdown: false }
    }
}

pub type CommandResult = Result<DispatchResult, Failure>;

/// Typed accessors with the same validation and messages as `DaemonServer.Arguments`.
#[derive(Clone)]
pub struct Args(pub Map<String, Value>);

impl Args {
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    pub fn for_apk(&self, apk: &str) -> Args {
        let mut single = self.0.clone();
        single.shift_remove("apks");
        single.insert("apk".into(), json!(apk));
        Args(single)
    }

    pub fn required_string(&self, names: &[&str]) -> Result<String, Failure> {
        let Some(found) = names.iter().find(|name| self.0.contains_key(**name)) else {
            return Err(Failure::invalid_argument(format!("{} must be provided.", names[0])));
        };
        match self.0.get(*found) {
            Some(Value::String(value)) if !value.trim().is_empty() => Ok(value.clone()),
            _ => Err(Failure::invalid_argument(format!("{found} must be a non-empty string."))),
        }
    }

    pub fn optional_string(&self, names: &[&str]) -> Result<Option<String>, Failure> {
        let Some(found) = names.iter().find(|name| self.0.contains_key(**name)) else {
            return Ok(None);
        };
        match self.0.get(*found) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) if value.trim().is_empty() => {
                Err(Failure::invalid_argument(format!("{found} must be non-empty when provided.")))
            }
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(Failure::invalid_argument(format!("{found} must be a string when provided."))),
        }
    }

    pub fn optional_string_or_number(&self, names: &[&str]) -> Result<Option<String>, Failure> {
        let Some(found) = names.iter().find(|name| self.0.contains_key(**name)) else {
            return Ok(None);
        };
        match self.0.get(*found) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) if value.trim().is_empty() => {
                Err(Failure::invalid_argument(format!("{found} must be non-empty when provided.")))
            }
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(Value::Number(number)) => Ok(Some(number.to_string())),
            Some(_) => Err(Failure::invalid_argument(format!(
                "{found} must be a string or number when provided."
            ))),
        }
    }

    pub fn optional_int(&self, name: &str) -> Result<Option<i32>, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(_) => self.int_required(name, true, 0).map(Some),
        }
    }

    pub fn int(&self, name: &str, default: i32) -> Result<i32, Failure> {
        self.int_required(name, false, default)
    }

    fn int_required(&self, name: &str, required: bool, default: i32) -> Result<i32, Failure> {
        let value = match self.0.get(name) {
            None if required => return Err(Failure::invalid_argument(format!("{name} must be provided."))),
            None => return Ok(default),
            Some(Value::Null) if required => {
                return Err(Failure::invalid_argument(format!("{name} must be an integer.")));
            }
            Some(Value::Null) => return Ok(default),
            Some(value) => value,
        };
        let parsed: Option<i64> = match value {
            Value::Number(number) => number.as_i64().or_else(|| {
                // Jackson exposes 3.0 as BigDecimal and accepts it when it is exact.
                number.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9.2e18).map(|f| f as i64)
            }),
            Value::String(text) => text.parse::<i64>().ok(),
            _ => None,
        };
        let parsed = parsed.ok_or_else(|| Failure::invalid_argument(format!("{name} must be an integer.")))?;
        i32::try_from(parsed)
            .map_err(|_| Failure::invalid_argument(format!("{name} is outside the supported integer range.")))
    }

    /// Like `int`, but for commands whose Kotlin parser is strict (`value is Number &&
    /// value.toString().toLongOrNull() != null`): only integral JSON numbers are accepted, so `1.0`,
    /// `1e2` and numeric strings are rejected. Absent or null gives `default`.
    pub fn strict_int(&self, name: &str, default: i32) -> Result<i32, Failure> {
        Ok(self.optional_strict_int(name)?.unwrap_or(default))
    }

    /// The optional form of `strict_int`: absent or null gives `None`.
    pub fn optional_strict_int(&self, name: &str) -> Result<Option<i32>, Failure> {
        let value = match self.0.get(name) {
            None | Some(Value::Null) => return Ok(None),
            Some(value) => value,
        };
        let parsed = value
            .as_i64()
            .ok_or_else(|| Failure::invalid_argument(format!("{name} must be an integer.")))?;
        i32::try_from(parsed)
            .map(Some)
            .map_err(|_| Failure::invalid_argument(format!("{name} is outside the supported integer range.")))
    }

    pub fn boolean(&self, name: &str, default: bool) -> Result<bool, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(Failure::invalid_argument(format!("{name} must be a boolean."))),
        }
    }

    pub fn raw_list(&self, name: &str, allow_null: bool) -> Result<Vec<Value>, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                if !allow_null && items.iter().any(Value::is_null) {
                    return Err(Failure::invalid_argument(format!("{name} must not contain null values.")));
                }
                Ok(items.clone())
            }
            Some(_) => Err(Failure::invalid_argument(format!("{name} must be an array."))),
        }
    }

    pub fn string_list(&self, name: &str) -> Result<Vec<String>, Failure> {
        self.raw_list(name, true)?
            .into_iter()
            .enumerate()
            .map(|(index, value)| match value {
                Value::String(text) if !text.trim().is_empty() => Ok(text),
                _ => Err(Failure::invalid_argument(format!("{name}[{index}] must be a non-empty string."))),
            })
            .collect()
    }

    pub fn optional_string_list(&self, name: &str) -> Result<Option<Vec<String>>, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(_) => self.string_list(name).map(Some),
        }
    }
}

pub struct Request {
    pub id: Value,
    pub command: String,
    pub args: Args,
    pub format: Format,
}

const INVALID_JSON_RECOVERY: &str = "Send exactly one JSON object per line.";
const JACKSON_SOURCE: &str = "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: ";

fn invalid_json(detail: &str) -> Failure {
    Failure::new("INVALID_JSON", format!("Request is not valid JSON: {}", safe_message(detail)), INVALID_JSON_RECOVERY)
}

fn too_deep() -> Failure {
    Failure::new(
        "REQUEST_TOO_DEEP",
        format!("JSON nesting exceeds the maximum depth of {MAX_JSON_DEPTH}."),
        format!("Flatten the request and send no more than {MAX_JSON_DEPTH} nested objects or arrays."),
    )
}

/// Jackson's stream constraints exceptions word an over-long name as `Name length (N) exceeds ...`, which
/// `classifyStreamConstraint` maps to `REQUEST_STRING_TOO_LARGE`.
fn name_too_large() -> Failure {
    Failure::new(
        "REQUEST_STRING_TOO_LARGE",
        format!("A JSON string exceeds the maximum of {MAX_JSON_STRING_CHARS} characters."),
        "Shorten request strings before retrying.",
    )
}

/// Jackson's 1-based column for the byte offset `offset` of `line`: UTF-16 code units.
fn jackson_column(line: &str, offset: usize) -> usize {
    let prefix = line.get(..offset.min(line.len())).unwrap_or(line);
    prefix.encode_utf16().count() + 1
}

/// Byte offset and length of the first number token longer than Jackson's `maxNumberLength`, if any.
fn oversized_number(line: &str) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let (mut in_string, mut escaped) = (false, false);
    let mut start: Option<usize> = None;
    for (index, &byte) in bytes.iter().enumerate() {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        if matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E') {
            start.get_or_insert(index);
            continue;
        }
        if let Some(from) = start.take()
            && index - from > MAX_JSON_NUMBER_CHARS
        {
            return Some((from, index - from));
        }
        in_string = byte == b'"';
    }
    start.filter(|from| bytes.len() - from > MAX_JSON_NUMBER_CHARS).map(|from| (from, bytes.len() - from))
}

/// Column of the innermost container that is still open at the end of `line` (string-aware scan).
fn innermost_open_container(line: &str) -> Option<usize> {
    let (mut in_string, mut escaped) = (false, false);
    let mut open = Vec::new();
    for (offset, byte) in line.bytes().enumerate() {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => open.push(offset),
            b'}' | b']' => {
                open.pop();
            }
            _ => {}
        }
    }
    open.last().map(|&offset| jackson_column(line, offset))
}

/// Jackson's wording for unexpected end of input; any other serde syntax error keeps serde's own wording
/// (the code, status and recovery still match the JVM, the detail text and column do not).
fn syntax_failure(line: &str, message: &str, error: &serde_json::Error) -> Failure {
    let end_column = jackson_column(line, line.len());
    let location = |column: usize| format!("\n at {JACKSON_SOURCE}{column}]");
    match message {
        "EOF while parsing an object" | "EOF while parsing a list" => {
            let kind = if message.ends_with("object") { "Object" } else { "Array" };
            let start = innermost_open_container(line).unwrap_or(1);
            invalid_json(&format!(
                "Unexpected end-of-input: expected close marker for {kind} (start marker at {JACKSON_SOURCE}{start}]){}",
                location(end_column)
            ))
        }
        "EOF while parsing a string" => invalid_json(&format!(
            "Unexpected end-of-input: was expecting closing quote for a string value{}",
            location(end_column)
        )),
        _ => invalid_json(&format!("{message}{}", location(jackson_column_of(line, error)))),
    }
}

/// The `INVALID_JSON` Jackson reports for a number token over `maxNumberLength`, when it starts before `limit`.
fn oversized_number_failure(line: &str, limit: usize) -> Option<Failure> {
    let (offset, length) = oversized_number(line)?;
    (offset < limit).then(|| {
        invalid_json(&format!(
            "Number value length ({length}) exceeds the maximum allowed ({MAX_JSON_NUMBER_CHARS}, from `StreamReadConstraints.getMaxNumberLength()`)"
        ))
    })
}

/// Maps a failed strict parse to the failure `parseRequest` throws. Our `StrictVisitor` tags its own
/// errors with `@`-prefixed messages; everything else is a serde syntax error.
fn classify_parse_error(line: &str, error: &serde_json::Error) -> Failure {
    let text = error.to_string();
    let message = text.rsplit_once(" at line ").map_or(text.as_str(), |(head, _)| head);
    let column = jackson_column_of(line, error);
    if let Some(failure) = oversized_number_failure(line, column_to_offset(line, error)) {
        return failure;
    }
    match message {
        "@deep" => too_deep(),
        "@name" => name_too_large(),
        _ => {
            if let Some(length) = message.strip_prefix("@string:") {
                return invalid_json(&format!(
                    "String value length ({length}) exceeds the maximum allowed ({MAX_JSON_STRING_CHARS}, from `StreamReadConstraints.getMaxStringLength()`)"
                ));
            }
            match message.strip_prefix("@dup:") {
                Some(key) => invalid_json(&format!("Duplicate field '{key}'\n at {JACKSON_SOURCE}{column}]")),
                None => syntax_failure(line, message, error),
            }
        }
    }
}

/// Byte offset of serde's reported position (its column counts bytes, 1-based).
fn column_to_offset(line: &str, error: &serde_json::Error) -> usize {
    error.column().saturating_sub(1).min(line.len())
}

fn jackson_column_of(line: &str, error: &serde_json::Error) -> usize {
    jackson_column(line, column_to_offset(line, error) + 1)
}

/// `Trailing token (of type X) found after value ...` for the text after the root value, as Jackson words it.
fn trailing_token_failure(line: &str, error: &serde_json::Error) -> Failure {
    let offset = column_to_offset(line, error);
    let column = jackson_column(line, offset);
    let rest = &line[offset.min(line.len())..];
    let token_type = match rest.chars().next() {
        Some('{') => Some("START_OBJECT"),
        Some('[') => Some("START_ARRAY"),
        Some('"') => Some("VALUE_STRING"),
        Some('-' | '0'..='9') => Some(if rest.split(|c: char| !"+-.eE0123456789".contains(c)).next().is_some_and(|n| n.contains(['.', 'e', 'E'])) {
            "VALUE_NUMBER_FLOAT"
        } else {
            "VALUE_NUMBER_INT"
        }),
        _ if rest.starts_with("true") => Some("VALUE_TRUE"),
        _ if rest.starts_with("false") => Some("VALUE_FALSE"),
        _ if rest.starts_with("null") => Some("VALUE_NULL"),
        _ => None,
    };
    match token_type {
        Some(kind) => invalid_json(&format!(
            "Trailing token (of type {kind}) found after value (bound as `com.fasterxml.jackson.databind.JsonNode`): not allowed as per `DeserializationFeature.FAIL_ON_TRAILING_TOKENS`\n at {JACKSON_SOURCE}{column}]"
        )),
        None => invalid_json(&format!("Unexpected trailing characters\n at {JACKSON_SOURCE}{column}]")),
    }
}

/// `validateRequestNode`: the field and item counts, checked on the finished tree (string, name and number
/// lengths are Jackson stream constraints, enforced while reading).
fn validate_request_node(node: &Value, depth: usize) -> Result<(), Failure> {
    if depth > MAX_JSON_DEPTH {
        return Err(too_deep());
    }
    match node {
        Value::Object(fields) => {
            if fields.len() > MAX_JSON_OBJECT_FIELDS {
                return Err(Failure::new(
                    "REQUEST_OBJECT_TOO_LARGE",
                    format!("A JSON object contains more than {MAX_JSON_OBJECT_FIELDS} fields."),
                    "Send only supported command arguments.",
                ));
            }
            fields.values().try_for_each(|value| validate_request_node(value, depth + 1))
        }
        Value::Array(items) => {
            if items.len() > MAX_JSON_ARRAY_ITEMS {
                return Err(Failure::new(
                    "REQUEST_ARRAY_TOO_LARGE",
                    format!("A JSON array contains more than {MAX_JSON_ARRAY_ITEMS} items."),
                    "Send fewer items per request.",
                ));
            }
            items.iter().try_for_each(|item| validate_request_node(item, depth + 1))
        }
        _ => Ok(()),
    }
}

fn invalid_request(message: &str, recovery: &str) -> Failure {
    Failure::new("INVALID_REQUEST", message, recovery)
}

/// Parses one request line exactly as `DaemonServer.parseRequest` does. Every failure the JVM reports for a
/// bad line is reported here with the same code, message and recovery; the JVM always answers such a failure
/// with a null id and compact format (the id and format are only adopted after a successful parse), so the
/// caller encodes it that way.
pub fn parse_request(line: &str) -> Result<Request, Failure> {
    let mut deserializer = serde_json::Deserializer::from_str(line);
    let root = match StrictValue::deserialize_root(&mut deserializer) {
        Ok(root) => root,
        Err(error) => return Err(classify_parse_error(line, &error)),
    };
    if let Err(error) = deserializer.end() {
        let offset = column_to_offset(line, &error);
        return Err(oversized_number_failure(line, offset).unwrap_or_else(|| trailing_token_failure(line, &error)));
    }
    if let Some(failure) = oversized_number_failure(line, line.len() + 1) {
        return Err(failure);
    }
    validate_request_node(&root, 0)?;
    let Value::Object(mut root) = root else {
        return Err(invalid_request(
            "Request must be a JSON object.",
            "Send an object containing id, cmd, args, and optional format.",
        ));
    };

    let id = root.get("id").cloned().unwrap_or(Value::Null);
    let command = match root.get("cmd") {
        Some(Value::String(cmd)) if !cmd.trim().is_empty() => cmd.trim().to_string(),
        _ => {
            return Err(invalid_request(
                "cmd must be a non-empty string.",
                "Provide a supported command name in the cmd property.",
            ));
        }
    };
    let mut args = match root.shift_remove("args") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(args)) => args,
        Some(_) => {
            return Err(invalid_request(
                "args must be a JSON object.",
                "Put command-specific arguments inside the args object.",
            ));
        }
    };
    if let Some(apk) = root.get("apk") {
        let apk = match apk {
            Value::String(apk) if !apk.trim().is_empty() => apk,
            _ => {
                return Err(Failure::new(
                    "INVALID_ARGUMENT",
                    "apk must be a non-empty string when provided at the request level.",
                    "Provide an absolute or relative path to an existing APK/container file.",
                ));
            }
        };
        if args.contains_key("apk") {
            return Err(invalid_request(
                "apk must be provided either at the request level or inside args, not both.",
                "Send one unambiguous apk path.",
            ));
        }
        args.insert("apk".into(), json!(apk));
    }
    let format_error = || {
        Failure::new(
            "INVALID_ARGUMENT",
            "format must be compact or json.",
            "Omit format for compact output or set it to json.",
        )
    };
    let format = match root.get("format") {
        None | Some(Value::Null) => Format::Compact,
        Some(Value::String(text)) => match text.to_lowercase().as_str() {
            "compact" => Format::Compact,
            "json" => Format::Json,
            _ => return Err(format_error()),
        },
        Some(_) => return Err(format_error()),
    };
    Ok(Request { id, command, args: Args(args), format })
}

/// The command aliases accepted by `DaemonServer.canonicalCommand`.
pub fn canonical_command(command: &str) -> String {
    let normalized = command.to_lowercase().replace('-', "_");
    match normalized.as_str() {
        "inspect_enum" => "enum",
        "diff" => "diff_methods",
        "anchors" => "search_anchors",
        "xref" => "find_references",
        "check_stability" => "check_anchor_stability",
        "dry_run" => "dry_run_fingerprint",
        "registers" => "analyze_registers",
        "data_class" => "introspect_data_class",
        "res" => "resolve_resource",
        "color" => "search_color",
        other => return other.to_string(),
    }
    .to_string()
}

pub fn encode_success(id: &Value, format: Format, result: &DispatchResult) -> String {
    match format {
        Format::Compact if result.compact.is_empty() => "OK 200".to_string(),
        Format::Compact => format!("OK 200\n{}", result.compact),
        Format::Json => envelope(id, true, 200, result.structured.clone(), Value::Null),
    }
}

pub fn encode_failure(id: &Value, format: Format, failure: &Failure) -> String {
    match format {
        Format::Compact => {
            let mut out = format!("ERR {} {}: {}", failure.status, failure.code, failure.message);
            if !failure.recovery.trim().is_empty() {
                out.push('\n');
                out.push_str(&failure.recovery);
            }
            out
        }
        Format::Json => envelope(id, false, failure.status, Value::Null, failure.error_object(false)),
    }
}

/// Writes JSON the way the Kotlin daemon's Jackson generator does. It is serde_json's compact output except for
/// control characters without a short escape: Jackson writes `\u00XX` with uppercase hex, serde_json lowercase.
struct JacksonFormatter;

impl Formatter for JacksonFormatter {
    fn write_char_escape<W>(&mut self, writer: &mut W, char_escape: CharEscape) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        match char_escape {
            CharEscape::AsciiControl(byte) => {
                const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
                writer.write_all(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX_DIGITS[usize::from(byte >> 4)],
                    HEX_DIGITS[usize::from(byte & 0xF)],
                ])
            }
            other => CompactFormatter.write_char_escape(writer, other),
        }
    }
}

/// Serializes a response value to the wire text the Kotlin daemon writes. Empty on failure, as before.
pub fn to_json_string(value: &Value) -> String {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, JacksonFormatter);
    if value.serialize(&mut serializer).is_err() {
        return String::new();
    }
    String::from_utf8(out).unwrap_or_default()
}

fn envelope(id: &Value, ok: bool, status: u16, result: Value, error: Value) -> String {
    let mut root = Map::new();
    root.insert("id".into(), id.clone());
    root.insert("ok".into(), json!(ok));
    root.insert("status".into(), json!(status));
    root.insert("result".into(), result);
    root.insert("error".into(), error);
    to_json_string(&Value::Object(root))
}

/// Applies the server-side response bound from `DaemonServer.writeResponse`.
pub fn bound_response(payload: String) -> String {
    if payload.encode_utf16().count() <= MAX_RESPONSE_CHARS {
        return payload;
    }
    let format = if payload.trim_start().starts_with('{') { Format::Json } else { Format::Compact };
    let failure = Failure::new(
        "RESPONSE_TOO_LARGE",
        format!("The response exceeds the maximum of {MAX_RESPONSE_BYTES} bytes."),
        "The result exceeded the maximum supported response size. For class output, inspect one method with inspect-method if that is sufficient.",
    )
    .status(413);
    encode_failure(&Value::Null, format, &failure)
}

/// Runs a per-APK operation over `apk` or `apks`, matching `dispatchForApks`.
pub fn dispatch_for_apks(
    args: &Args,
    normalize: impl Fn(&str) -> Result<String, Failure>,
    operation: impl Fn(&Args) -> CommandResult,
) -> CommandResult {
    let apks = requested_apks(args, &normalize)?;
    let table = args.boolean("table", false)?;
    if apks.len() == 1 {
        let result = operation(&args.for_apk(&apks[0]))?;
        if table {
            let compact = compact_batch_table(&[(apks[0].clone(), true, result.compact.clone())]);
            return Ok(DispatchResult::new(result.structured, compact));
        }
        return Ok(result);
    }

    let mut structured = Vec::with_capacity(apks.len());
    let mut compact = Vec::with_capacity(apks.len());
    let mut rows = Vec::with_capacity(apks.len());
    for apk in &apks {
        match operation(&args.for_apk(apk)) {
            Ok(result) => {
                structured.push(json!({"apk": apk, "ok": true, "result": result.structured, "error": null}));
                let body = if result.compact.is_empty() { "OK" } else { result.compact.as_str() };
                compact.push(format!("# apk: {apk}\n{body}"));
                rows.push((apk.clone(), true, result.compact));
            }
            Err(failure) => {
                structured.push(json!({
                    "apk": apk, "ok": false, "result": null, "error": failure.error_object(true),
                }));
                let mut entry = format!(
                    "# apk: {apk}\nERR {} {}: {}",
                    failure.status, failure.code, failure.message
                );
                if !failure.recovery.trim().is_empty() {
                    entry.push('\n');
                    entry.push_str(&failure.recovery);
                }
                compact.push(entry);
                rows.push((apk.clone(), false, format!("{}: {}", failure.code, failure.message)));
            }
        }
    }
    let compact = if table { compact_batch_table(&rows) } else { compact.join("\n\n---\n\n") };
    Ok(DispatchResult::new(Value::Array(structured), compact))
}

fn requested_apks(args: &Args, normalize: &impl Fn(&str) -> Result<String, Failure>) -> Result<Vec<String>, Failure> {
    if args.contains("apk") && args.contains("apks") {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Provide either apk or apks, not both.",
            "Use apk for one APK or apks for a list of APK paths.",
        ));
    }
    let values =
        if args.contains("apks") { args.string_list("apks")? } else { vec![args.required_string(&["apk"])?] };
    if values.is_empty() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "apks must contain at least one APK path.",
            "Provide one or more explicit APK paths.",
        ));
    }
    if values.len() > MAX_BATCH_APKS {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("apks contains {} APKs, exceeding the maximum of {MAX_BATCH_APKS}.", values.len()),
            format!("Provide at most {MAX_BATCH_APKS} APK paths in one request."),
        ));
    }
    let normalized = values.iter().map(|apk| normalize(apk)).collect::<Result<Vec<_>, _>>()?;
    let mut unique = normalized.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != normalized.len() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "apks contains duplicate paths after normalization.",
            "Provide each APK path only once.",
        ));
    }
    Ok(normalized)
}

fn compact_batch_table(rows: &[(String, bool, String)]) -> String {
    let mut out = String::from("APK\tSTATUS\tRESULT\n");
    for (apk, ok, result) in rows {
        out.push_str(apk);
        out.push('\t');
        out.push_str(if *ok { "OK" } else { "ERROR" });
        out.push('\t');
        out.push_str(&result.replace(['\t', '\n'], " "));
        out.push('\n');
    }
    trim_trailing_newline(out)
}

pub fn trim_trailing_newline(mut text: String) -> String {
    if text.ends_with('\n') {
        text.pop();
    }
    text
}

/// `compactNoMatches` from CompactOutput.kt.
pub fn compact_no_matches(compact: String, table: bool) -> String {
    if compact.is_empty() && !table { "0 matches".to_string() } else { compact }
}

/// A JSON value parsed with Jackson's stream-level limits: duplicate keys, nesting depth and string/name
/// length are rejected while reading (errors are `@`-tagged for `classify_parse_error`); field and item
/// counts are checked on the finished tree by `validate_request_node`.
struct StrictValue;

impl StrictValue {
    fn deserialize_root<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictVisitor { depth: 0 })
    }
}

struct StrictVisitor {
    depth: usize,
}

struct Nested {
    depth: usize,
}

impl<'de> de::DeserializeSeed<'de> for Nested {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictVisitor { depth: self.depth })
    }
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(json!(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(json!(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(json!(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        let length = value.encode_utf16().count();
        if length > MAX_JSON_STRING_CHARS {
            return Err(E::custom(format!("@string:{length}")));
        }
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.visit_str(&value)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("@deep"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Nested { depth: self.depth + 1 })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("@deep"));
        }
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.encode_utf16().count() > MAX_JSON_STRING_CHARS {
                return Err(de::Error::custom("@name"));
            }
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("@dup:{key}")));
            }
            let value = map.next_value_seed(Nested { depth: self.depth + 1 })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_error(line: &str) -> Failure {
        parse_request(line).err().expect("the line must be rejected")
    }

    #[test]
    fn rejects_duplicate_keys_and_trailing_tokens_like_jackson() {
        let dup = parse_error(r#"{"cmd":"ping","cmd":"x"}"#);
        assert_eq!(dup.code, "INVALID_JSON");
        assert!(dup.message.starts_with("Request is not valid JSON: Duplicate field 'cmd'\n at [Source: REDACTED"));
        assert!(dup.message.ends_with("line: 1, column: 20]"), "{}", dup.message);
        let trailing = parse_error(r#"{"cmd":"ping"} {}"#);
        assert!(trailing.message.contains("Trailing token (of type START_OBJECT)"));
        assert!(trailing.message.ends_with("line: 1, column: 16]"), "{}", trailing.message);
        assert!(parse_request(r#"{"cmd":"ping"}"#).is_ok());
    }

    #[test]
    fn request_limits_and_shape_errors_use_the_jvm_codes() {
        let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
        assert_eq!(parse_error(&deep).code, "REQUEST_TOO_DEEP");
        let ok_depth = format!(r#"{{"cmd":"ping","a":{}{}}}"#, "[".repeat(30), "]".repeat(30));
        assert!(parse_request(&ok_depth).is_ok());
        let long = "x".repeat(MAX_JSON_STRING_CHARS + 1);
        assert!(parse_error(&format!(r#"{{"cmd":"{long}"}}"#)).message.contains("String value length (16385)"));
        assert_eq!(parse_error(&format!(r#"{{"{long}":1}}"#)).code, "REQUEST_STRING_TOO_LARGE");
        let number = "1".repeat(MAX_JSON_NUMBER_CHARS + 1);
        assert!(parse_error(&format!(r#"{{"cmd":"ping","n":{number}}}"#)).message.contains("Number value length (129)"));
        assert_eq!(parse_error("[1,2]").code, "INVALID_REQUEST");
        assert_eq!(parse_error(r#"{"cmd":" "}"#).message, "cmd must be a non-empty string.");
        assert_eq!(parse_error(r#"{"cmd":"a","args":[]}"#).message, "args must be a JSON object.");
        assert_eq!(parse_error(r#"{"cmd":"a","apk":" "}"#).code, "INVALID_ARGUMENT");
        assert_eq!(parse_error(r#"{"cmd":"a","apk":"x","args":{"apk":"y"}}"#).code, "INVALID_REQUEST");
        assert_eq!(parse_error(r#"{"cmd":"a","format":"xml"}"#).message, "format must be compact or json.");
        assert_eq!(parse_error(r#"{"cmd":"a","format":" json"}"#).code, "INVALID_ARGUMENT");
        // Syntax errors other than end of input keep serde's wording but the JVM's code and recovery.
        for line in ["abc", r#"{"cmd":ping}"#, "{'a':1}", r#"{"cmd":"ping",}"#, r#"{"a":01}"#, r#"{"cmd":"ping"}}"#] {
            let failure = parse_error(line);
            assert_eq!(failure.code, "INVALID_JSON", "{line}");
            assert_eq!(failure.status, 400);
            assert_eq!(failure.recovery, "Send exactly one JSON object per line.");
            assert!(failure.message.starts_with("Request is not valid JSON: "), "{line}");
        }
        assert!(parse_error("{").message.contains("expected close marker for Object (start marker at"));
    }

    #[test]
    fn request_level_apk_moves_into_args() {
        let request = parse_request(r#"{"id":"1","cmd":"search_classes","apk":"/a.apk","args":{"query":"x"},"format":"json"}"#)
            .ok()
            .unwrap();
        assert_eq!(request.args.required_string(&["apk"]).unwrap(), "/a.apk");
        assert!(request.format == Format::Json);
    }

    #[test]
    fn compact_failure_matches_kotlin() {
        let failure = Failure::invalid_argument("limit must be between 1 and 100.");
        assert_eq!(
            encode_failure(&Value::Null, Format::Compact, &failure),
            "ERR 400 INVALID_ARGUMENT: limit must be between 1 and 100.\nCorrect the command arguments and retry."
        );
    }

    #[test]
    fn json_escapes_control_characters_like_jackson() {
        // Jackson writes `\u00XX` with uppercase hex; short forms stay short.
        assert_eq!(to_json_string(&json!("\u{1f}")), r#""\u001F""#);
        assert_eq!(to_json_string(&json!("\u{0}\u{7}")), r#""\u0000\u0007""#);
        assert_eq!(to_json_string(&json!("\t\n\r\u{8}\u{c}")), r#""\t\n\r\b\f""#);
        assert_eq!(to_json_string(&json!("a\"b\\c/d")), r#""a\"b\\c/d""#);
        // A literal backslash-u sequence is data, not an escape.
        assert_eq!(to_json_string(&json!("\\u001f")), r#""\\u001f""#);
        // Non-ASCII and DEL are written as is.
        assert_eq!(to_json_string(&json!("é\u{7f}")), "\"é\u{7f}\"");
    }

    #[test]
    fn envelope_uses_the_jackson_escapes() {
        let body = encode_failure(
            &Value::Null,
            Format::Json,
            &Failure::invalid_argument("name \u{1f} is bad"),
        );
        assert!(body.contains(r#""message":"name \u001F is bad""#), "{body}");
    }

    #[test]
    fn strict_int_rejects_whole_floats_and_strings() {
        let args = Args(serde_json::from_str(r#"{"a":3,"b":1.0,"c":"3","d":null,"e":4294967296}"#).unwrap());
        assert_eq!(args.strict_int("a", 0).ok(), Some(3));
        assert_eq!(args.strict_int("missing", 7).ok(), Some(7));
        assert_eq!(args.strict_int("d", 7).ok(), Some(7));
        assert!(args.strict_int("b", 0).is_err());
        assert!(args.strict_int("c", 0).is_err());
        assert!(args.strict_int("e", 0).is_err());
        assert_eq!(args.int("b", 0).ok(), Some(1), "Args::int keeps the lenient JVM-generic behaviour");
    }
}
