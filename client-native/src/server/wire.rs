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
pub const MAX_BATCH_APKS: usize = 10;
pub const MAX_DIAGNOSTIC_LENGTH: usize = 500;
/// Code of the marker a native handler returns when the JVM daemon must answer the whole request.
pub const FORWARD_TO_JVM: &str = "FORWARD_TO_JVM";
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

    /// The marker for a request the native daemon cannot reproduce; the JVM daemon answers it instead.
    pub fn forward_to_jvm() -> Self {
        Self::new(FORWARD_TO_JVM, "handled by the JVM daemon", "")
    }

    pub fn is_forward(&self) -> bool {
        self.code == FORWARD_TO_JVM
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

/// Parses a request the native daemon may answer itself. `None` means the line
/// is malformed or exceeds a wire limit; the caller forwards it to the JVM daemon
/// so the client sees the canonical error text.
pub fn parse_request(line: &str) -> Option<Request> {
    let mut deserializer = serde_json::Deserializer::from_str(line);
    let root = StrictValue::deserialize_root(&mut deserializer).ok()?;
    deserializer.end().ok()?;
    let Value::Object(mut root) = root else { return None };

    let id = root.get("id").cloned().unwrap_or(Value::Null);
    let command = match root.get("cmd") {
        Some(Value::String(cmd)) if !cmd.trim().is_empty() => cmd.trim().to_string(),
        _ => return None,
    };
    let mut args = match root.shift_remove("args") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(args)) => args,
        Some(_) => return None,
    };
    if let Some(apk) = root.get("apk") {
        match apk {
            Value::String(apk) if !apk.trim().is_empty() && !args.contains_key("apk") => {
                args.insert("apk".into(), json!(apk));
            }
            _ => return None,
        }
    }
    let format = match root.get("format") {
        None | Some(Value::Null) => Format::Compact,
        Some(Value::String(text)) => match text.trim().to_ascii_lowercase().as_str() {
            "compact" => Format::Compact,
            "json" => Format::Json,
            _ => return None,
        },
        Some(_) => return None,
    };
    Some(Request { id, command, args: Args(args), format })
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
            Err(failure) if failure.is_forward() => return Err(failure),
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

/// A JSON value parsed with Jackson's limits: duplicate keys, depth, field,
/// item, and string-length bounds are all rejected.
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
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom("nesting too deep"));
        }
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
        if value.chars().count() > MAX_JSON_STRING_CHARS {
            return Err(E::custom("string too long"));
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
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Nested { depth: self.depth + 1 })? {
            if items.len() >= MAX_JSON_ARRAY_ITEMS {
                return Err(de::Error::custom("array too large"));
            }
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.chars().count() > MAX_JSON_STRING_CHARS {
                return Err(de::Error::custom("name too long"));
            }
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate field"));
            }
            if object.len() >= MAX_JSON_OBJECT_FIELDS {
                return Err(de::Error::custom("object too large"));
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

    #[test]
    fn rejects_duplicate_keys_and_trailing_tokens() {
        assert!(parse_request(r#"{"cmd":"ping","cmd":"x"}"#).is_none());
        assert!(parse_request(r#"{"cmd":"ping"} {}"#).is_none());
        assert!(parse_request(r#"{"cmd":"ping"}"#).is_some());
    }

    #[test]
    fn request_level_apk_moves_into_args() {
        let request = parse_request(r#"{"id":"1","cmd":"search_classes","apk":"/a.apk","args":{"query":"x"},"format":"json"}"#)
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
    fn forward_marker_aborts_the_whole_batch() {
        let args = Args(json!({"apks": ["/a.apk", "/b.apk"]}).as_object().unwrap().clone());
        let calls = std::cell::Cell::new(0);
        let forwarded = dispatch_for_apks(&args, |apk| Ok(apk.to_string()), |_| {
            calls.set(calls.get() + 1);
            Err(Failure::forward_to_jvm())
        });
        let failure = forwarded.err().expect("the forward marker must propagate");
        assert!(failure.is_forward());
        assert_eq!(calls.get(), 1, "no further APK may run after the marker");

        let rows = dispatch_for_apks(&args, |apk| Ok(apk.to_string()), |_| {
            Err(Failure::new("INVALID_ARGUMENT", "bad", "fix it"))
        });
        let rows = rows.ok().expect("ordinary failures stay per-APK rows");
        assert_eq!(rows.structured.as_array().map(Vec::len), Some(2));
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
