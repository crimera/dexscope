//! `diff_methods` (CLI `diff`): a bounded Myers diff of two concrete methods across two APKs.
//!
//! Ports `DiffMethods.kt`, the `diff_methods` arm of `DaemonServer.kt` (argument normalization and
//! `compactDiff`), and `parseDiffMethodsRequest`. The command takes its own APK list, so it runs through
//! `commands::lookup_whole`.
//!
//! Each method is decoded once by the shared [`super::disasm`] decoder, reduced to the normalized token
//! text of its first `limit` instructions plus a few facts per instruction (opcode, literal, first
//! register) for the diagnostics, and then dropped; neither APK is read beyond the two methods.
//!
//! Through the daemon, `target_method` always falls back to `source_method`, so `target_fingerprint` is
//! only ever validated here and then rejected as "exactly one of" (the JVM behaves the same way). A
//! method whose bytecode the shared decoder rejects, or an instruction that cannot be rendered, is
//! `BYTECODE_AMBIGUOUS` as in the JVM. A similarity below 0.001 prints as plain decimal where Java writes
//! scientific notation (`5.0E-4`); the JSON value is the same number.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::anchor_index::kotlin_trim;
use super::disasm::{
    Disassembly, Extra, Insn, Literal, Payload, RegisterLayout, Regs, class_methods, normalize_class_descriptor,
    utf16_cmp,
};
use super::opcodes::ReferenceKind;
use crate::server::Ctx;
use crate::server::apk::{self, ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_MAX_HUNKS: i32 = 10;
const MAX_MAX_HUNKS: i32 = 50;
const DEFAULT_CONTEXT_LINES: i32 = 3;
const MAX_CONTEXT_LINES: i32 = 10;
const MIN_INSTRUCTION_LIMIT: i32 = 50;
const DEFAULT_INSTRUCTION_LIMIT: i32 = 500;
const MAX_INSTRUCTION_LIMIT: i32 = 2000;
const MAX_HUNK_LINES: usize = 256;
const MAX_SIDE_BY_SIDE_ROWS: usize = 512;
const MAX_DISPLAY_LINE_LENGTH: usize = 4096;
const COMPOSER_DESCRIPTOR: &str = "Landroidx/compose/runtime/Composer;";
const ACCESS_STATIC: u32 = 0x8;

/// Marks a render step the JVM's `renderInstruction` throws `IllegalStateException` on (a dangling branch
/// target, a pool index outside its pool, an unsupported reference). `tokens` turns it into the JVM's
/// `BYTECODE_AMBIGUOUS`; it never leaves this module.
const UNRENDERABLE: &str = "RENDER_UNSUPPORTED";

fn unrenderable() -> Failure {
    Failure::new(UNRENDERABLE, "The instruction cannot be rendered.", "")
}

fn diff_invalid(message: impl Into<String>) -> Failure {
    Failure::new(
        "INVALID_ARGUMENT",
        message,
        "Correct the diff_methods arguments using the documented schema, then retry.",
    )
}

// ---------------------------------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffMode {
    Summary,
    Unified,
    SideBySide,
}

impl DiffMode {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Unified => "unified",
            Self::SideBySide => "side_by_side",
        }
    }
}

struct Options {
    normalize_registers: bool,
    normalize_types: bool,
    diff_mode: DiffMode,
    max_hunks: i32,
    context_lines: i32,
    limit: i32,
}

struct Request {
    source_apk: String,
    source_method: String,
    target_apk: String,
    target_method: String,
    options: Options,
}

fn non_null(value: Option<Value>) -> Option<Value> {
    value.filter(|value| !value.is_null())
}

/// `DaemonServer.normalizeClassSelector`.
fn normalize_class_selector(value: &str) -> String {
    let trimmed = kotlin_trim(value);
    if trimmed.starts_with('L') && !trimmed.ends_with(';') {
        trimmed.replace('.', "/")
    } else {
        normalize_class_descriptor(trimmed)
    }
}

/// `DaemonServer.normalizeTypeDescriptor`.
fn normalize_type_descriptor(value: &str) -> String {
    let trimmed = kotlin_trim(value);
    if trimmed.chars().count() == 1 && "VZBSCIJFD".contains(trimmed) {
        return trimmed.to_string();
    }
    if trimmed == "*" || trimmed == "?" {
        return trimmed.to_string();
    }
    if trimmed == "L" || (trimmed.starts_with('L') && !trimmed.ends_with(';')) {
        return trimmed.replace('.', "/");
    }
    if trimmed.starts_with('[') {
        trimmed.replace('.', "/")
    } else if trimmed.starts_with('L') || trimmed.ends_with(';') {
        normalize_class_descriptor(trimmed)
    } else {
        trimmed.to_string()
    }
}

/// `DaemonServer.normalizeFullMethodDescriptor`.
fn normalize_full_method_descriptor(value: &str, fallback_class: Option<&str>) -> Result<String, Failure> {
    match value.find("->") {
        Some(separator) if separator > 0 => {
            Ok(format!("{}->{}", normalize_class_descriptor(&value[..separator]), &value[separator + 2..]))
        }
        Some(_) => {
            let class = fallback_class.ok_or_else(|| {
                Failure::new(
                    "INVALID_ARGUMENT",
                    "A defining class is required for a ->method descriptor.",
                    "Use Lclass;->method(args)return syntax or provide the defining class.",
                )
            })?;
            Ok(format!("{class}->{}", &value[2..]))
        }
        None => match fallback_class {
            Some(class) => Ok(format!("{class}->{value}")),
            None => {
                let open = value.find('(');
                let prefix = match open {
                    Some(open) if open > 0 => &value[..open],
                    _ => "",
                };
                match prefix.rfind('.') {
                    Some(dot) if dot > 0 => Ok(format!(
                        "{}->{}{}",
                        normalize_class_descriptor(&prefix[..dot]),
                        &prefix[dot + 1..],
                        &value[open.unwrap_or(0)..]
                    )),
                    _ => Err(Failure::new(
                        "INVALID_ARGUMENT",
                        "A full method descriptor is required.",
                        "Use Lclass;->method(args)return syntax or provide the defining class.",
                    )),
                }
            }
        },
    }
}

fn required_string(map: &Map<String, Value>, name: &str) -> Result<String, Failure> {
    match map.get(name) {
        Some(Value::String(value)) if !value.is_empty() => Ok(value.clone()),
        _ => Err(diff_invalid(format!("{name} must be a non-empty string."))),
    }
}

fn optional_string(map: &Map<String, Value>, name: &str) -> Result<(), Failure> {
    match map.get(name) {
        None => Ok(()),
        Some(Value::String(value)) if !value.is_empty() => Ok(()),
        Some(_) => Err(diff_invalid(format!("{name} must be a non-empty string when provided."))),
    }
}

fn string_list(map: &Map<String, Value>, name: &str) -> Result<(), Failure> {
    let Some(value) = map.get(name) else { return Ok(()) };
    let Value::Array(items) = value else {
        return Err(diff_invalid(format!("{name} must be an array containing at most 128 strings.")));
    };
    if items.len() > 128 {
        return Err(diff_invalid(format!("{name} must be an array containing at most 128 strings.")));
    }
    for (index, item) in items.iter().enumerate() {
        if !matches!(item, Value::String(text) if !text.is_empty()) {
            return Err(diff_invalid(format!("{name}[{index}] must be a non-empty string.")));
        }
    }
    Ok(())
}

fn integer(map: &Map<String, Value>, name: &str, default: i32) -> Result<i32, Failure> {
    let Some(value) = map.get(name) else { return Ok(default) };
    let Value::Number(number) = value else {
        return Err(diff_invalid(format!("{name} must be an integer.")));
    };
    let Some(parsed) = number.as_i64() else {
        return Err(diff_invalid(format!("{name} must be an integer.")));
    };
    i32::try_from(parsed).map_err(|_| diff_invalid(format!("{name} is outside the supported integer range.")))
}

fn boolean(map: &Map<String, Value>, name: &str, default: bool) -> Result<bool, Failure> {
    match map.get(name) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(diff_invalid(format!("{name} must be a boolean."))),
    }
}

fn first_unknown<'a>(keys: impl Iterator<Item = &'a String>, allowed: &[&str]) -> Option<&'a String> {
    let mut unknown: Vec<&String> = keys.filter(|key| !allowed.contains(&key.as_str())).collect();
    unknown.sort_by(|left, right| utf16_cmp(left, right));
    unknown.into_iter().next()
}

/// `parseDiffFingerprint`: only its validation errors matter, because the request is rejected afterwards.
fn validate_fingerprint(raw: &Value) -> Result<(), Failure> {
    let Value::Object(fields) = raw else {
        return Err(diff_invalid("target_fingerprint must be an object."));
    };
    const ALLOWED: [&str; 7] =
        ["defining_class", "name", "access_flags", "return_type", "parameters", "strings", "filters"];
    if let Some(unknown) = first_unknown(fields.keys(), &ALLOWED) {
        return Err(diff_invalid(format!("Unknown target_fingerprint property '{unknown}'.")));
    }
    if fields.contains_key("filters") {
        let filters = match fields.get("filters") {
            Some(Value::Array(items)) if !items.is_empty() && items.len() <= 64 => items,
            _ => return Err(diff_invalid("target_fingerprint.filters must contain between 1 and 64 objects.")),
        };
        for (index, raw_filter) in filters.iter().enumerate() {
            let Value::Object(filter) = raw_filter else {
                return Err(diff_invalid(format!("target_fingerprint.filters[{index}] must be an object.")));
            };
            const FILTER_ALLOWED: [&str; 6] =
                ["opcode", "string", "literal", "method_call", "field_access", "location"];
            if let Some(unknown) = first_unknown(filter.keys(), &FILTER_ALLOWED) {
                return Err(diff_invalid(format!(
                    "Unknown target_fingerprint.filters[{index}] property '{unknown}'."
                )));
            }
            if filter.contains_key("literal") && !matches!(filter.get("literal"), Some(Value::String(_) | Value::Number(_)))
            {
                return Err(diff_invalid(format!(
                    "target_fingerprint.filters[{index}].literal must be an integer or hexadecimal string."
                )));
            }
            for name in ["opcode", "string", "method_call", "field_access", "location"] {
                optional_string(filter, name)?;
            }
        }
    }
    optional_string(fields, "defining_class")?;
    optional_string(fields, "name")?;
    string_list(fields, "access_flags")?;
    optional_string(fields, "return_type")?;
    string_list(fields, "parameters")?;
    string_list(fields, "strings")?;
    Ok(())
}

/// `dispatchDiffMethods`' argument rewriting followed by `parseDiffMethodsRequest`.
fn parse_request(args: &Args) -> Result<Request, Failure> {
    let mut map = args.0.clone();
    map.shift_remove("apk");
    for (snake, camel) in [("source_apk", "sourceApk"), ("target_apk", "targetApk")] {
        if !map.contains_key(snake) {
            let value = map.shift_remove(camel).unwrap_or(Value::Null);
            map.insert(snake.to_string(), value);
        }
    }
    let legacy = non_null(map.shift_remove("method"));
    if !map.contains_key("source_method") {
        let value = non_null(map.shift_remove("sourceMethod")).or_else(|| legacy.clone()).unwrap_or(Value::Null);
        map.insert("source_method".to_string(), value);
    }
    if !map.contains_key("target_method") {
        let value = non_null(map.shift_remove("targetMethod"))
            .or_else(|| non_null(map.get("source_method").cloned()))
            .or(legacy)
            .unwrap_or(Value::Null);
        map.insert("target_method".to_string(), value);
    }
    for name in ["source_apk", "target_apk"] {
        if let Some(Value::String(path)) = map.get(name) {
            let normalized = apk::normalize(path)?;
            map.insert(name.to_string(), Value::String(normalized));
        }
    }

    let source_class = match map.get("source_class") {
        Some(Value::String(value)) => Some(normalize_class_descriptor(value)),
        _ => None,
    };
    map.shift_remove("source_class");
    let Some(Value::String(source_method)) = map.get("source_method").cloned() else {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "source_method must be provided.",
            "Provide a full Lclass;->method(args)return descriptor.",
        ));
    };
    map.insert(
        "source_method".to_string(),
        Value::String(normalize_full_method_descriptor(&source_method, source_class.as_deref())?),
    );

    let target_class = match map.get("target_class") {
        Some(Value::String(value)) => Some(normalize_class_descriptor(value)),
        _ => None,
    };
    map.shift_remove("target_class");
    if let Some(Value::String(raw)) = map.get("target_method").cloned() {
        map.insert(
            "target_method".to_string(),
            Value::String(normalize_full_method_descriptor(&raw, target_class.as_deref())?),
        );
    }

    if let Some(Value::Object(fingerprint)) = map.get("target_fingerprint") {
        let mut normalized = Map::new();
        for (key, value) in fingerprint {
            normalized.insert(key.clone(), value.clone());
        }
        if let Some(Value::String(value)) = normalized.get("defining_class") {
            let selector = normalize_class_selector(value);
            normalized.insert("defining_class".to_string(), Value::String(selector));
        }
        if let Some(Value::String(value)) = normalized.get("return_type") {
            let descriptor = normalize_type_descriptor(value);
            normalized.insert("return_type".to_string(), Value::String(descriptor));
        }
        if let Some(Value::Array(parameters)) = normalized.get("parameters") {
            let mut converted = Vec::with_capacity(parameters.len());
            for (index, parameter) in parameters.iter().enumerate() {
                let Value::String(text) = parameter else {
                    return Err(Failure::new(
                        "INVALID_ARGUMENT",
                        format!("target_fingerprint.parameters[{index}] must be a string."),
                        "Provide Dalvik type descriptors or parameter wildcards.",
                    ));
                };
                converted.push(Value::String(normalize_type_descriptor(text)));
            }
            normalized.insert("parameters".to_string(), Value::Array(converted));
        }
        map.insert("target_fingerprint".to_string(), Value::Object(normalized));
    }

    const ALLOWED: [&str; 6] =
        ["source_apk", "source_method", "target_apk", "target_method", "target_fingerprint", "options"];
    if let Some(unknown) = first_unknown(map.keys(), &ALLOWED) {
        return Err(diff_invalid(format!("Unknown diff_methods argument '{unknown}'.")));
    }
    let source_apk = required_string(&map, "source_apk")?;
    let source_method = required_string(&map, "source_method")?;
    let target_apk = required_string(&map, "target_apk")?;
    let target_method = if map.contains_key("target_method") {
        match map.get("target_method") {
            Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
            _ => return Err(diff_invalid("target_method must be a non-empty string when provided.")),
        }
    } else {
        None
    };
    let has_fingerprint = map.contains_key("target_fingerprint");
    if let Some(fingerprint) = map.get("target_fingerprint") {
        validate_fingerprint(fingerprint)?;
    }
    if target_method.is_some() == has_fingerprint {
        return Err(diff_invalid("Provide exactly one of target_method or target_fingerprint."));
    }
    let target_method = target_method.ok_or_else(|| diff_invalid("Provide exactly one of target_method or target_fingerprint."))?;

    let empty = Map::new();
    let options_map = if map.contains_key("options") {
        match map.get("options") {
            Some(Value::Object(options)) => options,
            _ => return Err(diff_invalid("options must be an object.")),
        }
    } else {
        &empty
    };
    const OPTION_ALLOWED: [&str; 7] = [
        "normalize_registers",
        "normalize_types",
        "ignore_debug_info",
        "diff_mode",
        "max_hunks",
        "context_lines",
        "limit",
    ];
    if let Some(unknown) = first_unknown(options_map.keys(), &OPTION_ALLOWED) {
        return Err(diff_invalid(format!("Unknown diff_methods.options property '{unknown}'.")));
    }
    let diff_mode = match options_map.get("diff_mode") {
        None | Some(Value::Null) => DiffMode::Unified,
        Some(Value::String(mode)) if mode == "summary" => DiffMode::Summary,
        Some(Value::String(mode)) if mode == "unified" => DiffMode::Unified,
        Some(Value::String(mode)) if mode == "side_by_side" => DiffMode::SideBySide,
        Some(_) => return Err(diff_invalid("options.diff_mode must be summary, unified, or side_by_side.")),
    };
    let options = Options {
        normalize_registers: boolean(options_map, "normalize_registers", true)?,
        normalize_types: boolean(options_map, "normalize_types", false)?,
        diff_mode,
        max_hunks: {
            boolean(options_map, "ignore_debug_info", true)?;
            integer(options_map, "max_hunks", DEFAULT_MAX_HUNKS)?
        },
        context_lines: integer(options_map, "context_lines", DEFAULT_CONTEXT_LINES)?,
        limit: integer(options_map, "limit", DEFAULT_INSTRUCTION_LIMIT)?,
    };
    Ok(Request { source_apk, source_method, target_apk, target_method, options })
}

// ---------------------------------------------------------------------------------------------
// Descriptor parsing
// ---------------------------------------------------------------------------------------------

fn descriptor_end(value: &[char], start: usize, limit: usize, allow_void: bool) -> Option<usize> {
    if start >= limit {
        return None;
    }
    let mut position = start;
    while position < limit && value[position] == '[' {
        position += 1;
    }
    if position >= limit {
        return None;
    }
    let end = match value[position] {
        'V' => (allow_void && position == start).then_some(position + 1),
        'Z' | 'B' | 'S' | 'C' | 'I' | 'J' | 'F' | 'D' => Some(position + 1),
        'L' => {
            let semicolon = value[position + 1..].iter().position(|c| *c == ';').map(|p| p + position + 1)?;
            if semicolon >= limit || semicolon == position + 1 {
                return None;
            }
            if value[position + 1..semicolon].iter().any(|c| c.is_whitespace() || matches!(c, '[' | ']' | ';')) {
                return None;
            }
            Some(semicolon + 1)
        }
        _ => None,
    };
    end.filter(|end| *end <= limit)
}

fn is_valid_class_descriptor(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.len() > 2
        && chars[0] == 'L'
        && chars[chars.len() - 1] == ';'
        && !chars[1..chars.len() - 1].iter().any(|c| matches!(c, ';' | '[') || c.is_whitespace())
}

fn is_valid_method_signature(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let Some(open) = chars.iter().position(|c| *c == '(') else { return false };
    let Some(close) = chars[open + 1..].iter().position(|c| *c == ')').map(|p| p + open + 1) else {
        return false;
    };
    if open == 0 || close == chars.len() - 1 || chars[open + 1..].contains(&'(') {
        return false;
    }
    if chars[..open].iter().any(|c| c.is_whitespace() || matches!(c, ';' | '[')) {
        return false;
    }
    let mut position = open + 1;
    while position < close {
        let Some(end) = descriptor_end(&chars, position, close, false) else { return false };
        position = end;
    }
    descriptor_end(&chars, close + 1, chars.len(), true) == Some(chars.len())
}

/// `parseFullDescriptor`: the class descriptor and the `name(params)return` signature.
fn parse_full_descriptor(value: &str) -> Option<(String, String)> {
    let separator = value.find(";->")?;
    if separator <= 1 || !value.starts_with('L') || separator + 3 >= value.len() {
        return None;
    }
    let class = &value[..separator + 1];
    let signature = &value[separator + 3..];
    (is_valid_class_descriptor(class) && is_valid_method_signature(signature))
        .then(|| (class.to_string(), signature.to_string()))
}

fn validate_request(request: &Request) -> Result<(), Failure> {
    for (value, field) in
        [(&request.source_method, "source_method"), (&request.target_method, "target_method")]
    {
        if parse_full_descriptor(value).is_none() {
            return Err(diff_invalid(format!(
                "{field} must use Lclass;->method(parameter-descriptors)return-descriptor format."
            )));
        }
    }
    let options = &request.options;
    if !(1..=MAX_MAX_HUNKS).contains(&options.max_hunks) {
        return Err(diff_invalid(format!("max_hunks must be between 1 and {MAX_MAX_HUNKS}.")));
    }
    if !(0..=MAX_CONTEXT_LINES).contains(&options.context_lines) {
        return Err(diff_invalid(format!("context_lines must be between 0 and {MAX_CONTEXT_LINES}.")));
    }
    if !(MIN_INSTRUCTION_LIMIT..=MAX_INSTRUCTION_LIMIT).contains(&options.limit) {
        return Err(diff_invalid(format!(
            "limit must be between {MIN_INSTRUCTION_LIMIT} and {MAX_INSTRUCTION_LIMIT}."
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Method resolution
// ---------------------------------------------------------------------------------------------

struct Resolved {
    apk: String,
    loaded: Arc<LoadedApk>,
    class: ClassRef,
    entry: super::disasm::MethodEntry,
    class_descriptor: String,
    full_descriptor: String,
}

fn tool_failure(code: String, message: String, recovery: &str) -> Failure {
    Failure::new(&code, message, recovery)
}

fn resolve_explicit(ctx: &Ctx, apk: &str, full_descriptor: &str, role: &str) -> Result<Resolved, Failure> {
    let (class_descriptor, signature) = parse_full_descriptor(full_descriptor).ok_or_else(|| {
        // `IllegalArgumentException` from `parseFullDescriptor`, caught by the daemon as `DIFF_FAILED`.
        Failure::new(
            "DIFF_FAILED",
            "Method diff failed: invalid method descriptor",
            "Retry once; if it persists, use inspect_method to verify both method descriptors.",
        )
    })?;
    let loaded = ctx.repo.load(apk)?;
    let upper = role.to_uppercase();
    let class = match loaded.find_classes(&class_descriptor) {
        [] => {
            return Err(tool_failure(
                format!("{upper}_CLASS_NOT_FOUND"),
                format!("Class '{class_descriptor}' was not found in APK '{apk}'."),
                "Use search_anchors or inspect_method to verify the class descriptor.",
            ));
        }
        [class] => *class,
        _ => {
            return Err(tool_failure(
                format!("{upper}_CLASS_AMBIGUOUS"),
                format!("Class '{class_descriptor}' appears in multiple DEX entries in APK '{apk}'."),
                "Use an APK with a unique definition for the requested class.",
            ));
        }
    };
    let dex = loaded.dex(class);
    let methods: Vec<_> = class_methods(dex, class.index)?
        .into_iter()
        .filter(|entry| entry.signature(dex) == signature)
        .collect();
    let entry = match methods.as_slice() {
        [] => {
            return Err(tool_failure(
                format!("{upper}_METHOD_NOT_FOUND"),
                format!("Method '{full_descriptor}' was not found in APK '{apk}'."),
                "Verify the descriptor with search_anchors or use target_fingerprint.",
            ));
        }
        [entry] => *entry,
        _ => {
            return Err(tool_failure(
                format!("{upper}_METHOD_AMBIGUOUS"),
                format!("Multiple methods with signature '{signature}' were found on class '{class_descriptor}'."),
                "Use a readable APK with unique method signatures.",
            ));
        }
    };
    if !entry.has_bytecode() {
        return Err(tool_failure(
            "METHOD_NO_IMPLEMENTATION".to_string(),
            format!("Method '{full_descriptor}' has no concrete DEX implementation."),
            "Choose a non-abstract, non-native method containing executable bytecode.",
        ));
    }
    let full = format!("{class_descriptor}->{}", entry.signature(dex));
    Ok(Resolved { apk: apk.to_string(), loaded, class, entry, class_descriptor, full_descriptor: full })
}

// ---------------------------------------------------------------------------------------------
// Bytecode normalization
// ---------------------------------------------------------------------------------------------

/// What the diagnostics need of one instruction.
struct Fact {
    index: u32,
    /// dexlib2 `Opcode.name`, e.g. `invoke-virtual/range`.
    smali: &'static str,
    literal: Option<(i64, bool)>,
    first_register: Option<u32>,
}

impl Fact {
    /// `opcode(instruction)`: upper case with `_` for `/` and `-`.
    fn opcode(&self) -> String {
        self.smali.to_uppercase().replace(['/', '-'], "_")
    }
}

struct Side {
    apk: String,
    method: String,
    register_count: u32,
    instruction_count: usize,
    code_units: i64,
    parameters: Vec<String>,
    is_static: bool,
    return_type: String,
    tokens: Vec<String>,
    facts: Vec<Fact>,
}

fn is_platform_descriptor(descriptor: &str) -> bool {
    ["Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Landroid/", "Landroidx/", "Lcom/google/android/"]
        .iter()
        .any(|prefix| descriptor.starts_with(prefix))
}

fn normalize_descriptor(descriptor: &str, normalize: bool) -> Result<String, Failure> {
    if !normalize {
        return Ok(descriptor.to_string());
    }
    let chars: Vec<char> = descriptor.chars().collect();
    let mut result = String::new();
    let mut position = 0;
    while position < chars.len() {
        match chars[position] {
            '[' => {
                result.push('[');
                position += 1;
            }
            'L' => {
                let end = chars[position + 1..].iter().position(|c| *c == ';').ok_or_else(unrenderable)? + position + 1;
                let ty: String = chars[position..=end].iter().collect();
                if is_platform_descriptor(&ty) {
                    result.push_str(&ty);
                } else {
                    result.push_str("L<obfuscated>;");
                }
                position = end + 1;
            }
            other => {
                result.push(other);
                position += 1;
            }
        }
    }
    Ok(result)
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

fn literal_text(value: i64, narrow: bool) -> String {
    if narrow { format!("0x{:08x}", value as u32) } else { format!("0x{:016x}", value as u64) }
}

fn literal_value(literal: Literal) -> (i64, bool) {
    match literal {
        Literal::Narrow(value) => (i64::from(value), true),
        Literal::Wide(value) => (value, false),
    }
}

fn register_list(regs: &Regs) -> Vec<u32> {
    match regs {
        Regs::None => Vec::new(),
        Regs::List { regs, len } => regs[..usize::from(*len)].iter().map(|register| u32::from(*register)).collect(),
        Regs::Range { start, count } => (*start..*start + *count).collect(),
    }
}

struct Renderer<'a> {
    dex: &'a reseam_dex::DexFile,
    dis: &'a Disassembly<'a>,
    names: Vec<Option<String>>,
    normalize_types: bool,
    /// Offset of the switch instruction each switch payload belongs to.
    payload_bases: Vec<(u32, u32)>,
}

impl Renderer<'_> {
    fn register(&self, register: u32) -> String {
        match self.names.get(register as usize) {
            Some(Some(name)) => name.clone(),
            _ => format!("v{register}"),
        }
    }

    fn index_of(&self, target: i64) -> Result<usize, Failure> {
        let target = u32::try_from(target).map_err(|_| unrenderable())?;
        let (mut low, mut high) = (0usize, self.dis.len());
        while low < high {
            let middle = (low + high) / 2;
            match self.dis.insn(middle).offset.cmp(&target) {
                std::cmp::Ordering::Equal => return Ok(middle),
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
            }
        }
        Err(unrenderable())
    }

    fn reference(&self, kind: ReferenceKind, index: u32) -> Result<String, Failure> {
        let dex = self.dex;
        let position = index as usize;
        let normalize = self.normalize_types;
        match kind {
            ReferenceKind::String => {
                if position >= dex.strings().len() {
                    return Err(unrenderable());
                }
                let idx = reseam_dex::StringIdx(index);
                let text = dex.strings().get(idx);
                if text.contains('\u{fffd}') {
                    // Invalid MUTF-8 or a lone surrogate: Java holds the raw UTF-16 units. A lone surrogate
                    // cannot be written out as UTF-8, so it shows as U+FFFD, where the JVM writes `?`.
                    return Ok(quote(&String::from_utf16_lossy(&dex.strings().units(idx))));
                }
                Ok(quote(&text))
            }
            ReferenceKind::Type => {
                if position >= dex.types().len() {
                    return Err(unrenderable());
                }
                normalize_descriptor(&dex.type_descriptor(reseam_dex::TypeIdx(index)), normalize)
            }
            ReferenceKind::Field => {
                if position >= dex.fields().len() {
                    return Err(unrenderable());
                }
                let id = dex.field_id(reseam_dex::FieldIdx(index));
                let owner_raw = dex.type_descriptor(id.class).into_owned();
                let owner = normalize_descriptor(&owner_raw, normalize)?;
                let name = if normalize && !is_platform_descriptor(&owner_raw) {
                    "*".to_string()
                } else {
                    dex.strings().get(id.name).into_owned()
                };
                let ty = normalize_descriptor(&dex.type_descriptor(id.type_), normalize)?;
                Ok(format!("{owner}->{name}:{ty}"))
            }
            ReferenceKind::Method => {
                if position >= dex.methods().len() {
                    return Err(unrenderable());
                }
                let id = dex.method_id(reseam_dex::MethodIdx(index));
                let owner_raw = dex.type_descriptor(id.class).into_owned();
                let obfuscated = normalize && !is_platform_descriptor(&owner_raw);
                let owner = normalize_descriptor(&owner_raw, normalize)?;
                let name = if obfuscated { "*".to_string() } else { dex.strings().get(id.name).into_owned() };
                let proto = dex.proto(id.proto);
                let mut parameters = String::new();
                for ty in proto.parameters.iter() {
                    parameters.push_str(&normalize_descriptor(&dex.type_descriptor(*ty), normalize)?);
                }
                let return_type = normalize_descriptor(&dex.type_descriptor(proto.return_type), normalize)?;
                Ok(format!("{owner}->{name}({parameters}){return_type}"))
            }
            _ => Err(unrenderable()),
        }
    }

    /// `renderInstruction`.
    fn render(&self, insn: &Insn<'_>) -> Result<String, Failure> {
        let mut operands: Vec<String> = Vec::new();
        match &insn.regs {
            Regs::None => {}
            Regs::Range { start, count } => {
                let range: Vec<String> = (*start..*start + *count).map(|register| self.register(register)).collect();
                operands.push(format!("{{{}}}", range.join(", ")));
            }
            Regs::List { .. } => {
                for register in register_list(&insn.regs) {
                    operands.push(self.register(register));
                }
            }
        }
        if let Some(literal) = insn.literal {
            let (value, narrow) = literal_value(literal);
            operands.push(literal_text(value, narrow));
        }
        if let Some(reference) = insn.reference {
            operands.push(self.reference(reference.kind, reference.index)?);
            if let Some(second) = insn.reference2 {
                operands.push(self.reference(second.kind, second.index)?);
            }
        }
        if let Some(branch) = insn.branch {
            let target = i64::from(insn.offset) + i64::from(branch);
            if i32::try_from(target).is_err() {
                return Err(unrenderable());
            }
            operands.push(format!(":L_target_{}", self.index_of(target)?));
        }
        if let Some(payload) = insn.payload {
            match payload {
                Payload::Packed { .. } | Payload::Sparse { .. } => {
                    let base = self
                        .payload_bases
                        .iter()
                        .find(|(payload_offset, _)| *payload_offset == insn.offset)
                        .map(|(_, base)| *base)
                        .ok_or_else(unrenderable)?;
                    let mut items = Vec::new();
                    let (count, keys, targets, first_key) = match payload {
                        Payload::Packed { first_key, count, targets } => (count, None, targets, first_key),
                        Payload::Sparse { count, keys, targets } => (count, Some(keys), targets, 0),
                        Payload::Array { .. } => unreachable!(),
                    };
                    let read = |data: &[u8], i: usize| {
                        i32::from_le_bytes([data[i * 4], data[i * 4 + 1], data[i * 4 + 2], data[i * 4 + 3]])
                    };
                    for i in 0..count as usize {
                        let key = match keys {
                            Some(keys) => read(keys, i),
                            None => first_key.wrapping_add(i as i32),
                        };
                        let target = i64::from(base) + i64::from(read(targets, i));
                        if i32::try_from(target).is_err() {
                            return Err(unrenderable());
                        }
                        items.push(format!("{key}->:L_target_{}", self.index_of(target)?));
                    }
                    operands.push(format!("[{}]", items.join(", ")));
                }
                Payload::Array { .. } => {}
            }
        }
        match insn.extra {
            Extra::None => {}
            Extra::FieldOffset(value) => operands.push(format!("field@{value}")),
            Extra::InlineIndex(value) => operands.push(format!("inline@{value}")),
            Extra::VtableIndex(value) => operands.push(format!("vtable@{value}")),
            Extra::Verification(value) => operands.push(format!("verification@{value}")),
        }
        if let Some(Payload::Array { width, count, data }) = insn.payload {
            let width = width as usize;
            let elements: Vec<String> = (0..count as usize)
                .map(|i| {
                    let bytes = &data[i * width..i * width + width];
                    match width {
                        1 => i64::from(bytes[0] as i8),
                        2 => i64::from(i16::from_le_bytes([bytes[0], bytes[1]])),
                        4 => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                        _ => i64::from_le_bytes([
                            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                        ]),
                    }
                    .to_string()
                })
                .collect();
            operands.push(format!("array({}:{})", width, elements.join(",")));
        }
        let name = insn.info.smali.to_uppercase().replace(['/', '-'], "_").to_lowercase();
        Ok(if operands.is_empty() { name } else { format!("{name} {}", operands.join(", ")) })
    }
}

/// `buildRegisterNames`: the register to name map. Without normalization every register is `v<n>`, which
/// `Renderer::register` produces for a register without an entry.
fn register_names(dis: &Disassembly<'_>, layout: &RegisterLayout, normalize: bool) -> Vec<Option<String>> {
    let mut names: Vec<Option<String>> = vec![None; layout.register_count as usize];
    if !normalize {
        return names;
    }
    if let Some(receiver) = &layout.receiver {
        names[receiver.register as usize] = Some(receiver.register_name.clone());
    }
    for parameter in &layout.parameters {
        for slot in 0..parameter.width {
            names[(parameter.register + slot) as usize] = Some(parameter.register_name.clone());
        }
    }
    let mut next_local = 0;
    for index in 0..dis.len() {
        for register in register_list(&dis.insn(index).regs) {
            let slot = &mut names[register as usize];
            if slot.is_none() {
                *slot = Some(format!("v{next_local}"));
                next_local += 1;
            }
        }
    }
    names
}

fn read_side(resolved: &Resolved, options: &Options) -> Result<Side, Failure> {
    let dex = resolved.loaded.dex(resolved.class);
    let dis = Disassembly::new(dex, &resolved.class_descriptor, &resolved.entry, false).map_err(|failure| {
        // `ambiguity(resolved, item, detail)`: the decoder's own text, in the JVM's `Could not verify` frame.
        Failure::new(
            "BYTECODE_AMBIGUOUS",
            failure.message.replacen("Could not inspect", "Could not verify", 1),
            "Replace or re-obtain the APK; diff_methods will not guess over ambiguous bytecode.",
        )
    })?;
    let layout = dis.layout();

    let mut payload_bases: Vec<(u32, u32)> = Vec::new();
    for index in 0..dis.len() {
        let insn = dis.insn(index);
        if !matches!(insn.info.name, "PACKED_SWITCH" | "SPARSE_SWITCH") {
            continue;
        }
        let Some(branch) = insn.branch else { continue };
        let target = (i64::from(insn.offset) + i64::from(branch)) as u32;
        if !payload_bases.iter().any(|(payload, _)| *payload == target) {
            payload_bases.push((target, insn.offset));
        }
    }

    let renderer = Renderer {
        dex,
        dis: &dis,
        names: register_names(&dis, layout, options.normalize_registers),
        normalize_types: options.normalize_types,
        payload_bases,
    };
    let mut tokens = Vec::with_capacity(dis.len().min(options.limit as usize));
    let mut facts = Vec::with_capacity(dis.len());
    let mut code_units = 0i64;
    for index in 0..dis.len() {
        let insn = dis.insn(index);
        if tokens.len() < options.limit as usize {
            tokens.push(renderer.render(insn).map_err(|failure| {
                if failure.code != UNRENDERABLE {
                    return failure;
                }
                // `ambiguity(context, item, "Could not render <OPCODE>.")`.
                Failure::new(
                    "BYTECODE_AMBIGUOUS",
                    format!(
                        "Could not normalize instruction {} at code offset {}: Could not render {}.",
                        insn.index, insn.offset, insn.info.name
                    ),
                    "Use inspect_method to verify the instruction and retry with a readable APK.",
                )
            })?);
        }
        code_units += i64::from(insn.units);
        facts.push(Fact {
            index: insn.index,
            smali: insn.info.smali,
            literal: insn.literal.map(literal_value),
            first_register: match insn.regs {
                Regs::List { regs, len } if len > 0 => Some(u32::from(regs[0])),
                _ => None,
            },
        });
    }
    let id = dex.method_id(resolved.entry.method);
    let proto = dex.proto(id.proto);
    Ok(Side {
        apk: resolved.apk.clone(),
        method: resolved.full_descriptor.clone(),
        register_count: layout.register_count,
        instruction_count: dis.len(),
        code_units,
        parameters: layout.parameters.iter().map(|parameter| parameter.descriptor.clone()).collect(),
        is_static: resolved.entry.flags & ACCESS_STATIC != 0,
        return_type: dex.type_descriptor(proto.return_type).into_owned(),
        tokens,
        facts,
    })
}

// ---------------------------------------------------------------------------------------------
// Myers diff
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Edit {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// `myers`: the shortest edit script, with Kotlin's tie-breaking. The trace keeps only the diagonals
/// `-d..=d` of each step, which are the only ones the backtrack reads.
fn myers<T>(source: &[T], target: &[T], equal: impl Fn(&T, &T) -> bool) -> Vec<Edit> {
    let n = source.len() as i64;
    let m = target.len() as i64;
    let max = n + m;
    if max == 0 {
        return Vec::new();
    }
    let offset = max;
    let mut vector = vec![0i64; (max * 2 + 1) as usize];
    let mut trace: Vec<Vec<i64>> = Vec::new();
    for distance in 0..=max {
        trace.push(vector[(offset - distance) as usize..=(offset + distance) as usize].to_vec());
        let mut diagonal = -distance;
        while diagonal <= distance {
            let index = (offset + diagonal) as usize;
            let x = if diagonal == -distance {
                vector[index + 1]
            } else if diagonal == distance {
                vector[index - 1] + 1
            } else if vector[index - 1] < vector[index + 1] {
                vector[index + 1]
            } else {
                vector[index - 1] + 1
            };
            let mut current_x = x;
            let mut current_y = current_x - diagonal;
            while current_x < n && current_y < m && equal(&source[current_x as usize], &target[current_y as usize]) {
                current_x += 1;
                current_y += 1;
            }
            vector[index] = current_x;
            if current_x >= n && current_y >= m {
                return backtrack(&trace, distance, n, m);
            }
            diagonal += 2;
        }
    }
    unreachable!("Myers diff did not reach the end of both sequences")
}

fn backtrack(trace: &[Vec<i64>], final_distance: i64, source_size: i64, target_size: i64) -> Vec<Edit> {
    let mut source_index = source_size;
    let mut target_index = target_size;
    let mut reversed: Vec<Edit> = Vec::new();
    for distance in (1..=final_distance).rev() {
        let vector = &trace[distance as usize];
        // `vector[i]` holds diagonal `i - distance`.
        let at = |diagonal: i64| vector[(diagonal + distance) as usize];
        let diagonal = source_index - target_index;
        let previous_diagonal = if diagonal == -distance {
            diagonal + 1
        } else if diagonal == distance {
            diagonal - 1
        } else if at(diagonal - 1) < at(diagonal + 1) {
            diagonal + 1
        } else {
            diagonal - 1
        };
        let previous_x = at(previous_diagonal);
        let previous_y = previous_x - previous_diagonal;
        while source_index > previous_x && target_index > previous_y {
            reversed.push(Edit::Equal((source_index - 1) as usize, (target_index - 1) as usize));
            source_index -= 1;
            target_index -= 1;
        }
        if source_index == previous_x {
            reversed.push(Edit::Insert((target_index - 1) as usize));
            target_index -= 1;
        } else {
            reversed.push(Edit::Delete((source_index - 1) as usize));
            source_index -= 1;
        }
    }
    while source_index > 0 && target_index > 0 {
        reversed.push(Edit::Equal((source_index - 1) as usize, (target_index - 1) as usize));
        source_index -= 1;
        target_index -= 1;
    }
    while source_index > 0 {
        reversed.push(Edit::Delete((source_index - 1) as usize));
        source_index -= 1;
    }
    while target_index > 0 {
        reversed.push(Edit::Insert((target_index - 1) as usize));
        target_index -= 1;
    }
    reversed.reverse();
    reversed
}

// ---------------------------------------------------------------------------------------------
// Signature diff and diagnostics
// ---------------------------------------------------------------------------------------------

struct Addition {
    index: usize,
    descriptor: String,
    synthetic_kind: Option<&'static str>,
}

struct Removal {
    index: usize,
    descriptor: String,
}

fn synthetic_parameter_kind(descriptor: &str, index: usize, target: &[String]) -> Option<&'static str> {
    if descriptor == COMPOSER_DESCRIPTOR {
        return Some("COMPOSE_COMPOSER");
    }
    let composer_index = target.iter().position(|parameter| parameter == COMPOSER_DESCRIPTOR);
    if descriptor == "I" && composer_index.is_some_and(|composer| index > composer) {
        return Some("COMPOSE_BITMASK");
    }
    None
}

struct Diagnostic {
    kind: &'static str,
    severity: &'static str,
    source_index: Option<usize>,
    target_index: Option<usize>,
    summary: String,
    detail: String,
    remediation: &'static str,
}

fn parameter_alias_for_index(side: &Side, index: usize) -> usize {
    let mut alias = if side.is_static { 0 } else { 1 };
    for parameter in side.parameters.iter().take(index) {
        alias += if parameter == "J" || parameter == "D" { 2 } else { 1 };
    }
    alias
}

fn is_value_return(fact: &Fact) -> bool {
    let name = fact.opcode();
    name.starts_with("RETURN") && name != "RETURN_VOID" && name != "RETURN_VOID_BARRIER"
}

fn is_resource_id(value: i64) -> bool {
    (0x7f00_0000..=0x7fff_ffff).contains(&(value & 0xffff_ffff))
}

/// `changedPairs`: each run of non-equal edits pairs its deletes and inserts in order.
fn changed_pairs(edits: &[Edit]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    let mut cursor = 0;
    while cursor < edits.len() {
        if matches!(edits[cursor], Edit::Equal(..)) {
            cursor += 1;
            continue;
        }
        let mut deletes = Vec::new();
        let mut inserts = Vec::new();
        while cursor < edits.len() && !matches!(edits[cursor], Edit::Equal(..)) {
            match edits[cursor] {
                Edit::Delete(index) => deletes.push(index),
                Edit::Insert(index) => inserts.push(index),
                Edit::Equal(..) => {}
            }
            cursor += 1;
        }
        for (delete, insert) in deletes.iter().zip(&inserts) {
            pairs.push((*delete, *insert));
        }
    }
    pairs
}

fn build_diagnostics(
    source: &Side,
    target: &Side,
    additions: &[Addition],
    removals: &[Removal],
    edits: &[Edit],
    limit: i32,
    truncated: bool,
) -> Vec<Diagnostic> {
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let composer_in_target = target.parameters.iter().position(|parameter| parameter == COMPOSER_DESCRIPTOR);
    let composer_in_source = source.parameters.iter().any(|parameter| parameter == COMPOSER_DESCRIPTOR);
    if let Some(index) = composer_in_target.filter(|_| !composer_in_source) {
        diagnostics.push(Diagnostic {
            kind: "COMPOSE_COMPOSER_ADDED",
            severity: "WARNING",
            source_index: Some(0),
            target_index: Some(index),
            summary: format!("Compose Composer parameter added at index {index}"),
            detail: format!("The target signature introduces {COMPOSER_DESCRIPTOR} at parameter index {index}."),
            remediation: "Update the fingerprint parameter list and shift injected Compose arguments.",
        });
    }
    for addition in additions.iter().filter(|addition| addition.synthetic_kind == Some("COMPOSE_BITMASK")) {
        diagnostics.push(Diagnostic {
            kind: "COMPOSE_BITMASK_ADDED",
            severity: "WARNING",
            source_index: Some(0),
            target_index: Some(addition.index),
            summary: format!("New trailing bitmask parameter added at index {}", addition.index),
            detail: format!(
                "Parameter p{} (type 'I') was added after the Composer parameter. Compose compiler introduced an additional default or changed bitmask.",
                parameter_alias_for_index(target, addition.index)
            ),
            remediation: "Update the fingerprint signature and account for the new bitmask in analyze_registers.",
        });
    }
    for addition in additions.iter().filter(|addition| addition.synthetic_kind.is_none()) {
        diagnostics.push(Diagnostic {
            kind: "METHOD_PARAM_INSERTED",
            severity: "WARNING",
            source_index: None,
            target_index: Some(addition.index),
            summary: format!("Method parameter inserted at index {}", addition.index),
            detail: format!(
                "Target parameter {} has no matching source parameter at this position.",
                addition.descriptor
            ),
            remediation: "Update the fingerprint signature and shift later parameter indices.",
        });
    }
    for removal in removals {
        diagnostics.push(Diagnostic {
            kind: "METHOD_PARAM_REMOVED",
            severity: "WARNING",
            source_index: Some(removal.index),
            target_index: None,
            summary: format!("Method parameter removed at index {}", removal.index),
            detail: format!("Source parameter {} is absent from the target signature.", removal.descriptor),
            remediation: "Confirm the target method contract before injecting a parameter override.",
        });
    }
    if target.register_count > source.register_count {
        let delta = target.register_count - source.register_count;
        // Kotlin's `+ if (delta == 1) "" else "s" + " in the target frame."` binds the suffix to the `else`.
        let tail = if delta == 1 { "" } else { "s in the target frame." };
        diagnostics.push(Diagnostic {
            kind: "REGISTER_FRAME_EXPANDED",
            severity: "INFO",
            source_index: Some(0),
            target_index: Some(0),
            summary: format!(
                "Total registers expanded from {} to {}",
                source.register_count, target.register_count
            ),
            detail: format!("Method allocated {delta} additional register{tail}"),
            remediation: "No action is needed when using p-registers; verify local scratch register bounds.",
        });
    }

    for (source_at, target_at) in changed_pairs(edits) {
        let (Some(source_fact), Some(target_fact)) = (source.facts.get(source_at), target.facts.get(target_at)) else {
            continue;
        };
        if let (Some((source_value, source_narrow)), Some((target_value, target_narrow))) =
            (source_fact.literal, target_fact.literal)
            && source_fact.opcode().starts_with("CONST")
            && target_fact.opcode().starts_with("CONST")
            && source_value != target_value
        {
            let resource = is_resource_id(source_value) && is_resource_id(target_value);
            let source_hex = literal_text(source_value, source_narrow);
            let target_hex = literal_text(target_value, target_narrow);
            diagnostics.push(Diagnostic {
                kind: "LITERAL_CHANGED",
                severity: if resource { "CRITICAL" } else { "WARNING" },
                source_index: Some(source_fact.index as usize),
                target_index: Some(target_fact.index as usize),
                summary: if resource {
                    format!("Resource ID literal rotated from {source_hex} to {target_hex}")
                } else {
                    format!("Constant literal changed from {source_hex} to {target_hex}")
                },
                detail: format!(
                    "Instruction index {} changed const literal from {source_hex} ({source_value}) to {target_hex} ({target_value}).",
                    source_fact.index
                ),
                remediation: if resource {
                    "Update the fingerprint literal or use resolve_resource to confirm the target resource ID."
                } else {
                    "Review the changed constant and update any literal-based fingerprint filter if intentional."
                },
            });
        }
        let source_opcode = source_fact.opcode();
        let target_opcode = target_fact.opcode();
        if source_opcode.starts_with("INVOKE_") && target_opcode.starts_with("INVOKE_") && source_opcode != target_opcode
        {
            diagnostics.push(Diagnostic {
                kind: "INVOKE_TYPE_CHANGED",
                severity: "WARNING",
                source_index: Some(source_fact.index as usize),
                target_index: Some(target_fact.index as usize),
                summary: format!("Invocation opcode changed from {source_opcode} to {target_opcode}"),
                detail: "The target uses a different Dalvik invoke dispatch family at the aligned instruction."
                    .to_string(),
                remediation: "Update the smali invoke opcode in the patch and re-check the referenced method contract.",
            });
        }
    }

    let source_returns = source.facts.iter().filter(|fact| is_value_return(fact));
    let target_returns = target.facts.iter().filter(|fact| is_value_return(fact));
    for (source_return, target_return) in source_returns.zip(target_returns) {
        if let (Some(source_register), Some(target_register)) =
            (source_return.first_register, target_return.first_register)
            && source_register != target_register
        {
            diagnostics.push(Diagnostic {
                kind: "RETURN_REGISTER_SHIFTED",
                severity: "WARNING",
                source_index: Some(source_return.index as usize),
                target_index: Some(target_return.index as usize),
                summary: format!("Return register shifted from v{source_register} to v{target_register}"),
                detail: "The corresponding return instruction now reads a different raw register because the target frame or value flow changed.".to_string(),
                remediation: "Capture or override the target return register after verifying it with analyze_registers.",
            });
        }
    }

    if truncated {
        diagnostics.push(Diagnostic {
            kind: "INSTRUCTION_LIMIT_EXCEEDED",
            severity: "INFO",
            source_index: None,
            target_index: None,
            summary: "Instruction comparison was truncated at the configured limit".to_string(),
            detail: format!("Only the first {limit} instructions per method were compared."),
            remediation: "Increase limit up to 2000 if the changed region is outside the compared prefix.",
        });
    }

    let mut seen: Vec<(&'static str, Option<usize>, Option<usize>, String)> = Vec::new();
    let mut distinct = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics {
        let key = (diagnostic.kind, diagnostic.source_index, diagnostic.target_index, diagnostic.summary.clone());
        if !seen.contains(&key) {
            seen.push(key);
            distinct.push(diagnostic);
        }
    }
    distinct
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

struct EditEntry {
    edit: Edit,
    source_before: usize,
    target_before: usize,
}

struct Hunk {
    source_start: usize,
    source_length: usize,
    target_start: usize,
    target_length: usize,
    lines: Vec<String>,
}

struct Row {
    kind: &'static str,
    source_line: Option<String>,
    target_line: Option<String>,
    source_index: Option<usize>,
    target_index: Option<usize>,
}

fn take_utf16(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for character in text.chars() {
        let width = character.len_utf16();
        if used + width > max {
            break;
        }
        used += width;
        out.push(character);
    }
    out
}

fn display(text: &str) -> String {
    take_utf16(text, MAX_DISPLAY_LINE_LENGTH)
}

fn edit_entries(edits: &[Edit]) -> Vec<EditEntry> {
    let mut entries = Vec::with_capacity(edits.len());
    let (mut source, mut target) = (0, 0);
    for edit in edits {
        entries.push(EditEntry { edit: *edit, source_before: source, target_before: target });
        match edit {
            Edit::Equal(..) => {
                source += 1;
                target += 1;
            }
            Edit::Delete(_) => source += 1,
            Edit::Insert(_) => target += 1,
        }
    }
    entries
}

fn hunk_ranges(entries: &[EditEntry], context: usize) -> Vec<(usize, usize)> {
    let changed: Vec<usize> =
        entries.iter().enumerate().filter(|(_, entry)| !matches!(entry.edit, Edit::Equal(..))).map(|(i, _)| i).collect();
    let Some(&first) = changed.first() else { return Vec::new() };
    let mut ranges = Vec::new();
    let mut current_start = first.saturating_sub(context);
    let mut current_end = (first + context + 1).min(entries.len());
    for &index in &changed[1..] {
        let start = index.saturating_sub(context);
        let end = (index + context + 1).min(entries.len());
        if start <= current_end {
            current_end = current_end.max(end);
        } else {
            ranges.push((current_start, current_end));
            current_start = start;
            current_end = end;
        }
    }
    ranges.push((current_start, current_end));
    ranges
}

fn build_hunk(range: (usize, usize), entries: &[EditEntry], source: &[String], target: &[String]) -> Hunk {
    let all = &entries[range.0..range.1];
    let selected = &all[..all.len().min(MAX_HUNK_LINES)];
    let mut lines: Vec<String> = selected
        .iter()
        .map(|entry| match entry.edit {
            Edit::Equal(s, _) => format!("  {}", display(&source[s])),
            Edit::Delete(s) => format!("- {}", display(&source[s])),
            Edit::Insert(t) => format!("+ {}", display(&target[t])),
        })
        .collect();
    if selected.len() < all.len() {
        lines.push("\u{2026} (hunk lines truncated)".to_string());
    }
    let first = selected.first().unwrap_or(&entries[range.0]);
    Hunk {
        source_start: first.source_before + 1,
        source_length: selected.iter().filter(|entry| !matches!(entry.edit, Edit::Insert(_))).count(),
        target_start: first.target_before + 1,
        target_length: selected.iter().filter(|entry| !matches!(entry.edit, Edit::Delete(_))).count(),
        lines,
    }
}

fn build_side_by_side(ranges: &[(usize, usize)], entries: &[EditEntry], source: &[String], target: &[String]) -> Vec<Row> {
    let mut rows = Vec::new();
    for range in ranges {
        let all = &entries[range.0..range.1];
        let selected = &all[..all.len().min(MAX_HUNK_LINES)];
        let mut cursor = 0;
        while cursor < selected.len() {
            match selected[cursor].edit {
                Edit::Equal(s, t) => {
                    rows.push(Row {
                        kind: "EQUAL",
                        source_line: Some(display(&source[s])),
                        target_line: Some(display(&target[t])),
                        source_index: Some(s),
                        target_index: Some(t),
                    });
                    cursor += 1;
                }
                Edit::Delete(s) => {
                    if let Some(Edit::Insert(t)) = selected.get(cursor + 1).map(|entry| entry.edit) {
                        rows.push(Row {
                            kind: "MODIFY",
                            source_line: Some(display(&source[s])),
                            target_line: Some(display(&target[t])),
                            source_index: Some(s),
                            target_index: Some(t),
                        });
                        cursor += 2;
                    } else {
                        rows.push(Row {
                            kind: "DELETE",
                            source_line: Some(display(&source[s])),
                            target_line: None,
                            source_index: Some(s),
                            target_index: None,
                        });
                        cursor += 1;
                    }
                }
                Edit::Insert(t) => {
                    rows.push(Row {
                        kind: "INSERT",
                        source_line: None,
                        target_line: Some(display(&target[t])),
                        source_index: None,
                        target_index: Some(t),
                    });
                    cursor += 1;
                }
            }
        }
    }
    rows.truncate(MAX_SIDE_BY_SIDE_ROWS);
    rows
}

/// `String.format(Locale.ROOT, "%.4f", value)`: Java rounds half up on the exact decimal value, where
/// Rust rounds half to even. Only values of the form `odd / 32` are exact ties at four places.
fn format_four_places(value: f64) -> String {
    let scaled = value * 32.0;
    if scaled.fract() == 0.0 && (scaled as i64) % 2 != 0 {
        let rounded = (value * 10_000.0).round() as i64;
        return format!("{}.{:04}", rounded / 10_000, rounded % 10_000);
    }
    format!("{value:.4}")
}

// ---------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------

/// `diff_methods`.
pub fn diff_methods(ctx: &Ctx, args: &Args) -> CommandResult {
    let request = parse_request(args)?;
    validate_request(&request)?;
    let options = &request.options;

    let source_resolved = resolve_explicit(ctx, &request.source_apk, &request.source_method, "source")?;
    let target_resolved = resolve_explicit(ctx, &request.target_apk, &request.target_method, "target")?;
    let source = read_side(&source_resolved, options)?;
    let target = read_side(&target_resolved, options)?;
    drop((source_resolved, target_resolved));

    // Equal tokens compare by interned id.
    let mut interned: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let mut source_ids: Vec<u32> = Vec::with_capacity(source.tokens.len());
    let mut target_ids: Vec<u32> = Vec::with_capacity(target.tokens.len());
    for (tokens, ids) in [(&source.tokens, &mut source_ids), (&target.tokens, &mut target_ids)] {
        for token in tokens {
            let next = interned.len() as u32;
            ids.push(*interned.entry(token.as_str()).or_insert(next));
        }
    }
    let edits = myers(&source_ids, &target_ids, |left, right| left == right);

    let lcs = edits.iter().filter(|edit| matches!(edit, Edit::Equal(..))).count();
    let denominator = source.tokens.len() + target.tokens.len();
    let similarity =
        if denominator == 0 { 1.0 } else { (2.0 * lcs as f64 / denominator as f64).clamp(0.0, 1.0) };

    // Signature diff.
    let parameter_edits = myers(&source.parameters, &target.parameters, |left, right| left == right);
    let mut additions: Vec<Addition> = Vec::new();
    let mut removals: Vec<Removal> = Vec::new();
    let (mut source_index, mut target_index) = (0usize, 0usize);
    for edit in &parameter_edits {
        match edit {
            Edit::Equal(..) => {
                source_index += 1;
                target_index += 1;
            }
            Edit::Delete(_) => {
                removals.push(Removal { index: source_index, descriptor: source.parameters[source_index].clone() });
                source_index += 1;
            }
            Edit::Insert(_) => {
                let descriptor = target.parameters[target_index].clone();
                let synthetic_kind = synthetic_parameter_kind(&descriptor, target_index, &target.parameters);
                additions.push(Addition { index: target_index, descriptor, synthetic_kind });
                target_index += 1;
            }
        }
    }

    let limit = options.limit as usize;
    let input_truncated = source.instruction_count > limit || target.instruction_count > limit;
    let diagnostics =
        build_diagnostics(&source, &target, &additions, &removals, &edits, options.limit, input_truncated);

    // Hunks.
    let entries = edit_entries(&edits);
    let all_ranges = hunk_ranges(&entries, options.context_lines as usize);
    let max_hunks = options.max_hunks as usize;
    let omitted = if options.diff_mode == DiffMode::Summary {
        all_ranges.len()
    } else {
        all_ranges.len().saturating_sub(max_hunks)
    };
    let mut truncated = input_truncated;
    let mut hunks: Vec<Hunk> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    if options.diff_mode != DiffMode::Summary {
        let ranges = &all_ranges[..all_ranges.len().min(max_hunks)];
        if ranges.iter().any(|range| range.1 - range.0 > MAX_HUNK_LINES) {
            truncated = true;
        }
        match options.diff_mode {
            DiffMode::Unified => {
                hunks = ranges.iter().map(|range| build_hunk(*range, &entries, &source.tokens, &target.tokens)).collect();
            }
            _ => rows = build_side_by_side(ranges, &entries, &source.tokens, &target.tokens),
        }
    }

    // Compact output (`compactDiff`).
    let register_delta = i64::from(target.register_count) - i64::from(source.register_count);
    let instruction_delta = target.instruction_count as i64 - source.instruction_count as i64;
    let code_unit_delta = target.code_units - source.code_units;
    let mut compact = String::new();
    compact.push_str(&format!("# source: {} [{}]\n", source.method, source.apk));
    compact.push_str(&format!("# target: {} [{}]\n", target.method, target.apk));
    compact.push_str(&format!("# similarity: {}\n", format_four_places(similarity)));
    compact.push_str(&format!(
        "# delta: registers={register_delta} instructions={instruction_delta} code_units={code_unit_delta}\n"
    ));
    match options.diff_mode {
        DiffMode::Summary => {}
        DiffMode::Unified => {
            for hunk in &hunks {
                compact.push_str(&format!(
                    "@@ -{},{} +{},{} @@\n",
                    hunk.source_start, hunk.source_length, hunk.target_start, hunk.target_length
                ));
                for line in &hunk.lines {
                    compact.push_str(line);
                    compact.push('\n');
                }
            }
        }
        DiffMode::SideBySide => {
            for row in &rows {
                compact.push_str(row.source_line.as_deref().unwrap_or(""));
                compact.push_str(" | ");
                compact.push_str(row.target_line.as_deref().unwrap_or(""));
                compact.push('\n');
            }
        }
    }
    if truncated {
        compact.push_str(&format!("# diff truncated; omitted_hunks={omitted}\n"));
    }
    let compact = crate::server::wire::trim_trailing_newline(compact);

    // Structured result.
    let summary = |side: &Side, resolution: Option<&str>| {
        let mut map = Map::new();
        map.insert("apk".into(), json!(side.apk));
        map.insert("method".into(), json!(side.method));
        map.insert("register_count".into(), json!(side.register_count));
        map.insert("instruction_count".into(), json!(side.instruction_count));
        map.insert("code_units".into(), json!(side.code_units));
        if let Some(mode) = resolution {
            map.insert("resolution_mode".into(), json!(mode));
        }
        Value::Object(map)
    };
    let mut diff = Map::new();
    diff.insert("mode".into(), json!(options.diff_mode.wire_name()));
    diff.insert("truncated".into(), json!(truncated));
    diff.insert("hunks_omitted".into(), json!(omitted));
    if options.diff_mode == DiffMode::Unified {
        diff.insert(
            "unified_hunks".into(),
            Value::Array(
                hunks
                    .iter()
                    .map(|hunk| {
                        json!({
                            "source_start": hunk.source_start,
                            "source_length": hunk.source_length,
                            "target_start": hunk.target_start,
                            "target_length": hunk.target_length,
                            "lines": hunk.lines,
                        })
                    })
                    .collect(),
            ),
        );
    }
    if options.diff_mode == DiffMode::SideBySide {
        diff.insert(
            "side_by_side_rows".into(),
            Value::Array(
                rows.iter()
                    .map(|row| {
                        json!({
                            "type": row.kind,
                            "source_line": row.source_line,
                            "target_line": row.target_line,
                            "source_index": row.source_index,
                            "target_index": row.target_index,
                        })
                    })
                    .collect(),
            ),
        );
    }
    let structured = json!({
        "source": summary(&source, None),
        "target": summary(&target, Some("explicit")),
        "similarity_score": similarity,
        "signature_diff": {
            "return_type_match": source.return_type == target.return_type,
            "source_return_type": source.return_type,
            "target_return_type": target.return_type,
            "parameter_diff": {
                "source_count": source.parameters.len(),
                "target_count": target.parameters.len(),
                "additions": additions
                    .iter()
                    .map(|addition| {
                        let mut map = Map::new();
                        map.insert("index".into(), json!(addition.index));
                        map.insert("descriptor".into(), json!(addition.descriptor));
                        if let Some(kind) = addition.synthetic_kind {
                            map.insert("synthetic_kind".into(), json!(kind));
                        }
                        Value::Object(map)
                    })
                    .collect::<Vec<Value>>(),
                "removals": removals
                    .iter()
                    .map(|removal| json!({"index": removal.index, "descriptor": removal.descriptor}))
                    .collect::<Vec<Value>>(),
            },
        },
        "metric_diff": {
            "register_count_delta": register_delta,
            "instruction_count_delta": instruction_delta,
            "code_units_delta": code_unit_delta,
        },
        "diff": Value::Object(diff),
        "diagnostics": diagnostics
            .iter()
            .map(|diagnostic| {
                let mut map = Map::new();
                map.insert("type".into(), json!(diagnostic.kind));
                map.insert("severity".into(), json!(diagnostic.severity));
                if let Some(index) = diagnostic.source_index {
                    map.insert("source_index".into(), json!(index));
                }
                if let Some(index) = diagnostic.target_index {
                    map.insert("target_index".into(), json!(index));
                }
                map.insert("summary".into(), json!(diagnostic.summary));
                map.insert("detail".into(), json!(diagnostic.detail));
                map.insert("remediation".into(), json!(diagnostic.remediation));
                Value::Object(map)
            })
            .collect::<Vec<Value>>(),
    });
    Ok(DispatchResult::new(structured, compact))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(source: &[&str], target: &[&str]) -> Vec<Edit> {
        let source: Vec<String> = source.iter().map(|s| s.to_string()).collect();
        let target: Vec<String> = target.iter().map(|s| s.to_string()).collect();
        myers(&source, &target, |left, right| left == right)
    }

    fn describe(edits: &[Edit]) -> String {
        edits
            .iter()
            .map(|edit| match edit {
                Edit::Equal(s, t) => format!("={s}{t}"),
                Edit::Delete(s) => format!("-{s}"),
                Edit::Insert(t) => format!("+{t}"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn myers_matches_a_known_script() {
        assert_eq!(describe(&run(&["a", "b", "c"], &["a", "c"])), "=00 -1 =21");
        assert_eq!(describe(&run(&[], &["x"])), "+0");
        assert_eq!(describe(&run(&["x"], &[])), "-0");
        assert!(run(&[], &[]).is_empty());
    }

    #[test]
    fn four_places_round_half_up() {
        assert_eq!(format_four_places(0.03125), "0.0313");
        assert_eq!(format_four_places(1.0), "1.0000");
        assert_eq!(format_four_places(0.5), "0.5000");
        assert_eq!(format_four_places(0.84375), "0.8438");
    }

    #[test]
    fn parses_full_descriptors() {
        assert!(parse_full_descriptor("Lcom/a/B;->run(I)V").is_some());
        assert!(parse_full_descriptor("Lcom/a/B;->run").is_none());
        assert!(parse_full_descriptor("Lcom/a/B;->run()").is_none());
        assert!(parse_full_descriptor("com/a/B;->run()V").is_none());
    }

    #[test]
    fn full_descriptors_are_normalized() {
        assert_eq!(normalize_full_method_descriptor("com.a.B.run()V", None).unwrap(), "Lcom/a/B;->run()V");
        assert_eq!(normalize_full_method_descriptor("->run()V", Some("La/B;")).unwrap(), "La/B;->run()V");
        assert!(normalize_full_method_descriptor("run()V", None).is_err());
    }

    fn side(parameters: &[&str], register_count: u32) -> Side {
        Side {
            apk: "a.apk".into(),
            method: "La;->m()V".into(),
            register_count,
            instruction_count: 0,
            code_units: 0,
            parameters: parameters.iter().map(|p| p.to_string()).collect(),
            is_static: false,
            return_type: "V".into(),
            tokens: Vec::new(),
            facts: Vec::new(),
        }
    }

    #[test]
    fn compose_parameters_are_classified() {
        // Real APKs carry no Composer parameter, so the Compose diagnostics are checked here.
        let source = side(&["I"], 4);
        let target = side(&["I", COMPOSER_DESCRIPTOR, "I", "I"], 5);
        let edits = myers(&source.parameters, &target.parameters, |l, r| l == r);
        let (mut additions, mut next) = (Vec::new(), 0usize);
        for edit in &edits {
            match edit {
                Edit::Equal(..) => next += 1,
                Edit::Insert(_) => {
                    let descriptor = target.parameters[next].clone();
                    let synthetic_kind = synthetic_parameter_kind(&descriptor, next, &target.parameters);
                    additions.push(Addition { index: next, descriptor, synthetic_kind });
                    next += 1;
                }
                Edit::Delete(_) => {}
            }
        }
        let diagnostics = build_diagnostics(&source, &target, &additions, &[], &[], 500, false);
        let kinds: Vec<&str> = diagnostics.iter().map(|d| d.kind).collect();
        assert_eq!(kinds, ["COMPOSE_COMPOSER_ADDED", "COMPOSE_BITMASK_ADDED", "COMPOSE_BITMASK_ADDED", "REGISTER_FRAME_EXPANDED"]);
        // One extra register keeps Kotlin's operator-precedence quirk: no " in the target frame." tail.
        assert_eq!(diagnostics[3].detail, "Method allocated 1 additional register");
        assert!(diagnostics[1].detail.starts_with("Parameter p3 (type 'I')"));
    }

    #[test]
    fn literal_text_uses_unsigned_hex() {
        assert_eq!(literal_text(-1, true), "0xffffffff");
        assert_eq!(literal_text(-1, false), "0xffffffffffffffff");
        assert!(is_resource_id(0x7f14_0001));
    }
}
