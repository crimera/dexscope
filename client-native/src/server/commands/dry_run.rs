//! `dry_run_fingerprint`: evaluates method fingerprints against one or more APKs.
//!
//! Ports `DryRunFingerprint.kt` and the `dry_run_fingerprint` arm of `DaemonServer.kt`:
//! argument handling, `compactDryRunResult`, `compactDryRunTable`, and the class and type
//! normalizers. Instructions are decoded the way dexlib2 decodes them under
//! `Opcodes.getDefault()` (see `opcodes.rs`), so widths, names, and unknown opcodes match the
//! JVM daemon.
//!
//! Kotlin prunes candidates with a per-APK anchor index that stays cached between requests.
//! This port recomputes the same key sets for each request by scanning the APK, so nothing
//! larger than the loaded DEX files is kept in memory.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use reseam_dex::{ClassSkeleton, DexError, DexFile, FieldIdx, MethodHeader, MethodIdx, StringIdx, TypeIdx};
use serde_json::{Map, Value, json};

use super::disambiguate::{self, Features};
use super::find_references;
use super::opcodes::{self, Format, OpcodeInfo, ReferenceKind};
use crate::server::Ctx;
use crate::server::apk::{self, ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, safe_message, trim_trailing_newline};

const DEFAULT_LIMIT: i32 = 10;
const MAX_LIMIT: i32 = 100;
const MAX_APKS: usize = 5;
const MAX_DIAGNOSTIC_CANDIDATES: usize = 10;
const MAX_STRING_LENGTH: usize = 512;
const MAX_INSTRUCTION_LENGTH: usize = 500;
const UINT32_MAX: i64 = 0xffff_ffff;
const ANY_OBJECT: &str = "L";
const RECOVERY: &str = "Correct the dry_run_fingerprint arguments using the documented schema, then retry.";

/// `AccessFlags` in declaration order: the constant name lowercased (what `accessFlagNames` prints),
/// its value, and whether dexlib2 lists it for methods.
const ACCESS_FLAGS: [(&str, u32, bool); 19] = [
    ("public", 0x1, true),
    ("private", 0x2, true),
    ("protected", 0x4, true),
    ("static", 0x8, true),
    ("final", 0x10, true),
    ("synchronized", 0x20, true),
    ("volatile", 0x40, false),
    ("bridge", 0x40, true),
    ("transient", 0x80, false),
    ("varargs", 0x80, true),
    ("native", 0x100, true),
    ("interface", 0x200, false),
    ("abstract", 0x400, true),
    ("strictfp", 0x800, true),
    ("synthetic", 0x1000, true),
    ("annotation", 0x2000, false),
    ("enum", 0x4000, false),
    ("constructor", 0x10000, true),
    ("declared_synchronized", 0x20000, true),
];

// ----------------------------------------------------------------------------
// Request model and argument handling
// ----------------------------------------------------------------------------

/// A filter object as the request spelled it, before normalization.
#[derive(Default)]
struct FilterInput {
    opcode: Option<String>,
    string: Option<String>,
    /// JSON null is absent, as in `Map.containsKey` plus a null check in Kotlin.
    literal: Option<Value>,
    method_call: Option<String>,
    field_access: Option<String>,
    location: Option<String>,
}

struct Request {
    apks: Vec<String>,
    defining_class: Option<String>,
    name: Option<String>,
    access_flags: Option<Vec<String>>,
    return_type: Option<String>,
    parameters: Option<Vec<String>>,
    strings: Option<Vec<String>>,
    filters: Option<Vec<FilterInput>>,
    /// Method descriptors that must each invoke the candidate (`called_by`).
    called_by: Vec<String>,
    /// `hints` or `explain`: attach a disambiguation report to ambiguous results.
    report: bool,
    limit: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Location {
    Anywhere,
    Immediately,
    First,
    Within(i64),
}

struct NormalizedFilter {
    /// Normalized with `normalize_opcode_name`; dexlib2 names are already in this form.
    opcode: Option<String>,
    string: Option<String>,
    literal: Option<i64>,
    method_call: Option<String>,
    field_access: Option<String>,
    location: Location,
}

/// A `called_by` descriptor split into the caller's class and `name(params)return`.
struct CallerRef {
    raw: String,
    class: String,
    signature: String,
}

struct Normalized {
    access_mask: Option<u32>,
    filters: Vec<NormalizedFilter>,
    callers: Vec<CallerRef>,
}

fn parse_caller(raw: &str) -> Result<CallerRef, Failure> {
    let bad = || invalid(format!("called_by entry '{raw}' must be a method descriptor like 'Lpkg/Cls;->name(params)ret'."));
    let text = normalize_type_descriptor(raw.split("->").next().unwrap_or_default());
    let (_, member) = raw.split_once("->").ok_or_else(bad)?;
    let class = text;
    let open = member.find('(').ok_or_else(bad)?;
    let close = member.rfind(')').ok_or_else(bad)?;
    if open == 0 || close < open || !class.starts_with('L') || !is_type_descriptor(&class, false) {
        return Err(bad());
    }
    if !is_type_descriptor(&member[close + 1..], true) {
        return Err(bad());
    }
    Ok(CallerRef { raw: raw.to_string(), class, signature: member.to_string() })
}

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, RECOVERY)
}

fn optional_filter_string(map: &Map<String, Value>, name: &str) -> Result<Option<String>, Failure> {
    match map.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("{name} must be a string when provided."),
            "Correct the filter property type and retry.",
        )),
    }
}

/// `DaemonServer.dispatchDryRunFingerprint`'s filter parsing, in the same property order.
fn parse_filters(args: &Args) -> Result<Option<Vec<FilterInput>>, Failure> {
    if !args.contains("filters") {
        return Ok(None);
    }
    let raw_filters = args.raw_list("filters", false)?;
    let mut filters = Vec::with_capacity(raw_filters.len());
    for (index, raw) in raw_filters.iter().enumerate() {
        let Value::Object(map) = raw else {
            return Err(Failure::new(
                "INVALID_ARGUMENT",
                format!("filters[{index}] must be an object."),
                "Provide filter objects with opcode, string, literal, method_call, field_access, or location.",
            ));
        };
        filters.push(FilterInput {
            opcode: optional_filter_string(map, "opcode")?,
            string: optional_filter_string(map, "string")?,
            literal: map.get("literal").filter(|value| !value.is_null()).cloned(),
            method_call: optional_filter_string(map, "method_call")?,
            field_access: optional_filter_string(map, "field_access")?,
            location: optional_filter_string(map, "location")?,
        });
    }
    Ok(Some(filters))
}

// ----------------------------------------------------------------------------
// Kotlin normalizers (DaemonServer.kt), kept local so no other command changes
// ----------------------------------------------------------------------------

/// `normalizeClassDescriptor`.
fn normalize_class_descriptor(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('L') && trimmed.ends_with(';') {
        return trimmed.replace('.', "/");
    }
    if trimmed.starts_with('L') {
        return format!("{trimmed};").replace('.', "/");
    }
    if let Some(body) = trimmed.strip_suffix(';') {
        return format!("L{};", body.replace('.', "/"));
    }
    format!("L{};", trimmed.replace('.', "/"))
}

/// `normalizeClassSelector`: dry-run accepts class prefixes such as `Lcom/example/`.
fn normalize_class_selector(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('L') && !trimmed.ends_with(';') {
        trimmed.replace('.', "/")
    } else {
        normalize_class_descriptor(trimmed)
    }
}

/// `normalizeTypeDescriptor`.
fn normalize_type_descriptor(value: &str) -> String {
    let trimmed = value.trim();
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
        return trimmed.replace('.', "/");
    }
    if trimmed.starts_with('L') || trimmed.ends_with(';') {
        return normalize_class_descriptor(trimmed);
    }
    trimmed.to_string()
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Java `String.compareTo` order: UTF-16 code units, lexicographic.
fn utf16_cmp(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// The first `max` UTF-16 units of `text`. A surrogate pair cut by the limit is dropped, since a Rust string cannot hold it.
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

fn is_type_descriptor(value: &str, allow_void: bool) -> bool {
    let length = utf16_len(value);
    if length == 1 {
        let primitives = if allow_void { "BCDFIJSVZ" } else { "BCDFIJSZ" };
        return value.chars().next().is_some_and(|character| primitives.contains(character));
    }
    if let Some(rest) = value.strip_prefix('[') {
        return length > 1 && is_type_descriptor(rest, false);
    }
    value.starts_with('L') && value.ends_with(';') && length > 2 && !value[1..value.len() - 1].contains(';')
}

/// `matchesTypeDeclaration`: a declaration is a primitive, an exact or prefixed descriptor, a suffix, or a substring.
fn matches_type_declaration(target: &str, declaration: &str) -> bool {
    if declaration.len() == 1 && "BCDFIJSVZ".contains(declaration) {
        return target == declaration;
    }
    if declaration.starts_with('L') && declaration.ends_with(';') {
        return target == declaration;
    }
    if declaration.starts_with('L') {
        return target.starts_with(declaration);
    }
    if declaration.ends_with(';') {
        return target.ends_with(declaration);
    }
    if declaration.starts_with('[') {
        return if declaration.ends_with(';') { target == declaration } else { target.starts_with(declaration) };
    }
    target.contains(declaration)
}

fn is_object_descriptor(value: &str) -> bool {
    value.starts_with('L') && value.ends_with(';')
}

fn matches_return_type(actual: &str, expected: &str) -> bool {
    if expected == ANY_OBJECT { is_object_descriptor(actual) } else { matches_type_declaration(actual, expected) }
}

fn parameters_match(actual: &[String], expected: &[String]) -> bool {
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(actual, requested)| match requested.as_str() {
            "*" | "?" => true,
            ANY_OBJECT => is_object_descriptor(actual),
            _ => matches_type_declaration(actual, requested),
        })
}

fn select_class(descriptor: &str, defining_class: Option<&str>) -> bool {
    defining_class.is_none_or(|expected| matches_type_declaration(descriptor, expected))
}

/// `accessFlag`: the constant name, after trim, uppercase, and `-`/space to `_`.
fn access_flag_value(value: &str) -> Result<u32, Failure> {
    let normalized = value.trim().to_uppercase().replace(['-', ' '], "_");
    ACCESS_FLAGS
        .iter()
        .find(|(name, _, _)| name.to_uppercase() == normalized)
        .map(|(_, bits, _)| *bits)
        .ok_or_else(|| invalid(format!("Unknown access flag '{value}'.")))
}

/// `AccessFlags.getAccessFlagsForMethod`, as lowercased constant names.
fn method_access_names(bits: u32) -> Vec<&'static str> {
    ACCESS_FLAGS
        .iter()
        .filter(|(_, value, for_method)| *for_method && bits & value != 0)
        .map(|(name, _, _)| *name)
        .collect()
}

/// Kotlin `List.toString()`.
fn bracketed<S: AsRef<str>>(items: &[S]) -> String {
    let joined: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
    format!("[{}]", joined.join(", "))
}

fn parse_location(index: usize, raw: Option<&str>) -> Result<Location, Failure> {
    match raw.unwrap_or("anywhere") {
        "anywhere" => Ok(Location::Anywhere),
        "immediately" => Ok(Location::Immediately),
        "first" => Ok(Location::First),
        location => {
            if let Some(value) = location.strip_prefix("within:")
                && let Ok(distance) = value.parse::<i32>()
                && distance >= 0
            {
                return Ok(Location::Within(i64::from(distance)));
            }
            Err(invalid(format!(
                "filters[{index}].location must be anywhere, immediately, first, or within:N with a non-negative N."
            )))
        }
    }
}

fn location_name(location: Location) -> String {
    match location {
        Location::Anywhere => "anywhere".to_string(),
        Location::Immediately => "immediately".to_string(),
        Location::First => "first".to_string(),
        Location::Within(distance) => format!("within:{distance}"),
    }
}

/// `parseLiteralString`: trimmed text, `-0x`/`0x` hex, bare 8-digit hex, or decimal.
fn parse_literal_string(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if text.get(..3).is_some_and(|prefix| prefix.eq_ignore_ascii_case("-0x")) {
        return i64::from_str_radix(&text[3..], 16).ok().map(i64::wrapping_neg);
    }
    if text.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x")) {
        return i64::from_str_radix(&text[2..], 16).ok();
    }
    if text.len() == 8 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return i64::from_str_radix(text, 16).ok();
    }
    text.parse::<i64>().ok()
}

/// `parseLiteral`: integers, integral finite doubles, and literal strings.
fn parse_literal(index: usize, value: &Value) -> Result<i64, Failure> {
    let parsed = match value {
        Value::Number(number) if number.is_f64() => number
            .as_f64()
            .filter(|float| float.is_finite())
            .and_then(|float| {
                let whole = float as i64;
                (whole as f64 == float).then_some(whole)
            }),
        Value::Number(number) => number.as_i64(),
        Value::String(text) => parse_literal_string(text),
        _ => None,
    };
    parsed.ok_or_else(|| {
        invalid(format!(
            "filters[{index}].literal must be an integer or hexadecimal literal such as 1337 or 0x7f1402dc."
        ))
    })
}

/// `normalizeFilter`, checking each property in the Kotlin order.
fn normalize_filter(index: usize, filter: &FilterInput) -> Result<NormalizedFilter, Failure> {
    let has_match_property = filter.opcode.is_some()
        || filter.string.is_some()
        || filter.literal.is_some()
        || filter.method_call.is_some()
        || filter.field_access.is_some();
    if !has_match_property {
        return Err(invalid(format!(
            "filters[{index}] must define opcode, string, literal, method_call, or field_access."
        )));
    }
    let opcode = match &filter.opcode {
        None => None,
        Some(raw) => {
            if raw.is_empty() {
                return Err(invalid(format!("filters[{index}].opcode must be non-empty.")));
            }
            if !opcodes::is_dexlib2_opcode_name(raw) {
                return Err(invalid(format!("Unknown opcode '{raw}' in filters[{index}].")));
            }
            Some(opcodes::normalize_opcode_name(raw))
        }
    };
    if filter.string.as_deref() == Some("") {
        return Err(invalid(format!("filters[{index}].string must be non-empty.")));
    }
    if filter.method_call.as_deref() == Some("") {
        return Err(invalid(format!("filters[{index}].method_call must be non-empty.")));
    }
    if filter.field_access.as_deref() == Some("") {
        return Err(invalid(format!("filters[{index}].field_access must be non-empty.")));
    }
    let location = parse_location(index, filter.location.as_deref())?;
    if location == Location::First && index != 0 {
        return Err(invalid(format!(
            "filters[{index}] uses location 'first', which is valid only for the first filter."
        )));
    }
    if location == Location::Immediately && index == 0 {
        return Err(invalid("filters[0] cannot use location 'immediately' without a preceding filter."));
    }
    let literal = match &filter.literal {
        None => None,
        Some(value) => Some(parse_literal(index, value)?),
    };
    Ok(NormalizedFilter {
        opcode,
        string: filter.string.clone(),
        literal,
        method_call: filter.method_call.clone(),
        field_access: filter.field_access.clone(),
        location,
    })
}

/// `normalizeRequest`: every validation, in the Kotlin order, before any APK is opened.
fn normalize_request(request: &Request) -> Result<Normalized, Failure> {
    if request.apks.is_empty() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Provide apk or apks with at least one APK path.",
            format!("Provide one explicit path in apk, or up to {MAX_APKS} paths in apks."),
        ));
    }
    if request.apks.len() > MAX_APKS {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("At most {MAX_APKS} APKs may be evaluated in one dry_run_fingerprint call."),
            format!("Split the request into calls containing no more than {MAX_APKS} APK paths."),
        ));
    }
    if request.apks.iter().any(String::is_empty) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "APK paths must be non-empty.",
            "Provide explicit absolute or relative APK paths.",
        ));
    }
    if !(1..=MAX_LIMIT).contains(&request.limit) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            "Use a bounded limit in the documented range.",
        ));
    }
    if request.defining_class.as_deref() == Some("") {
        return Err(invalid("defining_class must be non-empty when provided."));
    }
    if request.name.as_deref() == Some("") {
        return Err(invalid("name must be non-empty when provided."));
    }
    let strings_empty = request.strings.as_ref().is_none_or(Vec::is_empty);
    let filters_empty = request.filters.as_ref().is_none_or(Vec::is_empty);
    if request.defining_class.is_none()
        && request.name.is_none()
        && request.access_flags.is_none()
        && request.return_type.is_none()
        && request.parameters.is_none()
        && strings_empty
        && filters_empty
        && request.called_by.is_empty()
    {
        return Err(invalid("At least one fingerprint field must be provided."));
    }
    if let Some(expected) = &request.return_type
        && (expected.is_empty() || (expected != ANY_OBJECT && !is_type_descriptor(expected, true)))
    {
        return Err(invalid("return_type must be a valid descriptor or 'L' for any object."));
    }
    let access_mask = match &request.access_flags {
        None => None,
        Some(flags) => {
            if flags.is_empty() {
                return Err(invalid("access_flags must contain at least one flag when provided."));
            }
            if flags.iter().any(String::is_empty) {
                return Err(invalid("access_flags entries must be non-empty strings."));
            }
            let mut mask = 0u32;
            for value in flags {
                mask |= access_flag_value(value)?;
            }
            Some(mask)
        }
    };
    if let Some(parameters) = &request.parameters {
        for (index, parameter) in parameters.iter().enumerate() {
            if parameter.is_empty() {
                return Err(invalid(format!("parameters[{index}] must be a non-empty descriptor or wildcard.")));
            }
            if !matches!(parameter.as_str(), "*" | "?" | ANY_OBJECT) && !is_type_descriptor(parameter, false) {
                return Err(invalid(format!("parameters[{index}] must be a valid descriptor, 'L', '*', or '?'.")));
            }
        }
    }
    if let Some(strings) = &request.strings {
        for (index, string) in strings.iter().enumerate() {
            if string.is_empty() {
                return Err(invalid(format!("strings[{index}] must be non-empty.")));
            }
            if utf16_len(string) > MAX_STRING_LENGTH {
                return Err(invalid(format!("strings[{index}] exceeds the {MAX_STRING_LENGTH} character limit.")));
            }
        }
    }
    let mut filters = Vec::new();
    if let Some(inputs) = &request.filters {
        for (index, input) in inputs.iter().enumerate() {
            filters.push(normalize_filter(index, input)?);
        }
        if filters.is_empty() {
            return Err(invalid("filters must contain at least one instruction filter when provided."));
        }
    }
    let callers = request.called_by.iter().map(|raw| parse_caller(raw)).collect::<Result<Vec<_>, _>>()?;
    Ok(Normalized { access_mask, filters, callers })
}

// ----------------------------------------------------------------------------
// dexlib2-compatible instruction decoding over the raw DEX buffer
// ----------------------------------------------------------------------------

/// One instruction of a method, as dexlib2 lists it. Operands are decoded from `unit_pos` on demand.
#[derive(Clone, Copy)]
struct Located {
    /// Position in the method's instruction list, payloads included.
    index: usize,
    /// Offset in code units from the start of the instruction stream.
    code_offset: usize,
    /// Byte offset of the first code unit in the DEX buffer.
    unit_pos: usize,
    info: &'static OpcodeInfo,
    width: usize,
}

enum WalkError {
    /// dexlib2's `UnknownInstruction` at this instruction index.
    Unknown { index: usize },
    Truncated,
}

fn unit(buf: &[u8], pos: usize) -> u16 {
    match buf.get(pos..pos + 2) {
        Some(bytes) => u16::from_le_bytes([bytes[0], bytes[1]]),
        None => 0,
    }
}

fn is_payload(format: Format) -> bool {
    matches!(format, Format::PackedSwitchPayload | Format::SparseSwitchPayload | Format::ArrayPayload)
}

/// Size in code units of a payload pseudo-instruction, read from its header.
fn payload_units(buf: &[u8], pos: usize, format: Format) -> usize {
    match format {
        Format::PackedSwitchPayload => 4 + usize::from(unit(buf, pos + 2)) * 2,
        Format::SparseSwitchPayload => 2 + usize::from(unit(buf, pos + 2)) * 4,
        _ => {
            let element_width = usize::from(unit(buf, pos + 2));
            let count = usize::from(unit(buf, pos + 4)) | (usize::from(unit(buf, pos + 6)) << 16);
            4 + (element_width * count).div_ceil(2)
        }
    }
}

/// Lists the instructions of the code item at `code_off` the way dexlib2 does under `Opcodes.getDefault()`.
fn walk_code(buf: &[u8], code_off: u32, out: &mut Vec<Located>) -> Result<(), WalkError> {
    out.clear();
    let header = code_off as usize;
    let Some(size) = buf.get(header + 12..header + 16) else {
        return Err(WalkError::Truncated);
    };
    let units = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
    let start = header + 16;
    let end = start + units * 2;
    if end > buf.len() {
        return Err(WalkError::Truncated);
    }
    let mut pos = start;
    let mut code_offset = 0;
    while pos < end {
        let first = unit(buf, pos);
        // dexlib2 reads the opcode from the low byte, or from the whole unit when that byte is zero (NOP and payloads).
        let opcode = if (first & 0xff) == 0 { first } else { first & 0xff };
        let Some(info) = opcodes::dexlib2_opcode_info(opcode) else {
            return Err(WalkError::Unknown { index: out.len() });
        };
        let width = if is_payload(info.format) { payload_units(buf, pos, info.format) } else { info.format.width() };
        if width == 0 || pos + width * 2 > buf.len() {
            return Err(WalkError::Truncated);
        }
        out.push(Located { index: out.len(), code_offset, unit_pos: pos, info, width });
        code_offset += width;
        pos += width * 2;
    }
    Ok(())
}

/// Register operands by dexlib2 interface: none, one, two, three, five (`count` used), or range.
enum Operands {
    None,
    One(u16),
    Two(u16, u16),
    Three(u16, u16, u16),
    Five(usize, [u16; 5]),
    Range(u16, u16),
}

fn operands(format: Format, buf: &[u8], pos: usize) -> Operands {
    let (u0, u1, u2) = (unit(buf, pos), unit(buf, pos + 2), unit(buf, pos + 4));
    match format {
        Format::F10x
        | Format::F10t
        | Format::F20t
        | Format::F20bc
        | Format::F30t
        | Format::PackedSwitchPayload
        | Format::SparseSwitchPayload
        | Format::ArrayPayload => Operands::None,
        Format::F11x
        | Format::F21c
        | Format::F21ih
        | Format::F21lh
        | Format::F21s
        | Format::F21t
        | Format::F31c
        | Format::F31i
        | Format::F31t
        | Format::F51l => Operands::One(u0 >> 8),
        Format::F11n => Operands::One((u0 >> 8) & 0xf),
        Format::F12x | Format::F22c | Format::F22cs | Format::F22s | Format::F22t => {
            Operands::Two((u0 >> 8) & 0xf, u0 >> 12)
        }
        Format::F22b => Operands::Two(u0 >> 8, u1 & 0xff),
        Format::F22x => Operands::Two(u0 >> 8, u1),
        Format::F23x => Operands::Three(u0 >> 8, u1 & 0xff, u1 >> 8),
        Format::F32x => Operands::Two(u1, u2),
        Format::F35c | Format::F35mi | Format::F35ms | Format::F45cc => Operands::Five(
            usize::from(u0 >> 12).min(5),
            [u2 & 0xf, (u2 >> 4) & 0xf, (u2 >> 8) & 0xf, u2 >> 12, (u0 >> 8) & 0xf],
        ),
        Format::F3rc | Format::F3rmi | Format::F3rms | Format::F4rcc => Operands::Range(u2, u0 >> 8),
    }
}

/// `literalValue`: the narrow and wide literal of a `const*` or `*-int/lit*` instruction.
fn literal_value(format: Format, buf: &[u8], pos: usize) -> Option<i64> {
    let u0 = unit(buf, pos);
    let u1 = unit(buf, pos + 2);
    let u2 = unit(buf, pos + 4);
    Some(match format {
        Format::F11n => {
            let nibble = i64::from((u0 >> 12) & 0xf);
            if nibble >= 8 { nibble - 16 } else { nibble }
        }
        Format::F21s | Format::F22s => i64::from(u1 as i16),
        Format::F21ih => i64::from(u1 as i16) << 16,
        Format::F21lh => i64::from(u1 as i16) << 48,
        Format::F22b => i64::from((u1 >> 8) as u8 as i8),
        Format::F31i => i64::from((u32::from(u1) | (u32::from(u2) << 16)) as i32),
        Format::F51l => {
            let u3 = unit(buf, pos + 6);
            let u4 = unit(buf, pos + 8);
            (u64::from(u1) | (u64::from(u2) << 16) | (u64::from(u3) << 32) | (u64::from(u4) << 48)) as i64
        }
        _ => return None,
    })
}

/// The pool index of a reference-carrying format (dexlib2 `ReferenceInstruction`).
fn reference_index(format: Format, buf: &[u8], pos: usize) -> Option<u32> {
    match format {
        Format::F20bc
        | Format::F21c
        | Format::F22c
        | Format::F35c
        | Format::F3rc
        | Format::F45cc
        | Format::F4rcc => Some(u32::from(unit(buf, pos + 2))),
        Format::F31c => Some(u32::from(unit(buf, pos + 2)) | (u32::from(unit(buf, pos + 4)) << 16)),
        _ => None,
    }
}

/// `payload` values of a fill-array-data payload. dexlib2 reads them signed, at widths 1, 2, 4, and 8.
fn array_payload_values(buf: &[u8], pos: usize) -> Vec<i64> {
    let width = usize::from(unit(buf, pos + 2));
    let count = usize::from(unit(buf, pos + 4)) | (usize::from(unit(buf, pos + 6)) << 16);
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Vec::new();
    }
    let data = pos + 8;
    (0..count)
        .filter_map(|element| {
            let at = data + element * width;
            match width {
                1 => buf.get(at).map(|byte| i64::from(*byte as i8)),
                2 => Some(i64::from(unit(buf, at) as i16)),
                4 => buf.get(at..at + 4).map(|b| i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
                _ => buf.get(at..at + 8).map(|b| {
                    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                }),
            }
        })
        .collect()
}

/// `integerAliases` tested against one literal, without allocating.
fn integer_alias_match(query: i64, actual: i64) -> bool {
    if !(i64::from(i32::MIN)..=UINT32_MAX).contains(&query) {
        return actual == query;
    }
    let signed = i64::from(query as i32);
    actual == signed || actual == (signed & UINT32_MAX)
}

// ----------------------------------------------------------------------------
// Per-APK access to resolved names
// ----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Scope<'a> {
    dex: &'a DexFile,
    buf: &'a [u8],
}

fn raw_buffer(dex: &DexFile) -> Result<&[u8], Failure> {
    dex.raw_buffer().ok_or_else(|| {
        Failure::new(
            "DEX_PARSE_FAILED",
            "Could not read DEX data: the buffer is not retained.",
            "Replace or re-obtain the APK, then retry the search.",
        )
    })
}

fn read_failure(error: &DexError) -> Failure {
    Failure::new(
        "DEX_PARSE_FAILED",
        format!("Could not read DEX class data: {}", safe_message(&error.to_string())),
        "Replace or re-obtain the APK, then retry the search.",
    )
}

/// The member headers of a deferred class. A materialized class is not expected in the daemon.
fn skeleton_of(dex: &DexFile, class_index: usize) -> Result<Option<ClassSkeleton>, Failure> {
    if dex.classes().resident(class_index).is_some() {
        return Err(Failure::new(
            "INTERNAL_ERROR",
            "dry_run_fingerprint expects classes that are still deferred in the DEX file.",
            "Retry the request; if it persists, inspect the daemon log.",
        )
        .status(500));
    }
    dex.class_skeleton(class_index).map_err(|error| read_failure(&error))
}

/// `name(params)return`, the canonical signature Kotlin uses for method keys.
fn method_row(dex: &DexFile, header: MethodHeader) -> MethodRow {
    let id = dex.method_id(header.method);
    let proto = dex.proto(id.proto);
    let name = dex.strings().get(id.name).into_owned();
    let return_type = dex.type_descriptor(proto.return_type).into_owned();
    let parameters: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let signature = format!("{name}({}){return_type}", parameters.concat());
    MethodRow { header, name, return_type, parameters, signature }
}

/// The methods of a class in Kotlin's candidate order: canonical signature, stable.
fn method_rows(dex: &DexFile, skeleton: &ClassSkeleton) -> Vec<MethodRow> {
    let mut rows: Vec<MethodRow> = skeleton
        .direct_methods
        .iter()
        .chain(&skeleton.virtual_methods)
        .map(|header| method_row(dex, *header))
        .collect();
    rows.sort_by(|left, right| utf16_cmp(&left.signature, &right.signature));
    rows
}

struct MethodRow {
    header: MethodHeader,
    name: String,
    return_type: String,
    parameters: Vec<String>,
    signature: String,
}

/// `LocatedMethodReference` text: `Lcls;->name(params)ret`.
fn method_text(dex: &DexFile, index: u32) -> String {
    let id = dex.method_id(MethodIdx(index));
    let proto = dex.proto(id.proto);
    let parameters: String = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty)).collect();
    format!(
        "{}->{}({}){}",
        dex.type_descriptor(id.class),
        dex.strings().get(id.name),
        parameters,
        dex.type_descriptor(proto.return_type)
    )
}

/// `Lcls;->name:type`.
fn field_text(dex: &DexFile, index: u32) -> String {
    let id = dex.field_id(FieldIdx(index));
    format!("{}->{}:{}", dex.type_descriptor(id.class), dex.strings().get(id.name), dex.type_descriptor(id.type_))
}

/// The pool operand of `kind`, when the instruction is of that reference kind.
fn pool_operand(scope: &Scope, located: &Located, kind: ReferenceKind) -> Option<u32> {
    if located.info.reference != kind {
        return None;
    }
    reference_index(located.info.format, scope.buf, located.unit_pos)
}

fn string_operand(scope: &Scope, located: &Located) -> Option<String> {
    pool_operand(scope, located, ReferenceKind::String).map(|index| scope.dex.strings().get(StringIdx(index)).into_owned())
}

fn method_operand(scope: &Scope, located: &Located) -> Option<String> {
    pool_operand(scope, located, ReferenceKind::Method).map(|index| method_text(scope.dex, index))
}

fn field_operand(scope: &Scope, located: &Located) -> Option<String> {
    pool_operand(scope, located, ReferenceKind::Field).map(|index| field_text(scope.dex, index))
}

fn is_const_string(name: &str) -> bool {
    name == "CONST_STRING" || name == "CONST_STRING_JUMBO"
}

/// `constString`: the literal of a const-string instruction.
fn const_string(scope: &Scope, located: &Located) -> Option<String> {
    if is_const_string(located.info.name) { string_operand(scope, located) } else { None }
}

/// The reference kind of an instruction: the table's, or for `throw-verification-error` the one its
/// operand byte names (the top two bits plus one: type, field, method, method proto).
fn reference_kind(located: &Located, buf: &[u8]) -> ReferenceKind {
    if located.info.format != Format::F20bc {
        return located.info.reference;
    }
    match (unit(buf, located.unit_pos) >> 14) + 1 {
        1 => ReferenceKind::Type,
        2 => ReferenceKind::Field,
        3 => ReferenceKind::Method,
        _ => ReferenceKind::MethodProto,
    }
}

/// `safeInstructionText`: the mnemonic, operands, and literal or reference, truncated to 500 UTF-16 units.
/// `Err` is the `BytecodeAmbiguity` message dexlib2's exception becomes (an index outside its pool).
fn instruction_text(scope: &Scope, located: &Located) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    match operands(located.info.format, scope.buf, located.unit_pos) {
        Operands::None => {}
        Operands::One(a) => parts.push(format!("v{a}")),
        Operands::Two(a, b) => {
            parts.push(format!("v{a}"));
            parts.push(format!("v{b}"));
        }
        Operands::Three(a, b, c) => {
            parts.push(format!("v{a}"));
            parts.push(format!("v{b}"));
            parts.push(format!("v{c}"));
        }
        Operands::Five(count, registers) => {
            parts.extend(registers[..count].iter().map(|register| format!("v{register}")));
        }
        Operands::Range(start, count) => {
            let last = i64::from(start) + i64::from(count) - 1;
            parts.push(format!("{{v{start} .. v{last}}}"));
        }
    }
    if let Some(literal) = literal_value(located.info.format, scope.buf, located.unit_pos) {
        parts.push(if (i64::from(i32::MIN)..=UINT32_MAX).contains(&literal) {
            format!("0x{:08x}", (literal as u64) & 0xffff_ffff)
        } else {
            format!("0x{:016x}", literal as u64)
        });
    }
    if let Some(index) = reference_index(located.info.format, scope.buf, located.unit_pos) {
        let dex = scope.dex;
        let position = index as usize;
        let unrenderable = || format!("Could not render {} at code offset {}.", located.info.name, located.code_offset);
        let text = match reference_kind(located, scope.buf) {
            ReferenceKind::String if position < dex.strings().len() => {
                format!("\"{}\"", dex.strings().get(StringIdx(index)))
            }
            ReferenceKind::Type if position < dex.types().len() => dex.type_descriptor(TypeIdx(index)).into_owned(),
            ReferenceKind::Field if position < dex.fields().len() => field_text(dex, index),
            ReferenceKind::Method if position < dex.methods().len() => method_text(dex, index),
            // `reference.toString()`: the dexlib2 descriptor strings of the other pools.
            ReferenceKind::MethodProto if position < dex.prototypes().len() => {
                dex.proto_descriptor(&dex.proto(reseam_dex::ProtoIdx(index)))
            }
            ReferenceKind::MethodHandle if position < dex.method_handles().len() => {
                super::disasm::method_handle_text(dex, reseam_dex::MethodHandleIdx(index)).map_err(|_| unrenderable())?
            }
            ReferenceKind::CallSite if position < dex.call_sites().len() => {
                super::disasm::call_site_text(dex, reseam_dex::CallSiteIdx(index)).map_err(|_| unrenderable())?
            }
            _ => return Err(unrenderable()),
        };
        parts.push(text);
    }
    // Kotlin reads `opcode.name`, the dexlib2 field (`invoke-virtual/range`), not the enum constant.
    let mnemonic = located.info.smali.to_lowercase();
    let text = if parts.is_empty() { mnemonic } else { format!("{mnemonic} {}", parts.join(", ")) };
    Ok(take_utf16(&text, MAX_INSTRUCTION_LENGTH))
}

// ----------------------------------------------------------------------------
// Filter matching (DryRunFingerprint.matchFilters and matchesFilter)
// ----------------------------------------------------------------------------

fn location_valid(location: Location, previous: i64, current: i64) -> bool {
    match location {
        Location::Anywhere => true,
        Location::First => previous < 0 && current == 0,
        Location::Immediately => previous >= 0 && current - previous - 1 == 0,
        Location::Within(distance) => current - previous - 1 <= distance,
    }
}

fn matches_filter(scope: &Scope, located: &Located, filter: &NormalizedFilter) -> bool {
    if let Some(opcode) = &filter.opcode
        && located.info.name != opcode
    {
        return false;
    }
    if let Some(expected) = &filter.string {
        if !is_const_string(located.info.name) {
            return false;
        }
        if string_operand(scope, located).as_deref() != Some(expected.as_str()) {
            return false;
        }
    }
    if let Some(query) = filter.literal {
        match literal_value(located.info.format, scope.buf, located.unit_pos) {
            Some(actual) if integer_alias_match(query, actual) => {}
            _ => return false,
        }
    }
    if let Some(needle) = &filter.method_call
        && !method_operand(scope, located).is_some_and(|signature| signature.contains(needle.as_str()))
    {
        return false;
    }
    if let Some(needle) = &filter.field_access
        && !field_operand(scope, located).is_some_and(|signature| signature.contains(needle.as_str()))
    {
        return false;
    }
    true
}

/// Why `match_filters` stopped: a filter that never matched, or an instruction that cannot be rendered.
enum FilterError {
    Mismatch(usize, String),
    Render(String),
}

/// `matchFilters`: ordered filters with per-filter locations, retrying from the next first-filter hit when a bounded location fails.
fn match_filters(
    scope: &Scope,
    instructions: &[Located],
    filters: &[NormalizedFilter],
) -> Result<Vec<(usize, Located, String)>, FilterError> {
    let last = instructions.len() as i64 - 1;
    let mut first_instruction: i64 = 0;
    let mut last_match: i64 = -1;
    loop {
        let mut first_filter_index: i64 = -1;
        let mut sub: i64 = first_instruction;
        let mut matched: Vec<(usize, Located, String)> = Vec::with_capacity(filters.len());
        let mut retry = false;
        for (filter_index, filter) in filters.iter().enumerate() {
            let mut found = false;
            while sub <= last && location_valid(filter.location, last_match, sub) {
                let located = instructions[sub as usize];
                if matches_filter(scope, &located, filter) {
                    last_match = sub;
                    if filter_index == 0 {
                        first_filter_index = sub;
                    }
                    let text = instruction_text(scope, &located).map_err(FilterError::Render)?;
                    matched.push((filter_index, located, text));
                    found = true;
                    sub += 1;
                    break;
                }
                sub += 1;
            }
            if !found {
                let detail = format!(
                    "Filter {filter_index} did not match after the preceding filter within its '{}' constraint.",
                    location_name(filter.location)
                );
                if filter_index == 0 || filter.location == Location::Anywhere {
                    return Err(FilterError::Mismatch(filter_index, detail));
                }
                first_instruction = first_filter_index + 1;
                last_match = -1;
                retry = true;
                break;
            }
        }
        if !retry {
            return Ok(matched);
        }
    }
}

// ----------------------------------------------------------------------------
// Candidate evaluation (DryRunFingerprint.evaluateCandidate)
// ----------------------------------------------------------------------------

struct Rejection {
    failed_check: String,
    reason: &'static str,
    detail: String,
    checks_passed: usize,
}

enum Verdict {
    Match { access: Vec<&'static str>, code_units: usize, matched: Vec<(usize, Located, String)> },
    Reject(Rejection),
}

fn reject(failed_check: &str, reason: &'static str, detail: String, checks_passed: usize) -> Verdict {
    Verdict::Reject(Rejection { failed_check: failed_check.to_string(), reason, detail, checks_passed })
}

/// `BytecodeAmbiguity` as a candidate rejection, with `checksPassed` = 0.
fn bytecode_rejection(error: WalkError, descriptor: &str, signature: &str) -> Verdict {
    let detail = match error {
        WalkError::Unknown { index } => {
            format!("Unknown opcode in {descriptor}->{signature} at instruction {index}.")
        }
        WalkError::Truncated => format!("Could not walk {descriptor}->{signature}: the code item is truncated."),
    };
    Verdict::Reject(Rejection {
        failed_check: "bytecode".to_string(),
        reason: "BYTECODE_AMBIGUOUS",
        detail,
        checks_passed: 0,
    })
}

/// `missingLegacyString`: each const-string consumes the first expected string it contains.
fn missing_legacy_string(expected: &[String], actual: &[String]) -> Option<String> {
    let mut remaining: Vec<&String> = expected.iter().collect();
    for value in actual {
        if let Some(index) = remaining.iter().position(|candidate| value.contains(candidate.as_str())) {
            remaining.remove(index);
        }
    }
    remaining.first().map(|missing| (*missing).clone())
}

fn evaluate_candidate(
    request: &Request,
    normalized: &Normalized,
    scope: &Scope,
    descriptor: &str,
    row: &MethodRow,
    instructions: &mut Vec<Located>,
) -> Verdict {
    let mut passed = 0usize;
    if let Some(expected) = &request.name {
        if row.name != *expected {
            return reject(
                "name",
                "NAME_MISMATCH",
                format!("Expected method name '{expected}', found '{}'.", row.name),
                passed,
            );
        }
        passed += 1;
    }
    if let Some(expected) = &request.defining_class {
        if !matches_type_declaration(descriptor, expected) {
            return reject(
                "defining_class",
                "DEFINING_CLASS_MISMATCH",
                format!("Class '{descriptor}' does not match '{expected}'."),
                passed,
            );
        }
        passed += 1;
    }
    if let Some(expected) = &request.return_type {
        if !matches_return_type(&row.return_type, expected) {
            return reject(
                "return_type",
                "RETURN_TYPE_MISMATCH",
                format!("Expected return type '{expected}', found '{}'.", row.return_type),
                passed,
            );
        }
        passed += 1;
    }
    let flags = row.header.access_flags.bits();
    if let Some(mask) = normalized.access_mask {
        if flags & mask != mask {
            let required: &[String] = request.access_flags.as_deref().unwrap_or(&[]);
            return reject(
                "access_flags",
                "ACCESS_FLAGS_MISMATCH",
                format!(
                    "Required flags {} are not all present on {}.",
                    bracketed(required),
                    bracketed(&method_access_names(flags))
                ),
                passed,
            );
        }
        passed += 1;
    }
    if let Some(expected) = &request.parameters {
        if !parameters_match(&row.parameters, expected) {
            return reject(
                "parameters",
                "PARAMETERS_MISMATCH",
                format!(
                    "Expected {} parameters {}, found {} {}.",
                    expected.len(),
                    expected.join(", "),
                    row.parameters.len(),
                    row.parameters.join(", ")
                ),
                passed,
            );
        }
        passed += 1;
    }

    let has_code = row.header.code_off != 0;
    let requires_instructions =
        request.strings.as_ref().is_some_and(|strings| !strings.is_empty()) || !normalized.filters.is_empty();
    if requires_instructions && !has_code {
        return reject(
            "implementation",
            "NO_IMPLEMENTATION",
            "The method is abstract, native, or has no DEX code item required by the instruction constraints."
                .to_string(),
            passed,
        );
    }
    if has_code {
        if let Err(error) = walk_code(scope.buf, row.header.code_off, instructions) {
            return bytecode_rejection(error, descriptor, &row.signature);
        }
    } else {
        instructions.clear();
    }

    if let Some(expected) = &request.strings {
        let actual: Vec<String> = instructions.iter().filter_map(|located| const_string(scope, located)).collect();
        if let Some(missing) = missing_legacy_string(expected, &actual) {
            return reject("strings", "MISSING_STRING", format!("No const-string literal contains '{missing}'."), passed);
        }
        passed += 1;
    }

    let mut matched = Vec::new();
    if !normalized.filters.is_empty() {
        match match_filters(scope, instructions, &normalized.filters) {
            Ok(found) => matched = found,
            Err(FilterError::Mismatch(failed_index, detail)) => {
                return reject(
                    &format!("filters[{failed_index}]"),
                    "FILTER_SEQUENCE_MISMATCH",
                    detail,
                    passed + failed_index,
                );
            }
            // `BytecodeAmbiguity` from `safeInstructionText`.
            Err(FilterError::Render(detail)) => {
                return Verdict::Reject(Rejection {
                    failed_check: "bytecode".to_string(),
                    reason: "BYTECODE_AMBIGUOUS",
                    detail,
                    checks_passed: 0,
                });
            }
        }
    }
    let code_units = instructions.iter().map(|located| located.width).sum();
    Verdict::Match { access: method_access_names(flags), code_units, matched }
}

// ----------------------------------------------------------------------------
// Anchor pruning (AnchorIndex semantics, recomputed per request)
// ----------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
enum Anchor {
    /// Exact const-string value (a filter `string`).
    Exact(String),
    /// Const-string value containing the text (the fingerprint `strings`).
    Contains(String),
    /// Integer literal, matched through `integerAliases`.
    Integer(i64),
}

/// The pruning queries of `anchorQueries`, distinct, in the same order.
fn anchor_queries(request: &Request, normalized: &Normalized) -> Vec<Anchor> {
    let mut queries: Vec<Anchor> = Vec::new();
    let mut push = |anchor: Anchor| {
        if !queries.contains(&anchor) {
            queries.push(anchor);
        }
    };
    for string in request.strings.iter().flatten() {
        push(Anchor::Contains(string.clone()));
    }
    for filter in &normalized.filters {
        if let Some(literal) = filter.literal
            && (i64::from(i32::MIN)..=UINT32_MAX).contains(&literal)
        {
            push(Anchor::Integer(literal));
        }
        if let Some(string) = &filter.string {
            push(Anchor::Exact(string.clone()));
        }
    }
    queries
}

fn pool_key(descriptor: &str, signature: &str) -> String {
    format!("{descriptor}\0{signature}")
}

/// Marks the anchors one instruction satisfies. Payload elements count for integer anchors, as AnchorIndex indexes them.
fn mark_anchor_hits(scope: &Scope, located: &Located, anchors: &[Anchor], hits: &mut [bool]) {
    let string = if located.info.reference == ReferenceKind::String { string_operand(scope, located) } else { None };
    let literal = literal_value(located.info.format, scope.buf, located.unit_pos);
    for (index, anchor) in anchors.iter().enumerate() {
        match anchor {
            Anchor::Exact(expected) => {
                if string.as_deref() == Some(expected.as_str()) {
                    hits[index] = true;
                }
            }
            Anchor::Contains(part) => {
                if string.as_deref().is_some_and(|value| value.contains(part.as_str())) {
                    hits[index] = true;
                }
            }
            Anchor::Integer(query) => {
                if literal.is_some_and(|value| integer_alias_match(*query, value)) {
                    hits[index] = true;
                }
            }
        }
    }
    if located.info.format == Format::ArrayPayload {
        for value in array_payload_values(scope.buf, located.unit_pos) {
            for (index, anchor) in anchors.iter().enumerate() {
                if let Anchor::Integer(query) = anchor
                    && integer_alias_match(*query, value)
                {
                    hits[index] = true;
                }
            }
        }
    }
}

/// The intersection, over all anchors, of the (class, signature) keys each anchor matches across the whole APK.
fn anchor_keys(loaded: &LoadedApk, anchors: &[Anchor]) -> Result<HashSet<String>, Failure> {
    let mut sets: Vec<HashSet<String>> = vec![HashSet::new(); anchors.len()];
    let mut instructions = Vec::new();
    let mut hits = vec![false; anchors.len()];
    for class in loaded.classes() {
        let dex = loaded.dex(class);
        let Some(skeleton) = skeleton_of(dex, class.index)? else {
            continue;
        };
        let scope = Scope { dex, buf: raw_buffer(dex)? };
        let mut descriptor: Option<String> = None;
        for header in skeleton.direct_methods.iter().chain(&skeleton.virtual_methods) {
            if header.code_off == 0 || walk_code(scope.buf, header.code_off, &mut instructions).is_err() {
                continue;
            }
            hits.iter_mut().for_each(|hit| *hit = false);
            for located in &instructions {
                mark_anchor_hits(&scope, located, anchors, &mut hits);
            }
            if hits.iter().any(|hit| *hit) {
                let class_descriptor = descriptor.get_or_insert_with(|| loaded.descriptor(class));
                let row = method_row(dex, *header);
                let key = pool_key(class_descriptor, &row.signature);
                for (set, hit) in sets.iter_mut().zip(&hits) {
                    if *hit {
                        set.insert(key.clone());
                    }
                }
            }
        }
    }
    let mut iterator = sets.into_iter();
    let mut keys = iterator.next().unwrap_or_default();
    for set in iterator {
        keys.retain(|key| set.contains(key));
    }
    Ok(keys)
}

// ----------------------------------------------------------------------------
// Results, diagnostics, and tallies
// ----------------------------------------------------------------------------

#[derive(Clone)]
struct Diagnostic {
    class: String,
    method: String,
    checks_passed: usize,
    failed_check: Option<String>,
    reason: &'static str,
    detail: String,
}

/// `failureComparator`: most checks passed first, then class, then method.
fn failure_order(left: &Diagnostic, right: &Diagnostic) -> Ordering {
    right
        .checks_passed
        .cmp(&left.checks_passed)
        .then_with(|| utf16_cmp(&left.class, &right.class))
        .then_with(|| utf16_cmp(&left.method, &right.method))
}

struct MatchedFilter {
    filter_index: usize,
    instruction_index: usize,
    code_offset: usize,
    opcode: &'static str,
    instruction: String,
}

struct StoredMatch {
    class: String,
    method: String,
    access: Vec<&'static str>,
    code_units: usize,
    matched: Vec<MatchedFilter>,
}

#[derive(Default)]
struct Tally {
    match_count: usize,
    matches: Vec<StoredMatch>,
    rejections: BTreeMap<&'static str, usize>,
    /// The worst kept diagnostic is replaced by any better candidate, as Kotlin's bounded PriorityQueue does.
    failures: Vec<Diagnostic>,
}

impl Tally {
    fn offer_failure(&mut self, diagnostic: Diagnostic) {
        if self.failures.len() < MAX_DIAGNOSTIC_CANDIDATES {
            self.failures.push(diagnostic);
            return;
        }
        let worst = (0..self.failures.len())
            .max_by(|left, right| failure_order(&self.failures[*left], &self.failures[*right]))
            .unwrap_or(0);
        if failure_order(&diagnostic, &self.failures[worst]) == Ordering::Less {
            self.failures[worst] = diagnostic;
        }
    }
}

struct Diagnostics {
    summary: String,
    candidate_count: usize,
    candidate_pruned: bool,
    rejection_summary: Vec<(&'static str, usize)>,
    top_candidates: Vec<Diagnostic>,
    recovery: String,
}

struct ApkResult {
    apk: String,
    cardinality: &'static str,
    match_count: usize,
    matches: Vec<StoredMatch>,
    diagnostics: Option<Diagnostics>,
    /// Only with `hints` or `explain`, and only for ambiguous results.
    disambiguation: Option<disambiguate::Report>,
}

fn fingerprint_check_count(request: &Request) -> usize {
    [
        request.name.is_some(),
        request.defining_class.is_some(),
        request.return_type.is_some(),
        request.access_flags.is_some(),
        request.parameters.is_some(),
        request.strings.is_some(),
        request.filters.is_some(),
        !request.called_by.is_empty(),
    ]
    .iter()
    .filter(|present| **present)
    .count()
}

/// `buildDiagnostics`.
fn build_diagnostics(
    apk: &str,
    cardinality: &str,
    match_count: usize,
    candidate_count: usize,
    pruned: bool,
    tally: &Tally,
    request: &Request,
) -> Diagnostics {
    let ambiguous = cardinality == "MATCH_AMBIGUOUS";
    let summary = if cardinality == "NO_MATCH" {
        format!("No methods in '{apk}' matched the fingerprint.")
    } else {
        format!("{match_count} methods in '{apk}' matched the fingerprint; cardinality is ambiguous.")
    };
    let mut sorted = tally.failures.clone();
    sorted.sort_by(failure_order);
    let mut top: Vec<Diagnostic> = if ambiguous {
        let mut listed: Vec<Diagnostic> = tally
            .matches
            .iter()
            .take(MAX_DIAGNOSTIC_CANDIDATES)
            .map(|found| Diagnostic {
                class: found.class.clone(),
                method: found.method.clone(),
                checks_passed: fingerprint_check_count(request),
                failed_check: None,
                reason: "MATCHED",
                detail: "Matched every fingerprint constraint; add a stable class, signature, or ordered filter anchor."
                    .to_string(),
            })
            .collect();
        listed.extend(sorted.iter().take(MAX_DIAGNOSTIC_CANDIDATES).cloned());
        listed.truncate(MAX_DIAGNOSTIC_CANDIDATES);
        listed
    } else {
        sorted.iter().take(MAX_DIAGNOSTIC_CANDIDATES).cloned().collect()
    };
    let mut seen: HashSet<(String, String, &'static str)> = HashSet::new();
    top.retain(|candidate| seen.insert((candidate.class.clone(), candidate.method.clone(), candidate.reason)));

    let recovery = if candidate_count == 0 {
        format!(
            "Relax or correct the fingerprint anchors, then use search_anchors to confirm the exact literal, class, or reference in '{apk}'."
        )
    } else if ambiguous {
        "Add the smallest stable constraint that separates the listed matches, then rerun dry_run_fingerprint across all target APKs."
            .to_string()
    } else if tally.failures.iter().any(|failure| failure.reason == "BYTECODE_AMBIGUOUS") {
        "Use a readable APK with verifiable dexlib2 instruction widths; do not rely on guessed opcode offsets.".to_string()
    } else {
        "Review the top candidate rejection reasons and adjust only the failed fingerprint constraint before retrying."
            .to_string()
    };

    Diagnostics {
        summary,
        candidate_count,
        candidate_pruned: pruned,
        rejection_summary: tally.rejections.iter().map(|(reason, count)| (*reason, *count)).collect(),
        top_candidates: top,
        recovery,
    }
}

// ----------------------------------------------------------------------------
// called_by and the disambiguation report
// ----------------------------------------------------------------------------

/// A candidate kept for the report: enough to re-walk its code later.
struct Kept {
    class: ClassRef,
    descriptor: String,
    row: MethodRow,
}

/// The method texts a caller invokes, scanned directly from the caller's own code. `None` when the APK has no
/// such method. Several definitions of the class are merged.
fn invoked_by(loaded: &LoadedApk, caller: &CallerRef) -> Result<Option<HashSet<String>>, Failure> {
    let mut found = None;
    let mut instructions = Vec::new();
    for class in loaded.find_classes(&caller.class) {
        let dex = loaded.dex(*class);
        let Some(skeleton) = skeleton_of(dex, class.index)? else {
            continue;
        };
        let scope = Scope { dex, buf: raw_buffer(dex)? };
        for row in method_rows(dex, &skeleton) {
            if row.signature != caller.signature {
                continue;
            }
            let calls: &mut HashSet<String> = found.get_or_insert_with(HashSet::new);
            if row.header.code_off != 0 && walk_code(scope.buf, row.header.code_off, &mut instructions).is_ok() {
                calls.extend(instructions.iter().filter_map(|located| method_operand(&scope, located)));
            }
        }
    }
    Ok(found)
}

/// Why a candidate that passed every other constraint fails `called_by`, or `None` when it passes.
fn called_by_failure(
    loaded: &LoadedApk,
    callers: &[CallerRef],
    cache: &mut HashMap<String, Option<HashSet<String>>>,
    target: &str,
) -> Result<Option<String>, Failure> {
    for caller in callers {
        if !cache.contains_key(&caller.raw) {
            cache.insert(caller.raw.clone(), invoked_by(loaded, caller)?);
        }
        match &cache[&caller.raw] {
            None => return Ok(Some(format!("Caller '{}' was not found in the APK.", caller.raw))),
            Some(calls) if !calls.contains(target) => {
                return Ok(Some(format!("Caller '{}' does not invoke '{target}'.", caller.raw)));
            }
            Some(_) => {}
        }
    }
    Ok(None)
}

/// The features of one candidate: its constants, calls, field accesses, and direct callers.
fn candidate_features(loaded: &LoadedApk, apk: &str, kept: &Kept) -> Result<Features, Failure> {
    let dex = loaded.dex(kept.class);
    let scope = Scope { dex, buf: raw_buffer(dex)? };
    let id = format!("{}->{}", kept.descriptor, kept.row.signature);
    let mut features = Features {
        id: id.clone(),
        class: kept.descriptor.clone(),
        name: kept.row.name.clone(),
        return_type: kept.row.return_type.clone(),
        parameters: kept.row.parameters.clone(),
        access: method_access_names(kept.row.header.access_flags.bits()).into_iter().map(String::from).collect(),
        ..Features::default()
    };
    let mut instructions = Vec::new();
    if kept.row.header.code_off != 0 && walk_code(scope.buf, kept.row.header.code_off, &mut instructions).is_ok() {
        for located in &instructions {
            if let Some(text) = const_string(&scope, located) {
                features.strings.insert(text);
            } else if let Some(text) = method_operand(&scope, located) {
                features.calls.insert(text);
            } else if let Some(text) = field_operand(&scope, located) {
                let name = located.info.name;
                if name.starts_with("IPUT") || name.starts_with("SPUT") {
                    features.writes.insert(text);
                } else {
                    features.reads.insert(text);
                }
            }
        }
    }
    let signature = kept.row.signature.strip_prefix(kept.row.name.as_str()).unwrap_or_default();
    for (entry, method) in
        find_references::exact_method_callers(loaded, &kept.descriptor, &kept.row.name, signature, apk)?
    {
        let text = method_text(&loaded.entries[entry].dex, method.0);
        if text != id {
            features.callers.insert(text);
        }
    }
    Ok(features)
}

/// `evaluateApk`: one APK's candidates, in pool order, tallied into matches and diagnostics.
fn evaluate_apk(ctx: &Ctx, apk: &str, request: &Request, normalized: &Normalized) -> Result<ApkResult, Failure> {
    let loaded = ctx.repo.load(apk)?;
    let anchors = anchor_queries(request, normalized);
    let keys = if anchors.is_empty() { None } else { Some(anchor_keys(&loaded, &anchors)?) };

    let mut classes: Vec<(String, ClassRef)> = loaded.classes().map(|class| (loaded.descriptor(class), class)).collect();
    classes.sort_by(|left, right| utf16_cmp(&left.0, &right.0));

    let limit = usize::try_from(request.limit).unwrap_or(0);
    let mut tally = Tally::default();
    let mut instructions = Vec::new();
    let mut candidate_count = 0usize;
    let mut caller_cache: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    let mut kept: Vec<Kept> = Vec::new();
    let mut matched_classes: HashSet<String> = HashSet::new();
    let mut matched_names: HashSet<String> = HashSet::new();
    for (descriptor, class) in &classes {
        if !select_class(descriptor, request.defining_class.as_deref()) {
            continue;
        }
        let dex = loaded.dex(*class);
        let Some(skeleton) = skeleton_of(dex, class.index)? else {
            continue;
        };
        let scope = Scope { dex, buf: raw_buffer(dex)? };
        for row in method_rows(dex, &skeleton) {
            if let Some(keys) = &keys
                && !keys.contains(&pool_key(descriptor, &row.signature))
            {
                continue;
            }
            candidate_count += 1;
            match evaluate_candidate(request, normalized, &scope, descriptor, &row, &mut instructions) {
                Verdict::Match { access, code_units, matched } => {
                    if !normalized.callers.is_empty() {
                        let target = format!("{descriptor}->{}", row.signature);
                        if let Some(detail) = called_by_failure(&loaded, &normalized.callers, &mut caller_cache, &target)? {
                            *tally.rejections.entry("CALLED_BY_MISMATCH").or_insert(0) += 1;
                            tally.offer_failure(Diagnostic {
                                class: descriptor.clone(),
                                method: row.signature.clone(),
                                checks_passed: fingerprint_check_count(request).saturating_sub(1),
                                failed_check: Some("called_by".to_string()),
                                reason: "CALLED_BY_MISMATCH",
                                detail,
                            });
                            continue;
                        }
                    }
                    tally.match_count += 1;
                    if request.report {
                        matched_classes.insert(descriptor.clone());
                        matched_names.insert(row.name.clone());
                        if kept.len() <= disambiguate::MAX_CANDIDATES {
                            kept.push(Kept {
                                class: *class,
                                descriptor: descriptor.clone(),
                                row: method_row(dex, row.header),
                            });
                        }
                    }
                    if tally.matches.len() < limit {
                        let mut filters = Vec::with_capacity(matched.len());
                        for (filter_index, located, instruction) in matched {
                            filters.push(MatchedFilter {
                                filter_index,
                                instruction_index: located.index,
                                code_offset: located.code_offset,
                                opcode: located.info.name,
                                instruction,
                            });
                        }
                        tally.matches.push(StoredMatch {
                            class: descriptor.clone(),
                            method: row.signature.clone(),
                            access,
                            code_units,
                            matched: filters,
                        });
                    }
                }
                Verdict::Reject(rejection) => {
                    *tally.rejections.entry(rejection.reason).or_insert(0) += 1;
                    tally.offer_failure(Diagnostic {
                        class: descriptor.clone(),
                        method: row.signature.clone(),
                        checks_passed: rejection.checks_passed,
                        failed_check: Some(rejection.failed_check),
                        reason: rejection.reason,
                        detail: rejection.detail,
                    });
                }
            }
        }
    }

    let cardinality = match tally.match_count {
        0 => "NO_MATCH",
        1 => "MATCH_UNIQUE",
        _ => "MATCH_AMBIGUOUS",
    };
    let diagnostics = if cardinality == "MATCH_UNIQUE" {
        None
    } else {
        Some(build_diagnostics(
            apk,
            cardinality,
            tally.match_count,
            candidate_count,
            keys.is_some(),
            &tally,
            request,
        ))
    };
    let disambiguation = if request.report && tally.match_count > 1 {
        if tally.match_count > disambiguate::MAX_CANDIDATES {
            Some(disambiguate::Report::TooMany {
                matches: tally.match_count,
                classes: matched_classes.len(),
                names: matched_names.len(),
            })
        } else {
            let features = kept
                .iter()
                .map(|candidate| candidate_features(&loaded, apk, candidate))
                .collect::<Result<Vec<_>, _>>()?;
            Some(disambiguate::analyze(&features))
        }
    } else {
        None
    };
    Ok(ApkResult {
        apk: apk.to_string(),
        cardinality,
        match_count: tally.match_count,
        matches: tally.matches,
        diagnostics,
        disambiguation,
    })
}

// ----------------------------------------------------------------------------
// Encoders (DaemonServer.kt: toStructuredContent, compactDryRunResult, compactDryRunTable)
// ----------------------------------------------------------------------------

fn structured_diagnostic(diagnostic: &Diagnostic) -> Value {
    json!({
        "class": diagnostic.class,
        "method": diagnostic.method,
        "checks_passed": diagnostic.checks_passed,
        "failed_check": diagnostic.failed_check,
        "reason": diagnostic.reason,
        "detail": diagnostic.detail,
    })
}

fn structured_result(result: &ApkResult) -> Value {
    let matches: Vec<Value> = result
        .matches
        .iter()
        .map(|found| {
            let filters: Vec<Value> = found
                .matched
                .iter()
                .map(|filter| {
                    json!({
                        "filter_index": filter.filter_index,
                        "instruction_index": filter.instruction_index,
                        "code_offset": filter.code_offset,
                        "opcode": filter.opcode,
                        "instruction": filter.instruction,
                    })
                })
                .collect();
            json!({
                "class": found.class,
                "method": found.method,
                "access_flags": found.access,
                "code_units": found.code_units,
                "matched_filters": filters,
            })
        })
        .collect();
    let diagnostics = result.diagnostics.as_ref().map(|diagnostics| {
        let rejections: Vec<Value> = diagnostics
            .rejection_summary
            .iter()
            .map(|(reason, count)| json!({"reason": reason, "count": count}))
            .collect();
        let top: Vec<Value> = diagnostics.top_candidates.iter().map(structured_diagnostic).collect();
        json!({
            "summary": diagnostics.summary,
            "candidate_count": diagnostics.candidate_count,
            "candidate_pruned": diagnostics.candidate_pruned,
            "rejection_summary": rejections,
            "top_candidates": top,
            "recovery": diagnostics.recovery,
        })
    });
    let mut value = json!({
        "apk": result.apk,
        "cardinality": result.cardinality,
        "match_count": result.match_count,
        "matches": matches,
        "diagnostics": diagnostics,
    });
    if let (Some(report), Value::Object(map)) = (&result.disambiguation, &mut value) {
        map.insert("disambiguation".to_string(), disambiguate::to_json(report));
    }
    value
}

fn compact_result(result: &ApkResult) -> String {
    let mut text = format!("{} {} matches={}", result.apk, result.cardinality, result.match_count);
    for found in &result.matches {
        text.push_str(&format!("\n  {}->{}", found.class, found.method));
    }
    if let Some(diagnostics) = &result.diagnostics {
        text.push_str("\n  ");
        text.push_str(&diagnostics.summary);
    }
    if let Some(report) = &result.disambiguation {
        text.push('\n');
        text.push_str(&disambiguate::render_compact(report));
    }
    text
}

fn compact_table(results: &[ApkResult]) -> String {
    let mut text = String::from("APK\tCARDINALITY\tMATCHES\n");
    for result in results {
        text.push_str(&format!("{}\t{}\t{}\n", result.apk, result.cardinality, result.match_count));
    }
    trim_trailing_newline(text)
}

// ----------------------------------------------------------------------------
// Command entry point
// ----------------------------------------------------------------------------

/// `dispatchDryRunFingerprint`. Takes its own `apks` list, so it runs through `commands::lookup_whole`.
pub fn dry_run_fingerprint(ctx: &Ctx, args: &Args) -> CommandResult {
    let outcome = run(ctx, args);
    // The JVM daemon does not know `called_by`, so a request carrying it is never forwarded.
    match outcome {
        Err(failure) if failure.is_forward() && args.contains("called_by") => Err(Failure::new(
            "NATIVE_ONLY_ARGUMENT",
            "called_by cannot be answered natively for this APK or fingerprint, and the JVM daemon does not support it.",
            "Remove called_by (--called-by) and filter the result by caller with xref instead.",
        )),
        other => other,
    }
}

fn run(ctx: &Ctx, args: &Args) -> CommandResult {
    let filters = parse_filters(args)?;
    let apks = if args.contains("apks") {
        args.string_list("apks")?
            .iter()
            .map(|apk| apk::normalize(apk))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        vec![apk::normalize(&args.required_string(&["apk"])?)?]
    };
    let defining_class = args.optional_string(&["defining_class"])?.map(|value| normalize_class_selector(&value));
    let name = args.optional_string(&["name"])?;
    let access_flags = args.optional_string_list("access_flags")?;
    let return_type = args.optional_string(&["return_type"])?.map(|value| normalize_type_descriptor(&value));
    let parameters = args
        .optional_string_list("parameters")?
        .map(|list| list.iter().map(|value| normalize_type_descriptor(value)).collect());
    let strings = args.optional_string_list("strings")?;
    let called_by = args.optional_string_list("called_by")?.unwrap_or_default();
    let report = args.boolean("hints", false)? || args.boolean("explain", false)?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    let request = Request {
        apks,
        defining_class,
        name,
        access_flags,
        return_type,
        parameters,
        strings,
        filters,
        called_by,
        report,
        limit,
    };

    let normalized = normalize_request(&request)?;
    let mut results = Vec::with_capacity(request.apks.len());
    for apk in &request.apks {
        let outcome = evaluate_apk(ctx, apk, &request, &normalized);
        if request.apks.len() > 1 {
            ctx.repo.clear();
        }
        results.push(outcome?);
    }

    let structured = Value::Array(results.iter().map(structured_result).collect());
    let compact = if args.boolean("table", false)? {
        compact_table(&results)
    } else {
        results.iter().map(compact_result).collect::<Vec<_>>().join("\n")
    };
    Ok(DispatchResult::new(structured, compact))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A code item whose instruction stream is `units`, in the layout `walk_code` reads.
    fn code_item(units: &[u16]) -> Vec<u8> {
        let mut buf = vec![0u8; 16];
        buf[12..16].copy_from_slice(&(units.len() as u32).to_le_bytes());
        for unit in units {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf
    }

    #[test]
    fn integer_aliases_are_sign_and_zero_extended() {
        assert!(integer_alias_match(-1, -1));
        assert!(integer_alias_match(-1, 0xffff_ffff));
        assert!(integer_alias_match(0xffff_ffff, -1));
        assert!(integer_alias_match(0xffff_ffff, 0xffff_ffff));
        assert!(integer_alias_match(0x7f14_02dc, 0x7f14_02dc));
        assert!(integer_alias_match(5, 5));
        assert!(!integer_alias_match(5, 0x1_0000_0005));
        // Outside the 32-bit window only the exact value matches.
        assert!(integer_alias_match(0x1_0000_0005, 0x1_0000_0005));
        assert!(!integer_alias_match(0x1_0000_0005, 5));
    }

    #[test]
    fn parses_literal_strings_like_the_daemon() {
        assert_eq!(parse_literal_string("1337"), Some(1337));
        assert_eq!(parse_literal_string(" 12 "), Some(12));
        assert_eq!(parse_literal_string("0x7f1402dc"), Some(0x7f14_02dc));
        assert_eq!(parse_literal_string("0X10"), Some(16));
        assert_eq!(parse_literal_string("-0x10"), Some(-16));
        assert_eq!(parse_literal_string("ffffffff"), Some(0xffff_ffff));
        assert_eq!(parse_literal_string(""), None);
        assert_eq!(parse_literal_string("0xzz"), None);
        assert_eq!(parse_literal_string("1.5"), None);
    }

    #[test]
    fn parses_filter_locations_and_opcodes() {
        assert!(matches!(parse_location(0, Some("within:+3")), Ok(Location::Within(3))));
        assert!(matches!(parse_location(0, None), Ok(Location::Anywhere)));
        assert!(matches!(parse_location(1, Some("first")), Ok(Location::First)));
        assert!(parse_location(0, Some("within:-1")).is_err());
        assert!(parse_location(0, Some("within: 3")).is_err());
        assert!(parse_location(0, Some("within:")).is_err());
        assert!(parse_location(0, Some("nearby")).is_err());
        assert!(opcodes::is_dexlib2_opcode_name("invoke-virtual"));
        assert!(opcodes::is_dexlib2_opcode_name("const/4"));
        assert!(!opcodes::is_dexlib2_opcode_name("invoke-nope"));
        assert_eq!(opcodes::normalize_opcode_name(" const/4 "), "CONST_4");
    }

    #[test]
    fn normalizes_selectors_and_type_descriptors() {
        assert_eq!(normalize_class_selector("Lcom.example."), "Lcom/example/");
        assert_eq!(normalize_class_selector("Lcom.example.Foo;"), "Lcom/example/Foo;");
        assert_eq!(normalize_type_descriptor("Ljava.lang.String;"), "Ljava/lang/String;");
        assert_eq!(normalize_type_descriptor("Ljava.lang.String"), "Ljava/lang/String");
        assert_eq!(normalize_type_descriptor("[Ljava.lang.Object;"), "[Ljava/lang/Object;");
        assert_eq!(normalize_type_descriptor(" I "), "I");
        assert_eq!(normalize_type_descriptor("?"), "?");
    }

    #[test]
    fn validates_type_descriptors() {
        assert!(is_type_descriptor("I", false));
        assert!(!is_type_descriptor("V", false));
        assert!(is_type_descriptor("V", true));
        assert!(is_type_descriptor("[[I", false));
        assert!(is_type_descriptor("Lfoo/Bar;", false));
        assert!(!is_type_descriptor("Lfoo", false));
        assert!(!is_type_descriptor("L;", false));
        assert!(!is_type_descriptor("[", false));
    }

    #[test]
    fn access_flags_use_constant_names() {
        assert_eq!(access_flag_value("declared-synchronized").ok(), Some(0x20000));
        assert_eq!(access_flag_value(" Public ").ok(), Some(0x1));
        assert!(access_flag_value("nonsense").is_err());
        assert_eq!(method_access_names(0x20000 | 0x1), vec!["public", "declared_synchronized"]);
        // ENUM and ANNOTATION are class-only flags; 0x40 alone is BRIDGE for methods.
        assert!(method_access_names(0x4000 | 0x2000).is_empty());
        assert_eq!(method_access_names(0x40), vec!["bridge"]);
    }

    #[test]
    fn truncates_by_utf16_units() {
        assert_eq!(take_utf16("abcdef", 4), "abcd");
        assert_eq!(take_utf16("ab\u{1F600}", 3), "ab");
        assert_eq!(take_utf16("ab\u{1F600}", 4), "ab\u{1F600}");
    }

    #[test]
    fn walks_instructions_with_dexlib2_names_and_widths() {
        // nop; const/4 v0, #1; return-void
        let buf = code_item(&[0x0000, 0x1012, 0x000e]);
        let mut instructions = Vec::new();
        assert!(walk_code(&buf, 0, &mut instructions).is_ok());
        let names: Vec<&str> = instructions.iter().map(|located| located.info.name).collect();
        assert_eq!(names, ["NOP", "CONST_4", "RETURN_VOID"]);
        let offsets: Vec<usize> = instructions.iter().map(|located| located.code_offset).collect();
        assert_eq!(offsets, [0, 1, 2]);
        let at = instructions[1].unit_pos;
        assert_eq!(literal_value(Format::F11n, &buf, at), Some(1));
        assert!(matches!(operands(Format::F11n, &buf, at), Operands::One(0)));
    }

    #[test]
    fn unknown_opcodes_stop_the_walk() {
        // 0x3e has no dexlib2 constant under Opcodes.getDefault().
        let buf = code_item(&[0x0000, 0x003e]);
        let mut instructions = Vec::new();
        assert!(matches!(walk_code(&buf, 0, &mut instructions), Err(WalkError::Unknown { index: 1 })));
    }

    #[test]
    fn walks_payloads_by_their_size() {
        // packed-switch payload of two targets, then return-void.
        let buf = code_item(&[0x0100, 0x0002, 0, 0, 0, 0, 0, 0, 0x000e]);
        let mut instructions = Vec::new();
        assert!(walk_code(&buf, 0, &mut instructions).is_ok());
        let names: Vec<&str> = instructions.iter().map(|located| located.info.name).collect();
        assert_eq!(names, ["PACKED_SWITCH_PAYLOAD", "RETURN_VOID"]);
        assert_eq!(instructions[0].width, 8);

        // fill-array-data payload of three signed bytes: 4 + ceil(3 / 2) = 6 units.
        let buf = code_item(&[0x0300, 0x0001, 0x0003, 0x0000, 0x02ff, 0x0003]);
        let mut instructions = Vec::new();
        assert!(walk_code(&buf, 0, &mut instructions).is_ok());
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].width, 6);
        assert_eq!(array_payload_values(&buf, instructions[0].unit_pos), vec![-1, 2, 3]);
    }

    #[test]
    fn literal_widths_and_sign_extension() {
        // const/16 v0, #-2 (CONST_16 opcode 0x13) and const-wide/high16 v0, #0x3ff0 (0x19).
        let buf = code_item(&[0x0013, 0xfffe, 0x0019, 0x3ff0]);
        assert_eq!(literal_value(Format::F21s, &buf, 16), Some(-2));
        assert_eq!(literal_value(Format::F21lh, &buf, 20), Some(0x3ff0_i64 << 48));
        assert_eq!(literal_value(Format::F20t, &buf, 16), None);
    }
}
