//! Argument mapping for the `dry-run` CLI command.
//!
//! Ports the `dry-run` arm of `DexscopeClient.kt`: which options reach the daemon, the
//! `--fingerprint` JSON or file reader (read on the client, with the same limits and
//! messages), and the canonicalizers the Kotlin client applies before a request is sent.
//! Only the dry-run arm of `build_request` calls into this module.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};

use super::{OptionBag, canonicalize_class_descriptor, normalize_components};
use crate::server::wire::safe_message;

/// Value options of `dry-run`, as `DexscopeClient.kt` declares them.
pub(crate) const VALUE_OPTIONS: &[&str] = &[
    "--class", "--name", "--return", "--param", "--string", "--access", "--opcode", "--call", "--field", "--literal",
    "--filter", "--fingerprint", "--limit", "--apk", "--apks", "--called-by",
];
pub(crate) const FLAG_OPTIONS: &[&str] = &["--table", "--explain"];

const MAX_CLI_TOKENS: usize = 256;
const MAX_CLI_TOKEN_LENGTH: usize = 16 * 1024;
const MAX_FINGERPRINT_BYTES: u64 = 512 * 1024;
const MAX_FINGERPRINT_JSON_DEPTH: usize = 32;
const MAX_FINGERPRINT_OBJECT_FIELDS: usize = 128;
const MAX_FINGERPRINT_ARRAY_ITEMS: usize = 256;
const MIN_LIMIT: i64 = 1;
const MAX_LIMIT: i64 = 100;

/// Rejects argument lists the Kotlin option parser refuses before any option is read.
pub(crate) fn check_token_limits(tokens: &[String]) -> Result<(), String> {
    if tokens.len() > MAX_CLI_TOKENS {
        return Err("too many command-line arguments".to_string());
    }
    if tokens.iter().any(|token| token.encode_utf16().count() > MAX_CLI_TOKEN_LENGTH) {
        return Err(format!("a command-line argument exceeds {MAX_CLI_TOKEN_LENGTH} characters"));
    }
    Ok(())
}

/// One option token, in command-line order: the name and, for value options, the value.
struct Scanned {
    name: String,
    value: Option<String>,
}

/// Walks the tokens the way `parseOptions` does, so values are never mistaken for options.
fn scan(tokens: &[String]) -> Vec<Scanned> {
    let mut found = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index].as_str();
        if token == "--" {
            break;
        }
        if token == "-" || !token.starts_with('-') {
            index += 1;
            continue;
        }
        let (name, inline) = match token.find('=') {
            Some(equals) => (&token[..equals], Some(token[equals + 1..].to_string())),
            None => (token, None),
        };
        if FLAG_OPTIONS.contains(&name) {
            found.push(Scanned { name: name.to_string(), value: None });
            index += 1;
        } else if VALUE_OPTIONS.contains(&name) {
            match inline {
                Some(value) => {
                    found.push(Scanned { name: name.to_string(), value: Some(value) });
                    index += 1;
                }
                None => {
                    let value = tokens.get(index + 1).cloned().unwrap_or_default();
                    found.push(Scanned { name: name.to_string(), value: Some(value) });
                    index += 2;
                }
            }
        } else {
            index += 1;
        }
    }
    found
}

/// Rejects a flag given twice, as `parseOptions` does.
pub(crate) fn reject_repeated_flag(tokens: &[String], name: &str) -> Result<(), String> {
    let count = scan(tokens).iter().filter(|scanned| scanned.name == name && scanned.value.is_none()).count();
    if count > 1 {
        return Err(format!("option '{name}' may only be provided once"));
    }
    Ok(())
}

/// `OptionBag.value`: a single-valued option may be given once.
fn single_value<'a>(opts: &'a OptionBag, name: &str) -> Result<Option<&'a str>, String> {
    let values = opts.all_values(name);
    match values.as_slice() {
        [] => Ok(None),
        [_] => Ok(opts.value(name)),
        _ => Err(format!("option '{name}' may only be provided once")),
    }
}

/// `splitCommaValues`: trimmed comma-separated parts; an empty part is an error.
fn split_comma_values(value: &str, option: &str, occurrence: usize) -> Result<Vec<String>, String> {
    let values: Vec<String> = value.split(',').map(|part| part.trim().to_string()).collect();
    if values.iter().any(String::is_empty) {
        return Err(format!("{option}[{occurrence}] contains an empty comma-separated value"));
    }
    Ok(values)
}

/// `canonicalizeFingerprintType`: `L`, wildcards for parameters only, arrays recurse without wildcards.
fn fingerprint_type(raw: &str, allow_wildcards: bool) -> Result<String, String> {
    let value = raw.trim();
    if value == "L" {
        return Ok(value.to_string());
    }
    if allow_wildcards && (value == "*" || value == "?") {
        return Ok(value.to_string());
    }
    if value == "*" || value == "?" {
        return Err(format!(
            "return type '{value}' is not a supported return wildcard; use L for any object"
        ));
    }
    if let Some(element) = value.strip_prefix('[') {
        return Ok(format!("[{}", fingerprint_type(element, false)?));
    }
    Ok(canonicalize_class_descriptor(value))
}

/// `canonicalizeClassSelector` as the Kotlin client applies it: a trailing `/`, `.`, or `/*` makes a package prefix.
fn class_selector(raw: &str) -> String {
    let value = raw.trim();
    if value.ends_with('/') || value.ends_with('.') || value.ends_with("/*") {
        let without_star = value.strip_suffix('*').unwrap_or(value);
        let body = without_star.strip_prefix('L').unwrap_or(without_star).replace('.', "/");
        return format!("L{}/", body.trim_matches('/'));
    }
    canonicalize_class_descriptor(value)
}

/// `parseNumber` plus the `--limit` clamp, which warns on stderr through the returned message.
pub(crate) fn parse_clamped_limit(value: &str, option: &str) -> Result<(i64, Option<String>), String> {
    let parsed = match value.get(..2) {
        Some(prefix) if prefix.eq_ignore_ascii_case("0x") => i32::from_str_radix(&value[2..], 16),
        _ => value.parse::<i32>(),
    }
    .map_err(|_| format!("{option} must be an integer"))?;
    let parsed = i64::from(parsed);
    let bounded = parsed.clamp(MIN_LIMIT, MAX_LIMIT);
    let warning = (bounded != parsed)
        .then(|| format!("dexscope: {option} {parsed} is outside {MIN_LIMIT}..{MAX_LIMIT}; using {bounded}"));
    Ok((bounded, warning))
}

/// The filter-producing options in command-line order, as `parseFingerprintFilters` reads them.
fn filter_objects(tokens: &[String]) -> Result<Vec<Value>, String> {
    const FILTER_OPTIONS: &[&str] = &["--filter", "--opcode", "--call", "--field", "--literal"];
    let mut result = Vec::new();
    for scanned in scan(tokens) {
        let Some(value) = scanned.value.as_deref() else {
            continue;
        };
        if !FILTER_OPTIONS.contains(&scanned.name.as_str()) {
            continue;
        }
        match scanned.name.as_str() {
            "--filter" => result.push(parse_filter_expression(value)?),
            "--opcode" => {
                for opcode in value.split(',').map(str::trim) {
                    if opcode.is_empty() {
                        return Err("--opcode contains an empty opcode".to_string());
                    }
                    result.push(json!({ "opcode": opcode }));
                }
            }
            "--call" => result.push(json!({ "method_call": value })),
            "--field" => result.push(json!({ "field_access": value })),
            _ => result.push(json!({ "literal": value })),
        }
    }
    Ok(result)
}

/// `splitFilterProperties`: a comma splits only before a recognized `key=` property.
fn split_filter_properties(raw: &str) -> Vec<String> {
    const RECOGNIZED: &[&str] = &[
        "opcode", "string", "literal", "call", "method_call", "methodcall", "field", "field_access", "fieldaccess",
        "location",
    ];
    let mut result = Vec::new();
    let mut start = 0;
    for (index, character) in raw.char_indices() {
        if character != ',' {
            continue;
        }
        let remainder = &raw[index + 1..];
        let Some(separator) = remainder.find('=') else {
            continue;
        };
        if separator == 0 {
            continue;
        }
        let next_key = remainder[..separator].trim().to_lowercase();
        if !RECOGNIZED.contains(&next_key.as_str()) {
            continue;
        }
        result.push(raw[start..index].to_string());
        start = index + 1;
    }
    result.push(raw[start..].to_string());
    result
}

/// `parseFilterExpression`: one `--filter` value of `key=value` properties.
fn parse_filter_expression(raw: &str) -> Result<Value, String> {
    if raw.trim().is_empty() {
        return Err("--filter requires comma-separated key=value properties".to_string());
    }
    let mut result = Map::new();
    for property in split_filter_properties(raw) {
        let separator = match property.find('=') {
            Some(separator) if separator > 0 => separator,
            _ => return Err(format!("--filter property '{property}' must use key=value syntax")),
        };
        let key = property[..separator].trim().to_lowercase();
        let value = property[separator + 1..].trim();
        if value.is_empty() {
            return Err(format!("--filter property '{key}' must have a value"));
        }
        let wire_key = match key.as_str() {
            "opcode" => "opcode",
            "string" => "string",
            "literal" => "literal",
            "call" | "method_call" | "methodcall" => "method_call",
            "field" | "field_access" | "fieldaccess" => "field_access",
            "location" => "location",
            _ => return Err(format!("unsupported --filter property '{key}'")),
        };
        if result.contains_key(wire_key) {
            return Err(format!("--filter contains duplicate '{key}'"));
        }
        result.insert(wire_key.to_string(), json!(value));
    }
    if !result.keys().any(|key| is_match_property(key)) {
        return Err("--filter must define opcode, string, literal, call, or field".to_string());
    }
    Ok(Value::Object(result))
}

fn is_match_property(key: &str) -> bool {
    matches!(key, "opcode" | "string" | "literal" | "method_call" | "field_access")
}

/// The `dry_run_fingerprint` arguments the Kotlin client builds, in its order, without `apks`.
pub(crate) fn fingerprint_args(tokens: &[String], opts: &OptionBag) -> Result<Map<String, Value>, String> {
    let mut args = Map::new();
    if let Some(raw) = single_value(opts, "--fingerprint")? {
        args.extend(read_fingerprint_definition(raw)?);
    }
    if let Some(class) = single_value(opts, "--class")? {
        args.insert("defining_class".to_string(), json!(class_selector(class)));
    }
    if let Some(name) = single_value(opts, "--name")? {
        args.insert("name".to_string(), json!(name));
    }
    if let Some(return_type) = single_value(opts, "--return")? {
        args.insert("return_type".to_string(), json!(fingerprint_type(return_type, false)?));
    }

    let mut parameters_raw = Vec::new();
    for (index, value) in opts.all_values("--param").iter().enumerate() {
        parameters_raw.extend(split_comma_values(value, "--param", index)?);
    }
    let parameters = parameters_raw
        .iter()
        .map(|parameter| fingerprint_type(parameter, true))
        .collect::<Result<Vec<_>, _>>()?;
    if !parameters.is_empty() {
        args.insert("parameters".to_string(), json!(parameters));
    }

    let strings = opts.all_values("--string");
    if !strings.is_empty() {
        args.insert("strings".to_string(), json!(strings));
    }

    let mut access_flags = Vec::new();
    for (index, value) in opts.all_values("--access").iter().enumerate() {
        access_flags.extend(split_comma_values(value, "--access", index)?);
    }
    if !access_flags.is_empty() {
        args.insert("access_flags".to_string(), json!(access_flags));
    }

    let filters = filter_objects(tokens)?;
    if !filters.is_empty() {
        args.insert("filters".to_string(), Value::Array(filters));
    }

    if let Some(limit) = single_value(opts, "--limit")? {
        let (bounded, warning) = parse_clamped_limit(limit, "--limit")?;
        if let Some(warning) = warning {
            eprintln!("{warning}");
        }
        args.insert("limit".to_string(), json!(bounded));
    }
    if opts.flag("--table") {
        args.insert("table".to_string(), json!(true));
    }
    let called_by = opts.all_values("--called-by");
    if !called_by.is_empty() {
        args.insert("called_by".to_string(), json!(called_by));
    }
    if opts.flag("--explain") {
        args.insert("explain".to_string(), json!(true));
    }
    Ok(args)
}

/// `readFingerprintDefinition`: a JSON object given inline, or the path of a file holding one.
pub(crate) fn read_fingerprint_definition(raw: &str) -> Result<Map<String, Value>, String> {
    let source = raw.trim();
    if source.is_empty() {
        return Err("--fingerprint requires JSON or a JSON file path".to_string());
    }
    let text = fingerprint_source_text(source)?;
    let Value::Object(fields) = parse_fingerprint_json(&text)? else {
        return Err("--fingerprint JSON must be an object".to_string());
    };
    let root = Value::Object(fields);
    validate_fingerprint_node(&root, 0)?;
    let Value::Object(fields) = root else {
        unreachable!("the root was built from an object");
    };

    let mut result = Map::new();
    for (key, value) in &fields {
        let normalized = fingerprint_field_name(key).ok_or_else(|| format!("unsupported --fingerprint property '{key}'"))?;
        if result.contains_key(normalized) {
            return Err(format!("--fingerprint contains duplicate property '{key}'"));
        }
        result.insert(normalized.to_string(), normalize_fingerprint_value(normalized, value)?);
    }
    Ok(result)
}

/// The text to parse: the inline source, or the bounded contents of an existing fingerprint file.
fn fingerprint_source_text(source: &str) -> Result<String, String> {
    let path = normalized_absolute_path(source);
    if source.starts_with('{') || fs::symlink_metadata(&path).is_err() {
        return Ok(source.to_string());
    }
    let resolved = crate::server::apk::resolve(&path.to_string_lossy())
        .map_err(|failure| format!("invalid --fingerprint JSON or file path: {}", failure.message))?;
    read_bounded_fingerprint_file(&resolved)
}

/// `Path.of(source).toAbsolutePath().normalize()`, lexically.
fn normalized_absolute_path(source: &str) -> PathBuf {
    let raw = Path::new(source);
    let absolute = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(raw)
    };
    normalize_components(&absolute).map(PathBuf::from).unwrap_or(absolute)
}

/// `readBoundedFingerprintFile`: a regular file no larger than the limit, unchanged while it is read.
fn read_bounded_fingerprint_file(path: &Path) -> Result<String, String> {
    let before = fs::symlink_metadata(path)
        .map_err(|error| format!("--fingerprint path is not readable: {}", safe_message(&error.to_string())))?;
    if before.file_type().is_symlink() || !before.file_type().is_file() {
        return Err("--fingerprint path is not a regular file".to_string());
    }
    if before.size() > MAX_FINGERPRINT_BYTES {
        return Err(format!("--fingerprint file exceeds {MAX_FINGERPRINT_BYTES} bytes"));
    }
    let file = fs::File::open(path)
        .map_err(|error| format!("could not read --fingerprint: {}", safe_message(&error.to_string())))?;
    let mut bytes = Vec::new();
    file.take(MAX_FINGERPRINT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read --fingerprint: {}", safe_message(&error.to_string())))?;
    if bytes.len() as u64 > MAX_FINGERPRINT_BYTES {
        return Err(format!("--fingerprint file exceeds {MAX_FINGERPRINT_BYTES} bytes"));
    }
    let after = fs::symlink_metadata(path)
        .map_err(|error| format!("--fingerprint path is not readable: {}", safe_message(&error.to_string())))?;
    let changed = !after.file_type().is_file()
        || after.file_type().is_symlink()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.size() != after.size()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec();
    if changed {
        return Err("--fingerprint file changed while it was being read".to_string());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses with Jackson's rules: duplicate keys and trailing tokens are errors, and nesting is bounded.
/// Empty input parses to `null`, which the caller rejects as a non-object.
fn parse_fingerprint_json(text: &str) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    let invalid = |error: serde_json::Error| format!("--fingerprint is not valid JSON: {}", safe_message(&error.to_string()));
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = StrictNode { depth: 0 }.deserialize(&mut deserializer).map_err(invalid)?;
    deserializer.end().map_err(invalid)?;
    Ok(value)
}

struct StrictNode {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictNode {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictVisitor { depth: self.depth })
    }
}

struct StrictVisitor {
    depth: usize,
}

impl StrictVisitor {
    /// The depth of a container opened here, rejected past the limit with Jackson's message.
    fn nested<E: de::Error>(&self) -> Result<usize, E> {
        let depth = self.depth + 1;
        if depth > MAX_FINGERPRINT_JSON_DEPTH {
            return Err(E::custom(format!(
                "Document nesting depth ({depth}) exceeds the maximum allowed ({MAX_FINGERPRINT_JSON_DEPTH}, from `StreamReadConstraints.getMaxNestingDepth()`)"
            )));
        }
        Ok(depth)
    }
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let depth = self.nested::<A::Error>()?;
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(StrictNode { depth })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let depth = self.nested::<A::Error>()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("Duplicate field '{key}'")));
            }
            let value = map.next_value_seed(StrictNode { depth })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// `validateFingerprintNode`: depth, string length, and the field and item counts.
fn validate_fingerprint_node(node: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_FINGERPRINT_JSON_DEPTH {
        return Err(format!(
            "--fingerprint JSON exceeds the maximum nesting depth of {MAX_FINGERPRINT_JSON_DEPTH}"
        ));
    }
    match node {
        Value::String(text) if text.encode_utf16().count() > MAX_CLI_TOKEN_LENGTH => {
            Err(format!("--fingerprint string exceeds {MAX_CLI_TOKEN_LENGTH} characters"))
        }
        Value::Object(fields) => {
            if fields.len() > MAX_FINGERPRINT_OBJECT_FIELDS {
                return Err(format!("--fingerprint object exceeds {MAX_FINGERPRINT_OBJECT_FIELDS} fields"));
            }
            fields.values().try_for_each(|value| validate_fingerprint_node(value, depth + 1))
        }
        Value::Array(items) => {
            if items.len() > MAX_FINGERPRINT_ARRAY_ITEMS {
                return Err(format!("--fingerprint array exceeds {MAX_FINGERPRINT_ARRAY_ITEMS} items"));
            }
            items.iter().try_for_each(|item| validate_fingerprint_node(item, depth + 1))
        }
        _ => Ok(()),
    }
}

/// `fingerprintFieldName`: the accepted spellings of each fingerprint property.
fn fingerprint_field_name(raw: &str) -> Option<&'static str> {
    Some(match raw.trim().to_lowercase().as_str() {
        "class" | "defining_class" | "definingclass" => "defining_class",
        "name" => "name",
        "return" | "return_type" | "returntype" => "return_type",
        "access_flags" | "accessflags" => "access_flags",
        "parameters" | "params" => "parameters",
        "strings" => "strings",
        "filters" => "filters",
        _ => return None,
    })
}

/// `normalizeFingerprintValue`.
fn normalize_fingerprint_value(key: &str, node: &Value) -> Result<Value, String> {
    Ok(match key {
        "defining_class" => json!(class_selector(&require_json_string(node, key)?)),
        "name" => json!(require_json_string(node, key)?),
        "return_type" => json!(fingerprint_type(&require_json_string(node, key)?, false)?),
        "access_flags" => json!(normalize_json_string_list(node, key)?),
        "parameters" => {
            let parameters = normalize_json_string_list(node, key)?;
            let canonical = parameters
                .iter()
                .map(|parameter| fingerprint_type(parameter, true))
                .collect::<Result<Vec<_>, _>>()?;
            json!(canonical)
        }
        "strings" => json!(normalize_json_string_list(node, key)?),
        "filters" => normalize_json_filters(node)?,
        other => return Err(format!("unsupported --fingerprint property '{other}'")),
    })
}

fn require_json_string(node: &Value, key: &str) -> Result<String, String> {
    match node {
        Value::String(text) => Ok(text.clone()),
        _ => Err(format!("--fingerprint.{key} must be a string")),
    }
}

fn normalize_json_string_list(node: &Value, key: &str) -> Result<Vec<String>, String> {
    let Value::Array(items) = node else {
        return Err(format!("--fingerprint.{key} must be an array of strings"));
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            Value::String(text) if !text.trim().is_empty() => Ok(text.clone()),
            _ => Err(format!("--fingerprint.{key}[{index}] must be a non-empty string")),
        })
        .collect()
}

/// `normalizeJsonFilters`: each filter object maps its property spellings to wire keys.
fn normalize_json_filters(node: &Value) -> Result<Value, String> {
    let Value::Array(items) = node else {
        return Err("--fingerprint.filters must be an array of objects".to_string());
    };
    let mut filters = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Value::Object(fields) = item else {
            return Err(format!("--fingerprint.filters[{index}] must be an object"));
        };
        let mut filter = Map::new();
        for (key, value) in fields {
            let wire_key = match key.trim().to_lowercase().as_str() {
                "opcode" => "opcode",
                "string" => "string",
                "literal" => "literal",
                "call" | "method_call" | "methodcall" => "method_call",
                "field" | "field_access" | "fieldaccess" => "field_access",
                "location" => "location",
                _ => return Err(format!("unsupported --fingerprint.filters[{index}] property '{key}'")),
            };
            if filter.contains_key(wire_key) {
                return Err(format!("--fingerprint.filters[{index}] contains duplicate '{wire_key}'"));
            }
            let converted = if wire_key == "literal" {
                value.clone()
            } else {
                Value::String(require_json_string(value, &format!("filters[{index}].{key}"))?)
            };
            filter.insert(wire_key.to_string(), converted);
        }
        if !filter.keys().any(|key| is_match_property(key)) {
            return Err(format!("--fingerprint.filters[{index}] must define a match property"));
        }
        filters.push(Value::Object(filter));
    }
    Ok(Value::Array(filters))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn scan_keeps_values_out_of_the_option_namespace() {
        let found = scan(&tokens(&["--filter", "opcode=nop", "--table", "a.apk", "--", "--name"]));
        let names: Vec<&str> = found.iter().map(|scanned| scanned.name.as_str()).collect();
        assert_eq!(names, ["--filter", "--table"]);
        assert_eq!(found[0].value.as_deref(), Some("opcode=nop"));
        assert_eq!(found[1].value, None);
    }

    #[test]
    fn filter_objects_follow_command_line_order() {
        let objects = filter_objects(&tokens(&[
            "--opcode", "invoke-virtual, return-void", "--call", "->toString()", "--literal", "-1", "--field",
            "Lfoo;->bar:I", "--filter", "string=hi,there",
        ]))
        .unwrap();
        assert_eq!(
            objects,
            vec![
                json!({"opcode": "invoke-virtual"}),
                json!({"opcode": "return-void"}),
                json!({"method_call": "->toString()"}),
                json!({"literal": "-1"}),
                json!({"field_access": "Lfoo;->bar:I"}),
                json!({"string": "hi,there"}),
            ]
        );
    }

    #[test]
    fn filter_expressions_split_only_before_known_keys() {
        assert_eq!(
            split_filter_properties("opcode=const,literal=0x10,location=within:2"),
            vec!["opcode=const", "literal=0x10", "location=within:2"]
        );
        assert_eq!(split_filter_properties("string=a,b=c"), vec!["string=a,b=c"]);
        assert_eq!(
            parse_filter_expression("CALL=->x(),Field=La;->b:I,location=first").unwrap(),
            json!({"method_call": "->x()", "field_access": "La;->b:I", "location": "first"})
        );
    }

    #[test]
    fn filter_expression_errors_match_the_client() {
        assert_eq!(
            parse_filter_expression("   ").unwrap_err(),
            "--filter requires comma-separated key=value properties"
        );
        assert_eq!(
            parse_filter_expression("opcode").unwrap_err(),
            "--filter property 'opcode' must use key=value syntax"
        );
        assert_eq!(parse_filter_expression("opcode=").unwrap_err(), "--filter property 'opcode' must have a value");
        assert_eq!(
            parse_filter_expression("color=red").unwrap_err(),
            "unsupported --filter property 'color'"
        );
        assert_eq!(
            parse_filter_expression("call=a,method_call=b").unwrap_err(),
            "--filter contains duplicate 'method_call'"
        );
        assert_eq!(
            parse_filter_expression("location=first").unwrap_err(),
            "--filter must define opcode, string, literal, call, or field"
        );
    }

    #[test]
    fn comma_values_and_empty_parts() {
        assert_eq!(split_comma_values("public, static", "--access", 0).unwrap(), vec!["public", "static"]);
        assert_eq!(
            split_comma_values("public,,static", "--access", 2).unwrap_err(),
            "--access[2] contains an empty comma-separated value"
        );
    }

    #[test]
    fn fingerprint_types_canonicalize_like_the_client() {
        assert_eq!(fingerprint_type("L", false).unwrap(), "L");
        assert_eq!(fingerprint_type(" int ", false).unwrap(), "I");
        assert_eq!(fingerprint_type("Ljava.lang.String;", false).unwrap(), "Ljava/lang/String;");
        assert_eq!(fingerprint_type("[[java.lang.Object", false).unwrap(), "[[Ljava/lang/Object;");
        assert_eq!(fingerprint_type("*", true).unwrap(), "*");
        assert_eq!(fingerprint_type("?", true).unwrap(), "?");
        assert_eq!(
            fingerprint_type("*", false).unwrap_err(),
            "return type '*' is not a supported return wildcard; use L for any object"
        );
        assert_eq!(
            fingerprint_type("[?", true).unwrap_err(),
            "return type '?' is not a supported return wildcard; use L for any object"
        );
    }

    #[test]
    fn class_selectors_follow_the_client_rules() {
        assert_eq!(class_selector("Lcom.example."), "Lcom/example/");
        assert_eq!(class_selector("com.example.Foo"), "Lcom/example/Foo;");
        assert_eq!(class_selector("Lcom/example/*"), "Lcom/example/");
        assert_eq!(class_selector("Lcom/example/Foo;"), "Lcom/example/Foo;");
        assert_eq!(class_selector("int"), "I");
    }

    #[test]
    fn limits_parse_hex_and_clamp_with_a_warning() {
        assert_eq!(parse_clamped_limit("25", "--limit").unwrap(), (25, None));
        assert_eq!(parse_clamped_limit("0x10", "--limit").unwrap(), (16, None));
        assert_eq!(
            parse_clamped_limit("0", "--limit").unwrap(),
            (1, Some("dexscope: --limit 0 is outside 1..100; using 1".to_string()))
        );
        assert_eq!(
            parse_clamped_limit("250", "--limit").unwrap(),
            (100, Some("dexscope: --limit 250 is outside 1..100; using 100".to_string()))
        );
        assert_eq!(parse_clamped_limit("many", "--limit").unwrap_err(), "--limit must be an integer");
        assert_eq!(parse_clamped_limit("99999999999", "--limit").unwrap_err(), "--limit must be an integer");
    }

    #[test]
    fn inline_fingerprint_maps_keys_and_filters() {
        let fields = read_fingerprint_definition(
            r#"{"name":"onCreate","class":"Lcom.example.","return":"V","params":["Landroid.os.Bundle"],
                "filters":[{"opcode":"invoke-virtual","call":"->toString()"},{"literal":4096}]}"#,
        )
        .unwrap();
        assert_eq!(fields["name"], json!("onCreate"));
        assert_eq!(fields["defining_class"], json!("Lcom/example/"));
        assert_eq!(fields["return_type"], json!("V"));
        assert_eq!(fields["parameters"], json!(["Landroid/os/Bundle;"]));
        assert_eq!(
            fields["filters"],
            json!([{"opcode": "invoke-virtual", "method_call": "->toString()"}, {"literal": 4096}])
        );
    }

    #[test]
    fn inline_fingerprint_errors_match_the_client() {
        let error = |raw: &str| read_fingerprint_definition(raw).unwrap_err();
        assert_eq!(error("  "), "--fingerprint requires JSON or a JSON file path");
        assert_eq!(error("[]"), "--fingerprint JSON must be an object");
        assert_eq!(error(r#"{"colour":"red"}"#), "unsupported --fingerprint property 'colour'");
        assert_eq!(error(r#"{"name":"a","NAME":"b"}"#), "--fingerprint contains duplicate property 'NAME'");
        assert_eq!(error(r#"{"name":5}"#), "--fingerprint.name must be a string");
        assert_eq!(error(r#"{"strings":"x"}"#), "--fingerprint.strings must be an array of strings");
        assert_eq!(error(r#"{"strings":[" "]}"#), "--fingerprint.strings[0] must be a non-empty string");
        assert_eq!(error(r#"{"filters":{}}"#), "--fingerprint.filters must be an array of objects");
        assert_eq!(error(r#"{"filters":[1]}"#), "--fingerprint.filters[0] must be an object");
        assert_eq!(
            error(r#"{"filters":[{"colour":"x"}]}"#),
            "unsupported --fingerprint.filters[0] property 'colour'"
        );
        assert_eq!(
            error(r#"{"filters":[{"opcode":"a","method_call":"b","call":"c"}]}"#),
            "--fingerprint.filters[0] contains duplicate 'method_call'"
        );
        assert_eq!(error(r#"{"filters":[{"opcode":3}]}"#), "--fingerprint.filters[0].opcode must be a string");
        assert_eq!(
            error(r#"{"filters":[{"location":"first"}]}"#),
            "--fingerprint.filters[0] must define a match property"
        );
        assert!(error(r#"{"name":"a","name":"b"}"#).contains("Duplicate field 'name'"));
        assert!(error(r#"{"name":"a"} trailing"#).starts_with("--fingerprint is not valid JSON"));
    }

    #[test]
    fn fingerprint_json_nesting_is_bounded() {
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let error = parse_fingerprint_json(&deep).unwrap_err();
        assert!(error.starts_with("--fingerprint is not valid JSON: Document nesting depth (33)"));
        let long = format!("{{\"name\":\"{}\"}}", "a".repeat(MAX_CLI_TOKEN_LENGTH + 1));
        assert_eq!(
            read_fingerprint_definition(&long).unwrap_err(),
            "--fingerprint string exceeds 16384 characters"
        );
    }

    #[test]
    fn fingerprint_file_path_is_read_once_and_bounded() {
        let directory = std::env::temp_dir().join(format!("dexscope-dry-run-test-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join("fingerprint.json");
        fs::write(&file, r#"{"name":"onCreate","return":"V"}"#).unwrap();
        let fields = read_fingerprint_definition(&file.to_string_lossy()).unwrap();
        assert_eq!(fields["name"], json!("onCreate"));
        assert_eq!(fields["return_type"], json!("V"));

        fs::write(&file, vec![b' '; (MAX_FINGERPRINT_BYTES + 1) as usize]).unwrap();
        assert_eq!(
            read_fingerprint_definition(&file.to_string_lossy()).unwrap_err(),
            "--fingerprint file exceeds 524288 bytes"
        );

        let missing_directory = directory.join("not-a-file");
        fs::create_dir_all(&missing_directory).unwrap();
        assert!(read_fingerprint_definition(&missing_directory.to_string_lossy())
            .unwrap_err()
            .starts_with("invalid --fingerprint JSON or file path: APK '"));
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn repeated_flags_and_token_limits_are_rejected() {
        assert_eq!(
            reject_repeated_flag(&tokens(&["--table", "a.apk", "--table"]), "--table").unwrap_err(),
            "option '--table' may only be provided once"
        );
        assert!(reject_repeated_flag(&tokens(&["--table", "a.apk"]), "--table").is_ok());
        let many: Vec<String> = (0..=MAX_CLI_TOKENS).map(|i| format!("t{i}")).collect();
        assert_eq!(check_token_limits(&many).unwrap_err(), "too many command-line arguments");
    }
}
