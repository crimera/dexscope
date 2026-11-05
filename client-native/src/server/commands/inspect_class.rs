//! `inspect_class`: one class declaration, its member lists, and one page of methods.
//!
//! Ports `InspectClass.inspect` (the in-memory path) and `compactInspectClass` from
//! `DaemonServer.kt`. Member lists come from the class skeleton, so a method body is
//! only read when its method is on the requested page. Output the Rust side cannot
//! reproduce byte for byte is reported as a failure.

use super::regex_compat::CompatRegex as Regex;
use reseam_dex::{
    AccessFlags, DexError, DexFile, EncodedField, EncodedValue, FieldIdx, MethodHandleMember, MethodHandleType, MethodHeader, MethodIdx,
    MethodSummary,
    summarize_resident,
};
use serde_json::{Map, Value, json};

use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, safe_message, trim_trailing_newline};

const DEFAULT_LIMIT: i32 = 50;
const MAX_LIMIT: i32 = 100;
/// Longest string shown in full, in UTF-16 units, as in `InspectClass.kt`.
const MAX_VALUE_LENGTH: usize = 4096;
const TRUNCATION_SUFFIX: char = '…';

/// dexlib2's `AccessFlags` in declaration order: name, value, and whether the flag is valid
/// in the `(class, method, field)` contexts. `getAccessFlagsFor*` lists set flags in this order.
const ACCESS_FLAGS: [(&str, u32, [bool; 3]); 19] = [
    ("public", 0x0001, [true, true, true]),
    ("private", 0x0002, [true, true, true]),
    ("protected", 0x0004, [true, true, true]),
    ("static", 0x0008, [true, true, true]),
    ("final", 0x0010, [true, true, true]),
    ("synchronized", 0x0020, [false, true, false]),
    ("volatile", 0x0040, [false, false, true]),
    ("bridge", 0x0040, [false, true, false]),
    ("transient", 0x0080, [false, false, true]),
    ("varargs", 0x0080, [false, true, false]),
    ("native", 0x0100, [false, true, false]),
    ("interface", 0x0200, [true, false, false]),
    ("abstract", 0x0400, [true, true, false]),
    ("strictfp", 0x0800, [false, true, false]),
    ("synthetic", 0x1000, [true, true, true]),
    ("annotation", 0x2000, [true, false, false]),
    ("enum", 0x4000, [true, false, true]),
    ("constructor", 0x10000, [false, true, false]),
    ("declared-synchronized", 0x20000, [false, true, false]),
];

#[derive(Clone, Copy)]
enum Scope {
    Class,
    Method,
    Field,
}

/// `AccessFlags.getAccessFlagsFor{Class,Method,Field}`, as the lowercased names `InspectClass` prints.
fn access_flag_names(bits: u32, scope: Scope) -> Vec<&'static str> {
    let context = match scope {
        Scope::Class => 0,
        Scope::Method => 1,
        Scope::Field => 2,
    };
    ACCESS_FLAGS
        .iter()
        .filter(|(_, value, valid)| valid[context] && bits & value != 0)
        .map(|(name, _, _)| *name)
        .collect()
}

fn has(bits: u32, flag: AccessFlags) -> bool {
    bits & flag.bits() != 0
}

/// `MethodUtil.isDirect`: static, private, and constructor methods.
fn is_direct(flags: u32) -> bool {
    has(flags, AccessFlags::STATIC) || has(flags, AccessFlags::PRIVATE) || has(flags, AccessFlags::CONSTRUCTOR)
}

struct Request {
    class_descriptor: String,
    include_fields: bool,
    include_methods: bool,
    member_filter: Option<String>,
    offset: i32,
    limit: i32,
}

/// `inspect_class`. Reads the arguments in the order `dispatchInspectClass` does, then looks the class up.
pub fn inspect_class(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let request = Request {
        class_descriptor: normalize_class_descriptor(&args.required_string(&[
            "class_descriptor",
            "class",
            "descriptor",
        ])?),
        include_fields: args.boolean("include_fields", true)?,
        include_methods: args.boolean("include_methods", true)?,
        member_filter: args.optional_string(&["member_filter"])?,
        offset: args.int("offset", 0)?,
        limit: args.int("limit", DEFAULT_LIMIT)?,
    };
    validate(&request)?;
    let matcher = request
        .member_filter
        .as_deref()
        .map(compile_member_filter)
        .transpose()?;
    let loaded = ctx.repo.load(&apk)?;
    let class = resolve_class(&loaded, &request.class_descriptor, &apk)?;
    let inspection = inspect_class_def(&loaded, class, &request, matcher.as_ref(), &apk)?;
    Ok(DispatchResult::new(inspection.structured(), inspection.compact()))
}

/// `validateRequest`. The blank `member_filter` check happens in `optional_string`.
fn validate(request: &Request) -> Result<(), Failure> {
    validate_class_descriptor(&request.class_descriptor)?;
    if request.offset < 0 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "offset must be non-negative.",
            "Use a 0-based offset greater than or equal to zero.",
        ));
    }
    if !(1..=MAX_LIMIT).contains(&request.limit) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            format!("Use a limit in the documented range 1..{MAX_LIMIT}."),
        ));
    }
    Ok(())
}

fn compile_member_filter(filter: &str) -> Result<Regex, Failure> {
    Regex::compile_or_invalid(
        filter,
        false,
        "Correct the regular expression or use a plain member name substring.",
    )
}

fn is_selected(matcher: Option<&Regex>, name: &str) -> bool {
    matcher.is_none_or(|regex| regex.is_match(name))
}

fn resolve_class(loaded: &LoadedApk, descriptor: &str, apk: &str) -> Result<ClassRef, Failure> {
    match loaded.find_classes(descriptor) {
        [] => Err(Failure::new(
            "CLASS_NOT_FOUND",
            format!("Class '{descriptor}' was not found in APK '{apk}'."),
            "Check the package prefix and spelling, then use search_anchors with a known string, type, method, or resource ID to discover the exact class descriptor.",
        )),
        [class] => Ok(*class),
        _ => Err(Failure::new(
            "CLASS_AMBIGUOUS",
            format!("Class '{descriptor}' appears in multiple DEX entries in APK '{apk}'."),
            "Inspect APK packaging and use an APK with one unique definition for the requested class.",
        )),
    }
}

/// `InspectClass.inspectInMemory`: the class declaration, its fields, and one page of methods.
fn inspect_class_def(
    loaded: &LoadedApk,
    class: ClassRef,
    request: &Request,
    matcher: Option<&Regex>,
    apk: &str,
) -> Result<Inspection, Failure> {
    let dex = loaded.dex(class);
    let descriptor = request.class_descriptor.as_str();
    let parse = |error: DexError| parse_failed(descriptor, apk, &error);

    let header = dex.classes().header(class.index);
    let class_flags = header.access_flags.bits();
    let members = class_members(dex, class.index).map_err(&parse)?;

    let mut fields = Vec::new();
    for field in members.fields {
        let id = dex.field_id(field.field);
        let name = dex.strings().get(id.name).into_owned();
        if is_selected(matcher, &name) {
            fields.push(FieldRow {
                index: field.field,
                flags: field.access_flags.bits(),
                name,
                type_: dex.type_descriptor(id.type_).into_owned(),
            });
        }
    }
    fields.sort_by(|left, right| {
        right
            .is_static()
            .cmp(&left.is_static())
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.type_.cmp(&right.type_))
    });
    let total_fields = fields.len();
    let rendered_fields = if request.include_fields {
        let values = dex.class_static_values(class.index).map_err(&parse)?;
        let mut lines = Vec::with_capacity(fields.len());
        for row in &fields {
            let value = match values.get(&row.index) {
                Some(value) if row.is_static() => compact_value(dex, value)?,
                _ => None,
            };
            lines.push(render_field(row, value));
        }
        Some(lines)
    } else {
        None
    };

    let mut methods = Vec::new();
    if request.include_methods {
        for method in members.methods {
            let id = dex.method_id(method.method);
            let name = dex.strings().get(id.name);
            if is_selected(matcher, &name) {
                let signature = format!("{name}{}", dex.proto_descriptor(&dex.proto(id.proto)));
                methods.push(MethodRow {
                    signature,
                    flags: method.flags,
                    body: method.body,
                });
            }
        }
        methods.sort_by(|left, right| {
            is_direct(right.flags)
                .cmp(&is_direct(left.flags))
                .then_with(|| left.signature.cmp(&right.signature))
        });
    }

    let (pagination, page) = if request.include_methods {
        let total = methods.len();
        let start = (request.offset as usize).min(total);
        let end = if start == total {
            total
        } else {
            (checked_add(request.offset, request.limit)? as usize).min(total)
        };
        let has_more = end < total;
        let next_offset = if has_more {
            Some(checked_add(request.offset, request.limit)?)
        } else {
            None
        };
        let mut lines = Vec::with_capacity(end - start);
        for row in &methods[start..end] {
            lines.push(render_method(dex, row).map_err(&parse)?);
        }
        let pagination = Pagination {
            total_methods: total,
            offset: request.offset,
            limit: request.limit,
            has_more,
            next_offset,
        };
        (Some(pagination), Some(lines))
    } else {
        (None, None)
    };

    let mut interfaces: Vec<String> = dex
        .classes()
        .interfaces(class.index)
        .iter()
        .map(|index| dex.type_descriptor(*index).into_owned())
        .collect();
    interfaces.sort();
    let is_interface = has(class_flags, AccessFlags::INTERFACE);

    Ok(Inspection {
        class: loaded.descriptor(class),
        access_flags: access_flag_names(class_flags, Scope::Class),
        superclass: header
            .superclass
            .filter(|_| !is_interface)
            .map(|index| dex.type_descriptor(index).into_owned()),
        interfaces,
        source_file: header.source_file.map(|index| dex.strings().get(index).into_owned()),
        dex_entry: loaded.entry_name(class).to_string(),
        total_fields,
        fields: rendered_fields,
        methods: page,
        pagination,
    })
}

fn checked_add(offset: i32, limit: i32) -> Result<i32, Failure> {
    offset.checked_add(limit).ok_or_else(|| {
        Failure::new(
            "INVALID_ARGUMENT",
            "method pagination offset overflowed the supported integer range.",
            "Use a smaller offset.",
        )
    })
}

/// The `DEX_PARSE_FAILED` that `InspectClass.inspect` raises for a read failure.
fn parse_failed(descriptor: &str, apk: &str, error: &DexError) -> Failure {
    Failure::new(
        "DEX_PARSE_FAILED",
        format!(
            "Could not inspect class '{descriptor}' in APK '{apk}': {}",
            safe_message(&error.to_string())
        ),
        "Replace or re-obtain the APK, then retry inspection.",
    )
}

/// The result of `InspectClass.Inspection`, before rendering.
struct Inspection {
    class: String,
    access_flags: Vec<&'static str>,
    superclass: Option<String>,
    interfaces: Vec<String>,
    source_file: Option<String>,
    dex_entry: String,
    total_fields: usize,
    fields: Option<Vec<String>>,
    methods: Option<Vec<String>>,
    pagination: Option<Pagination>,
}

struct Pagination {
    total_methods: usize,
    offset: i32,
    limit: i32,
    has_more: bool,
    next_offset: Option<i32>,
}

impl Inspection {
    /// `toStructuredContent()`, with keys in Kotlin's insertion order.
    fn structured(&self) -> Value {
        let mut result = Map::new();
        result.insert("class".into(), json!(self.class));
        result.insert("access_flags".into(), json!(self.access_flags));
        result.insert("superclass".into(), json!(self.superclass));
        result.insert("interfaces".into(), json!(self.interfaces));
        result.insert("source_file".into(), json!(self.source_file));
        result.insert("dex_entry".into(), json!(self.dex_entry));
        result.insert("total_fields".into(), json!(self.total_fields));
        if let Some(fields) = &self.fields {
            result.insert("fields".into(), json!(fields));
        }
        if let Some(methods) = &self.methods {
            result.insert("methods".into(), json!(methods));
        }
        if let Some(pagination) = &self.pagination {
            result.insert(
                "pagination".into(),
                json!({
                    "total_methods": pagination.total_methods,
                    "offset": pagination.offset,
                    "limit": pagination.limit,
                    "has_more": pagination.has_more,
                    "next_offset": pagination.next_offset,
                }),
            );
        }
        Value::Object(result)
    }

    /// `compactInspectClass`.
    fn compact(&self) -> String {
        let mut out = format!("# class {}", self.class);
        if !self.access_flags.is_empty() {
            out.push_str(&format!(" ({})", self.access_flags.join(" ")));
        }
        out.push('\n');
        if let Some(superclass) = &self.superclass {
            out.push_str(&format!("# super: {superclass}\n"));
        }
        if !self.interfaces.is_empty() {
            out.push_str(&format!("# interfaces: {}\n", self.interfaces.join(", ")));
        }
        if let Some(source) = &self.source_file {
            out.push_str(&format!("# source: {source}\n"));
        }
        out.push_str(&format!("# dex: {}\n", self.dex_entry));
        if let Some(fields) = &self.fields {
            out.push_str("[fields]\n");
            for line in fields {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if let Some(methods) = &self.methods {
            out.push_str("[methods]\n");
            for line in methods {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if let Some(next) = self
            .pagination
            .as_ref()
            .filter(|page| page.has_more)
            .and_then(|page| page.next_offset)
        {
            out.push_str(&format!("# next_offset: {next}\n"));
        }
        trim_trailing_newline(out)
    }
}

struct FieldRow {
    index: FieldIdx,
    flags: u32,
    name: String,
    type_: String,
}

impl FieldRow {
    fn is_static(&self) -> bool {
        has(self.flags, AccessFlags::STATIC)
    }
}

/// `FieldView.toCompactString`.
fn render_field(row: &FieldRow, value: Option<String>) -> String {
    let flags = access_flag_names(row.flags, Scope::Field);
    let declaration = format!("{}:{}", row.name, row.type_);
    let field = if flags.is_empty() {
        declaration
    } else {
        format!("{} {declaration}", flags.join(" "))
    };
    match value {
        Some(value) => format!("{field} = {value}"),
        None => field,
    }
}

struct MethodRow {
    signature: String,
    flags: u32,
    body: Body,
}

/// `MethodView.toCompactString`.
fn render_method(dex: &DexFile, row: &MethodRow) -> reseam_dex::Result<String> {
    let flags = access_flag_names(row.flags, Scope::Method);
    let declaration = if flags.is_empty() {
        row.signature.clone()
    } else {
        format!("{} {}", flags.join(" "), row.signature)
    };
    let status = match (
        has(row.flags, AccessFlags::ABSTRACT),
        has(row.flags, AccessFlags::NATIVE),
    ) {
        (true, true) => "[abstract, native]".to_string(),
        (true, false) => "[abstract]".to_string(),
        (false, true) => "[native]".to_string(),
        (false, false) => {
            let summary = row.body.summary(dex)?;
            if summary.has_code {
                format!(
                    "[registers: {}, instructions: {}]",
                    summary.registers_size, summary.instruction_count
                )
            } else {
                "[no implementation]".to_string()
            }
        }
    };
    Ok(format!("{declaration} {status}"))
}

/// Where a method's code lives. A deferred class keeps it in the file, so it is only
/// summarized when the method is on the requested page.
enum Body {
    Deferred(MethodHeader),
    Resident(MethodSummary),
}

impl Body {
    fn summary(&self, dex: &DexFile) -> reseam_dex::Result<MethodSummary> {
        match self {
            Body::Deferred(header) => summarize_api20(dex, header),
            Body::Resident(summary) => Ok(*summary),
        }
    }
}

/// `DexFile::summarize_method` with dexlib2's API-20 instruction framing: the instruction count is what
/// `implementation.instructions` yields, so a method holding ODEX-range opcodes (`throw-verification-error`,
/// `iget-quick`, and so on) counts the way the JVM does. 0xfa-0xff are the real DEX 038+ forms.
fn summarize_api20(dex: &DexFile, header: &MethodHeader) -> reseam_dex::Result<MethodSummary> {
    let mut summary = MethodSummary {
        method: header.method,
        access_flags: header.access_flags,
        registers_size: 0,
        ins_size: 0,
        outs_size: 0,
        has_code: header.code_off != 0,
        instruction_count: 0,
    };
    if header.code_off == 0 {
        return Ok(summary);
    }
    let invalid = |reason: &str| DexError::Invalid { section: "code item", reason: reason.to_string() };
    let buf = dex.raw_buffer().ok_or_else(|| invalid("the DEX has no backing buffer"))?;
    let reader = super::verify::decode::Reader { buf };
    let base = header.code_off as usize;
    let word = |at: usize| reader.u16(at).map_err(|failure| invalid(&failure.message));
    summary.registers_size = word(base)?;
    summary.ins_size = word(base + 2)?;
    summary.outs_size = word(base + 4)?;
    let size = reader.u32(base + 12).map_err(|failure| invalid(&failure.message))? as usize;
    let end = size
        .checked_mul(2)
        .and_then(|bytes| (base + 16).checked_add(bytes))
        .ok_or_else(|| invalid("the instruction count is out of range"))?;
    let mut position = base + 16;
    while position < end {
        let decoded = super::verify::decode::decode_one(&reader, position).map_err(|failure| invalid(&failure.message))?;
        let width = usize::try_from(decoded.units).ok().filter(|width| *width > 0);
        let Some(width) = width else {
            return Err(invalid("an instruction has a non-positive width"));
        };
        position += width * 2;
        summary.instruction_count += 1;
    }
    if position > end {
        return Err(invalid("the last instruction is truncated"));
    }
    Ok(summary)
}

struct MethodEntry {
    method: MethodIdx,
    flags: u32,
    body: Body,
}

#[derive(Default)]
struct Members {
    fields: Vec<EncodedField>,
    methods: Vec<MethodEntry>,
}

/// The static then instance fields and the direct then virtual methods of a class, read
/// without decoding method bodies. A materialized class is read from its IR instead.
fn class_members(dex: &DexFile, class_idx: usize) -> reseam_dex::Result<Members> {
    if let Some(class) = dex.classes().resident(class_idx) {
        let Some(data) = class.class_data.as_deref() else {
            return Ok(Members::default());
        };
        let fields = data
            .static_fields
            .iter()
            .chain(&data.instance_fields)
            .cloned()
            .collect();
        let methods = data
            .direct_methods
            .iter()
            .chain(&data.virtual_methods)
            .map(|method| MethodEntry {
                method: method.method,
                flags: method.access_flags.bits(),
                body: Body::Resident(summarize_resident(method)),
            })
            .collect();
        return Ok(Members { fields, methods });
    }
    let Some(skeleton) = dex.class_skeleton(class_idx)? else {
        return Ok(Members::default());
    };
    let mut fields = skeleton.static_fields;
    fields.extend(skeleton.instance_fields);
    let methods = skeleton
        .direct_methods
        .into_iter()
        .chain(skeleton.virtual_methods)
        .map(|header| MethodEntry {
            method: header.method,
            flags: header.access_flags.bits(),
            body: Body::Deferred(header),
        })
        .collect();
    Ok(Members { fields, methods })
}

/// `compactEncodedValue`: the text after `=`, or `None` when Kotlin prints no value.
fn compact_value(dex: &DexFile, value: &EncodedValue) -> Result<Option<String>, Failure> {
    let text = match value {
        EncodedValue::Null => return Ok(None),
        EncodedValue::Boolean(value) => value.to_string(),
        EncodedValue::Byte(value) => value.to_string(),
        EncodedValue::Short(value) => value.to_string(),
        EncodedValue::Int(value) => value.to_string(),
        EncodedValue::Long(value) => format!("{value}L"),
        EncodedValue::Float(value) => float_text(*value),
        EncodedValue::Double(value) => double_text(*value),
        EncodedValue::Char(value) => format!("'{}'", escape_smali(&char_text(*value))),
        EncodedValue::String(index) => format!("\"{}\"", escape_smali(&bounded(&dex.strings().get(*index)))),
        EncodedValue::Type(index) => bounded(&dex.type_descriptor(*index)),
        // Enum, array, annotation, member-reference, and method-handle values use dexlib2's
        // `DexFormatter.getEncodedValue`, which Kotlin reaches through `toString()`.
        other => {
            let mut out = String::new();
            format_encoded_value(dex, other, &mut out).map_err(|error| {
                Failure::new(
                    "DEX_PARSE_FAILED",
                    format!("Could not read an encoded value: {}", safe_message(&error.to_string())),
                    "Replace or re-obtain the APK, then retry inspection.",
                )
            })?;
            bounded(&out)
        }
    };
    Ok(Some(text))
}

pub(crate) fn field_descriptor(dex: &DexFile, field: FieldIdx) -> String {
    let id = dex.field_id(field);
    format!("{}->{}:{}", dex.type_descriptor(id.class), dex.strings().get(id.name), dex.type_descriptor(id.type_))
}

pub(crate) fn method_descriptor(dex: &DexFile, method: MethodIdx) -> String {
    let id = dex.method_id(method);
    format!(
        "{}->{}{}",
        dex.type_descriptor(id.class),
        dex.strings().get(id.name),
        dex.proto_descriptor(&dex.proto(id.proto))
    )
}

/// `DexFormattedWriter.writeQuotedString`: printable ASCII is kept (`'`, `"`, and `\` escaped), and
/// anything else becomes `\n`, `\r`, `\t`, or `\uXXXX` per UTF-16 unit.
fn write_quoted_string(value: &str, out: &mut String) {
    out.push('"');
    for unit in value.encode_utf16() {
        match unit {
            0x20..=0x7e => {
                if matches!(unit as u8, b'\'' | b'"' | b'\\') {
                    out.push('\\');
                }
                out.push(unit as u8 as char);
            }
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out.push('"');
}

/// `DexFormattedWriter.writeEncodedValue`. Integers are hex of their unsigned two's complement form.
fn format_encoded_value(dex: &DexFile, value: &EncodedValue, out: &mut String) -> reseam_dex::Result<()> {
    use std::fmt::Write;
    match value {
        EncodedValue::Boolean(value) => out.push_str(&value.to_string()),
        EncodedValue::Byte(value) => write!(out, "0x{:x}", *value as u8).unwrap(),
        EncodedValue::Char(value) => write!(out, "0x{value:x}").unwrap(),
        EncodedValue::Short(value) => write!(out, "0x{:x}", *value as u16).unwrap(),
        EncodedValue::Int(value) => write!(out, "0x{:x}", *value as u32).unwrap(),
        EncodedValue::Long(value) => write!(out, "0x{:x}", *value as u64).unwrap(),
        EncodedValue::Float(value) => out.push_str(&float_text(*value)),
        EncodedValue::Double(value) => out.push_str(&double_text(*value)),
        EncodedValue::Annotation(annotation) => {
            out.push_str("Annotation[");
            out.push_str(&dex.type_descriptor(annotation.type_));
            for element in &annotation.elements {
                out.push_str(", ");
                out.push_str(&dex.strings().get(element.name));
                out.push('=');
                format_encoded_value(dex, &element.value, out)?;
            }
            out.push(']');
        }
        EncodedValue::Array(values) => {
            out.push_str("Array[");
            for (index, element) in values.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                format_encoded_value(dex, element, out)?;
            }
            out.push(']');
        }
        EncodedValue::String(index) => write_quoted_string(&dex.strings().get(*index), out),
        EncodedValue::Field(field) | EncodedValue::Enum(field) => out.push_str(&field_descriptor(dex, *field)),
        EncodedValue::Method(method) => out.push_str(&method_descriptor(dex, *method)),
        EncodedValue::Type(index) => out.push_str(&dex.type_descriptor(*index)),
        EncodedValue::MethodType(proto) => out.push_str(&dex.proto_descriptor(&dex.proto(*proto))),
        EncodedValue::MethodHandle(handle) => {
            let handle = dex.method_handle(*handle)?;
            out.push_str(match handle.handle_type {
                MethodHandleType::StaticPut => "static-put",
                MethodHandleType::StaticGet => "static-get",
                MethodHandleType::InstancePut => "instance-put",
                MethodHandleType::InstanceGet => "instance-get",
                MethodHandleType::InvokeStatic => "invoke-static",
                MethodHandleType::InvokeInstance => "invoke-instance",
                MethodHandleType::InvokeConstructor => "invoke-constructor",
                MethodHandleType::InvokeDirect => "invoke-direct",
                MethodHandleType::InvokeInterface => "invoke-interface",
            });
            out.push('@');
            match handle.member {
                MethodHandleMember::Field(field) => out.push_str(&field_descriptor(dex, field)),
                MethodHandleMember::Method(method) => out.push_str(&method_descriptor(dex, method)),
            }
        }
        EncodedValue::Null => out.push_str("null"),
        _ => {}
    }
    Ok(())
}

/// A `char` is a UTF-16 unit. A lone surrogate has no Rust `char`, and Kotlin's UTF-8 writer
/// rejects one outright, so it is shown as U+FFFD here.
fn char_text(unit: u16) -> String {
    char::from_u32(u32::from(unit))
        .unwrap_or(char::REPLACEMENT_CHARACTER)
        .to_string()
}

/// `escapeSmali`.
fn escape_smali(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// `bounded`. Lengths count UTF-16 units. A longer value keeps 4095 units and an ellipsis.
fn bounded(value: &str) -> String {
    if value.encode_utf16().count() <= MAX_VALUE_LENGTH {
        return value.to_string();
    }
    let mut kept = String::new();
    let mut units = 0;
    for ch in value.chars() {
        units += ch.len_utf16();
        if units > MAX_VALUE_LENGTH - 1 {
            break;
        }
        kept.push(ch);
    }
    kept.push(TRUNCATION_SUFFIX);
    kept
}

/// Splits Rust's `{:e}` output, such as `1.25e-3`, into its digits and decimal exponent.
fn scientific_parts(text: &str) -> (String, i32) {
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
    (mantissa.replace('.', ""), exponent.parse().unwrap_or(0))
}

/// Lays out `digits`, which have value `d.ddd * 10^exponent`, the way `Double.toString` does:
/// plain notation for 10^-3 <= |v| < 10^7, otherwise `d.dddE<exponent>`.
fn java_layout(digits: &str, exponent: i32) -> String {
    if !(-3..7).contains(&exponent) {
        let (first, rest) = digits.split_at(1);
        let rest = if rest.is_empty() { "0" } else { rest };
        return format!("{first}.{rest}E{exponent}");
    }
    if exponent < 0 {
        return format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize));
    }
    let integer_len = exponent as usize + 1;
    if digits.len() <= integer_len {
        format!("{digits}{}.0", "0".repeat(integer_len - digits.len()))
    } else {
        format!("{}.{}", &digits[..integer_len], &digits[integer_len..])
    }
}

/// `Float.toString` and `Double.toString` on JDK 19 and later: the shortest digits that round-trip.
/// When that shortest form has one digit, Java prefers the closest two-digit decimal.
macro_rules! java_float_text {
    ($name:ident, $float:ty) => {
        pub(crate) fn $name(value: $float) -> String {
            if value.is_nan() {
                return "NaN".to_string();
            }
            if value.is_infinite() {
                return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
            }
            let sign = if value.is_sign_negative() { "-" } else { "" };
            let magnitude = value.abs();
            if magnitude == 0.0 {
                return format!("{sign}0.0");
            }
            let (mut digits, mut exponent) = scientific_parts(&format!("{magnitude:e}"));
            if digits.len() == 1 {
                let two = format!("{magnitude:.1e}");
                if two.parse::<$float>() == Ok(magnitude) {
                    (digits, exponent) = scientific_parts(&two);
                }
            }
            let digits = digits.trim_end_matches('0');
            format!("{sign}{}", java_layout(digits, exponent))
        }
    };
}

java_float_text!(float_text, f32);
java_float_text!(double_text, f64);

/// `isValidClassBody`: non-empty `/`-separated segments of letters, digits, `_`, and `$`.
fn is_valid_class_body(body: &str) -> bool {
    !body.is_empty()
        && !body.starts_with('/')
        && !body.ends_with('/')
        && !body.contains("//")
        && body.split('/').all(|segment| {
            !segment.is_empty() && segment.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$')
        })
}

fn is_valid_class_descriptor(descriptor: &str) -> bool {
    descriptor.len() > 2
        && descriptor.starts_with('L')
        && descriptor.ends_with(';')
        && is_valid_class_body(&descriptor[1..descriptor.len() - 1])
}

/// `suggestDescriptor`: the canonical form of a dotted or prefix-less descriptor, if one exists.
fn suggest_class_descriptor(value: &str) -> Option<String> {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return None;
    }
    let without_prefix = value.strip_prefix('L').unwrap_or(value);
    let body = without_prefix.strip_suffix(';').unwrap_or(without_prefix);
    if body.is_empty() {
        return None;
    }
    let normalized = body.replace('.', "/");
    is_valid_class_body(&normalized).then(|| format!("L{normalized};"))
}

/// `validateClassDescriptor`.
fn validate_class_descriptor(descriptor: &str) -> Result<(), Failure> {
    if is_valid_class_descriptor(descriptor) {
        return Ok(());
    }
    let (message, recovery) = match suggest_class_descriptor(descriptor) {
        Some(suggestion) => (
            format!("Invalid class descriptor '{descriptor}'. Did you mean '{suggestion}'?"),
            format!("Use '{suggestion}', or use search_anchors to discover the exact canonical descriptor."),
        ),
        None => (
            format!("Invalid class descriptor '{descriptor}'. Expected canonical Dalvik form 'Lpackage/Class;'."),
            "Use a descriptor such as Lcom/example/Renderer;, and use search_anchors to discover the exact class when the package is unknown.".to_string(),
        ),
    };
    Err(Failure::new("INVALID_DESCRIPTOR", message, recovery))
}

/// `normalizeClassDescriptor`: accepts `Lpkg/Cls;`, `Lpkg.Cls;`, `Lpkg/Cls`, `pkg.Cls`, and `pkg/Cls;`.
fn normalize_class_descriptor(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('L') && trimmed.ends_with(';') {
        trimmed.replace('.', "/")
    } else if trimmed.starts_with('L') {
        format!("{trimmed};").replace('.', "/")
    } else if let Some(body) = trimmed.strip_suffix(';') {
        format!("L{};", body.replace('.', "/"))
    } else {
        format!("L{};", trimmed.replace('.', "/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_descriptor_forms_like_kotlin() {
        assert_eq!(normalize_class_descriptor("Lcom/a/B;"), "Lcom/a/B;");
        assert_eq!(normalize_class_descriptor("Lcom.a.B;"), "Lcom/a/B;");
        assert_eq!(normalize_class_descriptor("Lcom/a/B"), "Lcom/a/B;");
        assert_eq!(normalize_class_descriptor("com.a.B"), "Lcom/a/B;");
        assert_eq!(normalize_class_descriptor("com/a/B;"), "Lcom/a/B;");
        assert_eq!(normalize_class_descriptor("  com.a.B  "), "Lcom/a/B;");
    }

    #[test]
    fn validates_canonical_descriptors() {
        assert!(is_valid_class_descriptor("Lcom/a/B$C;"));
        assert!(is_valid_class_descriptor("La;"));
        assert!(!is_valid_class_descriptor("L;"));
        assert!(!is_valid_class_descriptor("Lcom//B;"));
        assert!(!is_valid_class_descriptor("Lcom/a b;"));
        assert!(!is_valid_class_descriptor("Lcom/a/B"));
    }

    #[test]
    fn suggests_dotted_descriptors_only() {
        assert_eq!(suggest_class_descriptor("Lcom.a.B;").as_deref(), Some("Lcom/a/B;"));
        assert_eq!(suggest_class_descriptor("Lcom/a/Family Activity;"), None);
        assert_eq!(suggest_class_descriptor("L;"), None);
    }

    #[test]
    fn renders_access_flags_per_declaration_context() {
        assert_eq!(
            access_flag_names(0x0601, Scope::Class),
            ["public", "interface", "abstract"]
        );
        assert!(access_flag_names(0x0040, Scope::Class).is_empty());
        assert_eq!(access_flag_names(0x10001, Scope::Method), ["public", "constructor"]);
        assert_eq!(access_flag_names(0x1040, Scope::Method), ["bridge", "synthetic"]);
        assert_eq!(access_flag_names(0x20000, Scope::Method), ["declared-synchronized"]);
        assert_eq!(access_flag_names(0x0040, Scope::Field), ["volatile"]);
        assert_eq!(access_flag_names(0x0040, Scope::Method), ["bridge"]);
        assert!(access_flag_names(0x20000, Scope::Field).is_empty());
        assert_eq!(access_flag_names(0x4018, Scope::Field), ["static", "final", "enum"]);
    }

    #[test]
    fn renders_field_lines_with_optional_value() {
        let row = FieldRow {
            index: FieldIdx(0),
            flags: 0x0019,
            name: "TAG".into(),
            type_: "Ljava/lang/String;".into(),
        };
        assert_eq!(
            render_field(&row, Some("\"x\"".into())),
            "public static final TAG:Ljava/lang/String; = \"x\""
        );
        assert_eq!(render_field(&row, None), "public static final TAG:Ljava/lang/String;");
    }

    #[test]
    fn renders_compact_layout_with_next_offset() {
        let inspection = Inspection {
            class: "Lcom/a/B;".into(),
            access_flags: vec!["public"],
            superclass: None,
            interfaces: vec![],
            source_file: None,
            dex_entry: "classes.dex".into(),
            total_fields: 0,
            fields: Some(vec![]),
            methods: Some(vec!["public m()V [no implementation]".into()]),
            pagination: Some(Pagination {
                total_methods: 5,
                offset: 0,
                limit: 1,
                has_more: true,
                next_offset: Some(1),
            }),
        };
        assert_eq!(
            inspection.compact(),
            "# class Lcom/a/B; (public)\n# dex: classes.dex\n[fields]\n[methods]\n  public m()V [no implementation]\n# next_offset: 1"
        );
    }

    #[test]
    fn float_and_double_text_match_java() {
        assert_eq!(float_text(1.0), "1.0");
        assert_eq!(float_text(0.1), "0.1");
        assert_eq!(float_text(100.0), "100.0");
        assert_eq!(float_text(1.0e7), "1.0E7");
        assert_eq!(float_text(0.001), "0.001");
        assert_eq!(float_text(1.0e-4), "1.0E-4");
        assert_eq!(float_text(-0.0), "-0.0");
        assert_eq!(float_text(f32::from_bits(1)), "1.4E-45");
        assert_eq!(float_text(f32::MAX), "3.4028235E38");
        assert_eq!(float_text(3.14), "3.14");
        assert_eq!(float_text(1.0e10), "1.0E10");
        assert_eq!(float_text(9999999.0), "9999999.0");
        assert_eq!(float_text(123456.78), "123456.78");
        assert_eq!(float_text(f32::NAN), "NaN");
        assert_eq!(float_text(f32::NEG_INFINITY), "-Infinity");
        assert_eq!(double_text(f64::from_bits(1)), "4.9E-324");
        assert_eq!(double_text(1.0e23), "1.0E23");
        assert_eq!(double_text(2.0e23), "2.0E23");
        assert_eq!(double_text(0.1), "0.1");
        assert_eq!(double_text(1234567.0), "1234567.0");
        assert_eq!(double_text(12345678.0), "1.2345678E7");
        assert_eq!(double_text(f64::MAX), "1.7976931348623157E308");
    }

    #[test]
    fn escapes_and_bounds_like_kotlin() {
        assert_eq!(escape_smali("a\"b\\c\nd\te\r"), "a\\\"b\\\\c\\nd\\te\\r");
        let long = "a".repeat(5000);
        let bounded_text = bounded(&long);
        assert_eq!(bounded_text.encode_utf16().count(), MAX_VALUE_LENGTH);
        assert!(bounded_text.ends_with(TRUNCATION_SUFFIX));
        assert_eq!(bounded("short"), "short");
    }

    #[test]
    fn overflowing_offset_is_an_invalid_argument() {
        assert_eq!(checked_add(2, 3).ok(), Some(5));
        assert_eq!(
            checked_add(i32::MAX, 1).err().map(|f| f.code),
            Some("INVALID_ARGUMENT".to_string())
        );
    }
}
