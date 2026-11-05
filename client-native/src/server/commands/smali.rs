//! `smali`: one complete class as baksmali writes it.
//!
//! Ports `DumpClassSmali.kt` and `dispatchSmali`. The text follows baksmali 3.0's
//! `ClassDefinition`, `MethodDefinition`, `FieldDefinition` and `AnnotationFormatter` with the
//! default `BaksmaliOptions`: `.registers`, `pN` parameter registers, debug directives, labels
//! named by code address, and the float/double hint comments. Instruction operands come from
//! reseam's `disassemble`; this file adds what baksmali puts around them (debug items, try/catch
//! placement, blank lines, address-named labels, literal hints).
//!
//! Inputs baksmali handles with commented-out or duplicated output (duplicate members, shared
//! switch payloads, unreferenced payloads, invalid pool references, hidden-API data, names with
//! Unicode space separators in instruction operands) and anything reseam refuses are
//! reported as `SMALI_DISASSEMBLY_FAILED`.

pub mod javafmt;

use std::collections::{BTreeSet, HashMap, HashSet};

use reseam_dex::{
    AccessFlags, AnnotationItem, AnnotationVisibility, AnnotationsDirectory, ClassDef, CodeItem, DebugBytecode,
    DeclarationKind, DexFile, EncodedField, EncodedMethod, EncodedValue, FieldIdx, Instruction, MethodIdx,
    SmaliLine, StringIdx, TypeIdx, access_keywords, disassemble,
};
use serde_json::json;

use crate::server::Ctx;
use crate::server::apk::{self, ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, MAX_BATCH_APKS};

type R<T> = Result<T, Failure>;

/// Input baksmali renders in a way this port does not reproduce: duplicate members, shared switch
/// payloads, invalid pool references, hidden-API data and the like.
fn unsupported() -> Failure {
    Failure::new(
        "SMALI_DISASSEMBLY_FAILED",
        "Could not disassemble class: the class uses constructs this dump does not support.",
        "Replace or re-obtain the APK, then retry the smali dump.",
    )
}

/// `dispatchSmali`.
pub fn smali(ctx: &Ctx, args: &Args) -> CommandResult {
    let apks = requested_apks(args)?;
    if apks.len() != 1 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "smali requires exactly one APK.",
            "Provide one APK path, either positionally or with --apk.",
        ));
    }
    let descriptor = normalize_class_descriptor(&args.required_string(&["class_descriptor", "class", "descriptor"])?);
    let apk = &apks[0];
    let loaded = ctx.repo.load(apk)?;
    let class = resolve_class(&loaded, &descriptor, apk)?;
    let dex = loaded.dex(class);
    let text = render_class(dex, class.index)?;
    let class_descriptor = loaded.descriptor(class);
    Ok(DispatchResult::new(json!({"apk": apk, "class_descriptor": class_descriptor, "smali": text}), text))
}

/// `requestedApks`: `apk` or `apks`, normalized and checked for duplicates.
fn requested_apks(args: &Args) -> R<Vec<String>> {
    if args.contains("apk") && args.contains("apks") {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Provide either apk or apks, not both.",
            "Use apk for one APK or apks for a list of APK paths.",
        ));
    }
    let values = if args.contains("apks") { args.string_list("apks")? } else { vec![args.required_string(&["apk"])?] };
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
    let normalized = values.iter().map(|apk| apk::normalize(apk)).collect::<Result<Vec<_>, _>>()?;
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

fn resolve_class(loaded: &LoadedApk, descriptor: &str, apk: &str) -> R<ClassRef> {
    match loaded.find_classes(descriptor) {
        [] => Err(Failure::new(
            "CLASS_NOT_FOUND",
            format!("Class '{descriptor}' was not found in APK '{apk}'."),
            "Check the package prefix and spelling, then use search-classes to discover the exact class descriptor.",
        )),
        [class] => Ok(*class),
        _ => Err(Failure::new(
            "CLASS_AMBIGUOUS",
            format!("Class '{descriptor}' appears in multiple DEX entries in APK '{apk}'."),
            "Inspect APK packaging and use an APK with one unique definition for the requested class.",
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// The writer: baksmali's IndentingWriter plus the text helpers of BaksmaliWriter.
// ---------------------------------------------------------------------------------------------

struct Out {
    text: String,
    indent: usize,
    beginning_of_line: bool,
}

impl Out {
    fn new() -> Self {
        Self { text: String::new(), indent: 0, beginning_of_line: true }
    }

    /// `IndentingWriter.write`: the indent is written before the first character of a line.
    fn put(&mut self, text: &str) {
        let mut rest = text;
        while !rest.is_empty() {
            let (line, tail) = match rest.find('\n') {
                Some(at) => (&rest[..at], Some(&rest[at + 1..])),
                None => (rest, None),
            };
            if !line.is_empty() {
                if self.beginning_of_line {
                    for _ in 0..self.indent {
                        self.text.push(' ');
                    }
                    self.beginning_of_line = false;
                }
                self.text.push_str(line);
            }
            match tail {
                Some(tail) => {
                    self.text.push('\n');
                    self.beginning_of_line = true;
                    rest = tail;
                }
                None => break,
            }
        }
    }

    fn indent(&mut self, amount: usize) {
        self.indent += amount;
    }

    fn deindent(&mut self, amount: usize) {
        self.indent = self.indent.saturating_sub(amount);
    }
}

/// `Character.getType(c) == SPACE_SEPARATOR`.
fn is_space_separator(c: char) -> bool {
    matches!(c, '\u{20}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// `BaksmaliWriter.writeSimpleName`: names holding a space separator are quoted with backticks.
fn simple_name(name: &str) -> String {
    if name.chars().any(is_space_separator) { format!("`{name}`") } else { name.to_string() }
}

/// `BaksmaliWriter.writeType`. Invalid descriptors make baksmali throw, so the JVM answers them.
fn type_name(descriptor: &str) -> R<String> {
    let chars: Vec<char> = descriptor.chars().collect();
    let mut out = String::with_capacity(descriptor.len());
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            'L' => {
                write_class(&chars[at..], &mut out)?;
                return Ok(out);
            }
            '[' => out.push('['),
            c @ ('Z' | 'B' | 'S' | 'C' | 'I' | 'J' | 'F' | 'D' | 'V') => {
                if at != chars.len() - 1 {
                    return Err(unsupported());
                }
                out.push(c);
                return Ok(out);
            }
            _ => return Err(unsupported()),
        }
        at += 1;
    }
    Err(unsupported())
}

fn write_class(chars: &[char], out: &mut String) -> R<()> {
    out.push('L');
    let mut start = 1;
    let mut has_space = false;
    let mut i = 1;
    let quote = |segment: &[char], quoted: bool, out: &mut String| {
        if quoted {
            out.push('`');
        }
        out.extend(segment);
        if quoted {
            out.push('`');
        }
    };
    while i < chars.len() {
        let c = chars[i];
        if is_space_separator(c) {
            has_space = true;
        } else if c == '/' {
            if i == start {
                return Err(unsupported());
            }
            quote(&chars[start..i], has_space, out);
            out.push('/');
            has_space = false;
            start = i + 1;
        } else if c == ';' {
            if i == start {
                return Err(unsupported());
            }
            quote(&chars[start..i], has_space, out);
            out.push(';');
            break;
        }
        i += 1;
    }
    if i != chars.len() - 1 || chars[i] != ';' {
        return Err(unsupported());
    }
    Ok(())
}

/// `writeQuotedString` over UTF-16 units.
fn quote_units(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len() + 2);
    out.push('"');
    for &unit in units {
        escape_unit(&mut out, unit);
    }
    out.push('"');
    out
}

fn escape_unit(out: &mut String, unit: u16) {
    if (0x20..0x7f).contains(&unit) {
        let c = unit as u8 as char;
        if matches!(c, '\'' | '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
        return;
    }
    if unit <= 0x7f {
        match unit {
            0x0a => return out.push_str("\\n"),
            0x0d => return out.push_str("\\r"),
            0x09 => return out.push_str("\\t"),
            _ => {}
        }
    }
    out.push_str(&format!("\\u{unit:04x}"));
}

/// `writeIntegralValue` / `writeSignedIntOrLongTo` without the suffix.
fn hex_signed(value: i64) -> String {
    if value < 0 { format!("-0x{:x}", value.unsigned_abs()) } else { format!("0x{value:x}") }
}

/// `writeSignedIntOrLongTo`: an `L` only when an int cannot hold the value.
fn int_or_long(value: i64) -> String {
    if i32::try_from(value).is_ok() { hex_signed(value) } else { format!("{}L", hex_signed(value)) }
}

fn parse_failed<E>(_: E) -> Failure {
    unsupported()
}

// ---------------------------------------------------------------------------------------------
// The class.
// ---------------------------------------------------------------------------------------------

fn render_class(dex: &DexFile, class_index: usize) -> R<String> {
    if dex.hidden_api().is_some() {
        return Err(unsupported());
    }
    let class = dex.classes().read(class_index, dex.parse_options()).map_err(parse_failed)?;
    let annotations = class.annotations.as_ref().map(|metadata| metadata.read()).transpose().map_err(parse_failed)?;
    let writer = Writer { dex, class: &*class, annotations: annotations.as_deref() };
    writer.write()
}

struct Writer<'a> {
    dex: &'a DexFile,
    class: &'a ClassDef,
    annotations: Option<&'a AnnotationsDirectory>,
}

fn flag_prefix(flags: AccessFlags, kind: DeclarationKind) -> String {
    let keywords = access_keywords(flags, kind);
    if keywords.is_empty() { keywords } else { format!("{keywords} ") }
}

impl Writer<'_> {
    fn string(&self, idx: StringIdx) -> String {
        self.dex.strings().get(idx).into_owned()
    }

    fn quoted(&self, idx: StringIdx) -> String {
        quote_units(&self.dex.strings().units(idx))
    }

    fn type_of(&self, idx: TypeIdx) -> R<String> {
        type_name(&self.dex.type_descriptor(idx))
    }

    fn field_ref(&self, idx: FieldIdx) -> R<String> {
        let id = self.dex.field_id(idx);
        Ok(format!(
            "{}->{}:{}",
            self.type_of(id.class)?,
            simple_name(&self.string(id.name)),
            self.type_of(id.type_)?
        ))
    }

    fn proto_ref(&self, proto: &reseam_dex::Prototype) -> R<String> {
        let mut text = String::from("(");
        for parameter in &proto.parameters {
            text.push_str(&self.type_of(*parameter)?);
        }
        text.push(')');
        text.push_str(&self.type_of(proto.return_type)?);
        Ok(text)
    }

    fn method_ref(&self, idx: MethodIdx) -> R<String> {
        let id = self.dex.method_id(idx);
        Ok(format!(
            "{}->{}{}",
            self.type_of(id.class)?,
            simple_name(&self.string(id.name)),
            self.proto_ref(&self.dex.proto(id.proto))?
        ))
    }

    fn write(&self) -> R<String> {
        let dex = self.dex;
        let class = self.class;
        let mut w = Out::new();
        w.put(".class ");
        w.put(&flag_prefix(class.access_flags, DeclarationKind::Class));
        w.put(&self.type_of(class.class_type)?);
        w.put("\n");
        if let Some(superclass) = class.superclass {
            w.put(".super ");
            w.put(&self.type_of(superclass)?);
            w.put("\n");
        }
        if let Some(source) = class.source_file {
            w.put(".source ");
            w.put(&self.quoted(source));
            w.put("\n");
        }
        if !class.interfaces.is_empty() {
            w.put("\n# interfaces\n");
            for interface in &class.interfaces {
                w.put(".implements ");
                w.put(&self.type_of(*interface)?);
                w.put("\n");
            }
        }
        let class_items = self.annotations.map_or(&[][..], |dir| &dir.class[..]);
        if !class_items.is_empty() {
            w.put("\n\n# annotations\n");
            self.annotation_block(&mut w, class_items)?;
        }

        let Some(data) = class.class_data.as_deref() else {
            return Ok(w.text);
        };

        // Fields set in the static constructor.
        let mut set_in_clinit: HashSet<FieldIdx> = HashSet::new();
        for method in &data.direct_methods {
            let id = dex.method_id(method.method);
            if dex.strings().get(id.name) != "<clinit>" {
                continue;
            }
            let Some(code) = method.code() else { continue };
            for instruction in code.instructions() {
                if matches!(instruction.opcode(), Some(0x67..=0x6d))
                    && let Some(field) = instruction.field_ref()
                    && dex.field_id(field).class == class.class_type
                {
                    set_in_clinit.insert(field);
                }
            }
        }

        let static_fields = self.field_section(&mut w, "static fields", &data.static_fields, &set_in_clinit, &HashSet::new())?;
        self.field_section(&mut w, "instance fields", &data.instance_fields, &set_in_clinit, &static_fields)?;

        let mut seen: HashSet<(StringIdx, reseam_dex::ProtoIdx)> = HashSet::new();
        for (header, methods) in [("direct methods", &data.direct_methods), ("virtual methods", &data.virtual_methods)] {
            if methods.is_empty() {
                continue;
            }
            w.put("\n\n# ");
            w.put(header);
            let mut local = HashSet::new();
            for method in methods {
                w.put("\n");
                let id = dex.method_id(method.method);
                let key = (id.name, id.proto);
                if !local.insert(key) {
                    return Err(unsupported());
                }
                // A virtual method that shares its signature with a direct one gets a comment.
                if header == "virtual methods" && seen.contains(&key) {
                    return Err(unsupported());
                }
                self.method(&mut w, method)?;
            }
            seen.extend(local);
        }
        Ok(w.text)
    }

    /// One field section. Returns the (name, type) pairs written. A duplicate within the section,
    /// or an instance field repeating a static one, gets a comment from baksmali, so it is reported as unsupported.
    fn field_section(
        &self,
        w: &mut Out,
        header: &str,
        fields: &[EncodedField],
        set_in_clinit: &HashSet<FieldIdx>,
        earlier: &HashSet<(StringIdx, TypeIdx)>,
    ) -> R<HashSet<(StringIdx, TypeIdx)>> {
        let mut seen = HashSet::new();
        if fields.is_empty() {
            return Ok(seen);
        }
        w.put("\n\n# ");
        w.put(header);
        for field in fields {
            w.put("\n");
            let id = self.dex.field_id(field.field);
            if !seen.insert((id.name, id.type_)) || earlier.contains(&(id.name, id.type_)) {
                return Err(unsupported());
            }
            self.field(w, field, set_in_clinit.contains(&field.field))?;
        }
        Ok(seen)
    }

    /// `FieldDefinition.writeTo`.
    fn field(&self, w: &mut Out, field: &EncodedField, set_in_static_constructor: bool) -> R<()> {
        let mut value = self.class.static_values.get(&field.field);
        if set_in_static_constructor
            && field.access_flags.contains(AccessFlags::STATIC)
            && field.access_flags.contains(AccessFlags::FINAL)
            && let Some(initial) = value
        {
            if !is_default_value(initial) {
                w.put("# The value of this static final field might be set in the static constructor\n");
            } else {
                value = None;
            }
        }
        let id = self.dex.field_id(field.field);
        w.put(".field ");
        w.put(&flag_prefix(field.access_flags, DeclarationKind::Field));
        w.put(&simple_name(&self.string(id.name)));
        w.put(":");
        w.put(&self.type_of(id.type_)?);
        if let Some(value) = value {
            w.put(" = ");
            self.value(w, value)?;
        }
        w.put("\n");
        let items = self.annotations.map_or(&[][..], |dir| member_items(&dir.fields, field.field));
        if !items.is_empty() {
            w.indent(4);
            self.annotation_block(w, items)?;
            w.deindent(4);
            w.put(".end field\n");
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Annotations and encoded values.
    // -----------------------------------------------------------------------------------------

    /// `AnnotationFormatter.writeTo` for a collection.
    fn annotation_block(&self, w: &mut Out, items: &[AnnotationItem]) -> R<()> {
        for (position, item) in items.iter().enumerate() {
            if position > 0 {
                w.put("\n");
            }
            w.put(".annotation ");
            w.put(match item.visibility {
                AnnotationVisibility::Build => "build",
                AnnotationVisibility::Runtime => "runtime",
                AnnotationVisibility::System => "system",
            });
            w.put(" ");
            w.put(&self.dex.type_descriptor(item.type_));
            w.put("\n");
            self.elements(w, item.elements.iter().map(|element| (element.name, &element.value)))?;
            w.put(".end annotation\n");
        }
        Ok(())
    }

    /// `writeAnnotationElements`.
    fn elements<'v>(&self, w: &mut Out, elements: impl Iterator<Item = (StringIdx, &'v EncodedValue)>) -> R<()> {
        w.indent(4);
        for (name, value) in elements {
            w.put(&simple_name(&self.string(name)));
            w.put(" = ");
            self.value(w, value)?;
            w.put("\n");
        }
        w.deindent(4);
        Ok(())
    }

    /// `BaksmaliWriter.writeEncodedValue`.
    fn value(&self, w: &mut Out, value: &EncodedValue) -> R<()> {
        match value {
            EncodedValue::Boolean(value) => w.put(if *value { "true" } else { "false" }),
            EncodedValue::Byte(value) => w.put(&format!("{}t", hex_signed(i64::from(*value)))),
            EncodedValue::Char(unit) => w.put(&char_literal(*unit)),
            EncodedValue::Short(value) => w.put(&format!("{}s", hex_signed(i64::from(*value)))),
            EncodedValue::Int(value) => w.put(&hex_signed(i64::from(*value))),
            EncodedValue::Long(value) => w.put(&format!("{}L", hex_signed(*value))),
            EncodedValue::Float(value) => w.put(&format!("{}f", javafmt::float_to_string(*value))),
            EncodedValue::Double(value) => w.put(&javafmt::double_to_string(*value)),
            EncodedValue::Annotation(annotation) => {
                w.put(".subannotation ");
                w.put(&self.type_of(annotation.type_)?);
                w.put("\n");
                self.elements(w, annotation.elements.iter().map(|element| (element.name, &element.value)))?;
                w.put(".end subannotation");
            }
            EncodedValue::Array(values) => {
                w.put("{");
                if values.is_empty() {
                    w.put("}");
                    return Ok(());
                }
                w.put("\n");
                w.indent(4);
                for (position, element) in values.iter().enumerate() {
                    if position > 0 {
                        w.put(",\n");
                    }
                    self.value(w, element)?;
                }
                w.deindent(4);
                w.put("\n}");
            }
            EncodedValue::String(idx) => w.put(&self.quoted(*idx)),
            EncodedValue::Field(idx) => w.put(&self.field_ref(*idx)?),
            EncodedValue::Enum(idx) => {
                w.put(".enum ");
                w.put(&self.field_ref(*idx)?);
            }
            EncodedValue::Method(idx) => w.put(&self.method_ref(*idx)?),
            EncodedValue::Type(idx) => w.put(&self.type_of(*idx)?),
            EncodedValue::MethodType(idx) => w.put(&self.proto_ref(&self.dex.proto(*idx))?),
            EncodedValue::MethodHandle(_) => return Err(unsupported()),
            EncodedValue::Null => w.put("null"),
            _ => return Err(unsupported()),
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Methods.
    // -----------------------------------------------------------------------------------------

    /// `MethodDefinition.writeTo` / `writeEmptyMethodTo`.
    fn method(&self, w: &mut Out, method: &EncodedMethod) -> R<()> {
        let dex = self.dex;
        let id = dex.method_id(method.method);
        let proto = dex.proto(id.proto);
        let name = self.string(id.name);
        let is_static = method.access_flags.contains(AccessFlags::STATIC);
        let code = method.code();

        let mut parameter_registers = u32::from(!is_static);
        let mut parameter_types = Vec::with_capacity(proto.parameters.len());
        for parameter in &proto.parameters {
            let descriptor = dex.type_descriptor(*parameter).into_owned();
            parameter_registers += if descriptor == "J" || descriptor == "D" { 2 } else { 1 };
            parameter_types.push(descriptor);
        }

        w.put(".method ");
        w.put(&flag_prefix(method.access_flags, DeclarationKind::Method));
        w.put(&if code.is_some() { simple_name(&name) } else { name.clone() });
        w.put("(");
        for descriptor in &parameter_types {
            w.put(&type_name(descriptor)?);
        }
        w.put(")");
        let return_type = dex.type_descriptor(proto.return_type).into_owned();
        w.put(&if code.is_some() { type_name(&return_type)? } else { return_type });
        w.put("\n");
        w.indent(4);

        let debug = match code.and_then(CodeItem::debug_info) {
            Some(metadata) => Some(metadata.read().map_err(parse_failed)?),
            None => None,
        };
        if let Some(code) = code {
            if u32::from(code.ins_size()) != parameter_registers || code.registers_size() < code.ins_size() {
                return Err(unsupported());
            }
            w.put(&format!(".registers {}\n", code.registers_size()));
        }
        self.parameters(w, method, &parameter_types, debug.as_deref().map(|d| d.parameter_names.as_slice()))?;
        let items = self.annotations.map_or(&[][..], |dir| member_items(&dir.methods, method.method));
        self.annotation_block(w, items)?;

        if let Some(code) = code {
            w.put("\n");
            let registers = Registers { total: u32::from(code.registers_size()), parameters: parameter_registers };
            let body = self.body(code, debug.as_deref(), method, &parameter_types, &registers)?;
            for item in body {
                w.put(&item);
                w.put("\n");
            }
        }
        w.deindent(4);
        w.put(".end method\n");
        Ok(())
    }

    /// `writeParameters`.
    fn parameters(
        &self,
        w: &mut Out,
        method: &EncodedMethod,
        types: &[String],
        names: Option<&[Option<StringIdx>]>,
    ) -> R<()> {
        let annotations = self.annotations.map_or(&[][..], |dir| member_items(&dir.parameters, method.method));
        let mut register = u32::from(!method.access_flags.contains(AccessFlags::STATIC));
        for (index, descriptor) in types.iter().enumerate() {
            let name = names.and_then(|names| names.get(index).copied().flatten());
            let items = annotations.get(index).map_or(&[][..], Vec::as_slice);
            if name.is_some() || !items.is_empty() {
                w.put(&format!(".param p{register}"));
                if let Some(name) = name {
                    w.put(", ");
                    w.put(&self.quoted(name));
                }
                w.put("    # ");
                w.put(&type_name(descriptor)?);
                w.put("\n");
                if !items.is_empty() {
                    w.indent(4);
                    self.annotation_block(w, items)?;
                    w.deindent(4);
                    w.put(".end param\n");
                }
            }
            register += if descriptor == "J" || descriptor == "D" { 2 } else { 1 };
        }
        Ok(())
    }

    /// The method items, sorted as `MethodDefinition.getMethodItems` sorts them, as lines of text.
    fn body(
        &self,
        code: &CodeItem,
        debug: Option<&reseam_dex::DebugInfo>,
        method: &EncodedMethod,
        parameter_types: &[String],
        registers: &Registers,
    ) -> R<Vec<String>> {
        let dex = self.dex;
        let instructions = code.instructions();
        if instructions.is_empty() {
            return Err(unsupported());
        }
        let mut addresses = Vec::with_capacity(instructions.len() + 1);
        let mut address = 0u32;
        for instruction in instructions {
            addresses.push(address);
            address = address.checked_add(instruction.code_units()).ok_or_else(unsupported)?;
        }
        let code_size = address;
        addresses.push(code_size);
        let last_instruction_address = addresses[instructions.len() - 1];

        // Shared payloads are duplicated by baksmali; unreferenced ones are commented out.
        let mut payload_targets: HashSet<(bool, i64)> = HashSet::new();
        let mut referenced: HashSet<i64> = HashSet::new();
        for (index, instruction) in instructions.iter().enumerate() {
            let (packed, offset) = match instruction {
                Instruction::PackedSwitch { payload_offset, .. } => (true, *payload_offset),
                Instruction::SparseSwitch { payload_offset, .. } => (false, *payload_offset),
                _ => continue,
            };
            let target = i64::from(addresses[index]) + i64::from(offset);
            if !payload_targets.insert((packed, target)) {
                return Err(unsupported());
            }
            referenced.insert(target);
        }
        for (index, instruction) in instructions.iter().enumerate() {
            if matches!(instruction, Instruction::PackedSwitchPayload(_) | Instruction::SparseSwitchPayload(_))
                && !referenced.contains(&i64::from(addresses[index]))
            {
                return Err(unsupported());
            }
            if matches!(instruction, Instruction::Raw { .. }) {
                return Err(unsupported());
            }
        }

        let lines = disassemble(dex, code).map_err(parse_failed)?;

        // Names reseam gave the labels, by the address they sit at, and baksmali's names for them.
        let mut renames: HashMap<String, String> = HashMap::new();
        let mut labels: BTreeSet<(u32, String)> = BTreeSet::new();
        let mut pending: Vec<String> = Vec::new();
        let mut texts: Vec<(usize, String)> = Vec::with_capacity(instructions.len());
        let mut register_label = |name: &str, index: usize| -> R<()> {
            let (prefix, _) = name.trim_start_matches(':').rsplit_once('_').ok_or_else(unsupported)?;
            if matches!(prefix, "try_start" | "try_end" | "catch" | "catchall") {
                return Ok(());
            }
            let address = addresses[index];
            let new_name = format!(":{prefix}_{address:x}");
            labels.insert((address, new_name.clone()));
            renames.insert(name.to_string(), new_name);
            Ok(())
        };
        for line in lines {
            match line {
                SmaliLine::Label(name) => pending.push(name),
                SmaliLine::Instruction { index, text } => {
                    for name in pending.drain(..) {
                        register_label(&name, index)?;
                    }
                    texts.push((index, text));
                }
                SmaliLine::Directive(_) => {}
            }
        }
        for name in pending.drain(..) {
            register_label(&name, instructions.len())?;
        }

        let mut items: Vec<Item> = Vec::new();
        for (index, text) in texts {
            let instruction = &instructions[index];
            let text = self.instruction_text(instruction, text, &renames, registers)?;
            items.push(Item { address: addresses[index], order: 100, tie: String::new(), text });
            if index != instructions.len() - 1 {
                items.push(Item { address: addresses[index], order: i32::MAX, tie: String::new(), text: String::new() });
            }
        }

        // Tries.
        let mut extra_labels: BTreeSet<(u32, i32, String, String)> = BTreeSet::new();
        for item in code.tries() {
            let start = item.start_addr;
            let end = start.checked_add(u32::from(item.insn_count)).ok_or_else(unsupported)?;
            if start >= code_size || end > code_size || item.insn_count == 0 {
                return Err(unsupported());
            }
            let covered = addresses[..instructions.len()].partition_point(|&a| a <= end - 1) - 1;
            let last_covered = addresses[covered];
            let handler = code.catch_handlers().get(item.handler_idx).ok_or_else(unsupported)?;
            let start_label = format!(":try_start_{start:x}");
            let end_label = format!(":try_end_{end:x}");
            extra_labels.insert((start, 0, "try_start_".into(), start_label.clone()));
            extra_labels.insert((last_covered, 101, "try_end_".into(), end_label.clone()));
            let mut handlers: Vec<(Option<TypeIdx>, u32)> =
                handler.typed_catches.iter().map(|catch| (Some(catch.exception_type), catch.addr)).collect();
            if let Some(address) = handler.catch_all_addr {
                handlers.push((None, address));
            }
            for (exception, handler_address) in handlers {
                if handler_address >= code_size {
                    return Err(unsupported());
                }
                let (prefix, text) = match exception {
                    Some(exception) => (
                        "catch_",
                        format!(
                            ".catch {} {{{start_label} .. {end_label}}} :catch_{handler_address:x}",
                            dex.type_descriptor(exception)
                        ),
                    ),
                    None => (
                        "catchall_",
                        format!(".catchall {{{start_label} .. {end_label}}} :catchall_{handler_address:x}"),
                    ),
                };
                extra_labels.insert((handler_address, 0, prefix.into(), format!(":{prefix}{handler_address:x}")));
                items.push(Item { address: last_covered, order: 102, tie: String::new(), text });
            }
        }

        // Debug items.
        if let Some(debug) = debug {
            self.debug_items(debug, method, parameter_types, registers, last_instruction_address, &mut items)?;
        }

        for (address, name) in labels {
            let prefix = name.trim_start_matches(':').rsplit_once('_').map_or("", |(prefix, _)| prefix);
            items.push(Item { address, order: 0, tie: format!("{prefix}_"), text: name });
        }
        for (address, order, prefix, name) in extra_labels {
            items.push(Item { address, order, tie: prefix, text: name });
        }

        items.sort_by(|a, b| (a.address, a.order, &a.tie).cmp(&(b.address, b.order, &b.tie)));
        Ok(items.into_iter().map(|item| item.text).collect())
    }

    /// Text of one instruction: reseam's operands with baksmali's label names and literal hints.
    fn instruction_text(
        &self,
        instruction: &Instruction,
        text: String,
        renames: &HashMap<String, String>,
        registers: &Registers,
    ) -> R<String> {
        match instruction {
            Instruction::FillArrayDataPayload(data) => return array_data(data.element_width, &data.data),
            Instruction::PackedSwitchPayload(_) | Instruction::SparseSwitchPayload(_) => {
                return Ok(relabel(&text, renames));
            }
            _ => {}
        }
        if self.names_have_space(instruction) {
            // Operand names holding a space separator are quoted differently by baksmali.
            return Err(unsupported());
        }
        let text = if instruction.branch_offset().is_some() || is_payload_reference(instruction) {
            relabel(&text, renames)
        } else {
            text
        };
        let text = if instruction.string_ref().is_none() { fix_register_range(text, registers) } else { text };
        Ok(match instruction {
            Instruction::ConstHigh16 { .. } | Instruction::Const16 { .. } | Instruction::Const { .. } => {
                let value = instruction.literal().unwrap_or(0) as i32;
                format!("{text}{}", float_hint(value))
            }
            Instruction::ConstWide16 { .. }
            | Instruction::ConstWide32 { .. }
            | Instruction::ConstWideHigh16 { .. }
            | Instruction::ConstWide { .. } => {
                let value = instruction.literal().unwrap_or(0);
                format!("{text}{}", double_hint(value))
            }
            _ => text,
        })
    }

    /// Whether a type, field or method the instruction names has a space separator in it.
    fn names_have_space(&self, instruction: &Instruction) -> bool {
        let dex = self.dex;
        let has = |text: &str| text.chars().any(is_space_separator);
        if let Some(method) = instruction.method_ref() {
            let id = dex.method_id(method);
            let proto = dex.proto(id.proto);
            return has(&dex.type_descriptor(id.class))
                || has(&dex.strings().get(id.name))
                || has(&dex.type_descriptor(proto.return_type))
                || proto.parameters.iter().any(|t| has(&dex.type_descriptor(*t)));
        }
        if let Some(field) = instruction.field_ref() {
            let id = dex.field_id(field);
            return has(&dex.type_descriptor(id.class))
                || has(&dex.strings().get(id.name))
                || has(&dex.type_descriptor(id.type_));
        }
        instruction.type_ref().is_some_and(|t| has(&dex.type_descriptor(t)))
    }

    /// dexlib2's `DebugInfoImpl` iterator, written as baksmali's debug method items.
    fn debug_items(
        &self,
        debug: &reseam_dex::DebugInfo,
        method: &EncodedMethod,
        parameter_types: &[String],
        registers: &Registers,
        last_instruction_address: u32,
        items: &mut Vec<Item>,
    ) -> R<()> {
        let dex = self.dex;
        let register_count = registers.total as usize;
        let mut locals: Vec<Local> = vec![Local::empty(); register_count];

        // Parameters first, then pushed back to their registers from the end.
        let mut parameters: Vec<Local> = Vec::new();
        if !method.access_flags.contains(AccessFlags::STATIC) {
            let owner = dex.type_descriptor(dex.method_id(method.method).class).into_owned();
            parameters.push(Local::of(Some("this".into()), Some(owner), None));
        }
        for (index, descriptor) in parameter_types.iter().enumerate() {
            let name = debug.parameter_names.get(index).copied().flatten().map(|name| self.string(name));
            parameters.push(Local::of(name, Some(descriptor.clone()), None));
        }
        let parameter_index = parameters.len();
        if parameter_index > register_count {
            return Err(unsupported());
        }
        for (slot, parameter) in locals.iter_mut().zip(parameters) {
            *slot = parameter;
        }
        if parameter_index < register_count {
            let mut local_index = register_count as i64 - 1;
            let mut at = parameter_index as i64;
            loop {
                at -= 1;
                if at <= -1 {
                    break;
                }
                let current = locals[at as usize].clone();
                if matches!(current.ty.as_deref(), Some("J" | "D")) {
                    local_index -= 1;
                    if local_index == at {
                        break;
                    }
                }
                locals[local_index as usize] = current;
                locals[at as usize] = Local::empty();
                local_index -= 1;
            }
        }

        let optional_string = |idx: &Option<StringIdx>| idx.map(|idx| self.string(idx));
        let optional_type = |idx: &Option<TypeIdx>| idx.map(|idx| dex.type_descriptor(idx).into_owned());
        let mut address = 0u32;
        let mut line = debug.line_start as i32;
        for bytecode in &debug.bytecodes {
            if address > last_instruction_address {
                break;
            }
            match bytecode {
                DebugBytecode::EndSequence => break,
                DebugBytecode::AdvancePc { advance } => address = address.wrapping_add(*advance),
                DebugBytecode::AdvanceLine { advance } => line = line.wrapping_add(*advance),
                DebugBytecode::StartLocal { register, name, type_ } => {
                    let local = Local::of(optional_string(name), optional_type(type_), None);
                    items.push(local_item(address, ".local ", registers, *register, Some(&local), false)?);
                    if let Some(slot) = locals.get_mut(*register as usize) {
                        *slot = local;
                    }
                }
                DebugBytecode::StartLocalExtended { register, name, type_, signature } => {
                    let local = Local::of(optional_string(name), optional_type(type_), optional_string(signature));
                    items.push(local_item(address, ".local ", registers, *register, Some(&local), false)?);
                    if let Some(slot) = locals.get_mut(*register as usize) {
                        *slot = local;
                    }
                }
                DebugBytecode::EndLocal { register } => {
                    let mut replace = true;
                    let mut info = match locals.get(*register as usize) {
                        Some(local) => local.clone(),
                        None => {
                            replace = false;
                            Local::empty()
                        }
                    };
                    if info.ended {
                        info = Local::empty();
                        replace = false;
                    }
                    info.ended = true;
                    items.push(local_item(address, ".end local ", registers, *register, Some(&info), true)?);
                    if replace {
                        locals[*register as usize] = info;
                    }
                }
                DebugBytecode::RestartLocal { register } => {
                    let mut info = locals.get(*register as usize).cloned().unwrap_or_else(Local::empty);
                    info.ended = false;
                    items.push(local_item(address, ".restart local ", registers, *register, Some(&info), true)?);
                    if let Some(slot) = locals.get_mut(*register as usize) {
                        *slot = info;
                    }
                }
                // The epilogue item prints `.prologue`, as baksmali's `BeginEpilogueMethodItem` does.
                DebugBytecode::SetPrologueEnd | DebugBytecode::SetEpilogueBegin => {
                    items.push(Item { address, order: -4, tie: String::new(), text: ".prologue".into() });
                }
                DebugBytecode::SetFile { name } => {
                    let text = match name {
                        Some(name) => format!(".source {}", self.quoted(*name)),
                        None => ".source".into(),
                    };
                    items.push(Item { address, order: -3, tie: String::new(), text });
                }
                DebugBytecode::SpecialAdvance { line_advance, pc_advance } => {
                    address = address.wrapping_add(*pc_advance);
                    line = line.wrapping_add(*line_advance);
                    if address > last_instruction_address {
                        break;
                    }
                    items.push(Item { address, order: -2, tie: String::new(), text: format!(".line {}", line as u32) });
                }
            }
        }
        Ok(())
    }
}

struct Registers {
    total: u32,
    parameters: u32,
}

impl Registers {
    /// `RegisterFormatter.writeTo` with parameter registers.
    fn name(&self, register: u32) -> String {
        let first_parameter = self.total.wrapping_sub(self.parameters) as i64;
        if i64::from(register) >= first_parameter {
            format!("p{}", i64::from(register) - first_parameter)
        } else {
            format!("v{register}")
        }
    }
}

struct Item {
    address: u32,
    order: i32,
    /// Labels at one place sort by prefix.
    tie: String,
    text: String,
}

/// dexlib2's `LocalInfo`, plus whether it is an `EndLocal` record.
#[derive(Clone)]
struct Local {
    name: Option<String>,
    ty: Option<String>,
    signature: Option<String>,
    ended: bool,
}

impl Local {
    fn empty() -> Self {
        Self { name: None, ty: None, signature: None, ended: false }
    }

    fn of(name: Option<String>, ty: Option<String>, signature: Option<String>) -> Self {
        Self { name, ty, signature, ended: false }
    }
}

/// `StartLocalMethodItem`, `EndLocalMethodItem` and `RestartLocalMethodItem`.
fn local_item(
    address: u32,
    directive: &str,
    registers: &Registers,
    register: u32,
    local: Option<&Local>,
    comment: bool,
) -> R<Item> {
    let mut text = format!("{directive}{}", registers.name(register));
    if let Some(local) = local
        && (local.name.is_some() || local.ty.is_some() || local.signature.is_some())
    {
        text.push_str(if comment { "    # " } else { ", " });
        match &local.name {
            Some(name) => text.push_str(&quote_units(&name.encode_utf16().collect::<Vec<_>>())),
            None => text.push_str("null"),
        }
        text.push(':');
        match &local.ty {
            Some(ty) => text.push_str(&type_name(ty)?),
            None => text.push('V'),
        }
        if let Some(signature) = &local.signature {
            text.push_str(", ");
            text.push_str(&quote_units(&signature.encode_utf16().collect::<Vec<_>>()));
        }
    }
    Ok(Item { address, order: -1, tie: String::new(), text })
}

fn is_payload_reference(instruction: &Instruction) -> bool {
    matches!(
        instruction,
        Instruction::PackedSwitch { .. } | Instruction::SparseSwitch { .. } | Instruction::FillArrayData { .. }
    )
}

/// `RegisterFormatter.writeRegisterRange` names the last register of a range after the first one:
/// a range that starts in a local register stays `vN` to its end, even when it reaches parameters.
fn fix_register_range(text: String, registers: &Registers) -> String {
    let Some((mnemonic, operands)) = text.split_once(' ') else { return text };
    if !mnemonic.ends_with("/range") {
        return text;
    }
    let Some(rest) = operands.strip_prefix("{v") else { return text };
    let Some((start, rest)) = rest.split_once(" .. p") else { return text };
    let Some((end, tail)) = rest.split_once('}') else { return text };
    let (Ok(_), Ok(end)) = (start.parse::<u32>(), end.parse::<u32>()) else { return text };
    let register = registers.total.wrapping_sub(registers.parameters).wrapping_add(end);
    format!("{mnemonic} {{v{start} .. v{register}}}{tail}")
}

/// Replaces reseam's label names (`:cond_0`) with baksmali's (`:cond_a`).
fn relabel(text: &str, renames: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b':' {
            let mut end = at + 1;
            while end < bytes.len() && (bytes[end].is_ascii_lowercase() || bytes[end].is_ascii_digit() || bytes[end] == b'_')
            {
                end += 1;
            }
            if let Some(new_name) = renames.get(&text[at..end]) {
                out.push_str(new_name);
                at = end;
                continue;
            }
        }
        let c = text[at..].chars().next().expect("index is on a character boundary");
        out.push(c);
        at += c.len_utf8();
    }
    out
}

/// `ArrayDataMethodItem`.
fn array_data(width: u16, data: &[u8]) -> R<String> {
    let width = usize::from(width);
    if !matches!(width, 1 | 2 | 4 | 8) || data.len() % width != 0 {
        return Err(unsupported());
    }
    let mut text = format!(".array-data {width}\n");
    for element in data.chunks_exact(width) {
        let mut bytes = [0u8; 8];
        bytes[..width].copy_from_slice(element);
        let shift = 64 - 8 * width as u32;
        let value = (i64::from_le_bytes(bytes) << shift) >> shift;
        text.push_str("    ");
        text.push_str(&int_or_long(value));
        match width {
            1 => text.push('t'),
            2 => text.push('s'),
            4 => text.push_str(&float_hint(value as i32)),
            8 => text.push_str(&double_hint(value)),
            _ => {}
        }
        text.push('\n');
    }
    text.push_str(".end array-data");
    Ok(text)
}

/// `writeCommentIfLikelyFloat`.
fn float_hint(value: i32) -> String {
    if !javafmt::is_likely_float(value) {
        return String::new();
    }
    let float = f32::from_bits(value as u32);
    let shown = if float == f32::INFINITY {
        "Float.POSITIVE_INFINITY".to_string()
    } else if float == f32::NEG_INFINITY {
        "Float.NEGATIVE_INFINITY".to_string()
    } else if float.is_nan() {
        "Float.NaN".to_string()
    } else if float == f32::MAX {
        "Float.MAX_VALUE".to_string()
    } else if float == std::f32::consts::PI {
        "(float)Math.PI".to_string()
    } else if float == std::f32::consts::E {
        "(float)Math.E".to_string()
    } else {
        format!("{}f", javafmt::float_to_string(float))
    };
    format!("    # {shown}")
}

/// `writeCommentIfLikelyDouble`.
fn double_hint(value: i64) -> String {
    if !javafmt::is_likely_double(value) {
        return String::new();
    }
    let double = f64::from_bits(value as u64);
    let shown = if double == f64::INFINITY {
        "Double.POSITIVE_INFINITY".to_string()
    } else if double == f64::NEG_INFINITY {
        "Double.NEGATIVE_INFINITY".to_string()
    } else if double.is_nan() {
        "Double.NaN".to_string()
    } else if double == f64::MAX {
        "Double.MAX_VALUE".to_string()
    } else if double == std::f64::consts::PI {
        "Math.PI".to_string()
    } else if double == std::f64::consts::E {
        "Math.E".to_string()
    } else {
        javafmt::double_to_string(double)
    };
    format!("    # {shown}")
}

fn char_literal(unit: u16) -> String {
    let mut out = String::from("'");
    if (0x20..0x7f).contains(&unit) {
        let c = unit as u8 as char;
        if matches!(c, '\'' | '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    } else {
        match unit {
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out.push('\'');
    out
}

/// `EncodedValueUtils.isDefaultValue`.
fn is_default_value(value: &EncodedValue) -> bool {
    match value {
        EncodedValue::Boolean(value) => !value,
        EncodedValue::Byte(value) => *value == 0,
        EncodedValue::Char(value) => *value == 0,
        EncodedValue::Double(value) => *value == 0.0,
        EncodedValue::Float(value) => *value == 0.0,
        EncodedValue::Int(value) => *value == 0,
        EncodedValue::Long(value) => *value == 0,
        EncodedValue::Null => true,
        EncodedValue::Short(value) => *value == 0,
        _ => false,
    }
}

/// The entry `member` has in an annotations directory list, empty when it has none.
fn member_items<K: Copy + PartialEq, T>(items: &[(K, Vec<T>)], member: K) -> &[T] {
    items.iter().find(|(key, _)| *key == member).map_or(&[], |(_, items)| items)
}
