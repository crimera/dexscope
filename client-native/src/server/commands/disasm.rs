//! Method lookup and instruction rendering shared by `inspect_method`, `grep_insns`, and the commands
//! that reuse `InspectMethod.kt` (`stack`, `diff_methods`, `verify_hook`).
//!
//! The decoder reads the raw code item and follows dexlib2's `Opcodes.getDefault()` (API 20) table, so a
//! stream that dexlib2 would misread (for instance an `invoke-polymorphic` read as an ODEX opcode) fails
//! with the same message as the JVM. Instruction text and the JSON operand maps are byte-identical to
//! `InspectMethod.kt`.
//!
//! INTENTIONAL DIVERGENCE FROM THE JVM: bytes 0xfa-0xff decode as the real DEX 038+ forms
//! (`invoke-polymorphic`, `invoke-custom`, `const-method-handle`, `const-method-type`; see `opcodes.rs`),
//! not as dexlib2's API-20 ODEX misreading. Every other opcode keeps the API-20 behaviour.
//!
//! Corrupt input (a truncated code item, an out-of-range pool index, an oversized payload) is a native
//! `INSPECTION_FAILED` error with the JVM's code and status. dexlib2's exception text is not reproduced
//! where it depends on a Java exception; the message is our own and says what was wrong.
//!
//! Entry points:
//! - [`resolve_class`] and [`class_methods`] / [`resolve_method`] find a method like `InspectMethod.inspect`.
//! - [`Disassembly::new`] decodes one method (register layout, instructions, branch labels).
//! - [`Disassembly::text`], [`Disassembly::detail`] render one instruction.
//! - [`render_all`] renders a whole method the way `InspectMethod.renderAllInstructions` does.

use std::collections::HashMap;

use reseam_dex::{DexFile, FieldIdx, MethodIdx, TypeIdx};
use serde_json::{Map, Value, json};

use super::opcodes::{Format, OpcodeInfo, ReferenceKind, dexlib2_opcode_info};
use crate::server::apk::{ClassRef, LoadedApk};
use super::anchor_index::kotlin_trim;
use crate::server::wire::{Args, Failure};

/// Longest reference or string value shown, in UTF-16 units (`MAX_REFERENCE_VALUE_LENGTH`).
const MAX_REFERENCE_VALUE_LENGTH: usize = 4096;
/// Payload elements shown before `... (N more)` (`MAX_PAYLOAD_ELEMENTS`).
const MAX_PAYLOAD_ELEMENTS: usize = 32;
/// Enum case names annotated per switch (`MAX_ENUM_CASE_ANNOTATIONS`).
const MAX_ENUM_CASE_ANNOTATIONS: usize = 512;

const ACCESS_STATIC: u32 = 0x8;
const ACCESS_NATIVE: u32 = 0x100;
const ACCESS_ABSTRACT: u32 = 0x400;

/// `AccessFlags` valid for methods, in dexlib2 declaration order, as `(enum name, value)`.
const METHOD_FLAGS: [(&str, u32); 14] = [
    ("PUBLIC", 0x1),
    ("PRIVATE", 0x2),
    ("PROTECTED", 0x4),
    ("STATIC", 0x8),
    ("FINAL", 0x10),
    ("SYNCHRONIZED", 0x20),
    ("BRIDGE", 0x40),
    ("VARARGS", 0x80),
    ("NATIVE", 0x100),
    ("ABSTRACT", 0x400),
    ("STRICTFP", 0x800),
    ("SYNTHETIC", 0x1000),
    ("CONSTRUCTOR", 0x10000),
    ("DECLARED_SYNCHRONIZED", 0x20000),
];

/// `AccessFlags.getAccessFlagsForMethod(flags).map { it.name }`: the enum names of the set method flags.
pub(crate) fn method_access_flag_names(flags: u32) -> Vec<&'static str> {
    METHOD_FLAGS.iter().filter(|(_, value)| flags & value != 0).map(|(name, _)| *name).collect()
}

/// Whether `flags` mark an abstract or native method, which has no inspectable code.
pub(crate) fn is_abstract_or_native(flags: u32) -> bool {
    flags & (ACCESS_ABSTRACT | ACCESS_NATIVE) != 0
}

/// Java `String.compareTo` order: UTF-16 code units, lexicographic.
pub(crate) fn utf16_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// `String.take(max)` on a value of UTF-16 units; a surrogate pair cut by the limit is dropped.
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

/// A request failure for a state a deferred, read-only DEX never reaches.
pub(crate) fn internal_error(detail: &str) -> Failure {
    Failure::new(
        "INTERNAL_ERROR",
        format!("Request failed unexpectedly: {detail}"),
        "Retry the request; if it persists, inspect the daemon log.",
    )
    .status(500)
}

/// `InspectMethod.failure`: a request failure with the standard 400 status.
fn failure(code: &str, message: impl Into<String>, recovery: &str) -> Failure {
    Failure::new(code, message, recovery)
}

// ---------------------------------------------------------------------------------------------
// Method lookup
// ---------------------------------------------------------------------------------------------

/// A method of a class: its pool index, access flags, and code item offset (0 when it has no code).
#[derive(Clone, Copy, Debug)]
pub(crate) struct MethodEntry {
    pub method: MethodIdx,
    pub flags: u32,
    pub code_off: u32,
}

impl MethodEntry {
    /// `ReferenceUtil.getMethodDescriptor(method, true)`: `name(params)return`.
    pub(crate) fn signature(&self, dex: &DexFile) -> String {
        let id = dex.method_id(self.method);
        format!("{}{}", dex.strings().get(id.name), dex.proto_descriptor(&dex.proto(id.proto)))
    }

    /// The method name.
    pub(crate) fn name(&self, dex: &DexFile) -> String {
        dex.strings().get(dex.method_id(self.method).name).into_owned()
    }

    /// `method.implementation != null && !abstract && !native`.
    pub(crate) fn has_bytecode(&self) -> bool {
        self.code_off != 0 && !is_abstract_or_native(self.flags)
    }
}

/// Finds the one class `descriptor` names, with the `CLASS_NOT_FOUND` and `CLASS_AMBIGUOUS` messages of
/// `InspectMethod.inspect`.
pub(crate) fn resolve_class(loaded: &LoadedApk, descriptor: &str, apk: &str) -> Result<ClassRef, Failure> {
    match loaded.find_classes(descriptor) {
        [] => Err(failure(
            "CLASS_NOT_FOUND",
            format!("Class '{descriptor}' was not found in APK '{apk}'."),
            "Use the exact class value returned by search_anchors.",
        )),
        [class] => Ok(*class),
        _ => Err(failure(
            "CLASS_AMBIGUOUS",
            format!("Class '{descriptor}' appears in multiple DEX entries in APK '{apk}'."),
            "Use an APK with one definition for the requested class.",
        )),
    }
}

/// Every method of a class, direct methods first, as dexlib2's `ClassDef.methods` lists them. The class
/// stays deferred: only its member lists are read, never a code item.
pub(crate) fn class_methods(dex: &DexFile, class_index: usize) -> Result<Vec<MethodEntry>, Failure> {
    if dex.classes().resident(class_index).is_some() {
        return Err(internal_error("the class is materialized, but the daemon only reads deferred classes"));
    }
    let skeleton = dex.class_skeleton(class_index).map_err(|error| {
        let class = dex.type_descriptor(dex.classes().header(class_index).class_type).into_owned();
        // `InspectMethod.resolveMethod`'s catch of the RuntimeException dexlib2 throws on bad class data.
        failure(
            "INSPECTION_FAILED",
            format!("Could not resolve a method in '{class}': {}", crate::server::wire::safe_message(&error.to_string())),
            "Replace or re-obtain the APK, then retry inspection.",
        )
    })?;
    let Some(skeleton) = skeleton else { return Ok(Vec::new()) };
    Ok(skeleton
        .direct_methods
        .iter()
        .chain(&skeleton.virtual_methods)
        .map(|header| MethodEntry { method: header.method, flags: header.access_flags.bits(), code_off: header.code_off })
        .collect())
}

/// `InspectMethod.resolveMethod`: the method named by `request_signature` (a bare name, or a full
/// `name(params)return` signature) in the class `class_descriptor`.
pub(crate) fn resolve_method(
    dex: &DexFile,
    class_index: usize,
    class_descriptor: &str,
    request_signature: &str,
) -> Result<MethodEntry, Failure> {
    let full = request_signature.contains('(');
    let mut matches: Vec<(MethodEntry, String)> = Vec::new();
    for entry in class_methods(dex, class_index)? {
        let hit = if full {
            let signature = entry.signature(dex);
            (signature == request_signature).then_some(signature)
        } else {
            (entry.name(dex) == request_signature).then(|| entry.signature(dex))
        };
        if let Some(signature) = hit {
            matches.push((entry, signature));
        }
    }
    match matches.len() {
        0 => Err(failure(
            "METHOD_NOT_FOUND",
            format!("Method '{request_signature}' was not found in class '{class_descriptor}'."),
            "Use the exact class and method values returned by search_anchors.",
        )),
        1 => Ok(matches.remove(0).0),
        count => {
            let mut candidates: Vec<String> =
                matches.iter().map(|(_, signature)| format!("{class_descriptor}->{signature}")).collect();
            candidates.sort_by(|left, right| utf16_cmp(left, right));
            if full {
                return Err(failure(
                    "METHOD_AMBIGUOUS",
                    format!(
                        "Multiple methods with signature '{request_signature}' were found in class '{class_descriptor}'."
                    ),
                    "Use a well-formed APK with unique method signatures.",
                ));
            }
            let mut message = format!(
                "Method '{request_signature}' in '{class_descriptor}' is overloaded with {count} candidates. Specify the exact signature:"
            );
            for candidate in &candidates {
                message.push_str("\n  ");
                message.push_str(candidate);
            }
            Err(failure("OVERLOADED_METHOD", message, "Use one of the candidate signatures listed above.")
                .diagnostics(json!({ "candidate_signatures": candidates })))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Descriptor validation (`isValidClassDescriptor` and friends)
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
            let body = &value[position + 1..semicolon];
            if body.iter().any(|c| c.is_whitespace() || matches!(c, '[' | ']' | ';')) {
                return None;
            }
            Some(semicolon + 1)
        }
        _ => None,
    };
    end.filter(|end| *end <= limit)
}

/// `InspectMethod.isValidTypeDescriptor`.
pub(crate) fn is_valid_type_descriptor(descriptor: &str, allow_void: bool) -> bool {
    let chars: Vec<char> = descriptor.chars().collect();
    descriptor_end(&chars, 0, chars.len(), allow_void) == Some(chars.len())
}

/// `InspectMethod.isValidClassDescriptor`.
pub(crate) fn is_valid_class_descriptor(descriptor: &str) -> bool {
    descriptor.starts_with('L') && is_valid_type_descriptor(descriptor, false) && descriptor.ends_with(';')
}

/// `InspectMethod.isValidMethodSignature`: a bare method name, or `name(parameter-descriptors)return`.
pub(crate) fn is_valid_method_signature(signature: &str) -> bool {
    let chars: Vec<char> = signature.chars().collect();
    let Some(open) = chars.iter().position(|c| *c == '(') else {
        return !chars.is_empty()
            && chars.iter().all(|c| !(c.is_whitespace() || matches!(c, ';' | '[' | ']' | ')' | '(')));
    };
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

// ---------------------------------------------------------------------------------------------
// Register layout
// ---------------------------------------------------------------------------------------------

/// The receiver of an instance method: `p0` and the register it occupies.
#[derive(Clone, Debug)]
pub(crate) struct ReceiverInfo {
    /// The declaring class, for commands that type the receiver register.
    #[allow(dead_code)]
    pub descriptor: String,
    pub register: u32,
    pub register_name: String,
}

/// One declared parameter, with the register and alias it occupies.
#[derive(Clone, Debug)]
pub(crate) struct ParameterInfo {
    pub descriptor: String,
    pub register: u32,
    pub register_name: String,
    pub width: u32,
}

/// `InspectMethod.RegisterLayout`.
#[derive(Clone, Debug)]
pub(crate) struct RegisterLayout {
    pub register_count: u32,
    pub parameter_register_count: u32,
    pub receiver: Option<ReceiverInfo>,
    pub parameters: Vec<ParameterInfo>,
}

impl RegisterLayout {
    /// `InspectMethod.compactRegisters`: the `receiver` line and the `params` lines of the compact header.
    pub(crate) fn compact_receiver(&self) -> Option<String> {
        self.receiver.as_ref().map(|receiver| format!("{} (v{})", receiver.register_name, receiver.register))
    }

    pub(crate) fn compact_params(&self) -> Vec<String> {
        self.parameters
            .iter()
            .map(|parameter| {
                let start_alias: u32 = parameter.register_name.trim_start_matches('p').parse().unwrap_or(0);
                let end_alias = start_alias + parameter.width - 1;
                let end_register = parameter.register + parameter.width - 1;
                let alias = if parameter.width == 1 {
                    format!("p{start_alias}")
                } else {
                    format!("p{start_alias}..p{end_alias}")
                };
                let physical = if parameter.width == 1 {
                    format!("v{}", parameter.register)
                } else {
                    format!("v{}..v{end_register}", parameter.register)
                };
                format!("{alias} ({physical}): {}", parameter.descriptor)
            })
            .collect()
    }
}

fn register_ambiguity(class: &str, signature: &str, detail: &str) -> Failure {
    failure(
        "REGISTER_LAYOUT_AMBIGUOUS",
        format!("Could not verify registers for '{class}->{signature}': {detail}"),
        "Use a readable APK with a valid DEX register layout, then retry inspection.",
    )
}

/// `InspectMethod.buildRegisterLayout`.
fn build_register_layout(
    dex: &DexFile,
    entry: &MethodEntry,
    class: &str,
    signature: &str,
    register_count: u32,
) -> Result<RegisterLayout, Failure> {
    let id = dex.method_id(entry.method);
    let proto = dex.proto(id.proto);
    let descriptors: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let mut widths = Vec::with_capacity(descriptors.len());
    for descriptor in &descriptors {
        if !is_valid_type_descriptor(descriptor, false) {
            return Err(register_ambiguity(class, signature, &format!("Invalid parameter descriptor '{descriptor}'.")));
        }
        widths.push(if descriptor.starts_with(['J', 'D']) { 2u32 } else { 1 });
    }
    let is_static = entry.flags & ACCESS_STATIC != 0;
    let parameter_register_count = widths.iter().sum::<u32>() + u32::from(!is_static);
    if parameter_register_count > register_count {
        return Err(register_ambiguity(
            class,
            signature,
            &format!("Parameter registers ({parameter_register_count}) exceed the method register count ({register_count})."),
        ));
    }
    let mut next_register = register_count - parameter_register_count;
    let mut next_alias = 0u32;
    let receiver = if is_static {
        None
    } else {
        let register = next_register;
        next_register += 1;
        next_alias = 1;
        Some(ReceiverInfo {
            descriptor: dex.type_descriptor(id.class).into_owned(),
            register,
            register_name: "p0".to_string(),
        })
    };
    let mut parameters = Vec::with_capacity(descriptors.len());
    for (descriptor, width) in descriptors.into_iter().zip(widths) {
        parameters.push(ParameterInfo {
            descriptor,
            register: next_register,
            register_name: format!("p{next_alias}"),
            width,
        });
        next_register += width;
        next_alias += width;
    }
    Ok(RegisterLayout { register_count, parameter_register_count, receiver, parameters })
}

// ---------------------------------------------------------------------------------------------
// Instruction decoding
// ---------------------------------------------------------------------------------------------

/// Register operands: up to five registers (`registers`), or a contiguous range.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Regs {
    None,
    List { regs: [u16; 5], len: u8 },
    Range { start: u32, count: u32 },
}

impl Regs {
    fn list(values: &[u16]) -> Self {
        let mut regs = [0u16; 5];
        regs[..values.len()].copy_from_slice(values);
        Regs::List { regs, len: values.len() as u8 }
    }
}

/// A literal operand: dexlib2's `NarrowLiteralInstruction` (also used by `const-wide/16` and `/32`) or
/// `WideLiteralInstruction`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Literal {
    Narrow(i32),
    Wide(i64),
}

/// A pool reference: which pool, and the index.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reference {
    pub kind: ReferenceKind,
    pub index: u32,
}

/// Operand carried by the ODEX formats.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Extra {
    None,
    FieldOffset(u32),
    InlineIndex(u32),
    VtableIndex(u32),
    /// `throw-verification-error`: the verification error kind.
    Verification(u32),
}

/// A payload pseudo-instruction. Element data stays in the DEX buffer and is read on demand.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Payload<'a> {
    Array { width: u32, count: u32, data: &'a [u8] },
    Packed { first_key: i32, count: u32, targets: &'a [u8] },
    Sparse { count: u32, keys: &'a [u8], targets: &'a [u8] },
}

fn i32_at(data: &[u8], index: usize) -> i32 {
    i32::from_le_bytes([data[index * 4], data[index * 4 + 1], data[index * 4 + 2], data[index * 4 + 3]])
}

impl Payload<'_> {
    /// Array element `index`, sign-extended from its width as dexlib2 reports it.
    fn array_element(&self, index: usize) -> i64 {
        let Payload::Array { width, data, .. } = self else { return 0 };
        let w = *width as usize;
        let bytes = &data[index * w..index * w + w];
        match w {
            1 => i64::from(bytes[0] as i8),
            2 => i64::from(i16::from_le_bytes([bytes[0], bytes[1]])),
            4 => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            _ => i64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }

    /// Switch element `index` as `(key, relative target offset)`.
    fn switch_element(&self, index: usize) -> (i32, i32) {
        match self {
            Payload::Packed { first_key, targets, .. } => (first_key.wrapping_add(index as i32), i32_at(targets, index)),
            Payload::Sparse { keys, targets, .. } => (i32_at(keys, index), i32_at(targets, index)),
            Payload::Array { .. } => (0, 0),
        }
    }

    fn element_count(&self) -> usize {
        match self {
            Payload::Array { count, .. } | Payload::Packed { count, .. } | Payload::Sparse { count, .. } => {
                *count as usize
            }
        }
    }
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Insn<'a> {
    /// Ordinal within the method.
    pub index: u32,
    /// Offset from the start of the code, in 16-bit code units.
    pub offset: u32,
    pub units: u32,
    pub info: &'static OpcodeInfo,
    pub regs: Regs,
    pub literal: Option<Literal>,
    pub reference: Option<Reference>,
    /// The prototype of `invoke-polymorphic` (dexlib2's `DualReferenceInstruction.reference2`).
    pub reference2: Option<Reference>,
    /// Relative branch offset of an `OffsetInstruction`.
    pub branch: Option<i32>,
    pub extra: Extra,
    pub payload: Option<Payload<'a>>,
}

impl Insn<'_> {
    /// dexlib2's `Opcode.name` field (the smali spelling, e.g. `invoke-virtual/range`).
    #[allow(dead_code)]
    pub(crate) fn opcode_name(&self) -> &'static str {
        self.info.smali
    }

    fn is_packed_payload(&self) -> bool {
        matches!(self.payload, Some(Payload::Packed { .. }))
    }

    fn is_sparse_payload(&self) -> bool {
        matches!(self.payload, Some(Payload::Sparse { .. }))
    }

    fn is_array_payload(&self) -> bool {
        matches!(self.payload, Some(Payload::Array { .. }))
    }
}

/// Bounds-checked little-endian reads of the DEX buffer. A read past the end is corrupt input: dexlib2
/// throws an exception whose text is not reproduced, so the failure is `INSPECTION_FAILED` with our own
/// description, at the code offset of the instruction being walked.
struct Reader<'a, 's> {
    buf: &'a [u8],
    subject: &'s Subject<'s>,
    at: std::cell::Cell<u32>,
}

impl<'a> Reader<'a, '_> {
    fn corrupt(&self, detail: &str) -> Failure {
        self.subject.failure(self.at.get(), &format!("Could not walk the instruction stream: {detail}"))
    }

    fn bytes(&self, position: usize, len: usize) -> Result<&'a [u8], Failure> {
        let end = position.checked_add(len).ok_or_else(|| self.corrupt("an operand is out of range."))?;
        self.buf
            .get(position..end)
            .ok_or_else(|| self.corrupt("the code item is truncated or reads past the end of the DEX file."))
    }

    fn u8(&self, position: usize) -> Result<u8, Failure> {
        Ok(self.bytes(position, 1)?[0])
    }

    fn i8(&self, position: usize) -> Result<i8, Failure> {
        Ok(self.u8(position)? as i8)
    }

    fn u16(&self, position: usize) -> Result<u16, Failure> {
        let b = self.bytes(position, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn i16(&self, position: usize) -> Result<i16, Failure> {
        Ok(self.u16(position)? as i16)
    }

    fn i32(&self, position: usize) -> Result<i32, Failure> {
        let b = self.bytes(position, 4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&self, position: usize) -> Result<u32, Failure> {
        Ok(self.i32(position)? as u32)
    }

    fn i64(&self, position: usize) -> Result<i64, Failure> {
        let b = self.bytes(position, 8)?;
        Ok(i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

/// Names the method for failure messages.
struct Subject<'a> {
    class: &'a str,
    signature: &'a str,
}

impl Subject<'_> {
    /// `InspectMethod.inspectionFailure`.
    fn failure(&self, code_offset: u32, detail: &str) -> Failure {
        failure(
            "INSPECTION_FAILED",
            format!(
                "Could not inspect '{}->{}' at code offset {code_offset}: {detail}",
                self.class, self.signature
            ),
            "Replace or re-obtain the APK, then retry inspection.",
        )
    }
}

/// A pool reference index read as dexlib2's `readSmallUint`.
fn small_index(reader: &Reader<'_, '_>, value: u32) -> Result<u32, Failure> {
    if value > i32::MAX as u32 {
        Err(reader.corrupt(&format!("pool index {value} exceeds the signed 32-bit range.")))
    } else {
        Ok(value)
    }
}

/// Decodes a method's instruction stream without the register-range checks of `inspect`, the way a
/// raw `implementation.instructions.toList()` reads it. Used where dexlib2's instructions are only read.
pub(crate) fn decode_lenient<'a>(dex: &'a DexFile, class: &str, entry: &MethodEntry) -> Result<Vec<Insn<'a>>, Failure> {
    let signature = entry.signature(dex);
    let buf = dex.raw_buffer().ok_or_else(|| internal_error("the DEX has no backing buffer"))?;
    let subject = Subject { class, signature: &signature };
    collect_instructions(buf, entry.code_off, u32::MAX, &subject)
}

/// `InspectMethod.collectInstructions`, including `verifiedCodeUnits` and `registerOperands`.
fn collect_instructions<'a>(
    buf: &'a [u8],
    code_off: u32,
    register_count: u32,
    subject: &Subject<'_>,
) -> Result<Vec<Insn<'a>>, Failure> {
    let reader = Reader { buf, subject, at: std::cell::Cell::new(0) };
    let base = code_off as usize;
    let insns_size = reader.u32(base + 12)? as usize;
    let start = base + 16;
    let end = insns_size
        .checked_mul(2)
        .and_then(|bytes| start.checked_add(bytes))
        .ok_or_else(|| reader.corrupt("the instruction count is out of range."))?;
    let mut out = Vec::new();
    let mut position = start;
    let mut offset = 0u32;
    while position < end {
        reader.at.set(offset);
        let unit = reader.u16(position)?;
        let value = if unit & 0xff == 0 { unit } else { unit & 0xff };
        let Some(info) = dexlib2_opcode_info(value) else {
            return Err(subject.failure(offset, "dexlib2 reported an unknown opcode."));
        };
        let mut insn = Insn {
            index: out.len() as u32,
            offset,
            units: 0,
            info,
            regs: Regs::None,
            literal: None,
            reference: None,
            reference2: None,
            branch: None,
            extra: Extra::None,
            payload: None,
        };
        let b1 = || reader.u8(position + 1);
        let pair = |byte: u8| [u16::from(byte & 0xf), u16::from(byte >> 4)];
        let reference = |index: u32| Some(Reference { kind: info.reference, index });
        match info.format {
            Format::F10x => {}
            Format::F10t => insn.branch = Some(i32::from(reader.i8(position + 1)?)),
            Format::F11n => {
                let byte = b1()?;
                insn.regs = Regs::list(&[u16::from(byte & 0xf)]);
                insn.literal = Some(Literal::Narrow(i32::from((byte as i8) >> 4)));
            }
            Format::F11x => insn.regs = Regs::list(&[u16::from(b1()?)]),
            Format::F12x => insn.regs = Regs::list(&pair(b1()?)),
            Format::F20bc => {
                // `DexBackedInstruction20bc`: the error kind is the low six bits of the first operand byte,
                // the reference type is its top two bits plus one (type, field, method, method proto).
                let byte = b1()?;
                let kind = match (byte >> 6) + 1 {
                    1 => ReferenceKind::Type,
                    2 => ReferenceKind::Field,
                    3 => ReferenceKind::Method,
                    _ => ReferenceKind::MethodProto,
                };
                insn.extra = Extra::Verification(u32::from(byte & 0x3f));
                insn.reference = Some(Reference { kind, index: u32::from(reader.u16(position + 2)?) });
            }
            Format::F20t => insn.branch = Some(i32::from(reader.i16(position + 2)?)),
            Format::F21c => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
            }
            Format::F21ih => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?) << 16));
            }
            Format::F21lh => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.literal = Some(Literal::Wide(i64::from(reader.i16(position + 2)?) << 48));
            }
            Format::F21s => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?)));
            }
            Format::F21t => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.branch = Some(i32::from(reader.i16(position + 2)?));
            }
            Format::F22b => {
                insn.regs = Regs::list(&[u16::from(b1()?), u16::from(reader.u8(position + 2)?)]);
                insn.literal = Some(Literal::Narrow(i32::from(reader.i8(position + 3)?)));
            }
            Format::F22c => {
                insn.regs = Regs::list(&pair(b1()?));
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
            }
            Format::F22cs => {
                insn.regs = Regs::list(&pair(b1()?));
                insn.extra = Extra::FieldOffset(u32::from(reader.u16(position + 2)?));
            }
            Format::F22s => {
                insn.regs = Regs::list(&pair(b1()?));
                insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?)));
            }
            Format::F22t => {
                insn.regs = Regs::list(&pair(b1()?));
                insn.branch = Some(i32::from(reader.i16(position + 2)?));
            }
            Format::F22x => insn.regs = Regs::list(&[u16::from(b1()?), reader.u16(position + 2)?]),
            Format::F23x => {
                insn.regs = Regs::list(&[
                    u16::from(b1()?),
                    u16::from(reader.u8(position + 2)?),
                    u16::from(reader.u8(position + 3)?),
                ]);
            }
            Format::F30t => insn.branch = Some(reader.i32(position + 2)?),
            Format::F31c => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.reference = reference(small_index(&reader, reader.u32(position + 2)?)?);
            }
            Format::F31i => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.literal = Some(Literal::Narrow(reader.i32(position + 2)?));
            }
            Format::F31t => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.branch = Some(reader.i32(position + 2)?);
            }
            Format::F32x => insn.regs = Regs::list(&[reader.u16(position + 2)?, reader.u16(position + 4)?]),
            Format::F35c | Format::F35mi | Format::F35ms => {
                let byte = b1()?;
                let count = byte >> 4;
                let nibbles = reader.u16(position + 4)?;
                let all = [nibbles & 0xf, (nibbles >> 4) & 0xf, (nibbles >> 8) & 0xf, (nibbles >> 12) & 0xf, u16::from(byte & 0xf)];
                if count > 5 {
                    return Err(subject.failure(
                        offset,
                        &format!("Five-register instruction reported invalid register count {count}."),
                    ));
                }
                insn.regs = Regs::list(&all[..usize::from(count)]);
                let index = u32::from(reader.u16(position + 2)?);
                match info.format {
                    Format::F35c => insn.reference = reference(index),
                    Format::F35mi => insn.extra = Extra::InlineIndex(index),
                    _ => insn.extra = Extra::VtableIndex(index),
                }
            }
            Format::F3rc | Format::F3rmi | Format::F3rms => {
                insn.regs = Regs::Range { start: u32::from(reader.u16(position + 4)?), count: u32::from(b1()?) };
                let index = u32::from(reader.u16(position + 2)?);
                match info.format {
                    Format::F3rc => insn.reference = reference(index),
                    Format::F3rmi => insn.extra = Extra::InlineIndex(index),
                    _ => insn.extra = Extra::VtableIndex(index),
                }
            }
            Format::F51l => {
                insn.regs = Regs::list(&[u16::from(b1()?)]);
                insn.literal = Some(Literal::Wide(reader.i64(position + 2)?));
            }
            Format::F45cc => {
                let byte = b1()?;
                let count = byte >> 4;
                let nibbles = reader.u16(position + 4)?;
                let all = [nibbles & 0xf, (nibbles >> 4) & 0xf, (nibbles >> 8) & 0xf, (nibbles >> 12) & 0xf, u16::from(byte & 0xf)];
                if count > 5 {
                    return Err(subject.failure(
                        offset,
                        &format!("Five-register instruction reported invalid register count {count}."),
                    ));
                }
                insn.regs = Regs::list(&all[..usize::from(count)]);
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
                insn.reference2 = Some(Reference { kind: ReferenceKind::MethodProto, index: u32::from(reader.u16(position + 6)?) });
            }
            Format::F4rcc => {
                insn.regs = Regs::Range { start: u32::from(reader.u16(position + 4)?), count: u32::from(b1()?) };
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
                insn.reference2 = Some(Reference { kind: ReferenceKind::MethodProto, index: u32::from(reader.u16(position + 6)?) });
            }
            Format::PackedSwitchPayload => {
                let count = u32::from(reader.u16(position + 2)?);
                let first_key = reader.i32(position + 4)?;
                let targets = reader.bytes(position + 8, count as usize * 4)?;
                insn.payload = Some(Payload::Packed { first_key, count, targets });
                insn.units = 4 + count * 2;
            }
            Format::SparseSwitchPayload => {
                let count = u32::from(reader.u16(position + 2)?);
                let keys = reader.bytes(position + 4, count as usize * 4)?;
                let targets = reader.bytes(position + 4 + count as usize * 4, count as usize * 4)?;
                insn.payload = Some(Payload::Sparse { count, keys, targets });
                insn.units = 2 + count * 4;
            }
            Format::ArrayPayload => {
                let width = u32::from(reader.u16(position + 2)?);
                let count = reader.u32(position + 4)?;
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return Err(subject.failure(offset, &format!("Array payload element width {width} is invalid.")));
                }
                if count > i32::MAX as u32 {
                    return Err(reader.corrupt(&format!("array payload element count {count} exceeds the signed 32-bit range.")));
                }
                let bytes = (count as usize)
                    .checked_mul(width as usize)
                    .ok_or_else(|| subject.failure(offset, "Instruction width calculation overflowed."))?;
                let data = reader.bytes(position + 8, bytes)?;
                insn.payload = Some(Payload::Array { width, count, data });
                insn.units = 4 + u32::try_from(bytes.div_ceil(2))
                    .map_err(|_| subject.failure(offset, "Instruction width calculation overflowed."))?;
            }
        }
        if insn.units == 0 {
            insn.units = info.format.width() as u32;
        }
        validate_registers(&insn, register_count, subject)?;
        position += insn.units as usize * 2;
        offset = offset
            .checked_add(insn.units)
            .ok_or_else(|| subject.failure(offset, "Instruction offset or ordinal overflowed."))?;
        out.push(insn);
    }
    Ok(out)
}

/// `InspectMethod.registerOperands`' range checks.
fn validate_registers(insn: &Insn<'_>, register_count: u32, subject: &Subject<'_>) -> Result<(), Failure> {
    match insn.regs {
        Regs::None => {}
        Regs::Range { start, count } => {
            let end = start + count;
            if end > register_count {
                return Err(subject.failure(
                    insn.offset,
                    &format!(
                        "Register range v{start}..v{} exceeds register count {register_count}.",
                        i64::from(end) - 1
                    ),
                ));
            }
        }
        Regs::List { regs, len } => {
            for register in &regs[..usize::from(len)] {
                if u32::from(*register) >= register_count {
                    return Err(subject.failure(
                        insn.offset,
                        &format!("Instruction references v{register} outside register count {register_count}."),
                    ));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Branch labels
// ---------------------------------------------------------------------------------------------

/// `InspectMethod.BranchLabels` without enum annotations: a label per branch target, and the switch
/// instruction each payload belongs to.
struct Labels {
    by_target: HashMap<u32, String>,
    switch_base_by_payload: HashMap<u32, u32>,
}

impl Labels {
    fn label(&self, target: u32) -> Option<&str> {
        self.by_target.get(&target).map(String::as_str)
    }
}

fn find_insn<'a, 'b>(insns: &'b [Insn<'a>], offset: i64) -> Option<&'b Insn<'a>> {
    let offset = u32::try_from(offset).ok()?;
    insns.binary_search_by_key(&offset, |insn| insn.offset).ok().map(|position| &insns[position])
}

fn checked_target(subject: &Subject<'_>, base: u32, relative: i32, detail: &str) -> Result<i64, Failure> {
    let target = i64::from(base as i32) + i64::from(relative);
    if i32::try_from(target).is_err() {
        return Err(subject.failure(base, &format!("{detail} overflowed.")));
    }
    Ok(target)
}

fn branch_label_prefix(insn: &Insn<'_>) -> &'static str {
    let name = insn.info.smali;
    if name.starts_with("if-") {
        "cond"
    } else if name.starts_with("goto") {
        "goto"
    } else {
        match insn.info.name {
            "PACKED_SWITCH" => "pswitch_data",
            "SPARSE_SWITCH" => "sswitch_data",
            "FILL_ARRAY_DATA" => "array_data",
            _ => "branch",
        }
    }
}

/// `InspectMethod.buildBranchLabels` (the part that does not annotate enum cases).
fn build_labels(insns: &[Insn<'_>], subject: &Subject<'_>) -> Result<Labels, Failure> {
    let mut switch_base_by_payload: HashMap<u32, u32> = HashMap::new();
    let mut edges: Vec<(u32, &'static str)> = Vec::new();

    for insn in insns {
        let Some(branch) = insn.branch else { continue };
        let target = checked_target(subject, insn.offset, branch, "Branch target")?;
        let Some(target_insn) = find_insn(insns, target) else {
            return Err(subject.failure(insn.offset, &format!("Branch target {target} is not an instruction boundary.")));
        };
        let target = target as u32;
        match insn.info.name {
            "PACKED_SWITCH" => {
                if !target_insn.is_packed_payload() {
                    return Err(subject.failure(
                        insn.offset,
                        &format!("Packed-switch target {target} is not a packed-switch payload."),
                    ));
                }
                record_switch_source(subject, target, insn.offset, &mut switch_base_by_payload)?;
            }
            "SPARSE_SWITCH" => {
                if !target_insn.is_sparse_payload() {
                    return Err(subject.failure(
                        insn.offset,
                        &format!("Sparse-switch target {target} is not a sparse-switch payload."),
                    ));
                }
                record_switch_source(subject, target, insn.offset, &mut switch_base_by_payload)?;
            }
            "FILL_ARRAY_DATA" if !target_insn.is_array_payload() => {
                return Err(subject.failure(
                    insn.offset,
                    &format!("fill-array-data target {target} is not an array payload."),
                ));
            }
            _ => {}
        }
        edges.push((target, branch_label_prefix(insn)));
    }

    for insn in insns {
        let (kind, prefix, payload) = match insn.payload {
            Some(payload @ Payload::Packed { .. }) => ("Packed-switch", "pswitch", payload),
            Some(payload @ Payload::Sparse { .. }) => ("Sparse-switch", "sswitch", payload),
            _ => continue,
        };
        let Some(&switch_offset) = switch_base_by_payload.get(&insn.offset) else {
            return Err(subject.failure(
                insn.offset,
                &format!(
                    "{kind} payload is not referenced by a uniquely resolved {} instruction.",
                    kind.to_lowercase()
                ),
            ));
        };
        for element in 0..payload.element_count() {
            let (_, relative) = payload.switch_element(element);
            let target = checked_target(subject, switch_offset, relative, &format!("{kind} target"))?;
            if find_insn(insns, target).is_none() {
                return Err(subject.failure(insn.offset, &format!("{kind} target {target} is not an instruction boundary.")));
            }
            edges.push((target as u32, prefix));
        }
    }

    let mut by_target: HashMap<u32, String> = HashMap::new();
    let mut counters: HashMap<&'static str, u32> = HashMap::new();
    for (target, prefix) in edges {
        if !by_target.contains_key(&target) {
            let counter = counters.entry(prefix).or_insert(0);
            by_target.insert(target, format!(":{prefix}_{counter}"));
            *counter += 1;
        }
    }
    Ok(Labels { by_target, switch_base_by_payload })
}

fn record_switch_source(
    subject: &Subject<'_>,
    payload_offset: u32,
    switch_offset: u32,
    map: &mut HashMap<u32, u32>,
) -> Result<(), Failure> {
    if let Some(previous) = map.get(&payload_offset) {
        if *previous != switch_offset {
            return Err(subject.failure(
                switch_offset,
                &format!(
                    "Switch payload {payload_offset} is referenced by multiple switch instructions ({previous} and {switch_offset})."
                ),
            ));
        }
    }
    map.insert(payload_offset, switch_offset);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Disassembly
// ---------------------------------------------------------------------------------------------

/// One decoded method, ready to render. It borrows the DEX buffer; nothing outside the method's own
/// instruction list is held.
pub(crate) struct Disassembly<'a> {
    dex: &'a DexFile,
    class: String,
    signature: String,
    layout: RegisterLayout,
    insns: Vec<Insn<'a>>,
    labels: Labels,
    full_payload: bool,
    first_parameter_register: u32,
    /// Enum constant names per switch payload offset, as `(case value, name)` (`--enum-cases`).
    enum_names: HashMap<u32, Vec<(i32, String)>>,
}

impl<'a> Disassembly<'a> {
    /// Decodes `entry` (which must have bytecode) like `InspectMethod.inspect` does before it selects
    /// instructions: register layout, instruction walk, branch labels. `full_payload` lists every switch
    /// payload element instead of the first 32.
    pub(crate) fn new(
        dex: &'a DexFile,
        class: &str,
        entry: &MethodEntry,
        full_payload: bool,
    ) -> Result<Self, Failure> {
        let signature = entry.signature(dex);
        let buf = dex.raw_buffer().ok_or_else(|| internal_error("the DEX has no backing buffer"))?;
        let subject = Subject { class, signature: &signature };
        let reader = Reader { buf, subject: &subject, at: std::cell::Cell::new(0) };
        let register_count = u32::from(reader.u16(entry.code_off as usize)?);
        let layout = build_register_layout(dex, entry, class, &signature, register_count)?;
        let insns = collect_instructions(buf, entry.code_off, register_count, &subject)?;
        let labels = build_labels(&insns, &subject)?;
        let first_parameter_register = layout.register_count - layout.parameter_register_count;
        Ok(Self {
            dex,
            class: class.to_string(),
            signature,
            layout,
            insns,
            labels,
            full_payload,
            first_parameter_register,
            enum_names: HashMap::new(),
        })
    }

    /// Every decoded instruction.
    pub(crate) fn insns(&self) -> &[Insn<'a>] {
        &self.insns
    }

    /// `(payload offset, switch offset)` of each switch whose payload resolved to one switch instruction.
    pub(crate) fn switch_sources(&self) -> Vec<(u32, u32)> {
        let mut sources: Vec<(u32, u32)> =
            self.labels.switch_base_by_payload.iter().map(|(payload, switch)| (*payload, *switch)).collect();
        sources.sort_unstable();
        sources
    }

    /// `InspectMethod.inspectionFailure` for this method.
    pub(crate) fn inspection_failure(&self, offset: u32, detail: &str) -> Failure {
        self.failure(offset, detail)
    }

    /// Records the enum constant names of a switch payload's cases; an empty list is ignored.
    pub(crate) fn set_enum_names(&mut self, payload_offset: u32, names: Vec<(i32, String)>) {
        if !names.is_empty() {
            self.enum_names.insert(payload_offset, names);
        }
    }

    pub(crate) fn layout(&self) -> &RegisterLayout {
        &self.layout
    }

    /// The canonical `name(params)return` signature.
    pub(crate) fn signature(&self) -> &str {
        &self.signature
    }

    pub(crate) fn len(&self) -> usize {
        self.insns.len()
    }

    pub(crate) fn insn(&self, index: usize) -> &Insn<'a> {
        &self.insns[index]
    }

    /// Whether any switch payload belongs to a switch instruction (enum-case annotation could apply).
    pub(crate) fn has_switch(&self) -> bool {
        !self.labels.switch_base_by_payload.is_empty()
    }

    fn failure(&self, offset: u32, detail: &str) -> Failure {
        Subject { class: &self.class, signature: &self.signature }.failure(offset, detail)
    }

    /// The text `InspectMethod`'s `DisassemblyFormatter.format` produces: an optional label line, then
    /// `[offset] (index) [--> ]opcode operands`.
    pub(crate) fn text(&self, index: usize, focused: bool) -> Result<String, Failure> {
        let insn = &self.insns[index];
        let operands = self.operands(insn)?;
        let mut out = String::with_capacity(64 + operands.len());
        if let Some(label) = self.labels.label(insn.offset) {
            out.push_str(label);
            out.push('\n');
        }
        out.push_str(&format!("[{:04x}] ({:02}) ", insn.offset, insn.index));
        if focused {
            out.push_str("--> ");
        }
        out.push_str(&format_opcode(insn.info.smali));
        if !operands.is_empty() {
            out.push(' ');
            out.push_str(&operands);
        }
        Ok(out)
    }

    /// `DisassemblyFormatter.matches`: whether `pattern` matches the opcode name, its formatted form, or the operands.
    pub(crate) fn matches(&self, index: usize, pattern: &super::regex_compat::CompatRegex) -> Result<bool, Failure> {
        let insn = &self.insns[index];
        let opcode = insn.info.smali;
        let formatted = format_opcode(opcode);
        let operands = self.operands(insn)?;
        Ok(pattern.is_match(opcode) || pattern.is_match(&formatted) || pattern.is_match(&operands))
    }

    fn register(&self, register: u32) -> String {
        if register >= self.first_parameter_register {
            format!("p{}", register - self.first_parameter_register)
        } else {
            format!("v{register}")
        }
    }

    fn operands(&self, insn: &Insn<'a>) -> Result<String, Failure> {
        let mut parts: Vec<String> = Vec::with_capacity(4);
        match insn.regs {
            Regs::None => {}
            Regs::Range { start, count } => parts.push(match count {
                0 => "{}".to_string(),
                1 => format!("{{{}}}", self.register(start)),
                _ => format!("{{{} .. {}}}", self.register(start), self.register(start + count - 1)),
            }),
            Regs::List { regs, len } => {
                let rendered: Vec<String> =
                    regs[..usize::from(len)].iter().map(|register| self.register(u32::from(*register))).collect();
                parts.push(rendered.join(", "));
            }
        }
        match insn.literal {
            Some(Literal::Narrow(value)) => parts.push(format_narrow_literal(value)),
            Some(Literal::Wide(value)) => parts.push(format_wide_literal(value)),
            None => {}
        }
        if let Some(reference) = insn.reference {
            parts.push(self.reference_text(reference, insn.offset)?);
            if let Some(second) = insn.reference2 {
                parts.push(self.reference_text(second, insn.offset)?);
            }
        }
        if let Some(branch) = insn.branch {
            let target = checked_target(&Subject { class: &self.class, signature: &self.signature }, insn.offset, branch, "Branch target")?;
            if find_insn(&self.insns, target).is_none() {
                return Err(self.failure(insn.offset, &format!("Branch target {target} is not an instruction boundary.")));
            }
            let label = self.labels.label(target as u32).ok_or_else(|| {
                self.failure(insn.offset, &format!("Branch target {target} has no assigned label."))
            })?;
            parts.push(label.to_string());
        }
        match insn.extra {
            Extra::None => {}
            Extra::FieldOffset(value) => parts.push(format!("field@0x{value:x}")),
            Extra::InlineIndex(value) => parts.push(format!("inline@0x{value:x}")),
            Extra::VtableIndex(value) => parts.push(format!("vtable@0x{value:x}")),
            Extra::Verification(value) => parts.push(format!("0x{value:x}")),
        }
        if let Some(payload) = insn.payload {
            parts.push(self.payload_text(insn, payload)?);
        }
        Ok(parts.join(", "))
    }

    fn invalid_reference(&self, offset: u32) -> Failure {
        self.failure(offset, "Reference validation failed: Invalid reference")
    }

    /// The pool entry a reference names. An out-of-range index is `Reference.validateReference`'s
    /// `InvalidReferenceException`, reported like the JVM does.
    fn reference_value(&self, reference: Reference, offset: u32) -> Result<RefValue, Failure> {
        let dex = self.dex;
        let index = reference.index as usize;
        let invalid = || self.invalid_reference(offset);
        match reference.kind {
            ReferenceKind::String => {
                if index >= dex.strings().len() {
                    return Err(invalid());
                }
                let idx = reseam_dex::StringIdx(reference.index);
                let text = dex.strings().get(idx);
                let units = if text.contains('\u{fffd}') {
                    dex.strings().units(idx)
                } else {
                    text.encode_utf16().collect()
                };
                Ok(RefValue::Text(units))
            }
            ReferenceKind::Type => {
                if index >= dex.types().len() {
                    return Err(invalid());
                }
                Ok(RefValue::Descriptor("type", dex.type_descriptor(TypeIdx(reference.index)).into_owned()))
            }
            ReferenceKind::Field => {
                if index >= dex.fields().len() {
                    return Err(invalid());
                }
                Ok(RefValue::Descriptor("field", dex.field_descriptor(FieldIdx(reference.index))))
            }
            ReferenceKind::Method => {
                if index >= dex.methods().len() {
                    return Err(invalid());
                }
                Ok(RefValue::Descriptor("method", dex.method_descriptor(MethodIdx(reference.index))))
            }
            ReferenceKind::MethodProto => {
                if index >= dex.prototypes().len() {
                    return Err(invalid());
                }
                Ok(RefValue::Descriptor(
                    "method_proto",
                    dex.proto_descriptor(&dex.proto(reseam_dex::ProtoIdx(reference.index))),
                ))
            }
            ReferenceKind::MethodHandle => {
                if index >= dex.method_handles().len() {
                    return Err(invalid());
                }
                let text = method_handle_text(dex, reseam_dex::MethodHandleIdx(reference.index))
                    .map_err(|error| self.format_failure(offset, &error))?;
                Ok(RefValue::Descriptor("method_handle", text))
            }
            ReferenceKind::CallSite => {
                if index >= dex.call_sites().len() {
                    return Err(invalid());
                }
                let text = call_site_text(dex, reseam_dex::CallSiteIdx(reference.index))
                    .map_err(|error| self.format_failure(offset, &error))?;
                Ok(RefValue::Descriptor("call_site", text))
            }
            ReferenceKind::None => Err(self.failure(offset, "Unsupported dexlib2 reference type none.")),
        }
    }

    fn format_failure(&self, offset: u32, error: &str) -> Failure {
        self.failure(offset, &format!("Could not format reference: {}", crate::server::wire::safe_message(error)))
    }

    fn reference_text(&self, reference: Reference, offset: u32) -> Result<String, Failure> {
        Ok(match self.reference_value(reference, offset)? {
            RefValue::Text(units) => format!("\"{}\"", escape_string(&units)),
            RefValue::Descriptor(_, value) => bounded_reference(&value),
        })
    }

    fn payload_text(&self, insn: &Insn<'a>, payload: Payload<'a>) -> Result<String, Failure> {
        match payload {
            Payload::Array { width, count, .. } => {
                let shown = (count as usize).min(MAX_PAYLOAD_ELEMENTS);
                let rendered: Vec<String> =
                    (0..shown).map(|i| format_payload_element(payload.array_element(i), width)).collect();
                let suffix = if count as usize > MAX_PAYLOAD_ELEMENTS {
                    format!(", ... ({} more)", count as usize - MAX_PAYLOAD_ELEMENTS)
                } else {
                    String::new()
                };
                Ok(format!("array-payload (width: {width}, count: {count}) [{}{suffix}]", rendered.join(", ")))
            }
            Payload::Packed { .. } | Payload::Sparse { .. } => {
                let (kind, name) = if matches!(payload, Payload::Packed { .. }) {
                    ("Packed-switch", "packed-switch-payload")
                } else {
                    ("Sparse-switch", "sparse-switch-payload")
                };
                let total = payload.element_count();
                let names = self.enum_names.get(&insn.offset);
                let selected = self.selected_elements(payload, names);
                let shown = selected.len();
                let Some(&switch_base) = self.labels.switch_base_by_payload.get(&insn.offset) else {
                    return Err(self.failure(
                        insn.offset,
                        &format!("{kind} payload has no uniquely resolved {} branch.", kind.to_lowercase()),
                    ));
                };
                let mut rendered = Vec::with_capacity(shown);
                for i in selected {
                    let (key, relative) = payload.switch_element(i);
                    let target = checked_target(
                        &Subject { class: &self.class, signature: &self.signature },
                        switch_base,
                        relative,
                        &format!("{kind} target"),
                    )?;
                    let label = self.labels.label(target as u32).ok_or_else(|| {
                        self.failure(insn.offset, &format!("{kind} target {target} has no assigned label."))
                    })?;
                    let enum_name = names
                        .and_then(|names| names.iter().find(|(case, _)| *case == key))
                        .map(|(_, name)| format!(" ({name})"))
                        .unwrap_or_default();
                    if matches!(payload, Payload::Packed { .. }) {
                        rendered.push(format!("{key}{enum_name} -> {label}"));
                    } else {
                        rendered.push(format!("0x{:x}{enum_name} -> {label}", key as u32));
                    }
                }
                let suffix = if !self.full_payload && total > shown {
                    format!(", ... ({} more)", total - shown)
                } else {
                    String::new()
                };
                Ok(format!("{name} {{ {}{suffix} }}", rendered.join(", ")))
            }
        }
    }

    /// `selectSwitchElements`: the element indexes shown. Every element with `full_payload`; otherwise the
    /// first 32, plus the cases an enum name is known for (up to 512 of them).
    fn selected_elements(&self, payload: Payload<'a>, names: Option<&Vec<(i32, String)>>) -> Vec<usize> {
        let total = payload.element_count();
        if self.full_payload {
            return (0..total).collect();
        }
        let Some(names) = names else { return (0..total.min(MAX_PAYLOAD_ELEMENTS)).collect() };
        let mut keys: std::collections::HashSet<i32> =
            (0..total.min(MAX_PAYLOAD_ELEMENTS)).map(|i| payload.switch_element(i).0).collect();
        keys.extend(names.iter().take(MAX_ENUM_CASE_ANNOTATIONS).map(|(case, _)| *case));
        (0..total).filter(|i| keys.contains(&payload.switch_element(*i).0)).collect()
    }

    /// `InspectMethod.renderInstruction`: the structured operand map of one instruction (the
    /// `instruction_details` entry of the JSON format).
    pub(crate) fn detail(&self, index: usize) -> Result<Value, Failure> {
        let insn = &self.insns[index];
        let mut operands = Map::new();
        match insn.regs {
            Regs::None => {}
            Regs::List { regs, len } => {
                let values: Vec<Value> = regs[..usize::from(len)].iter().map(|r| json!(*r)).collect();
                operands.insert("registers".into(), Value::Array(values));
            }
            Regs::Range { start, count } => {
                operands.insert("register_range".into(), json!({ "start": start, "count": count }));
            }
        }
        match insn.literal {
            Some(Literal::Narrow(value)) => operands.insert("narrow_literal".into(), json!(value)),
            Some(Literal::Wide(value)) => operands.insert("wide_literal".into(), json!(value)),
            None => None,
        };
        if let Some(reference) = insn.reference {
            operands.insert("reference".into(), self.reference_detail(reference, insn.offset)?);
            if let Some(second) = insn.reference2 {
                operands.insert("reference2".into(), self.reference_detail(second, insn.offset)?);
            }
        }
        if let Some(branch) = insn.branch {
            let target = checked_target(&Subject { class: &self.class, signature: &self.signature }, insn.offset, branch, "Branch target")?;
            operands.insert("branch_offset".into(), json!(branch));
            operands.insert("branch_target".into(), json!(target));
        }
        match insn.extra {
            Extra::None => {}
            Extra::FieldOffset(value) => {
                operands.insert("field_offset".into(), json!(value));
            }
            Extra::InlineIndex(value) => {
                operands.insert("inline_index".into(), json!(value));
            }
            Extra::VtableIndex(value) => {
                operands.insert("vtable_index".into(), json!(value));
            }
            Extra::Verification(value) => {
                operands.insert("verification_error".into(), json!(value));
            }
        }
        if let Some(payload) = insn.payload {
            operands.insert("payload".into(), self.payload_detail(insn, payload)?);
        }
        Ok(json!({
            "index": insn.index,
            "code_offset": insn.offset,
            "opcode": insn.info.smali.to_uppercase().replace(['-', '/'], "_"),
            "code_units": insn.units,
            "operands": Value::Object(operands),
        }))
    }

    fn reference_detail(&self, reference: Reference, offset: u32) -> Result<Value, Failure> {
        let (kind, value) = match self.reference_value(reference, offset)? {
            RefValue::Text(units) => ("string", String::from_utf16_lossy(&units)),
            RefValue::Descriptor(kind, value) => (kind, value),
        };
        let length = utf16_len(&value);
        let bounded = take_utf16(&value, MAX_REFERENCE_VALUE_LENGTH);
        let mut result = Map::new();
        result.insert("kind".into(), json!(kind));
        result.insert("value".into(), json!(bounded));
        if length > MAX_REFERENCE_VALUE_LENGTH {
            result.insert("truncated".into(), json!(true));
            result.insert("length".into(), json!(length));
        }
        Ok(Value::Object(result))
    }

    fn payload_detail(&self, insn: &Insn<'a>, payload: Payload<'a>) -> Result<Value, Failure> {
        match payload {
            Payload::Array { width, count, .. } => {
                let shown = (count as usize).min(MAX_PAYLOAD_ELEMENTS);
                let elements: Vec<Value> = (0..shown).map(|i| json!(payload.array_element(i))).collect();
                let mut map = Map::new();
                map.insert("kind".into(), json!("array"));
                map.insert("element_width".into(), json!(width));
                map.insert("element_count".into(), json!(count));
                map.insert("elements".into(), Value::Array(elements));
                if count as usize > MAX_PAYLOAD_ELEMENTS {
                    map.insert("truncated".into(), json!(true));
                }
                Ok(Value::Object(map))
            }
            Payload::Packed { .. } | Payload::Sparse { .. } => {
                let kind = if matches!(payload, Payload::Packed { .. }) { "packed_switch" } else { "sparse_switch" };
                let &switch_base = self.labels.switch_base_by_payload.get(&insn.offset).ok_or_else(|| {
                    Failure::new("INTERNAL_ERROR", "Request failed unexpectedly: no switch instruction", "Retry the request; if it persists, inspect the daemon log.")
                        .status(500)
                })?;
                let subject = Subject { class: &self.class, signature: &self.signature };
                let mut targets = Vec::with_capacity(payload.element_count());
                let mut key_to_label = Map::new();
                for i in 0..payload.element_count() {
                    let (key, relative) = payload.switch_element(i);
                    let target = checked_target(&subject, switch_base, relative, "Switch target")?;
                    let label = self.labels.label(target as u32).unwrap_or_default().to_string();
                    key_to_label.insert(key.to_string(), json!(label));
                    targets.push((key, relative, target));
                }
                // dexlib2 reports the last label of a repeated key for every element carrying it.
                let elements: Vec<Value> = targets
                    .into_iter()
                    .map(|(key, relative, target)| {
                        let label = key_to_label.get(&key.to_string()).cloned().unwrap_or(Value::Null);
                        json!({ "key": key, "offset": relative, "code_offset": target, "label": label })
                    })
                    .collect();
                Ok(json!({
                    "kind": kind,
                    "element_count": payload.element_count(),
                    "elements": elements,
                    "key_to_label": Value::Object(key_to_label),
                }))
            }
        }
    }
}

/// `ReferenceUtil.getMethodHandleString`: `type@member`.
pub(crate) fn method_handle_text(dex: &DexFile, idx: reseam_dex::MethodHandleIdx) -> Result<String, String> {
    use reseam_dex::{MethodHandleMember, MethodHandleType};
    let handle = dex.method_handle(idx).map_err(|error| error.to_string())?;
    let kind = match handle.handle_type {
        MethodHandleType::StaticPut => "static-put",
        MethodHandleType::StaticGet => "static-get",
        MethodHandleType::InstancePut => "instance-put",
        MethodHandleType::InstanceGet => "instance-get",
        MethodHandleType::InvokeStatic => "invoke-static",
        MethodHandleType::InvokeInstance => "invoke-instance",
        MethodHandleType::InvokeConstructor => "invoke-constructor",
        MethodHandleType::InvokeDirect => "invoke-direct",
        MethodHandleType::InvokeInterface => "invoke-interface",
    };
    let member = match handle.member {
        MethodHandleMember::Field(field) => super::inspect_class::field_descriptor(dex, field),
        MethodHandleMember::Method(method) => super::inspect_class::method_descriptor(dex, method),
    };
    Ok(format!("{kind}@{member}"))
}

/// `ReferenceUtil.getCallSiteString`: `call_site_N("name", proto, extras...)@bootstrap`.
pub(crate) fn call_site_text(dex: &DexFile, idx: reseam_dex::CallSiteIdx) -> Result<String, String> {
    use reseam_dex::{MethodHandleMember, MethodHandleType};
    let site = dex.call_site(idx).map_err(|error| error.to_string())?;
    let mut out = format!("call_site_{}(\"", idx.0);
    write_escaped(&dex.strings().get(site.method_name), &mut out);
    out.push_str("\",");
    out.push_str(&dex.proto_descriptor(&dex.proto(site.method_type)));
    for extra in &site.extra_arguments {
        out.push(',');
        write_util_value(dex, extra, &mut out)?;
    }
    out.push_str(")@");
    let handle = dex.method_handle(site.bootstrap_method).map_err(|error| error.to_string())?;
    if handle.handle_type != MethodHandleType::InvokeStatic {
        return Err("The linker method handle for a call site must be of type invoke-static".to_string());
    }
    match handle.member {
        MethodHandleMember::Method(method) => out.push_str(&super::inspect_class::method_descriptor(dex, method)),
        MethodHandleMember::Field(_) => return Err("The linker method handle is not a method".to_string()),
    }
    Ok(out)
}

/// `StringUtils.writeEscapedString`.
fn write_escaped(value: &str, out: &mut String) {
    for unit in value.encode_utf16() {
        match unit {
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0c => out.push_str("\\f"),
            0x0d => out.push_str("\\r"),
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(unit as u8)),
            other => out.push_str(&format!("\\u{other:04x}")),
        }
    }
}

/// `EncodedValueUtils.writeEncodedValue`: decimal numbers, quoted strings, member descriptors.
fn write_util_value(dex: &DexFile, value: &reseam_dex::EncodedValue, out: &mut String) -> Result<(), String> {
    use reseam_dex::EncodedValue as V;
    match value {
        V::Null => out.push_str("null"),
        V::Boolean(value) => out.push_str(&value.to_string()),
        V::Byte(value) => out.push_str(&value.to_string()),
        V::Char(value) => out.push_str(&value.to_string()),
        V::Short(value) => out.push_str(&value.to_string()),
        V::Int(value) => out.push_str(&value.to_string()),
        V::Long(value) => out.push_str(&value.to_string()),
        V::Float(value) => out.push_str(&super::inspect_class::float_text(*value)),
        V::Double(value) => out.push_str(&super::inspect_class::double_text(*value)),
        V::String(index) => {
            out.push('"');
            write_escaped(&dex.strings().get(*index), out);
            out.push('"');
        }
        V::Type(index) => out.push_str(&dex.type_descriptor(*index)),
        V::Field(field) | V::Enum(field) => out.push_str(&super::inspect_class::field_descriptor(dex, *field)),
        V::Method(method) => out.push_str(&super::inspect_class::method_descriptor(dex, *method)),
        V::MethodType(proto) => out.push_str(&dex.proto_descriptor(&dex.proto(*proto))),
        V::MethodHandle(handle) => out.push_str(&method_handle_text(dex, *handle)?),
        V::Array(values) => {
            out.push_str("Array[");
            for (position, element) in values.iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                write_util_value(dex, element, out)?;
            }
            out.push(']');
        }
        V::Annotation(annotation) => {
            out.push_str("Annotation[");
            out.push_str(&dex.type_descriptor(annotation.type_));
            for element in &annotation.elements {
                out.push(',');
                out.push_str(&dex.strings().get(element.name));
                out.push('=');
                write_util_value(dex, &element.value, out)?;
            }
            out.push(']');
        }
        #[allow(unreachable_patterns)]
        _ => return Err("Unknown encoded value type".to_string()),
    }
    Ok(())
}

enum RefValue {
    Text(Vec<u16>),
    Descriptor(&'static str, String),
}

/// `formatOpcode`: lowercased with `_` as `-`. The `_FROM16`-style suffix rewrite never applies to
/// dexlib2's smali spellings, which already use `/`.
fn format_opcode(name: &str) -> String {
    name.to_lowercase().replace('_', "-")
}

fn format_narrow_literal(value: i32) -> String {
    if (-8..=8).contains(&value) {
        return value.to_string();
    }
    let unsigned = value as u32;
    if (0x7f00_0000..=0x7fff_ffff).contains(&unsigned) {
        return format!("0x{unsigned:08x}");
    }
    if value < 0 { format!("-0x{:x}", -i64::from(value)) } else { format!("0x{value:x}") }
}

fn format_wide_literal(value: i64) -> String {
    if (-8..=8).contains(&value) {
        return value.to_string();
    }
    let magnitude = value.unsigned_abs();
    if value < 0 { format!("-0x{magnitude:016x}L") } else { format!("0x{magnitude:016x}L") }
}

fn format_payload_element(value: i64, width: u32) -> String {
    let digits = ((width * 2) as usize).min(16);
    let magnitude = value.unsigned_abs();
    if value < 0 { format!("-0x{magnitude:0digits$x}") } else { format!("0x{magnitude:0digits$x}") }
}

/// `escapeString`: bounded to 4096 UTF-16 units, with non-printable units as `\uXXXX`.
fn escape_string(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len().min(MAX_REFERENCE_VALUE_LENGTH) + 8);
    for unit in units.iter().take(MAX_REFERENCE_VALUE_LENGTH) {
        match *unit {
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(*unit as u8)),
            other => out.push_str(&format!("\\u{other:04x}")),
        }
    }
    if units.len() > MAX_REFERENCE_VALUE_LENGTH {
        out.push_str("...");
    }
    out
}

fn bounded_reference(value: &str) -> String {
    if utf16_len(value) <= MAX_REFERENCE_VALUE_LENGTH {
        value.to_string()
    } else {
        format!("{}...", take_utf16(value, MAX_REFERENCE_VALUE_LENGTH))
    }
}

/// `InspectMethod.renderAllInstructions`: every instruction of a method as `(code offset, text)`, with
/// payloads cut to 32 elements. Methods without bytecode yield nothing.
pub(crate) fn render_all(dex: &DexFile, class: &str, entry: &MethodEntry) -> Result<Vec<(u32, String)>, Failure> {
    if entry.code_off == 0 {
        return Ok(Vec::new());
    }
    let disassembly = Disassembly::new(dex, class, entry, false)?;
    let mut rendered = Vec::with_capacity(disassembly.len());
    for index in 0..disassembly.len() {
        rendered.push((disassembly.insn(index).offset, disassembly.text(index, false)?));
    }
    Ok(rendered)
}

/// `DaemonServer.normalizeClassDescriptor`: accepts `Lpkg/Cls;`, `Lpkg.Cls;`, `Lpkg/Cls`, `pkg.Cls`, and `pkg/Cls;`.
pub(crate) fn normalize_class_descriptor(value: &str) -> String {
    let trimmed = kotlin_trim(value);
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

/// `DaemonServer.splitMethodArguments`: the class descriptor and method signature a command names, from
/// `class_descriptor`/`class` plus `method_signature`/`method` (or `default_method`), where the method may
/// carry its own class as `Lclass;->name(args)ret` or `pkg.Class.name(args)ret`.
pub(crate) fn split_method_arguments(
    args: &Args,
    default_method: Option<&str>,
    method_keys: &[&str],
) -> Result<(String, String), Failure> {
    let class_value = args.optional_string(&["class_descriptor", "class"])?;
    let raw = match args.optional_string(method_keys)? {
        Some(raw) => raw,
        None => match default_method {
            Some(default) => default.to_string(),
            None => {
                return Err(Failure::new(
                    "INVALID_ARGUMENT",
                    "method_signature or method must be provided.",
                    "Provide a method name or a full Lclass;->method(args)return descriptor.",
                ));
            }
        },
    };
    match raw.find("->") {
        Some(separator) if separator > 0 => {
            let embedded = normalize_class_descriptor(&raw[..separator]);
            if let Some(class) = &class_value {
                if normalize_class_descriptor(class) != embedded {
                    return Err(Failure::new(
                        "INVALID_ARGUMENT",
                        "class_descriptor and method's defining class disagree.",
                        "Use one consistent class descriptor.",
                    ));
                }
            }
            Ok((embedded, raw[separator + 2..].to_string()))
        }
        Some(_) => {
            let class = class_value.ok_or_else(|| {
                Failure::new(
                    "INVALID_ARGUMENT",
                    "class_descriptor is required for a ->method signature.",
                    "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                )
            })?;
            Ok((normalize_class_descriptor(&class), raw[2..].to_string()))
        }
        None => match class_value {
            None => {
                let open = raw.find('(');
                let prefix = match open {
                    Some(open) if open > 0 => &raw[..open],
                    _ => "",
                };
                match prefix.rfind('.') {
                    Some(dot) if dot > 0 => {
                        let open = open.unwrap_or(0);
                        Ok((normalize_class_descriptor(&prefix[..dot]), format!("{}{}", &prefix[dot + 1..], &raw[open..])))
                    }
                    _ => Err(Failure::new(
                        "INVALID_ARGUMENT",
                        "class_descriptor is required when method is not fully qualified.",
                        "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                    )),
                }
            }
            Some(class) => {
                Ok((normalize_class_descriptor(&class), raw.strip_prefix("->").unwrap_or(&raw).to_string()))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(value: Value) -> Args {
        Args(value.as_object().unwrap().clone())
    }

    #[test]
    fn literals_follow_the_inspect_method_rules() {
        assert_eq!(format_narrow_literal(-8), "-8");
        assert_eq!(format_narrow_literal(9), "0x9");
        assert_eq!(format_narrow_literal(-9), "-0x9");
        assert_eq!(format_narrow_literal(0x7f0a_0001), "0x7f0a0001");
        assert_eq!(format_narrow_literal(i32::MIN), "-0x80000000");
        assert_eq!(format_wide_literal(8), "8");
        assert_eq!(format_wide_literal(0x3fe0_0000_0000_0000), "0x3fe0000000000000L");
        assert_eq!(format_wide_literal(-9), "-0x0000000000000009L");
        assert_eq!(format_payload_element(-1, 4), "-0x00000001");
        assert_eq!(format_payload_element(255, 1), "0xff");
    }

    #[test]
    fn strings_escape_like_kotlin() {
        let units: Vec<u16> = "a\"\\\n\u{e9}\u{1F600}".encode_utf16().collect();
        assert_eq!(escape_string(&units), "a\\\"\\\\\\n\\u00e9\\ud83d\\ude00");
    }

    #[test]
    fn validates_method_signatures() {
        assert!(is_valid_method_signature("render"));
        assert!(is_valid_method_signature("render(Landroid/content/Context;[I)V"));
        assert!(is_valid_method_signature("<init>()V"));
        assert!(!is_valid_method_signature("render("));
        assert!(!is_valid_method_signature("render()"));
        assert!(!is_valid_method_signature("render(V)V"));
        assert!(!is_valid_method_signature("a b"));
        assert!(is_valid_class_descriptor("Lcom/a/B;"));
        assert!(!is_valid_class_descriptor("com.a.B"));
    }

    #[test]
    fn splits_method_arguments() {
        let keys = ["method_signature", "method"];
        let split = |value| split_method_arguments(&args(value), None, &keys);
        assert_eq!(
            split(json!({"method": "Lcom/a/B;->run(I)V"})).unwrap(),
            ("Lcom/a/B;".to_string(), "run(I)V".to_string())
        );
        assert_eq!(
            split(json!({"method": "com.a.B.run(I)V"})).unwrap(),
            ("Lcom/a/B;".to_string(), "run(I)V".to_string())
        );
        assert_eq!(
            split(json!({"class": "com.a.B", "method": "->run"})).unwrap(),
            ("Lcom/a/B;".to_string(), "run".to_string())
        );
        assert!(split(json!({"method": "run"})).is_err());
        assert!(split(json!({"class": "La/B;", "method": "Lc/D;->run"})).is_err());
    }

    #[test]
    fn method_flags_use_enum_names() {
        assert_eq!(method_access_flag_names(0x2 | 0x8 | 0x10), ["PRIVATE", "STATIC", "FINAL"]);
        assert_eq!(method_access_flag_names(0x10000 | 0x20000), ["CONSTRUCTOR", "DECLARED_SYNCHRONIZED"]);
    }

    #[test]
    fn opcode_names_are_lowercased_with_dashes() {
        assert_eq!(format_opcode("invoke-virtual/range"), "invoke-virtual/range");
        assert_eq!(format_opcode("CONST_4"), "const-4");
    }

    /// The DEX 038+ forms (0xfa-0xff) in the fixture class `Lfix/Poly;` decode and render natively. The JVM
    /// reads these bytes as ODEX ops, so there is no parity case; this pins the intended text.
    #[test]
    fn dex_038_forms_render_natively() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/parity/fixtures/opcodes.apk");
        let repository = crate::server::apk::Repository::new(1);
        let loaded = repository.load(path).expect("the fixture loads");
        let class = resolve_class(&loaded, "Lfix/Poly;", path).expect("Lfix/Poly; is in the fixture");
        let dex = loaded.dex(class);
        let mut lines: Vec<String> = Vec::new();
        for entry in class_methods(dex, class.index).unwrap() {
            if entry.has_bytecode() {
                for (_, text) in render_all(dex, "Lfix/Poly;", &entry).unwrap() {
                    lines.push(text);
                }
            }
        }
        for line in &lines {
            eprintln!("{line}");
        }
        let has = |needle: &str| lines.iter().any(|line| line.contains(needle));
        assert!(has("invoke-polymorphic p0, p1, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (I)I"));
        assert!(has("invoke-polymorphic/range {p0 .. p2}, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (II)I"));
        assert!(has("invoke-custom p0, call_site_1(\"run\",(I)I,\"arg\",1)@Lfix/Poly;->bootstrap("));
        assert!(has("invoke-custom/range {p0 .. p1}, call_site_0(\"run2\",(II)I)@Lfix/Poly;->bootstrap2("));
        assert!(has("const-method-handle v0, invoke-static@Lfix/Ops;->helper(ILjava/lang/String;)I"));
        assert!(has("const-method-type v0, (ILjava/lang/String;)V"));
    }
}
