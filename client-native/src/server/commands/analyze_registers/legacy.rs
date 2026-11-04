//! `AnalyzeRegisters.kt`: the register and compiler-argument layout of one method, scratch-register
//! safety, Kotlin default/Compose parameter detection, and the injection recipe for a target parameter.
//!
//! The result is built as a JSON value first and the compact text is read back from it, as
//! `compactRegisterAnalysis` reads the structured map.

use std::collections::HashSet;

use reseam_dex::Instruction;
use serde_json::{Map, Value, json};

use super::MAX_COMPACT_REGISTER_LIST;
use crate::server::Ctx;
use crate::server::commands::cfg::Body;
use crate::server::commands::disasm::{is_valid_class_descriptor, is_valid_method_signature, is_valid_type_descriptor};
use crate::server::commands::trace_arg::{canonical_signature, decode_slot, method_slots};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_OVERRIDE_VALUE: &str = "0x0";
const FOUR_BIT_MAX: u32 = 15;
const EIGHT_BIT_MAX: u32 = 255;
const MAX_OVERRIDE_LENGTH: usize = 64;
const MAX_TIMEOUT_MILLIS: i64 = 120_000;
/// Timeouts below this are answered by the JVM, whose deadline checks can fire on a cold method.
const NATIVE_MIN_TIMEOUT_MILLIS: i64 = 100;
const COMPOSE_CHANGED_PARAMETERS_PER_MASK: usize = 10;
const COMPOSE_DEFAULT_PARAMETERS_PER_MASK: usize = 31;
const STANDARD_DEFAULT_PARAMETERS_PER_MASK: usize = 32;
const COMPOSER_DESCRIPTOR: &str = "Landroidx/compose/runtime/Composer;";
const DEFAULT_CONSTRUCTOR_MARKER_DESCRIPTOR: &str = "Lkotlin/jvm/internal/DefaultConstructorMarker;";
const OBJECT_MARKER_DESCRIPTOR: &str = "Ljava/lang/Object;";
const ACCESS_STATIC: u32 = 0x8;

fn failure(code: &str, message: impl Into<String>, recovery: &str) -> Failure {
    Failure::new(code, message, recovery)
}

/// The legacy alias of `dispatchAnalyzeRegisters`: arguments in the order the JVM reads them.
pub(super) fn run(ctx: &Ctx, args: &Args, class_descriptor: String, signature: String) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let target = super::optional_int(args, "target_param_index")?;
    let override_value = match args.optional_string(&["override_value"])? {
        Some(value) => value,
        None => args.optional_string(&["override"])?.unwrap_or_else(|| DEFAULT_OVERRIDE_VALUE.to_string()),
    };
    let timeout = super::optional_int(args, "timeout_millis")?.map_or(30_000, i64::from);

    validate_request(&class_descriptor, &signature, target, timeout, &override_value)?;
    if timeout < NATIVE_MIN_TIMEOUT_MILLIS {
        return Err(Failure::forward_to_jvm());
    }

    let loaded = ctx.repo.load(&apk)?;
    let class = match loaded.find_classes(&class_descriptor) {
        [] => {
            return Err(failure(
                "CLASS_NOT_FOUND",
                format!("Class '{class_descriptor}' was not found in APK '{apk}'."),
                "Use the exact class value returned by search_anchors.",
            ));
        }
        [class] => *class,
        _ => {
            return Err(failure(
                "CLASS_AMBIGUOUS",
                format!("Class '{class_descriptor}' appears in multiple DEX entries in APK '{apk}'."),
                "Use an APK with one definition for the requested class.",
            ));
        }
    };
    let dex = loaded.dex(class);
    let mut matches = Vec::new();
    for slot in method_slots(dex, class)? {
        if canonical_signature(dex, slot.method) == signature {
            matches.push(slot);
        }
    }
    let slot = match matches.len() {
        0 => {
            return Err(failure(
                "METHOD_NOT_FOUND",
                format!("Method '{signature}' was not found in class '{class_descriptor}'."),
                "Use the exact class and method values returned by search_anchors.",
            ));
        }
        1 => matches.remove(0),
        _ => {
            return Err(failure(
                "METHOD_AMBIGUOUS",
                format!("Multiple methods with signature '{signature}' were found in class '{class_descriptor}'."),
                "Use a well-formed APK with unique method signatures.",
            ));
        }
    };
    let no_implementation = || {
        failure(
            "METHOD_NO_IMPLEMENTATION",
            format!("Method '{signature}' in class '{class_descriptor}' has no inspectable bytecode implementation."),
            "Choose a concrete, non-native method with a DEX code item.",
        )
    };
    let encoded = decode_slot(dex, class, &slot)?;
    let Some(code) = encoded.code.clone() else { return Err(no_implementation()) };
    if slot.flags & 0x500 != 0 {
        return Err(no_implementation());
    }
    let body = Body::new(&code)?;

    let subject = Subject { class: &class_descriptor, signature: &signature };
    let is_static = slot.flags & ACCESS_STATIC != 0;
    let id = dex.method_id(slot.method);
    let method_name = dex.strings().get(id.name).into_owned();
    let defining_class = dex.type_descriptor(id.class).into_owned();
    let proto = dex.proto(id.proto);
    let descriptors: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let layout = build_layout(&subject, &defining_class, is_static, &descriptors, body.register_count())?;
    let defaults = detect_defaults(&subject, &method_name, &layout.parameters)?;
    let safety = analyze_safety(&subject, &body, &layout)?;

    let max_register_used: i64 = if layout.total == 0 { -1 } else { i64::from(layout.total) - 1 };
    let target_analysis = match target {
        Some(index) => Some(analyze_target(&subject, index as usize, &override_value, &layout, &defaults, &safety.safe)?),
        None => None,
    };

    let structured = json!({
        "method": {
            "class": class_descriptor,
            "signature": signature,
            "is_static": is_static,
            "total_registers": layout.total,
            "parameter_registers": layout.parameter_registers,
            "local_registers": layout.locals,
            "available_locals": (0..layout.locals).collect::<Vec<u32>>(),
            "receiver": layout.receiver.as_ref().map(register_json),
            "parameters": layout.parameters.iter().map(parameter_json).collect::<Vec<_>>(),
        },
        "diagnostics": {
            "has_registers_exceeding_4bit": max_register_used > i64::from(FOUR_BIT_MAX),
            "has_registers_exceeding_8bit": max_register_used > i64::from(EIGHT_BIT_MAX),
            "max_register_used": max_register_used,
            "scratch_register_available": !safety.safe.is_empty(),
            "recommended_scratch_register": safety.safe.first(),
            "safe_scratch_registers": safety.safe,
            "aliased_parameter_registers": safety.aliased,
            "safety_warnings": safety.warnings,
        },
        "kotlin_defaults": defaults.to_json(),
        "target_param_analysis": target_analysis,
    });
    let compact = compact(&structured);
    Ok(DispatchResult::new(structured, compact))
}

/// What the error messages name: `request.classDescriptor` and the canonical signature.
struct Subject<'a> {
    class: &'a str,
    signature: &'a str,
}

impl Subject<'_> {
    fn ambiguity(&self, detail: &str) -> Failure {
        failure(
            "REGISTER_LAYOUT_AMBIGUOUS",
            format!("Could not verify registers for '{}->{}': {detail}", self.class, self.signature),
            "Use a readable APK with a valid DEX register layout, then retry analysis.",
        )
    }

    fn compose_ambiguity(&self, detail: &str) -> Failure {
        failure(
            "COMPOSE_LAYOUT_AMBIGUOUS",
            format!("Could not verify Compose parameters for '{}->{}': {detail}", self.class, self.signature),
            "Use a method with a complete Composer, changed-mask, and default-mask layout.",
        )
    }
}

// ---- request validation ----

fn validate_request(class: &str, signature: &str, target: Option<i32>, timeout: i64, override_value: &str) -> Result<(), Failure> {
    if !is_valid_class_descriptor(class) {
        return Err(failure(
            "INVALID_ARGUMENT",
            "class_descriptor must be a valid class descriptor.",
            "Use a descriptor such as Lcom/example/Renderer;.",
        ));
    }
    if !is_valid_full_signature(signature) {
        return Err(failure(
            "INVALID_ARGUMENT",
            "method_signature must use name(parameter-descriptors)return-descriptor format.",
            "Use an exact signature such as render(Landroid/content/Context;)V.",
        ));
    }
    if target.is_some_and(|value| value < 0) {
        return Err(failure(
            "INVALID_ARGUMENT",
            "target_param_index must be non-negative.",
            "Provide a zero-based parameter index or omit target_param_index.",
        ));
    }
    if !(1..=MAX_TIMEOUT_MILLIS).contains(&timeout) {
        return Err(failure(
            "INVALID_ARGUMENT",
            format!("timeout_millis must be between 1 and {MAX_TIMEOUT_MILLIS}."),
            "Use a positive bounded timeout or omit timeout_millis for the default.",
        ));
    }
    if override_value.is_empty() || override_value.encode_utf16().count() > MAX_OVERRIDE_LENGTH {
        return Err(failure(
            "INVALID_ARGUMENT",
            format!("override_value must be a non-empty string no longer than {MAX_OVERRIDE_LENGTH} characters."),
            "Use a value such as 0x0, 0x1, or null.",
        ));
    }
    if override_value != "null" && parse_integer_literal(override_value).is_none() {
        return Err(failure(
            "INVALID_ARGUMENT",
            "override_value must be null or a signed decimal/hex integer literal.",
            "Use a value such as 0x0, 0x1, or null.",
        ));
    }
    Ok(())
}

/// `AnalyzeRegisters.isValidMethodSignature`: unlike `InspectMethod`'s, a bare name is not accepted.
fn is_valid_full_signature(signature: &str) -> bool {
    signature.contains('(') && !signature.starts_with('(') && is_valid_method_signature(signature)
}

/// `parseIntegerLiteral`: a signed decimal or `0x` hex literal that fits a `Long`.
pub(super) fn parse_integer_literal(value: &str) -> Option<i64> {
    let chars: Vec<char> = value.chars().collect();
    if chars.is_empty() || value.encode_utf16().count() > MAX_OVERRIDE_LENGTH {
        return None;
    }
    let mut start = 0;
    let mut negative = false;
    if chars[0] == '-' || chars[0] == '+' {
        negative = chars[0] == '-';
        start = 1;
    }
    if start == chars.len() {
        return None;
    }
    let radix = if chars.len() - start > 2 && chars[start] == '0' && (chars[start + 1] == 'x' || chars[start + 1] == 'X')
    {
        start += 2;
        16
    } else {
        10
    };
    if start == chars.len() {
        return None;
    }
    let mut magnitude: u128 = 0;
    for ch in &chars[start..] {
        let digit = ch.to_digit(radix).filter(|_| ch.is_ascii())?;
        magnitude = magnitude.checked_mul(u128::from(radix))?.checked_add(u128::from(digit))?;
    }
    if negative {
        if magnitude > 1u128 << 63 {
            return None;
        }
        Some((magnitude as i128).wrapping_neg() as i64)
    } else {
        i64::try_from(magnitude).ok()
    }
}

// ---- layout ----

struct Register {
    name: String,
    register: u32,
    descriptor: String,
    width: u32,
}

struct Parameter {
    index: usize,
    inner: Register,
}

struct Layout {
    total: u32,
    parameter_registers: u32,
    locals: u32,
    receiver: Option<Register>,
    parameters: Vec<Parameter>,
}

fn register_flags(register: u32, width: u32) -> (bool, bool, bool) {
    (width == 2, register <= FOUR_BIT_MAX, register <= EIGHT_BIT_MAX)
}

fn register_json(info: &Register) -> Value {
    let (wide, four, eight) = register_flags(info.register, info.width);
    json!({
        "name": info.name,
        "register": info.register,
        "descriptor": info.descriptor,
        "is_wide": wide,
        "is_4bit": four,
        "is_8bit": eight,
    })
}

fn parameter_json(parameter: &Parameter) -> Value {
    let info = &parameter.inner;
    let (wide, four, eight) = register_flags(info.register, info.width);
    json!({
        "index": parameter.index,
        "name": info.name,
        "register": info.register,
        "descriptor": info.descriptor,
        "is_wide": wide,
        "is_4bit": four,
        "is_8bit": eight,
    })
}

/// `buildRegisterLayout`.
fn build_layout(
    subject: &Subject,
    defining_class: &str,
    is_static: bool,
    descriptors: &[String],
    register_count: u32,
) -> Result<Layout, Failure> {
    let mut widths = Vec::with_capacity(descriptors.len());
    for descriptor in descriptors {
        if !is_valid_type_descriptor(descriptor, false) {
            return Err(subject.ambiguity(&format!("Invalid parameter descriptor '{descriptor}'.")));
        }
        widths.push(if descriptor.starts_with(['J', 'D']) { 2u32 } else { 1 });
    }
    let parameter_registers = widths.iter().sum::<u32>() + u32::from(!is_static);
    if parameter_registers > register_count {
        return Err(subject.ambiguity(&format!(
            "Parameter registers ({parameter_registers}) exceed the method register count ({register_count})."
        )));
    }
    let locals = register_count - parameter_registers;
    let mut next_register = locals;
    let mut next_alias = 0u32;
    let receiver = if is_static {
        None
    } else {
        let register = next_register;
        next_register += 1;
        next_alias = 1;
        Some(Register { name: "p0".to_string(), register, descriptor: defining_class.to_string(), width: 1 })
    };
    let mut parameters = Vec::with_capacity(descriptors.len());
    for (index, (descriptor, width)) in descriptors.iter().zip(&widths).enumerate() {
        parameters.push(Parameter {
            index,
            inner: Register { name: format!("p{next_alias}"), register: next_register, descriptor: descriptor.clone(), width: *width },
        });
        next_register += width;
        next_alias += width;
    }
    if next_register != register_count {
        return Err(subject.ambiguity(&format!(
            "Parameter layout ended at v{next_register}, but the method has {register_count} registers."
        )));
    }
    Ok(Layout { total: register_count, parameter_registers, locals, receiver, parameters })
}

// ---- register safety ----

struct Safety {
    aliased: Vec<u32>,
    safe: Vec<u32>,
    warnings: Vec<String>,
}

/// A growable bit set over registers.
struct Bits(Vec<u64>);

impl Bits {
    fn new(count: u32) -> Self {
        Bits(vec![0; (count as usize).div_ceil(64)])
    }

    fn set(&mut self, register: u32) {
        self.0[(register / 64) as usize] |= 1 << (register % 64);
    }

    fn get(&self, register: u32) -> bool {
        self.0[(register / 64) as usize] & (1 << (register % 64)) != 0
    }

    fn or(&mut self, other: &Bits) {
        for (word, other) in self.0.iter_mut().zip(&other.0) {
            *word |= other;
        }
    }
}

/// `addRegisterSpan`: marks `width` registers from `destination`, which must lie inside the frame.
fn add_span(subject: &Subject, destination: u32, width: u32, count: u32, target: &mut Bits, detail: &str) -> Result<(), Failure> {
    let end = destination + width;
    if end > count {
        return Err(subject.ambiguity(&format!("{detail} references v{destination}..v{} outside register count {count}.", end - 1)));
    }
    for register in destination..end {
        target.set(register);
    }
    Ok(())
}

/// `instructionRegisters`: the operand registers, checked against the frame.
fn instruction_registers(subject: &Subject, body: &Body, index: usize, count: u32) -> Result<Vec<u32>, Failure> {
    let registers = body.registers_of(index);
    let smali = body.info(index).smali;
    let is_range = matches!(body.info(index).format, crate::server::commands::opcodes::Format::F3rc
        | crate::server::commands::opcodes::Format::F3rmi
        | crate::server::commands::opcodes::Format::F3rms
        | crate::server::commands::opcodes::Format::F4rcc);
    if is_range {
        if let Some(last) = registers.last() {
            if *last + 1 > count {
                return Err(subject.ambiguity(&format!(
                    "{smali} at instruction {index} references v{}..v{last} outside register count {count}.",
                    registers[0]
                )));
            }
        }
        return Ok(registers);
    }
    for register in &registers {
        if *register >= count {
            return Err(subject.ambiguity(&format!(
                "{smali} at instruction {index} references v{register} outside register count {count}."
            )));
        }
    }
    Ok(registers)
}

fn is_move(name: &str) -> bool {
    matches!(
        name,
        "MOVE" | "MOVE_FROM16" | "MOVE_16" | "MOVE_WIDE" | "MOVE_WIDE_FROM16" | "MOVE_WIDE_16" | "MOVE_OBJECT"
            | "MOVE_OBJECT_FROM16" | "MOVE_OBJECT_16"
    )
}

fn is_wide_move(name: &str) -> bool {
    matches!(name, "MOVE_WIDE" | "MOVE_WIDE_FROM16" | "MOVE_WIDE_16")
}

fn is_branch(name: &str) -> bool {
    matches!(
        name,
        "GOTO" | "GOTO_16" | "GOTO_32" | "IF_EQ" | "IF_NE" | "IF_LT" | "IF_GE" | "IF_GT" | "IF_LE" | "IF_EQZ"
            | "IF_NEZ" | "IF_LTZ" | "IF_GEZ" | "IF_GTZ" | "IF_LEZ" | "PACKED_SWITCH" | "SPARSE_SWITCH"
    )
}

/// `analyzeRegisterSafety`. Streams the instructions: the Kotlin keeps a def and a use set per
/// instruction, but only the union of definitions before the first branch and uses after it matter.
fn analyze_safety(subject: &Subject, body: &Body, layout: &Layout) -> Result<Safety, Failure> {
    let count = layout.total;
    let mut parameter_registers = Bits::new(count);
    if let Some(receiver) = &layout.receiver {
        add_span(subject, receiver.register, receiver.width, count, &mut parameter_registers, "receiver layout")?;
    }
    for parameter in &layout.parameters {
        let info = &parameter.inner;
        add_span(
            subject,
            info.register,
            info.width,
            count,
            &mut parameter_registers,
            &format!("parameter p{}", info.name.trim_start_matches('p')),
        )?;
    }
    let mut parameter_aliases = Bits(parameter_registers.0.clone());
    let mut aliased = Bits::new(count);
    let mut receivers = Bits::new(count);

    let mut defs_before_any_branch = Bits::new(count);
    let mut defs_so_far = Bits::new(count);
    let mut uses_after_first_branch = Bits::new(count);
    let mut saw_branch = false;

    for index in 0..body.len() {
        let info = body.info(index);
        let name = info.name;
        let smali = info.smali;
        verify_width(subject, body, index)?;
        let registers = instruction_registers(subject, body, index, count)?;

        // `analyzeInstructionRegisters`
        let width = if body.sets_wide_register(index) {
            2
        } else if body.sets_register(index) {
            1
        } else {
            0
        };
        let mut defined = Bits::new(count);
        if width > 0 {
            let Some(destination) = registers.first() else {
                return Err(subject.ambiguity(&format!("{smali} at instruction {index} sets a register but exposes none.")));
            };
            add_span(subject, *destination, width, count, &mut defined, &format!("{smali} at instruction {index}"))?;
        }
        let mut used = Bits::new(count);
        for register in &registers {
            if !defined.get(*register) {
                used.set(*register);
            }
        }
        if name.ends_with("_2ADDR") || name == "CHECK_CAST" {
            if let Some(first) = registers.first() {
                used.set(*first);
            }
        }
        if is_wide_move(name) && registers.len() == 2 {
            add_span(subject, registers[1], 2, count, &mut used, &format!("{smali} source at instruction {index}"))?;
        }
        let at = |position: usize| registers.get(position).copied();
        let receiver = if smali.starts_with("iget") || smali.starts_with("iput") || smali.starts_with("aget") {
            at(1)
        } else if smali.starts_with("aput") {
            at(2)
        } else if smali.starts_with("invoke-") && !matches!(name, "INVOKE_STATIC" | "INVOKE_STATIC_RANGE" | "INVOKE_CUSTOM" | "INVOKE_CUSTOM_RANGE")
        {
            at(0)
        } else if matches!(name, "MONITOR_ENTER" | "MONITOR_EXIT" | "THROW" | "CHECK_CAST" | "FILL_ARRAY_DATA") {
            at(0)
        } else if name == "INSTANCE_OF" {
            at(1)
        } else {
            None
        };
        if let Some(receiver) = receiver {
            receivers.set(receiver);
        }

        if is_move(name) {
            if registers.len() != 2 {
                return Err(subject.ambiguity(&format!(
                    "{smali} at instruction {index} does not expose exactly two move registers."
                )));
            }
            let source = registers[1];
            if parameter_aliases.get(source) {
                let span = if is_wide_move(name) { 2 } else { 1 };
                add_span(subject, registers[0], span, count, &mut aliased, &format!("{smali} at instruction {index}"))?;
                add_span(
                    subject,
                    registers[0],
                    span,
                    count,
                    &mut parameter_aliases,
                    &format!("{smali} alias at instruction {index}"),
                )?;
            }
        }

        if is_branch(name) {
            defs_before_any_branch.or(&defs_so_far);
            saw_branch = true;
        }
        if saw_branch {
            uses_after_first_branch.or(&used);
        }
        defs_so_far.or(&defined);
    }

    let mut protected = Bits(parameter_registers.0.clone());
    protected.or(&aliased);
    protected.or(&receivers);
    let mut branch_live = Bits(defs_before_any_branch.0);
    for (word, other) in branch_live.0.iter_mut().zip(&uses_after_first_branch.0) {
        *word &= other;
    }
    protected.or(&branch_live);

    let candidates: Vec<u32> = (0..layout.locals).collect();
    let safe: Vec<u32> = candidates.iter().copied().filter(|register| !protected.get(*register)).collect();
    let pick = |set: &Bits| -> Vec<u32> { candidates.iter().copied().filter(|register| set.get(*register)).collect() };
    let mut warnings = Vec::new();
    let aliased_candidates = pick(&aliased);
    let parameter_candidates = pick(&parameter_registers);
    let receiver_candidates = pick(&receivers);
    let branch_candidates = pick(&branch_live);
    if !aliased_candidates.is_empty() {
        warnings.push(format!(
            "[PARAMETER_ALIAS] Excluded local register(s) {} because they copy a receiver or parameter register.",
            format_register_list(&aliased_candidates)
        ));
    }
    if !parameter_candidates.is_empty() {
        warnings.push(format!(
            "[PARAMETER_REGISTER] Excluded local candidate register(s) {} because they overlap a parameter register.",
            format_register_list(&parameter_candidates)
        ));
    }
    if !receiver_candidates.is_empty() {
        warnings.push(format!(
            "[REFERENCE_RECEIVER] Excluded local register(s) {} because they are used as reference receivers.",
            format_register_list(&receiver_candidates)
        ));
    }
    if !branch_candidates.is_empty() {
        warnings.push(format!(
            "[BRANCH_LIVE] Excluded local register(s) {} because they are defined before a branch and used after it.",
            format_register_list(&branch_candidates)
        ));
    }
    if safe.is_empty() {
        warnings.push(if candidates.is_empty() {
            "[NO_SAFE_SCRATCH] No local register is available for scratch use; expand the method register count before injecting instructions.".to_string()
        } else {
            "[NO_SAFE_SCRATCH] Every local scratch candidate carries parameter-alias, receiver, or branch-liveness risk; do not reuse one without register expansion.".to_string()
        });
    }
    let aliased_all: Vec<u32> = (0..count).filter(|register| aliased.get(*register)).collect();
    Ok(Safety { aliased: aliased_all, safe, warnings })
}

/// The part of `verifyInstructionWidth` a decoded body can still fail: an array payload whose element
/// width dexlib2 rejects. The JVM reports that; the native daemon forwards it.
fn verify_width(_subject: &Subject, body: &Body, index: usize) -> Result<(), Failure> {
    if let Instruction::FillArrayDataPayload(data) = body.instruction(index)
        && !matches!(data.element_width, 1 | 2 | 4 | 8)
    {
        return Err(Failure::forward_to_jvm());
    }
    Ok(())
}

/// `formatRegisterList`.
fn format_register_list(registers: &[u32]) -> String {
    let shown: Vec<String> = registers.iter().take(32).map(|register| format!("v{register}")).collect();
    let shown = shown.join(", ");
    if registers.len() > 32 { format!("{shown}, ... ({} more)", registers.len() - 32) } else { shown }
}

// ---- Kotlin defaults ----

struct DefaultMask {
    param_index: usize,
    param_name: String,
    register: u32,
    mask_index: usize,
    covers: (i64, i64),
}

struct Defaults {
    is_compose: bool,
    composer_index: Option<usize>,
    composer_register: Option<u32>,
    changed: Vec<usize>,
    masks: Vec<DefaultMask>,
    /// The synthetic parameters are the contiguous tail starting here.
    synthetic_from: usize,
    mask_bit_width: usize,
}

impl Defaults {
    fn is_synthetic(&self, index: usize) -> bool {
        index >= self.synthetic_from
    }

    fn to_json(&self) -> Value {
        json!({
            "is_compose_method": self.is_compose,
            "composer_parameter_index": self.composer_index,
            "composer_register": self.composer_register,
            "changed_parameter_indices": self.changed,
            "default_mask_parameters": self.masks.iter().map(|mask| json!({
                "param_index": mask.param_index,
                "param_name": mask.param_name,
                "register": mask.register,
                "mask_index": mask.mask_index,
                "covers_param_range": [mask.covers.0, mask.covers.1],
            })).collect::<Vec<_>>(),
        })
    }
}

fn ceil_divide(value: usize, divisor: usize) -> usize {
    if value == 0 { 0 } else { (value - 1) / divisor + 1 }
}

/// `detectKotlinDefaults`.
fn detect_defaults(subject: &Subject, method_name: &str, parameters: &[Parameter]) -> Result<Defaults, Failure> {
    let composers: Vec<usize> = parameters
        .iter()
        .enumerate()
        .filter(|(_, parameter)| parameter.inner.descriptor == COMPOSER_DESCRIPTOR)
        .map(|(index, _)| index)
        .collect();
    if composers.len() > 1 {
        return Err(subject.compose_ambiguity("The method contains more than one Composer parameter."));
    }
    match composers.first() {
        Some(index) => detect_compose(subject, parameters, *index),
        None => detect_standard(subject, method_name, parameters),
    }
}

fn detect_compose(subject: &Subject, parameters: &[Parameter], composer_index: usize) -> Result<Defaults, Failure> {
    let source_count = composer_index;
    let changed_count = ceil_divide(source_count, COMPOSE_CHANGED_PARAMETERS_PER_MASK).max(1);
    let default_mask_count = ceil_divide(source_count, COMPOSE_DEFAULT_PARAMETERS_PER_MASK);
    let first_trailing = composer_index + 1;
    let trailing = &parameters[first_trailing..];
    if trailing.iter().any(|parameter| parameter.inner.descriptor != "I") {
        return Err(subject.compose_ambiguity("Parameters following Composer must be integer changed/default masks."));
    }
    if trailing.len() < changed_count {
        return Err(subject.compose_ambiguity(&format!(
            "Expected at least {changed_count} changed-mask parameter(s) after Composer, found {}.",
            trailing.len()
        )));
    }
    let actual_default_mask_count = trailing.len() - changed_count;
    if actual_default_mask_count != 0 && actual_default_mask_count != default_mask_count {
        return Err(subject.compose_ambiguity(&format!(
            "Expected either no default masks or {default_mask_count} default mask(s), found {actual_default_mask_count}."
        )));
    }
    let changed: Vec<usize> = (first_trailing..first_trailing + changed_count).collect();
    let mask_indices: Vec<usize> = (first_trailing + changed_count..parameters.len()).collect();
    let masks = build_masks(parameters, &mask_indices, source_count, COMPOSE_DEFAULT_PARAMETERS_PER_MASK)?;
    Ok(Defaults {
        is_compose: true,
        composer_index: Some(composer_index),
        composer_register: Some(parameters[composer_index].inner.register),
        changed,
        masks,
        synthetic_from: composer_index,
        mask_bit_width: COMPOSE_DEFAULT_PARAMETERS_PER_MASK,
    })
}

fn detect_standard(subject: &Subject, method_name: &str, parameters: &[Parameter]) -> Result<Defaults, Failure> {
    let descriptors: Vec<&str> = parameters.iter().map(|parameter| parameter.inner.descriptor.as_str()).collect();
    let markers: Vec<usize> = descriptors
        .iter()
        .enumerate()
        .filter(|(_, descriptor)| **descriptor == DEFAULT_CONSTRUCTOR_MARKER_DESCRIPTOR)
        .map(|(index, _)| index)
        .collect();
    if markers.len() > 1 {
        return Err(subject.ambiguity("The method contains more than one DefaultConstructorMarker parameter."));
    }
    let default_name = method_name.ends_with("$default");
    let marker_index = markers.first().copied();
    let object_marker_index = if default_name && descriptors.last() == Some(&OBJECT_MARKER_DESCRIPTOR) {
        Some(descriptors.len() - 1)
    } else {
        None
    };
    let effective = marker_index.or(object_marker_index);
    if let Some(effective) = effective
        && effective + 1 != descriptors.len()
    {
        return Err(subject.ambiguity("The Kotlin default marker must be the final parameter."));
    }
    if !default_name && marker_index.is_none() {
        return Ok(Defaults {
            is_compose: false,
            composer_index: None,
            composer_register: None,
            changed: Vec::new(),
            masks: Vec::new(),
            synthetic_from: usize::MAX,
            mask_bit_width: STANDARD_DEFAULT_PARAMETERS_PER_MASK,
        });
    }
    let mask_end = effective.unwrap_or(parameters.len());
    let possible: Vec<usize> = (0..=mask_end)
        .filter(|source_count| {
            let mask_count = mask_end - source_count;
            mask_count > 0 && mask_count == ceil_divide(*source_count, STANDARD_DEFAULT_PARAMETERS_PER_MASK).max(1)
        })
        .collect();
    let [mask_start] = possible[..] else {
        return Err(subject.ambiguity("Kotlin default method has no trailing integer default mask."));
    };
    if descriptors[mask_start..mask_end].iter().any(|descriptor| *descriptor != "I") {
        return Err(subject.ambiguity("Kotlin default mask parameters must all have descriptor I."));
    }
    let mask_indices: Vec<usize> = (mask_start..mask_end).collect();
    let masks = build_masks(parameters, &mask_indices, mask_start, STANDARD_DEFAULT_PARAMETERS_PER_MASK)?;
    Ok(Defaults {
        is_compose: false,
        composer_index: None,
        composer_register: None,
        changed: Vec::new(),
        masks,
        synthetic_from: mask_start,
        mask_bit_width: STANDARD_DEFAULT_PARAMETERS_PER_MASK,
    })
}

/// `buildDefaultMasks`. A mask that covers no source parameter is a Kotlin `IllegalStateException`, which
/// the daemon reports as an internal error.
fn build_masks(
    parameters: &[Parameter],
    mask_indices: &[usize],
    source_count: usize,
    bit_width: usize,
) -> Result<Vec<DefaultMask>, Failure> {
    let mut masks = Vec::with_capacity(mask_indices.len());
    for (mask_index, parameter_index) in mask_indices.iter().enumerate() {
        let range_start = (mask_index * bit_width) as i64;
        let range_end = (source_count as i64 - 1).min(range_start + bit_width as i64 - 1);
        if range_start > range_end {
            return Err(Failure::new(
                "INTERNAL_ERROR",
                "Request failed unexpectedly: Default mask covers no source parameters",
                "Retry the request; if it persists, inspect the daemon log.",
            )
            .status(500));
        }
        let parameter = &parameters[*parameter_index];
        masks.push(DefaultMask {
            param_index: parameter.index,
            param_name: parameter.inner.name.clone(),
            register: parameter.inner.register,
            mask_index,
            covers: (range_start, range_end),
        });
    }
    Ok(masks)
}

// ---- target parameter ----

/// `formatSignedHex`.
pub(super) fn format_signed_hex(value: i64) -> String {
    if value == i64::MIN {
        "-0x8000000000000000".to_string()
    } else if value < 0 {
        format!("-0x{:x}", -value)
    } else {
        format!("0x{value:x}")
    }
}

/// `formatConstant`.
pub(super) fn format_constant(register: u32, value: i64, wide: bool) -> String {
    let literal = format_signed_hex(value);
    let fits16 = (i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&value);
    let fits32 = (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&value);
    if wide {
        return if register <= EIGHT_BIT_MAX && fits16 {
            format!("const-wide/16 v{register}, {literal}")
        } else if register <= EIGHT_BIT_MAX && fits32 {
            format!("const-wide/32 v{register}, {literal}")
        } else {
            format!("const-wide v{register}, {literal}")
        };
    }
    if register <= FOUR_BIT_MAX && (-8..=7).contains(&value) {
        format!("const/4 v{register}, {literal}")
    } else if register <= EIGHT_BIT_MAX && fits16 {
        format!("const/16 v{register}, {literal}")
    } else {
        format!("const v{register}, {literal}")
    }
}

fn is_reference(descriptor: &str) -> bool {
    descriptor.starts_with('L') || descriptor.starts_with('[')
}

/// `parseOverride`.
fn parse_override(value: &str, descriptor: &str, target_index: usize) -> Result<i64, Failure> {
    let invalid = |detail: &str| {
        failure(
            "INVALID_ARGUMENT",
            format!("Invalid override_value for target_param_index {target_index}: {detail}"),
            "Use a type-compatible value such as 0x0, 0x1, or null.",
        )
    };
    if value == "null" {
        if !is_reference(descriptor) {
            return Err(invalid("null is only valid for reference parameters."));
        }
        return Ok(0);
    }
    let parsed = parse_integer_literal(value)
        .ok_or_else(|| invalid("override_value must be null or a signed decimal/hex integer literal."))?;
    if is_reference(descriptor) && parsed != 0 {
        return Err(invalid("reference overrides must be null or zero."));
    }
    match descriptor {
        "Z" if !(0..=1).contains(&parsed) => return Err(invalid("boolean override_value must be 0 or 1.")),
        "B" if !(-128..=127).contains(&parsed) => return Err(invalid("byte override_value is outside -128..127.")),
        "S" if !(i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&parsed) => {
            return Err(invalid("short override_value is outside the signed 16-bit range."));
        }
        "C" if !(0..=65535).contains(&parsed) => return Err(invalid("char override_value is outside 0..65535.")),
        "I" | "F" if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&parsed) => {
            return Err(invalid("override_value is outside the 32-bit range."));
        }
        _ => {}
    }
    Ok(parsed)
}

struct MaskAnalysis {
    mask_param_index: usize,
    mask_register: u32,
    bit_index: usize,
    bit_value: i32,
    clear_mask: i32,
}

impl MaskAnalysis {
    fn fits16(&self) -> bool {
        (i32::from(i16::MIN)..=i32::from(i16::MAX)).contains(&self.clear_mask)
    }

    fn to_json(&self) -> Value {
        json!({
            "mask_param_index": self.mask_param_index,
            "mask_register": self.mask_register,
            "bit_index": self.bit_index,
            "bit_value_hex": format!("0x{:x}", self.bit_value as u32),
            "clear_mask_hex": format!("0x{:08X}", self.clear_mask as u32),
            "clear_mask_signed": self.clear_mask,
            "fits_signed_16bit": self.fits16(),
        })
    }
}

/// `analyzeTarget`.
fn analyze_target(
    subject: &Subject,
    target_index: usize,
    override_value: &str,
    layout: &Layout,
    defaults: &Defaults,
    safe: &[u32],
) -> Result<Value, Failure> {
    if target_index >= layout.parameters.len() {
        let last = layout.parameters.len() as i64 - 1;
        return Err(failure(
            "PARAM_INDEX_OUT_OF_BOUNDS",
            format!(
                "target_param_index {target_index} is out of bounds for method '{}' which has {} parameters (indices 0..{last}).",
                subject.signature,
                layout.parameters.len()
            ),
            &if last >= 0 {
                format!("Provide a target_param_index between 0 and {last}, or omit it to analyze all parameters.")
            } else {
                "Omit target_param_index because this method has no parameters.".to_string()
            },
        ));
    }
    if defaults.is_synthetic(target_index) {
        return Err(failure(
            "TARGET_PARAM_IS_SYNTHETIC",
            format!(
                "target_param_index {target_index} points to a compiler-generated synthetic parameter in method '{}'.",
                subject.signature
            ),
            "Choose an application parameter before the Composer/default-mask parameters.",
        ));
    }
    let target = &layout.parameters[target_index].inner;
    let value = parse_override(override_value, &target.descriptor, target_index)?;
    let mask_index = target_index / defaults.mask_bit_width;
    let mask = defaults.masks.get(mask_index).map(|mask| {
        let bit_index = target_index % defaults.mask_bit_width;
        let bit_value = (1u32 << bit_index) as i32;
        MaskAnalysis {
            mask_param_index: mask.param_index,
            mask_register: mask.register,
            bit_index,
            bit_value,
            clear_mask: !bit_value,
        }
    });
    let recipe = injection_recipe(target, value, mask.as_ref(), safe);
    Ok(json!({
        "index": target_index,
        "name": target.name,
        "register": target.register,
        "descriptor": target.descriptor,
        "is_4bit": target.register <= FOUR_BIT_MAX,
        "default_mask": mask.as_ref().map(MaskAnalysis::to_json),
        "injection_recipe": recipe,
    }))
}

/// `buildInjectionRecipe`.
fn injection_recipe(target: &Register, value: i64, mask: Option<&MaskAnalysis>, available: &[u32]) -> Value {
    let target_needs_scratch = target.register > EIGHT_BIT_MAX;
    let mask_needs_scratch = mask.is_some_and(|mask| mask.mask_register > FOUR_BIT_MAX || !mask.fits16());
    let mask_needs_destination_move = mask.map_or(0, |mask| mask.mask_register) > EIGHT_BIT_MAX;
    let requires_scratch = target_needs_scratch || mask_needs_scratch;
    let required_scratch_count: usize = if mask_needs_destination_move {
        2
    } else if requires_scratch {
        1
    } else {
        0
    };
    let wide_target_scratch = target_needs_scratch && target.width == 2;
    let available_set: HashSet<u32> = available.iter().copied().collect();
    let primary: Vec<u32> = if wide_target_scratch {
        available.iter().copied().filter(|register| available_set.contains(&(register + 1))).collect()
    } else {
        available.to_vec()
    };
    let scratch_register = if requires_scratch { primary.first().copied() } else { None };
    let feasible = if wide_target_scratch {
        !primary.is_empty() && (if mask_needs_destination_move { available.len() >= required_scratch_count } else { true })
    } else {
        available.len() >= required_scratch_count
    };

    let mut lines: Vec<String> = Vec::new();
    if feasible {
        let second_scratch = available.iter().copied().find(|register| Some(*register) != scratch_register);
        if target_needs_scratch {
            let actual = scratch_register.expect("a feasible scratch recipe must have a primary scratch register");
            lines.push(format_constant(actual, value, target.width == 2));
            lines.push(if target.width == 2 {
                format!("move-wide/16 v{}, v{actual}", target.register)
            } else {
                format!("move/16 v{}, v{actual}", target.register)
            });
        } else {
            lines.push(format_constant(target.register, value, target.width == 2));
        }
        if let Some(mask) = mask {
            let literal = format_signed_hex(i64::from(mask.clear_mask));
            if mask_needs_destination_move {
                let actual = scratch_register.expect("a feasible scratch recipe must have a primary scratch register");
                let second = second_scratch.expect("a two-scratch recipe must have a secondary scratch register");
                lines.push(format!("move/from16 v{actual}, v{}", mask.mask_register));
                lines.push(if mask.fits16() {
                    format!("const/16 v{second}, {literal}")
                } else {
                    format!("const v{second}, {literal}")
                });
                lines.push(format!("and-int v{actual}, v{actual}, v{second}"));
                lines.push(format!("move/16 v{}, v{actual}", mask.mask_register));
            } else if mask_needs_scratch {
                let actual = scratch_register.expect("a feasible scratch recipe must have a primary scratch register");
                lines.push(if mask.fits16() {
                    format!("const/16 v{actual}, {literal}")
                } else {
                    format!("const v{actual}, {literal}")
                });
                lines.push(format!("and-int v{}, v{}, v{actual}", mask.mask_register, mask.mask_register));
            } else {
                lines.push(format!("and-int/lit16 v{}, v{}, {literal}", mask.mask_register, mask.mask_register));
            }
        }
    } else {
        lines.push(
            "# no safe scratch register is available; expand the method register count before applying this recipe"
                .to_string(),
        );
    }

    let scratch_description = scratch_register.map_or_else(|| "a safe scratch register".to_string(), |register| format!("v{register}"));
    let reason = match mask {
        None if !target_needs_scratch => {
            format!("Target register v{} is directly encodable; no default mask clearing is required.", target.register)
        }
        None => format!(
            "Target register v{} exceeds the 8-bit limit; a scratch register and move/16 are required.",
            target.register
        ),
        Some(mask) if mask_needs_destination_move => format!(
            "Default mask register v{} exceeds the 8-bit limit; it must be moved through two low scratch registers before applying the mask clear.",
            mask.mask_register
        ),
        Some(mask) if mask_needs_scratch && mask.mask_register > FOUR_BIT_MAX => format!(
            "Default mask register v{0} exceeds 4-bit limit; and-int/lit16 cannot encode v{0}, so and-int with {scratch_description} is required.",
            mask.mask_register
        ),
        Some(_) if mask_needs_scratch => {
            "The default-mask clear value does not fit signed 16-bit; a scratch register is required for a full-width and-int operation.".to_string()
        }
        Some(mask) => format!(
            "Default mask register v{} and clear value fit the direct and-int/lit16 encoding.",
            mask.mask_register
        ),
    };

    let mut recipe = Map::new();
    recipe.insert("safe_injection_index".into(), json!(0));
    recipe.insert("requires_scratch_register".into(), json!(requires_scratch));
    recipe.insert("scratch_register".into(), json!(scratch_register));
    recipe.insert("feasible_without_register_expansion".into(), json!(feasible));
    if !feasible {
        recipe.insert(
            "recommended_register_expansion".into(),
            json!(1.max(required_scratch_count as i64 - available.len() as i64)),
        );
        recipe.insert(
            "warning".into(),
            json!(format!(
                "At least {required_scratch_count} safe local scratch register(s) are required at method entry; expand the method register count before applying this recipe."
            )),
        );
    }
    recipe.insert("reason".into(), json!(reason));
    recipe.insert("suggested_smali".into(), json!(lines.join("\n")));
    Value::Object(recipe)
}

// ---- compact rendering ----

fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "null".to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// `formatCompactRegisters`.
fn format_compact_registers(values: &[Value]) -> String {
    let shown: Vec<String> = values.iter().take(MAX_COMPACT_REGISTER_LIST).map(|value| format!("v{}", text(Some(value)))).collect();
    let shown = shown.join(", ");
    if values.len() > MAX_COMPACT_REGISTER_LIST {
        format!("{shown}, ... ({} more)", values.len() - MAX_COMPACT_REGISTER_LIST)
    } else if shown.is_empty() {
        "none".to_string()
    } else {
        shown
    }
}

/// `compactRegisterAnalysis`.
fn compact(structured: &Value) -> String {
    let mut out = String::new();
    if let Some(method) = structured.get("method").filter(|value| value.is_object()) {
        out.push_str(&format!(
            "# method {}->{} registers={} params={} locals={}",
            text(method.get("class")),
            text(method.get("signature")),
            text(method.get("total_registers")),
            text(method.get("parameter_registers")),
            text(method.get("local_registers")),
        ));
        if let Some(receiver) = method.get("receiver").filter(|value| value.is_object()) {
            out.push_str(&format!(
                "\n# receiver: {} = v{} ({})",
                text(receiver.get("name")),
                text(receiver.get("register")),
                text(receiver.get("descriptor"))
            ));
        }
        if let Some(Value::Array(parameters)) = method.get("parameters") {
            for parameter in parameters.iter().take(MAX_COMPACT_REGISTER_LIST) {
                out.push_str(&format!(
                    "\n# param: {} = v{} ({}{}{}{})",
                    text(parameter.get("name")),
                    text(parameter.get("register")),
                    text(parameter.get("descriptor")),
                    if parameter.get("is_wide") == Some(&Value::Bool(true)) { ", wide" } else { "" },
                    if parameter.get("is_4bit") == Some(&Value::Bool(true)) { ", 4-bit" } else { ", >4-bit" },
                    if parameter.get("is_8bit") == Some(&Value::Bool(true)) { ", 8-bit" } else { ", >8-bit" },
                ));
            }
            if parameters.len() > MAX_COMPACT_REGISTER_LIST {
                out.push_str(&format!(
                    "\n# params: ... ({} more omitted)",
                    parameters.len() - MAX_COMPACT_REGISTER_LIST
                ));
            }
        }
    }
    let diagnostics = structured.get("diagnostics").filter(|value| value.is_object());
    if let Some(Value::Array(scratch)) = diagnostics.and_then(|value| value.get("safe_scratch_registers")) {
        out.push_str("\n# safe_scratch: ");
        out.push_str(&format_compact_registers(scratch));
    }
    if let Some(Value::Array(warnings)) = diagnostics.and_then(|value| value.get("safety_warnings")) {
        for warning in warnings.iter().take(MAX_COMPACT_REGISTER_LIST) {
            out.push_str("\nWARNING: ");
            out.push_str(&text(Some(warning)));
        }
        if warnings.len() > MAX_COMPACT_REGISTER_LIST {
            out.push_str(&format!("\nWARNING: ... ({} more warnings omitted)", warnings.len() - MAX_COMPACT_REGISTER_LIST));
        }
    }
    if structured.get("kotlin_defaults").and_then(|value| value.get("is_compose_method")) == Some(&Value::Bool(true)) {
        out.push_str("\nKOTLIN_COMPOSE");
    }
    if let Some(target) = structured.get("target_param_analysis").filter(|value| value.is_object()) {
        out.push_str(&format!(
            "\n# target_param={} register=v{} descriptor={}",
            text(target.get("index")),
            text(target.get("register")),
            text(target.get("descriptor"))
        ));
        if let Some(recipe) = target.get("injection_recipe").filter(|value| value.is_object()) {
            let expansion = recipe.get("recommended_register_expansion").filter(|value| !value.is_null());
            out.push_str(&format!(
                "\n# additional_registers={}",
                expansion.map_or_else(|| "0".to_string(), |value| text(Some(value)))
            ));
            out.push_str("\n# injection_recipe:");
            if let Some(Value::String(smali)) = recipe.get("suggested_smali") {
                let lines: Vec<&str> = smali.split('\n').collect();
                for line in lines.iter().take(MAX_COMPACT_REGISTER_LIST) {
                    out.push_str("\n  ");
                    out.push_str(line);
                }
                if lines.len() > MAX_COMPACT_REGISTER_LIST {
                    out.push_str(&format!("\n  ... ({} more recipe lines omitted)", lines.len() - MAX_COMPACT_REGISTER_LIST));
                }
            }
            if let Some(warning) = recipe.get("warning").filter(|value| !value.is_null()) {
                out.push_str("\nWARNING: ");
                out.push_str(&text(Some(warning)));
            }
        }
    }
    out
}
