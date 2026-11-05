//! `analyze_registers` (CLI `registers`).
//!
//! Ports `dispatchAnalyzeRegisters` from `DaemonServer.kt` with its two modes:
//!
//! * the legacy alias, used when only `target_param_index` / `override_value` / `override` are given
//!   (`AnalyzeRegisters.kt`, in [`legacy`]), and
//! * the register-analysis contract, selected by `mode`, `at_index`, `at_offset_code_units`,
//!   `exclude_registers[_raw]`, `simulate_alloc` or `liveness`, which runs either the register provider
//!   ([`provider`]) or the sound liveness analysis ([`cfg`](super::cfg)).
//!
//! Only the requested method is decoded. A body holding ODEX opcodes is re-framed by `cfg::Body`. A class or
//! method body that fails to decode, a malformed branch in the sound CFG, and a provider scan nested more
//! than `MAX_SCAN_DEPTH` deep are `INTERNAL_ERROR`, like the JVM's uncaught exceptions (the CFG text is the
//! JVM's; the others are our own). A legacy `timeout_millis` is not enforced: the native analysis finishes
//! before any deadline, where the JVM's deadline can fire on a cold method.

mod legacy;
mod provider;

use std::collections::HashSet;

use reseam_dex::DexFile;
use serde_json::{Value, json};

use super::anchor_index::kotlin_trim;
use super::cfg::{self, Body};
use super::disasm::split_method_arguments;
use super::trace_arg::{canonical_signature, decode_slot, method_slots};
use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

/// `MAX_COMPACT_REGISTER_LIST`.
const MAX_COMPACT_REGISTER_LIST: usize = 64;
const ACCESS_STATIC: u32 = 0x8;
/// Methods with at most this many instructions run the provider scan on the calling thread.
const INLINE_SCAN_INSTRUCTIONS: usize = 2000;

/// `analyze_registers`.
pub fn analyze_registers(ctx: &Ctx, args: &Args) -> CommandResult {
    let has_analysis_fields = [
        "mode",
        "at_index",
        "at_offset_code_units",
        "exclude_registers",
        "exclude_registers_raw",
        "simulate_alloc",
        "liveness",
    ]
    .iter()
    .any(|name| args.contains(name));
    let (class_descriptor, signature) = split_method_arguments(args, None, &["method_signature", "method"])?;
    if !has_analysis_fields && ["target_param_index", "override_value", "override"].iter().any(|name| args.contains(name))
    {
        return legacy::run(ctx, args, class_descriptor, signature);
    }
    analyze(ctx, args, class_descriptor, signature)
}

/// `Arguments.optionalInt`. The JVM reads a JSON float as a `Double`, which its integer parser rejects
/// even when it is whole, so only integer tokens that fit a `Long` reach `Args::optional_int`.
pub(super) fn optional_int(args: &Args, name: &str) -> Result<Option<i32>, Failure> {
    if let Some(Value::Number(number)) = args.get(name)
        && number.as_i64().is_none()
    {
        return Err(Failure::invalid_argument(format!("{name} must be an integer.")));
    }
    args.optional_int(name)
}

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, "Correct the register-analysis arguments and retry.")
}

fn focus_conflict(message: String) -> Failure {
    Failure::new(
        "INVALID_ARGUMENT",
        format!("focus-conflict: {message}"),
        "Use an instruction index and code-unit offset that identify the same original instruction.",
    )
}

fn analyze(ctx: &Ctx, args: &Args, class_descriptor: String, signature: String) -> CommandResult {
    let mode = args.optional_string(&["mode"])?.unwrap_or_else(|| "sound".to_string()).to_lowercase();
    if mode != "register_provider" && mode != "sound" {
        return Err(invalid("mode must be register_provider or sound."));
    }
    let at_index = optional_int(args, "at_index")?;
    let at_offset = optional_int(args, "at_offset_code_units")?;
    if at_index.is_some_and(|value| value < 0) {
        return Err(invalid("at_index must be non-negative."));
    }
    if at_offset.is_some_and(|value| value < 0) {
        return Err(invalid("at_offset_code_units must be non-negative."));
    }
    let exclude = parse_exclusions(args)?;
    let simulate_alloc = match optional_int(args, "simulate_alloc")? {
        Some(value) if value <= 0 => return Err(invalid("simulate_alloc must be greater than zero.")),
        other => other,
    };
    if simulate_alloc.is_some() && mode != "register_provider" {
        return Err(invalid("simulate_alloc requires mode register_provider."));
    }
    // Sound mode always includes its trace; `liveness` is only a validated compatibility bit.
    args.boolean("liveness", false)?;

    let apk = args.required_string(&["apk"])?;
    let loaded = ctx.repo.load(&apk)?;
    let (class, slot_position) = resolve_method(&loaded, &apk, &class_descriptor, &signature)?;
    let dex = loaded.dex(class);
    let slot = &slot_position;
    let encoded = decode_slot(dex, class, slot)?;
    let Some(code) = encoded.code.clone() else {
        return Err(invalid(format!(
            "Method '{signature}' in class '{class_descriptor}' has no inspectable bytecode implementation."
        )));
    };
    let body = Body::new(&code)?;

    // `collectRegisterAnalysisInstructions`: payloads have no offset and do not advance it.
    let mut offsets: Vec<i64> = Vec::with_capacity(body.len());
    let mut offset: i64 = 0;
    for index in 0..body.len() {
        if body.is_payload(index) {
            offsets.push(-1);
        } else {
            offsets.push(offset);
            offset += i64::from(body.instruction(index).code_units());
        }
    }

    let is_static = slot.flags & ACCESS_STATIC != 0;
    let frame = build_frame(dex, &body, slot.method, is_static)?;
    let focus = resolve_focus(&body, &offsets, at_index, at_offset)?;
    let method_descriptor = format!("{class_descriptor}->{}", canonical_signature(dex, slot.method));
    let excluded: Vec<u32> = exclude.iter().map(|value| *value as u32).collect();

    let (register_provider, sound) = if mode == "register_provider" {
        let insns = provider::provider_insns(&body);
        let start = focus.index.unwrap_or(0) as usize;
        let requested = simulate_alloc.unwrap_or(1);
        let register_count = body.register_count();
        let scan = || provider::emulate(register_count, &insns, start, requested, &excluded, &method_descriptor);
        let result = if insns.len() > INLINE_SCAN_INSTRUCTIONS {
            std::thread::scope(|scope| {
                let handle = std::thread::Builder::new()
                    .stack_size(provider::SCAN_STACK_BYTES)
                    .spawn_scoped(scope, scan)
                    .map_err(|_| super::disasm::internal_error("could not start the register scan thread"))?;
                match handle.join() {
                    Ok(result) => result,
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            })?
        } else {
            scan()?
        };
        (Some(result.to_json()), None)
    } else {
        let mapping = cfg::to_sound_insns_with_formats(&body, dex).map_err(|message| super::disasm::internal_error(&message))?;
        let result = cfg::analyze(body.register_count(), &mapping.insns, |index| mapping.format_of(index).to_string(), &excluded)
            .map_err(|message| super::disasm::internal_error(&message))?;
        (None, Some(result.to_json()))
    };

    let structured = json!({
        "method": method_descriptor,
        "mode": mode,
        "registers": {
            "registers_size": frame.registers_size,
            "ins_size": frame.ins_size,
            "outs_size": frame.outs_size,
            "locals": frame.locals,
            "p_to_v": frame.p_to_v,
            "wide_spans": frame.wide_spans,
        },
        "focus": {
            "at_index": focus.index,
            "at_offset_code_units": focus.offset,
            "edge": "before_instruction",
        },
        "exclude_registers": exclude,
        "register_provider": register_provider.unwrap_or(Value::Null),
        "sound": sound.unwrap_or(Value::Null),
    });
    let compact = format!(
        "# method {method_descriptor} mode={mode} registers={} ins={} outs={} locals={}\n# focus: index={} offset={} edge=before_instruction\n# exclude_registers: [{}]",
        frame.registers_size,
        frame.ins_size,
        frame.outs_size,
        frame.locals,
        display_option(focus.index),
        display_option(focus.offset),
        exclude.iter().map(i32::to_string).collect::<Vec<_>>().join(", "),
    );
    Ok(DispatchResult::new(structured, compact))
}

fn display_option(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_string(), |value| value.to_string())
}

// ---- arguments ----

/// `parseRegisterAnalysisExclusions`.
fn parse_exclusions(args: &Args) -> Result<Vec<i32>, Failure> {
    let parsed = if args.contains("exclude_registers") {
        Some(parse_list(&args.raw_list("exclude_registers", true)?, "exclude_registers", true)?)
    } else {
        None
    };
    let raw = if args.contains("exclude_registers_raw") {
        Some(parse_list(&args.raw_list("exclude_registers_raw", true)?, "exclude_registers_raw", false)?)
    } else {
        None
    };
    if let (Some(parsed), Some(raw)) = (&parsed, &raw)
        && parsed != raw
    {
        return Err(invalid("exclude_registers and exclude_registers_raw must describe the same list."));
    }
    Ok(parsed.or(raw).unwrap_or_default())
}

fn parse_list(values: &[Value], name: &str, allow_bare: bool) -> Result<Vec<i32>, Failure> {
    let mut result = Vec::new();
    for (index, value) in values.iter().enumerate() {
        match value {
            Value::String(text) => {
                let has_comma = text.contains(',');
                for (token_index, token) in text.split(',').enumerate() {
                    let label = if has_comma { format!("{name}[{index}][{token_index}]") } else { format!("{name}[{index}]") };
                    result.push(parse_token(kotlin_trim(token), &label, allow_bare)?);
                }
            }
            // A float is a `Double` in the JVM, which is not one of the integer types it accepts.
            Value::Number(number) if number.is_i64() || number.is_u64() => {
                result.push(parse_token(&number.to_string(), &format!("{name}[{index}]"), true)?);
            }
            _ => return Err(invalid(format!("{name}[{index}] must be a physical register."))),
        }
    }
    Ok(result)
}

fn parse_token(token: &str, name: &str, allow_bare: bool) -> Result<i32, Failure> {
    let digits = if token.starts_with('v') && token.chars().count() > 1 {
        &token[1..]
    } else if allow_bare && !token.is_empty() {
        token
    } else {
        ""
    };
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(invalid(format!("{name} must be a physical register in vN form.")));
    }
    let out_of_range = || invalid(format!("{name} register '{token}' is out of range."));
    let value: i64 = digits.parse().map_err(|_| out_of_range())?;
    i32::try_from(value).map_err(|_| out_of_range())
}

// ---- method resolution ----

/// `resolveRegisterAnalysisMethod`: the class and method slot the request names.
fn resolve_method(
    loaded: &LoadedApk,
    apk: &str,
    class_descriptor: &str,
    signature: &str,
) -> Result<(ClassRef, super::trace_arg::MethodSlot), Failure> {
    let class = match loaded.find_classes(class_descriptor) {
        [] => return Err(invalid(format!("Class '{class_descriptor}' was not found in APK '{apk}'."))),
        [class] => *class,
        _ => {
            return Err(invalid(format!(
                "Class '{class_descriptor}' appears in multiple DEX entries in APK '{apk}'."
            )));
        }
    };
    let dex = loaded.dex(class);
    let mut matches = Vec::new();
    for slot in method_slots(dex, class)? {
        if canonical_signature(dex, slot.method) == signature {
            matches.push(slot);
        }
    }
    match matches.len() {
        0 => Err(invalid(format!("Method '{signature}' was not found in class '{class_descriptor}'."))),
        1 => Ok((class, matches.remove(0))),
        _ => Err(invalid(format!(
            "Multiple methods with signature '{signature}' were found in class '{class_descriptor}'."
        ))),
    }
}

// ---- register frame ----

struct Frame {
    registers_size: u32,
    ins_size: u32,
    outs_size: u32,
    locals: u32,
    p_to_v: Value,
    wide_spans: Vec<[u32; 2]>,
}

/// `TypeUtils.isWideType`.
fn is_wide(descriptor: &str) -> bool {
    descriptor.starts_with('J') || descriptor.starts_with('D')
}

/// `buildRegisterAnalysisFrame`.
fn build_frame(dex: &DexFile, body: &Body, method: reseam_dex::MethodIdx, is_static: bool) -> Result<Frame, Failure> {
    let code = body.code();
    let registers_size = u32::from(code.registers_size());
    let ins_size = u32::from(code.ins_size());
    let outs_size = u32::from(code.outs_size());
    if ins_size > registers_size {
        return Err(invalid(format!("code_item ins_size {ins_size} exceeds registers_size {registers_size}.")));
    }
    let id = dex.method_id(method);
    let proto = dex.proto(id.proto);
    let parameters: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let parameter_register_count: u32 =
        parameters.iter().map(|ty| if is_wide(ty) { 2 } else { 1 }).sum::<u32>() + u32::from(!is_static);
    if parameter_register_count != ins_size {
        return Err(invalid(format!(
            "code_item ins_size {ins_size} does not match dexlib2 parameter register count {parameter_register_count}."
        )));
    }

    let locals = registers_size - ins_size;
    let mut p_to_v = serde_json::Map::new();
    let mut wide_spans: Vec<[u32; 2]> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut next_register = locals;
    let mut next_alias = 0u32;
    let mut add_parameter = |width: u32| -> Result<(), Failure> {
        let end = next_register + width;
        if end > registers_size {
            return Err(invalid(format!(
                "Parameter layout v{next_register}..v{} exceeds registers_size {registers_size}.",
                end as i64 - 1
            )));
        }
        let span: Vec<u32> = (next_register..end).collect();
        p_to_v.insert(format!("p{next_alias}"), json!(span));
        if width == 2 {
            wide_spans.push([span[0], span[1]]);
            seen.insert(span[0]);
        }
        next_register = end;
        next_alias += width;
        Ok(())
    };
    if !is_static {
        add_parameter(1)?;
    }
    for descriptor in &parameters {
        add_parameter(if is_wide(descriptor) { 2 } else { 1 })?;
    }
    if next_register != registers_size || next_alias != ins_size {
        return Err(invalid(format!(
            "Parameter layout ended at v{next_register}/p{next_alias}, expected v{registers_size}/p{ins_size}."
        )));
    }
    collect_wide_spans(dex, body, registers_size, &mut wide_spans, &mut seen);
    Ok(Frame { registers_size, ins_size, outs_size, locals, p_to_v: Value::Object(p_to_v), wide_spans })
}

/// `addRegisterAnalysisWideSpan`. A span is `[register, register + 1]`, so the first register keys it.
fn add_wide_span(register: Option<u32>, register_count: u32, spans: &mut Vec<[u32; 2]>, seen: &mut HashSet<u32>) {
    let Some(register) = register else { return };
    if register + 2 > register_count {
        return;
    }
    if seen.insert(register) {
        spans.push([register, register + 1]);
    }
}

/// `collectRegisterAnalysisInstructionWideSpans`. The Kotlin compares dexlib2's `opcode.name` (the smali
/// spelling, with `/` and `2addr` kept) against hyphenated names, so the `/from16`, `/16` and `/2addr`
/// forms never match their cases; the same comparison is made here.
fn collect_wide_spans(dex: &DexFile, body: &Body, register_count: u32, spans: &mut Vec<[u32; 2]>, seen: &mut HashSet<u32>) {
    for index in 0..body.len() {
        if body.is_payload(index) {
            continue;
        }
        let registers = body.registers_of(index);
        let at = |position: usize| registers.get(position).copied();
        let opcode = body.info(index).smali.to_lowercase().replace('_', "-");
        if body.sets_wide_register(index) {
            add_wide_span(at(0), register_count, spans, seen);
        }
        match opcode.as_str() {
            "move-wide" | "long-to-int" | "long-to-float" | "long-to-double" | "double-to-int" | "double-to-float"
            | "double-to-long" | "neg-long" | "not-long" | "neg-double" => {
                add_wide_span(at(1), register_count, spans, seen);
            }
            "move-wide-from16" | "move-wide-16" => add_wide_span(at(1), register_count, spans, seen),
            "return-wide" | "sput-wide" | "aput-wide" | "iput-wide" => add_wide_span(at(0), register_count, spans, seen),
            "cmp-long" | "cmpl-double" | "cmpg-double" | "add-long" | "sub-long" | "mul-long" | "div-long"
            | "rem-long" | "and-long" | "or-long" | "xor-long" | "add-double" | "sub-double" | "mul-double"
            | "div-double" | "rem-double" => {
                add_wide_span(at(1), register_count, spans, seen);
                add_wide_span(at(2), register_count, spans, seen);
            }
            "add-long-2addr" | "sub-long-2addr" | "mul-long-2addr" | "div-long-2addr" | "rem-long-2addr"
            | "and-long-2addr" | "or-long-2addr" | "xor-long-2addr" | "add-double-2addr" | "sub-double-2addr"
            | "mul-double-2addr" | "div-double-2addr" | "rem-double-2addr" => {
                add_wide_span(at(1), register_count, spans, seen);
            }
            "shl-long" | "shr-long" | "ushr-long" => add_wide_span(at(1), register_count, spans, seen),
            _ => {}
        }
        if opcode == "filled-new-array" || opcode == "filled-new-array-range" || opcode.starts_with("invoke-") {
            for register in cfg::wide_value_starts(body, dex, index) {
                add_wide_span(Some(register), register_count, spans, seen);
            }
        }
    }
}

// ---- focus ----

struct Focus {
    index: Option<i64>,
    offset: Option<i64>,
}

/// `resolveRegisterAnalysisFocus`.
fn resolve_focus(body: &Body, offsets: &[i64], at_index: Option<i32>, at_offset: Option<i32>) -> Result<Focus, Failure> {
    let count = body.len();
    if let Some(index) = at_index {
        let index = index as usize;
        if index >= count {
            return Err(invalid(format!(
                "at_index {index} is outside the original instruction range 0..{}.",
                count as i64 - 1
            )));
        }
        if body.is_payload(index) {
            return Err(invalid(format!(
                "at_index {index} selects a payload instruction; focus requires a non-payload instruction."
            )));
        }
    }
    let offset_index = at_offset.and_then(|offset| {
        (0..count).find(|index| offsets[*index] == i64::from(offset) && !body.is_payload(*index))
    });
    if let Some(offset) = at_offset
        && offset_index.is_none()
    {
        if at_index.is_some() {
            return Err(focus_conflict(format!(
                "--at-offset {offset} does not resolve to an exact non-payload instruction."
            )));
        }
        return Err(invalid(format!(
            "at_offset_code_units {offset} does not resolve to an exact non-payload instruction."
        )));
    }
    if let (Some(index), Some(offset)) = (at_index, at_offset)
        && offset_index != Some(index as usize)
    {
        return Err(focus_conflict(format!(
            "--at-index {index} resolves to offset {}, but --at-offset {offset} resolves to instruction {}.",
            offsets[index as usize],
            offset_index.map_or_else(|| "none".to_string(), |value| value.to_string()),
        )));
    }
    let selected = at_index.map(|index| index as usize).or(offset_index);
    Ok(Focus { index: selected.map(|index| index as i64), offset: selected.map(|index| offsets[index]) })
}

#[cfg(test)]
mod tests;
