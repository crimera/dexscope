//! `trace_arg`: backward reaching-definition trace of one register at one instruction.
//!
//! Ports `TraceArgument.kt` and `dispatchTraceArgument` from `DaemonServer.kt`. The graph and
//! liveness come from the shared [`cfg`](super::cfg) module. The trace is a path-sensitive depth-first
//! walk over predecessors; it stops as soon as it holds 256 distinct definitions, which yields
//! exactly the first 256 that `distinctBy(...).take(256)` keeps. Only the requested method is
//! decoded and analysed. `ctor_fields` reuses the trace through [`Prepared`] and [`reaching`].
//!
//! A method whose bytecode holds an opcode the API-20 table decodes differently from reseam is re-framed
//! (see `cfg::Body::new`). A class or method body that fails to decode is `INTERNAL_ERROR`, like the
//! JVM's uncaught exception, with our own text.

use std::collections::HashSet;
use std::sync::Arc;

use reseam_dex::{CodeItem, DexFile, MethodIdx, MethodKind};
use serde_json::{Value, json};

use super::cfg::{self, Body, SoundCfgMapping};
use super::disasm::internal_error;
use super::opcodes::ReferenceKind;
use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, safe_message, trim_trailing_newline};

const MAX_TRACE_DEPTH: usize = 512;
const MAX_DEFINITIONS: usize = 256;

/// `trace_arg`. Reads the arguments in the order `dispatchTraceArgument` does.
pub fn trace_arg(ctx: &Ctx, args: &Args) -> CommandResult {
    let method = split_method_arguments(args)?;
    let apk = args.required_string(&["apk"])?;
    let at_offset = match args.optional_int("at_offset_code_units")? {
        Some(offset) => Some(offset),
        None => args.optional_int("at_offset")?,
    };
    let at_index = args.optional_int("at_index")?;
    let register = required_int(args, "register")?;
    validate_request(&method, at_offset, at_index, register)?;

    let loaded = ctx.repo.load(&apk)?;
    let class = resolve_class(&loaded, &method.class_descriptor)?;
    let dex = loaded.dex(class);
    let slot = resolve_method(dex, class, &method.class_descriptor, &method.signature)?;
    let encoded = decode_slot(dex, class, &slot)?;
    let Some(code) = encoded.code.clone() else {
        return Err(Failure::new(
            "METHOD_NO_IMPLEMENTATION",
            format!("Method '{}' has no inspectable bytecode implementation.", method.signature),
            "Choose a concrete, non-native method with a DEX code item.",
        ));
    };
    let body = Body::new(&code)?;
    let facts = Facts::of(dex, &slot, &code);
    let target = resolve_target_index(&body, at_offset, at_index)?;
    check_register(&facts, register)?;

    let prepared = prepare(&body, dex, &method.class_descriptor, &facts)?;
    let liveness = cfg::live_sets(&prepared.mapping.insns).map_err(|message| {
        Failure::new(
            "TRACE_FAILED",
            format!("Could not analyze register liveness: {}", safe_message(&message)),
            "Use a readable method with a valid register layout and control-flow graph.",
        )
    })?;
    let traced = reaching(&prepared, dex, &facts, target, register as u32);
    let live_registers: Vec<u32> = liveness.live_in[target].iter().copied().collect();
    let code_offset = prepared.body.offset(target);

    let result = TraceResult {
        class_descriptor: method.class_descriptor,
        method_signature: facts.signature.clone(),
        instruction_index: target,
        code_offset,
        register: traced.register,
        width: traced.width,
        live_registers,
        definitions: traced.definitions,
    };
    Ok(DispatchResult::new(result.structured(), result.compact()))
}

struct TraceResult {
    class_descriptor: String,
    method_signature: String,
    instruction_index: usize,
    code_offset: u32,
    register: u32,
    width: u32,
    live_registers: Vec<u32>,
    definitions: Vec<Definition>,
}

impl TraceResult {
    /// `Result.toMap()`.
    fn structured(&self) -> Value {
        json!({
            "class": self.class_descriptor,
            "method": self.method_signature,
            "at_index": self.instruction_index,
            "at_offset": self.code_offset,
            "register": format!("v{}", self.register),
            "width": self.width,
            "live_registers": self.live_registers,
            "definitions": self.definitions.iter().map(Definition::structured).collect::<Vec<_>>(),
        })
    }

    /// The compact rendering from `dispatchTraceArgument`.
    fn compact(&self) -> String {
        let mut out = format!(
            "# method {}->{} @ index {} offset 0x{:x}\n",
            self.class_descriptor, self.method_signature, self.instruction_index, self.code_offset
        );
        out.push_str(&format!("# register: v{}", self.register));
        if self.width == 2 {
            out.push_str(&format!("..v{}", self.register + 1));
        }
        let live: Vec<String> = self.live_registers.iter().map(u32::to_string).collect();
        out.push_str(&format!(" (live={})\n", live.join(",")));
        for (index, definition) in self.definitions.iter().enumerate() {
            out.push_str(&format!("path {}:", index + 1));
            for step in &definition.chain {
                out.push(' ');
                out.push_str(step);
                out.push(';');
            }
            out.push_str(&format!(" source={}\n", definition.source));
        }
        if self.definitions.is_empty() {
            out.push_str("NO_REACHING_DEFINITION");
        }
        trim_trailing_newline(out)
    }
}

/// A reaching definition of the traced register (`ReachingDefinition`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Definition {
    pub chain: Vec<String>,
    pub source: String,
    pub source_kind: &'static str,
    pub definition_index: Option<i64>,
    pub parameter_index: Option<i64>,
}

impl Definition {
    fn structured(&self) -> Value {
        json!({
            "chain": self.chain,
            "source": self.source,
            "source_kind": self.source_kind,
            "definition_index": self.definition_index,
            "parameter_index": self.parameter_index,
        })
    }
}

// ---- argument parsing shared with ctor_fields and enum ----

pub(super) struct MethodParts {
    pub class_descriptor: String,
    pub signature: String,
}

/// `normalizeClassDescriptor`: accepts `Lpkg/Cls;`, `Lpkg.Cls;`, `Lpkg/Cls`, `pkg.Cls`, and `pkg/Cls;`.
pub(super) fn normalize_class_descriptor(value: &str) -> String {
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

/// Kotlin's `Char.isWhitespace`: Java whitespace or any space separator.
pub(super) fn kotlin_is_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch)
}

/// `classDescriptorArgument`.
pub(super) fn class_descriptor_argument(args: &Args) -> Result<String, Failure> {
    Ok(normalize_class_descriptor(&args.required_string(&["class_descriptor", "class", "descriptor"])?))
}

/// `args.int(name, 0, required = true)`.
fn required_int(args: &Args, name: &str) -> Result<i32, Failure> {
    match args.get(name) {
        None => Err(Failure::invalid_argument(format!("{name} must be provided."))),
        Some(Value::Null) => Err(Failure::invalid_argument(format!("{name} must be an integer."))),
        Some(_) => Ok(args.optional_int(name)?.unwrap_or(0)),
    }
}

/// `splitMethodArguments` with its default keys and no default method.
fn split_method_arguments(args: &Args) -> Result<MethodParts, Failure> {
    let class_value = args.optional_string(&["class_descriptor", "class"])?;
    let Some(raw_method) = args.optional_string(&["method_signature", "method"])? else {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "method_signature or method must be provided.",
            "Provide a method name or a full Lclass;->method(args)return descriptor.",
        ));
    };
    match raw_method.find("->") {
        Some(separator) if separator > 0 => {
            let embedded = normalize_class_descriptor(&raw_method[..separator]);
            let signature = raw_method[separator + 2..].to_string();
            if let Some(class_value) = &class_value
                && normalize_class_descriptor(class_value) != embedded
            {
                return Err(Failure::new(
                    "INVALID_ARGUMENT",
                    "class_descriptor and method's defining class disagree.",
                    "Use one consistent class descriptor.",
                ));
            }
            Ok(MethodParts { class_descriptor: embedded, signature })
        }
        Some(_) => {
            let Some(class_value) = class_value else {
                return Err(Failure::new(
                    "INVALID_ARGUMENT",
                    "class_descriptor is required for a ->method signature.",
                    "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                ));
            };
            Ok(MethodParts { class_descriptor: normalize_class_descriptor(&class_value), signature: raw_method[2..].to_string() })
        }
        None => match class_value {
            None => {
                let prefix = match raw_method.find('(') {
                    Some(open) if open > 0 => &raw_method[..open],
                    _ => "",
                };
                match prefix.rfind('.') {
                    Some(dot) if dot > 0 => {
                        let open = raw_method.find('(').unwrap_or(0);
                        Ok(MethodParts {
                            class_descriptor: normalize_class_descriptor(&prefix[..dot]),
                            signature: format!("{}{}", &prefix[dot + 1..], &raw_method[open..]),
                        })
                    }
                    _ => Err(Failure::new(
                        "INVALID_ARGUMENT",
                        "class_descriptor is required when method is not fully qualified.",
                        "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                    )),
                }
            }
            Some(class_value) => Ok(MethodParts {
                class_descriptor: normalize_class_descriptor(&class_value),
                signature: raw_method.strip_prefix("->").unwrap_or(&raw_method).to_string(),
            }),
        },
    }
}

/// `validateRequest` (the apk check cannot fail: the dispatch already required a non-blank apk).
fn validate_request(
    method: &MethodParts,
    at_offset: Option<i32>,
    at_index: Option<i32>,
    register: i32,
) -> Result<(), Failure> {
    let descriptor = &method.class_descriptor;
    if !descriptor.starts_with('L') || !descriptor.ends_with(';') {
        return Err(Failure::new("INVALID_ARGUMENT", "class must be a class descriptor.", "Use Lpackage/Class; syntax."));
    }
    if register < 0 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "reg must be a non-negative physical register.",
            "Use --reg vN.",
        ));
    }
    if at_offset.is_none() == at_index.is_none() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Provide exactly one of at_offset or at_index.",
            "Use --at-offset HEX or --at-index N.",
        ));
    }
    if at_offset.is_some_and(|offset| offset < 0) || at_index.is_some_and(|index| index < 0) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Instruction offset and index must be non-negative.",
            "Use a valid method instruction location.",
        ));
    }
    let signature = &method.signature;
    if signature.trim().is_empty() || signature.chars().any(kotlin_is_whitespace) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "method must be a non-empty method name or signature.",
            "Use Lclass;->method(args)return.",
        ));
    }
    Ok(())
}

// ---- class and method resolution ----

fn resolve_class(loaded: &LoadedApk, descriptor: &str) -> Result<ClassRef, Failure> {
    match loaded.find_classes(descriptor) {
        [] => Err(Failure::new(
            "CLASS_NOT_FOUND",
            format!("Class '{descriptor}' was not found."),
            "Use an exact class descriptor.",
        )),
        [class] => Ok(*class),
        _ => Err(Failure::new(
            "CLASS_AMBIGUOUS",
            format!("Class '{descriptor}' has multiple definitions."),
            "Use an APK with one definition.",
        )),
    }
}

/// One method of a class in dexlib2's order: direct methods, then virtual methods.
#[derive(Clone, Copy)]
pub(super) struct MethodSlot {
    pub method: MethodIdx,
    pub kind: MethodKind,
    pub position: usize,
    pub flags: u32,
}

/// The class's methods, read from its skeleton so no body is decoded. A read failure is answered by
/// the JVM daemon.
pub(super) fn method_slots(dex: &DexFile, class: ClassRef) -> Result<Vec<MethodSlot>, Failure> {
    let mut slots = Vec::new();
    if let Some(resident) = dex.classes().resident(class.index) {
        if let Some(data) = resident.class_data.as_deref() {
            for (position, method) in data.direct_methods.iter().enumerate() {
                slots.push(MethodSlot {
                    method: method.method,
                    kind: MethodKind::Direct,
                    position,
                    flags: method.access_flags.bits(),
                });
            }
            for (position, method) in data.virtual_methods.iter().enumerate() {
                slots.push(MethodSlot {
                    method: method.method,
                    kind: MethodKind::Virtual,
                    position,
                    flags: method.access_flags.bits(),
                });
            }
        }
        return Ok(slots);
    }
    let skeleton = dex.class_skeleton(class.index).map_err(|error| {
        // Uncaught in the JVM: dexlib2 throws while listing the class's methods.
        internal_error(&format!("Could not read DEX class data: {}", safe_message(&error.to_string())))
    })?;
    let Some(skeleton) = skeleton else {
        return Ok(slots);
    };
    for (position, header) in skeleton.direct_methods.iter().enumerate() {
        slots.push(MethodSlot {
            method: header.method,
            kind: MethodKind::Direct,
            position,
            flags: header.access_flags.bits(),
        });
    }
    for (position, header) in skeleton.virtual_methods.iter().enumerate() {
        slots.push(MethodSlot {
            method: header.method,
            kind: MethodKind::Virtual,
            position,
            flags: header.access_flags.bits(),
        });
    }
    Ok(slots)
}

pub(super) fn method_name(dex: &DexFile, method: MethodIdx) -> String {
    dex.strings().get(dex.method_id(method).name).into_owned()
}

/// `ReferenceUtil.getMethodDescriptor(method, true)`: `name(params)return`.
pub(super) fn canonical_signature(dex: &DexFile, method: MethodIdx) -> String {
    let id = dex.method_id(method);
    format!("{}{}", dex.strings().get(id.name), dex.proto_descriptor(&dex.proto(id.proto)))
}

fn resolve_method(dex: &DexFile, class: ClassRef, class_descriptor: &str, signature: &str) -> Result<MethodSlot, Failure> {
    let slots = method_slots(dex, class)?;
    let with_signature = signature.contains('(');
    let matches: Vec<(MethodSlot, String)> = slots
        .into_iter()
        .filter_map(|slot| {
            let canonical = canonical_signature(dex, slot.method);
            let hit = if with_signature { canonical == signature } else { method_name(dex, slot.method) == signature };
            hit.then_some((slot, canonical))
        })
        .collect();
    match matches.len() {
        0 => Err(Failure::new(
            "METHOD_NOT_FOUND",
            format!("Method '{signature}' was not found in '{class_descriptor}'."),
            "Use an exact method name or signature.",
        )),
        1 => Ok(matches[0].0),
        _ => Err(Failure::new(
            "OVERLOADED_METHOD",
            format!(
                "Method '{signature}' in '{class_descriptor}' is overloaded: {}.",
                matches.iter().map(|(_, canonical)| canonical.as_str()).collect::<Vec<_>>().join(", ")
            ),
            "Use one of the candidate full signatures.",
        )),
    }
}

/// Decodes one method body without materializing its class. A read failure is the JVM's uncaught
/// exception while listing instructions: `INTERNAL_ERROR`, with our own text.
pub(super) fn decode_slot(dex: &DexFile, class: ClassRef, slot: &MethodSlot) -> Result<reseam_dex::EncodedMethod, Failure> {
    match dex.decode_method_at(class.index, slot.position, slot.kind) {
        Ok(Some(method)) => Ok(method),
        Ok(None) => Err(internal_error("the method has no entry in its class data")),
        Err(error) => Err(internal_error(&format!("Could not read the method's code item: {}", safe_message(&error.to_string())))),
    }
}

/// What the trace needs to know about the method it walks.
pub(super) struct Facts {
    pub defining_class: String,
    /// `canonicalSignature(method)`.
    pub signature: String,
    pub is_static: bool,
    pub parameters: Vec<String>,
    pub register_count: u32,
}

impl Facts {
    pub(super) fn of(dex: &DexFile, slot: &MethodSlot, code: &Arc<CodeItem>) -> Self {
        let id = dex.method_id(slot.method);
        let proto = dex.proto(id.proto);
        Self {
            defining_class: dex.type_descriptor(id.class).into_owned(),
            signature: canonical_signature(dex, slot.method),
            is_static: slot.flags & reseam_dex::AccessFlags::STATIC.bits() != 0,
            parameters: proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect(),
            register_count: u32::from(code.registers_size()),
        }
    }

    /// `MethodUtil.getParameterRegisterCount`.
    pub(super) fn parameter_registers(&self) -> u32 {
        let words: u32 = self.parameters.iter().map(|ty| if is_wide_type(ty) { 2 } else { 1 }).sum();
        words + u32::from(!self.is_static)
    }
}

/// `TypeUtils.isWideType`.
pub(super) fn is_wide_type(descriptor: &str) -> bool {
    descriptor.starts_with('J') || descriptor.starts_with('D')
}

/// `resolveTargetIndex`.
fn resolve_target_index(body: &Body, at_offset: Option<i32>, at_index: Option<i32>) -> Result<usize, Failure> {
    if body.is_empty() {
        return Err(Failure::new("TRACE_FAILED", "Method has no instructions.", "Choose a concrete method with instructions."));
    }
    let index = match at_index {
        Some(index) => i64::from(index),
        None => {
            let offset = at_offset.unwrap_or(0);
            match body.index_at_offset(i64::from(offset)) {
                Some(index) => index as i64,
                None => {
                    return Err(Failure::new(
                        "INVALID_ARGUMENT",
                        format!("No instruction exists at code-unit offset {offset}."),
                        "Use an exact instruction offset reported by inspect-method.",
                    ));
                }
            }
        }
    };
    if index < 0 || index as usize >= body.len() || body.is_payload(index as usize) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("Instruction index {index} is outside the method or identifies a payload."),
            "Use an index of an executable instruction.",
        ));
    }
    Ok(index as usize)
}

/// The register-range check `trace` makes after it has resolved the instruction.
pub(super) fn check_register(facts: &Facts, register: i32) -> Result<(), Failure> {
    if register < 0 || register as u32 >= facts.register_count {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!(
                "Register v{register} is outside the method register range 0..{}.",
                i64::from(facts.register_count) - 1
            ),
            "Use a physical register present in the selected method.",
        ));
    }
    Ok(())
}

// ---- the trace ----

/// A method's graph, ready for any number of traces.
pub(super) struct Prepared<'a> {
    pub body: &'a Body<'a>,
    pub mapping: SoundCfgMapping,
    pub predecessors: Vec<Vec<usize>>,
}

/// Builds the CFG and its predecessor lists. A malformed branch is a `TRACE_FAILED`.
pub(super) fn prepare<'a>(
    body: &'a Body<'a>,
    dex: &DexFile,
    class_descriptor: &str,
    facts: &Facts,
) -> Result<Prepared<'a>, Failure> {
    let mapping = cfg::to_sound_insns_with_formats(body, dex).map_err(|message| {
        Failure::new(
            "TRACE_FAILED",
            format!(
                "Could not build control flow for '{class_descriptor}->{}': {}",
                facts.signature,
                safe_message(&message)
            ),
            "Use a readable method with verifiable instruction and branch offsets.",
        )
    })?;
    let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); body.len()];
    for (index, insn) in mapping.insns.iter().enumerate() {
        for successor in &insn.successors {
            if *successor < predecessors.len() {
                predecessors[*successor].push(index);
            }
        }
    }
    for list in &mut predecessors {
        list.sort_unstable();
    }
    Ok(Prepared { body, mapping, predecessors })
}

pub(super) struct Traced {
    pub register: u32,
    pub width: u32,
    pub definitions: Vec<Definition>,
}

/// The core of `TraceArgument.trace` after the graph exists: widen the register to its pair,
/// then walk predecessors.
pub(super) fn reaching(prepared: &Prepared, dex: &DexFile, facts: &Facts, target: usize, register: u32) -> Traced {
    let body = prepared.body;
    let wide_pair = prepared.mapping.insns[target]
        .wide_pairs
        .iter()
        .find(|(first, second)| register == *first || register == *second)
        .copied();
    let wide_argument = wide_argument_start(body, dex, target, register);
    let wide_source = wide_argument
        .or_else(|| cfg::wide_value_starts(body, dex, target).into_iter().find(|start| *start == register));
    let start_register = wide_pair.map(|(first, _)| first).or(wide_source).unwrap_or(register);
    let width = if wide_pair.is_some() || wide_source.is_some() { 2 } else { 1 };

    let mut tracer = Tracer {
        prepared,
        dex,
        facts,
        visited: HashSet::new(),
        seen: HashSet::new(),
        definitions: Vec::new(),
    };
    tracer.before(target, start_register, width, &[], 0);
    Traced { register: start_register, width, definitions: tracer.definitions }
}

/// `wideArgumentStart`: the first register of the `long`/`double` argument of an invoke that holds `register`.
fn wide_argument_start(body: &Body, dex: &DexFile, index: usize, register: u32) -> Option<u32> {
    if body.info(index).reference != ReferenceKind::Method {
        return None;
    }
    let method = body.method_ref(index)?;
    let registers = body.registers_of(index);
    let mut cursor = if body.name(index).starts_with("INVOKE_STATIC") { 0 } else { 1 };
    for parameter in cfg::Pools::method_params(dex, method) {
        let start = registers.get(cursor).copied();
        let wide = parameter == "J" || parameter == "D";
        if wide && let Some(start) = start && (register == start || register == start + 1) {
            return Some(start);
        }
        cursor += if wide { 2 } else { 1 };
    }
    None
}

#[derive(Hash, PartialEq, Eq)]
struct TraceState {
    index: usize,
    register: u32,
    width: u32,
}

struct Tracer<'p, 'a> {
    prepared: &'p Prepared<'a>,
    dex: &'p DexFile,
    facts: &'p Facts,
    /// The states on the current path. Kotlin copies the set per branch, which is the same thing.
    visited: HashSet<TraceState>,
    seen: HashSet<Definition>,
    definitions: Vec<Definition>,
}

impl Tracer<'_, '_> {
    fn full(&self) -> bool {
        self.definitions.len() >= MAX_DEFINITIONS
    }

    fn push(&mut self, definition: Definition) {
        if !self.full() && self.seen.insert(definition.clone()) {
            self.definitions.push(definition);
        }
    }

    /// `traceBefore`.
    fn before(&mut self, index: usize, register: u32, width: u32, chain: &[String], depth: usize) {
        if self.full() {
            return;
        }
        if depth >= MAX_TRACE_DEPTH {
            self.push(loop_result(chain, register, index));
            return;
        }
        let state = TraceState { index, register, width };
        if !self.visited.insert(state) {
            self.push(loop_result(chain, register, index));
            return;
        }

        let prepared = self.prepared;
        let previous = &prepared.predecessors[index];
        if previous.is_empty() {
            let definition = self.parameter_or_unknown(register, width, chain);
            self.push(definition);
        }
        for &predecessor in previous {
            if self.full() {
                break;
            }
            let semantic = &prepared.mapping.insns[predecessor];
            let clobbered = (register..register + width).any(|word| semantic.def.contains(&word));
            if !clobbered {
                self.before(predecessor, register, width, chain, depth + 1);
                continue;
            }

            let body = prepared.body;
            let name = body.name(predecessor);
            if name.starts_with("MOVE") && body.is_two_register(predecessor) {
                let move_width = if name.starts_with("MOVE_WIDE") { 2 } else { 1 };
                let source = body.registers_of(predecessor)[1];
                let step = format!("v{register} <- {} v{source}", dashed(name));
                let mut extended = chain.to_vec();
                extended.push(step);
                self.before(predecessor, source, move_width, &extended, depth + 1);
                continue;
            }
            let definition = self.terminal_definition(predecessor, register, chain);
            self.push(definition);
        }
        self.visited.remove(&TraceState { index, register, width });
    }

    /// `terminalDefinition`.
    fn terminal_definition(&self, index: usize, register: u32, chain: &[String]) -> Definition {
        let body = self.prepared.body;
        let dex = self.dex;
        let info = body.info(index);
        let name = info.name;
        let instruction = body.instruction(index);
        let lowered = dashed(name);
        let (source, kind) = if matches!(name, "MOVE_RESULT" | "MOVE_RESULT_WIDE" | "MOVE_RESULT_OBJECT") {
            let invoked = (0..index)
                .rev()
                .find(|candidate| !body.is_payload(*candidate))
                .filter(|candidate| body.info(*candidate).reference == ReferenceKind::Method)
                .and_then(|candidate| body.method_ref(candidate));
            match invoked {
                Some(method) => (format!("invoke result {}", method_reference_signature(dex, method)), "invoke_result"),
                None => (format!("{lowered} into v{register}"), "unknown"),
            }
        } else if name.starts_with("CONST_STRING") && info.reference == ReferenceKind::String {
            let string = instruction.string_ref().map(|idx| dex.strings().get(idx).into_owned()).unwrap_or_default();
            (format!("{lowered} \"{string}\""), "constant")
        } else if name.starts_with("CONST_WIDE") && instruction.literal().is_some() {
            (format!("{lowered} {}", instruction.literal().unwrap_or(0)), "constant")
        } else if name.starts_with("CONST") && instruction.literal().is_some() {
            (format!("{lowered} {}", instruction.literal().unwrap_or(0) as i32), "constant")
        } else if name.starts_with("SGET") && info.reference == ReferenceKind::Field {
            let field = instruction.field_ref().map(|field| field_descriptor(dex, field)).unwrap_or_default();
            (format!("static field {field}"), "static_field")
        } else if name.starts_with("IGET") && info.reference == ReferenceKind::Field && body.is_two_register(index) {
            let field = instruction.field_ref().map(|field| field_descriptor(dex, field)).unwrap_or_default();
            let object = body.registers_of(index)[1];
            (format!("instance field {field} from object v{object}"), "instance_field")
        } else if name == "NEW_INSTANCE" && info.reference == ReferenceKind::Type {
            let ty = instruction.type_ref().map(|ty| dex.type_descriptor(ty).into_owned()).unwrap_or_default();
            (format!("new instance {ty}"), "new_instance")
        } else if name == "MOVE_EXCEPTION" {
            ("caught exception".to_string(), "exception")
        } else {
            (format!("{lowered} defines v{register}"), "operation")
        };
        Definition { chain: chain.to_vec(), source, source_kind: kind, definition_index: Some(index as i64), parameter_index: None }
    }

    /// `parameterOrUnknown`.
    fn parameter_or_unknown(&self, register: u32, width: u32, chain: &[String]) -> Definition {
        let facts = self.facts;
        let register = i64::from(register);
        let register_count = i64::from(facts.register_count);
        let first_parameter = register_count - i64::from(facts.parameter_registers());
        let mut next = first_parameter;
        let hit = |next: i64| register == next || (width == 2 && register + 1 == next);
        if !facts.is_static {
            if hit(next) {
                return Definition {
                    chain: chain.to_vec(),
                    source: format!("receiver p0 (v{next}): {}", facts.defining_class),
                    source_kind: "parameter",
                    definition_index: Some(-1),
                    parameter_index: Some(-1),
                };
            }
            next += 1;
        }
        for (index, descriptor) in facts.parameters.iter().enumerate() {
            let parameter_width = if is_wide_type(descriptor) { 2 } else { 1 };
            if hit(next) {
                let alias = next - first_parameter;
                let span = if parameter_width == 2 { format!("..v{}", next + 1) } else { String::new() };
                return Definition {
                    chain: chain.to_vec(),
                    source: format!("parameter p{alias} (v{next}{span}): {descriptor}"),
                    source_kind: "parameter",
                    definition_index: None,
                    parameter_index: Some(index as i64),
                };
            }
            next += parameter_width;
        }
        Definition {
            chain: chain.to_vec(),
            source: format!("no reaching definition for v{register}"),
            source_kind: "unresolved",
            definition_index: None,
            parameter_index: None,
        }
    }
}

fn loop_result(chain: &[String], register: u32, index: usize) -> Definition {
    Definition {
        chain: chain.to_vec(),
        source: format!("loop or trace-depth limit while tracing v{register} before instruction {index}"),
        source_kind: "cycle",
        definition_index: None,
        parameter_index: None,
    }
}

/// `opcode.lowercase().replace('_', '-')`.
fn dashed(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

fn method_reference_signature(dex: &DexFile, method: MethodIdx) -> String {
    let id = dex.method_id(method);
    format!(
        "{}->{}{}",
        dex.type_descriptor(id.class),
        dex.strings().get(id.name),
        dex.proto_descriptor(&dex.proto(id.proto))
    )
}

fn field_descriptor(dex: &DexFile, field: reseam_dex::FieldIdx) -> String {
    let id = dex.field_id(field);
    format!("{}->{}:{}", dex.type_descriptor(id.class), dex.strings().get(id.name), dex.type_descriptor(id.type_))
}
