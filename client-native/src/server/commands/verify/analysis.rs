//! `VerifyBytecode.verifyMethodBody`: dexscope's own conservative verifier pass over one method.
//!
//! The pass walks the instruction stream (widths, register bounds), builds control-flow successors
//! (branch targets, switch payloads), validates pool references, and runs a register type-flow
//! fixpoint. It is a line-by-line port: the order of diagnostics, the de-duplication key, the
//! work-list order, and the bounded limits all match the Kotlin code, because the output is
//! compared byte for byte.
//!
//! Cases dexlib2 answers with an exception whose text is not reproducible (a read past the DEX
//! buffer, an out-of-range pool index that the type flow actually dereferences) forward to the JVM.

use std::collections::{HashSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

use reseam_dex::{DexFile, FieldIdx, MethodIdx, TypeIdx};

use super::decode::{Literal, Payload, Reader, Ref, Shape, VInsn, decode_one, internal, overflow, small_uint_failure, switch_offsets};
use super::super::disasm::MethodEntry;
use super::super::opcodes::ReferenceKind;
use crate::server::wire::Failure;

const MAX_DIAGNOSTICS: usize = 64;
const MAX_FLOW_STATES: usize = 65_536;
/// `safeMessage` keeps this many characters of an exception's text.
const MAX_DIAGNOSTIC_LENGTH: usize = 500;

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Valid,
    Invalid,
    Inconclusive,
}

impl Status {
    pub(super) fn name(self) -> &'static str {
        match self {
            Status::Valid => "VALID",
            Status::Invalid => "INVALID",
            Status::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Diagnostic {
    pub code: &'static str,
    pub severity: &'static str,
    pub instruction_index: Option<usize>,
    pub code_offset: Option<i32>,
    pub register: Option<i32>,
    pub message: String,
}

impl Diagnostic {
    fn new(
        code: &'static str,
        severity: &'static str,
        instruction_index: Option<usize>,
        code_offset: Option<i32>,
        register: Option<i32>,
        message: impl Into<String>,
    ) -> Self {
        Self { code, severity, instruction_index, code_offset, register, message: message.into() }
    }

    fn global(code: &'static str, severity: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, severity, None, None, None, message)
    }
}

#[derive(Clone, Debug)]
pub(super) struct MethodResult {
    pub apk: String,
    pub class: String,
    pub signature: String,
    pub status: Status,
    pub valid: bool,
    pub instruction_count: usize,
    pub register_count: u32,
    pub diagnostics: Vec<Diagnostic>,
    /// `instruction_widths`, `register_bounds`, `branch_targets`, `reference_indices`, `register_type_flow`.
    pub checks: [bool; 5],
}

/// Why `verify_method_body` stopped without a result.
pub(super) enum Abort {
    /// `TimeoutException(stage)` that escaped the method (only the final deadline check does).
    Timeout(String),
    Failure(Failure),
}

impl From<Failure> for Abort {
    fn from(failure: Failure) -> Self {
        Abort::Failure(failure)
    }
}

/// `Deadline`.
pub(super) struct Deadline {
    at: Option<Instant>,
}

pub(super) struct TimedOut(pub String);

impl Deadline {
    pub(super) fn new(timeout_millis: u64) -> Self {
        Self { at: Instant::now().checked_add(Duration::from_millis(timeout_millis)) }
    }

    pub(super) fn check(&self, stage: &str) -> Result<(), TimedOut> {
        match self.at {
            Some(at) if Instant::now() >= at => Err(TimedOut(stage.to_string())),
            _ => Ok(()),
        }
    }

    pub(super) fn check_every(&self, index: usize, stage: &str) -> Result<(), TimedOut> {
        if index & 0x3ff == 0 { self.check(stage) } else { Ok(()) }
    }
}

fn failure_result(
    apk: &str,
    class: &str,
    signature: &str,
    instruction_count: usize,
    register_count: u32,
    diagnostic: Diagnostic,
    status: Status,
) -> MethodResult {
    MethodResult {
        apk: apk.to_string(),
        class: class.to_string(),
        signature: signature.to_string(),
        status,
        valid: false,
        instruction_count,
        register_count,
        diagnostics: vec![diagnostic],
        checks: [false; 5],
    }
}

/// `timeoutResult`.
pub(super) fn timeout_result(
    apk: &str,
    class: &str,
    signature: &str,
    stage: &str,
    instruction_count: usize,
    register_count: u32,
) -> MethodResult {
    failure_result(
        apk,
        class,
        signature,
        instruction_count,
        register_count,
        Diagnostic::global("VERIFIER_TIMEOUT", "warning", format!("Verification exceeded its bounded timeout while {stage}.")),
        Status::Inconclusive,
    )
}

// ---------------------------------------------------------------------------------------------
// Instruction walk
// ---------------------------------------------------------------------------------------------

struct Located {
    index: usize,
    offset: i32,
    insn: VInsn,
    registers: Vec<i32>,
}

impl Located {
    fn name(&self) -> &'static str {
        self.insn.info.smali
    }
}

enum Stop {
    /// `VerificationProblem`.
    Problem(Diagnostic),
    /// `InconclusiveProblem`.
    Inconclusive(Diagnostic),
    Timeout(String),
    /// An uncaught JVM exception: a native failure with the JVM's code and status.
    Fail(Failure),
}

impl From<TimedOut> for Stop {
    fn from(timeout: TimedOut) -> Self {
        Stop::Timeout(timeout.0)
    }
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Stop::Fail(failure)
    }
}

fn problem(index: Option<usize>, offset: Option<i32>, register: Option<i32>, code: &'static str, message: String) -> Stop {
    Stop::Problem(Diagnostic::new(code, "error", index, offset, register, message))
}

/// `verifiedWidth`.
fn verified_width(insn: &VInsn, index: usize, offset: i32) -> Result<(), Stop> {
    let name = insn.info.smali;
    if insn.unknown {
        return Err(Stop::Inconclusive(Diagnostic::new(
            "UNKNOWN_OPCODE",
            "warning",
            Some(index),
            Some(offset),
            None,
            format!("{name} is not verifiable; verification is inconclusive."),
        )));
    }
    if insn.units <= 0 {
        return Err(problem(
            Some(index),
            Some(offset),
            None,
            "INVALID_INSTRUCTION_WIDTH",
            format!("{name} has width {}.", insn.units),
        ));
    }
    if let Payload::Array { width } = insn.payload
        && !matches!(width, 1 | 2 | 4 | 8)
    {
        return Err(problem(
            Some(index),
            Some(offset),
            None,
            "INVALID_PAYLOAD",
            format!("Array element width {width} is invalid."),
        ));
    }
    Ok(())
}

/// `registerOperands`.
fn register_operands(insn: &VInsn, index: usize, register_count: u32) -> Result<Vec<i32>, Stop> {
    let name = insn.info.smali;
    let count = i64::from(register_count);
    let check = |register: u32| -> Result<i32, Stop> {
        if i64::from(register) >= count {
            return Err(problem(
                Some(index),
                None,
                Some(register as i32),
                "REGISTER_OUT_OF_RANGE",
                format!("{name} references v{register} outside register count {register_count}."),
            ));
        }
        Ok(register as i32)
    };
    match insn.shape {
        Shape::Range { start, count: length } => {
            let end = i64::from(start) + i64::from(length);
            if end > count {
                return Err(problem(
                    Some(index),
                    None,
                    Some(start as i32),
                    "REGISTER_OUT_OF_RANGE",
                    format!("{name} references v{start}..v{} outside register count {register_count}.", end - 1),
                ));
            }
            (start..start + length).map(check).collect()
        }
        Shape::Five { count: used, regs } => {
            if used > 5 {
                return Err(problem(
                    Some(index),
                    None,
                    None,
                    "REGISTER_COUNT_INVALID",
                    format!("{name} has register count {used}."),
                ));
            }
            regs[..usize::from(used)].iter().map(|register| check(*register)).collect()
        }
        Shape::Three(a, b, c) => [a, b, c].into_iter().map(check).collect(),
        Shape::Two(a, b) => [a, b].into_iter().map(check).collect(),
        Shape::One(a) => Ok(vec![check(a)?]),
        Shape::None => Ok(Vec::new()),
    }
}

/// `collectInstructions`. `code_off` is the code item offset; the instruction stream starts 16 bytes in.
fn collect_instructions(
    reader: &Reader<'_>,
    code_off: usize,
    register_count: u32,
    deadline: &Deadline,
    method_name: &str,
) -> Result<Vec<Located>, Stop> {
    let insns_size = reader.u32(code_off + 12)? as usize;
    let start = code_off + 16;
    let end = insns_size.checked_mul(2).and_then(|bytes| start.checked_add(bytes)).ok_or_else(|| Stop::Fail(overflow()))?;
    let mut located = Vec::new();
    let mut position = start;
    let mut offset: i32 = 0;
    while position < end {
        let index = located.len();
        deadline.check_every(index, "walking instruction stream")?;
        let insn = decode_one(reader, position)?;
        if let Some(error) = insn.walk_error {
            let inner: String = error.message().chars().take(MAX_DIAGNOSTIC_LENGTH).collect();
            return Err(problem(
                Some(index),
                Some(offset),
                None,
                "DEX_INSTRUCTION_UNREADABLE",
                format!("Could not walk the instruction stream: {inner}"),
            ));
        }
        // dexlib2 reads the instruction, then rejects one that runs past the end of the code.
        let after = i64::try_from(insn.units).ok().and_then(|units| position.checked_add((units * 2) as usize));
        if after.is_none_or(|after| after > end) {
            let inner: String = format!("The last instruction in method {method_name} is truncated")
                .chars()
                .take(MAX_DIAGNOSTIC_LENGTH)
                .collect();
            return Err(problem(
                Some(index),
                Some(offset),
                None,
                "DEX_INSTRUCTION_UNREADABLE",
                format!("Could not walk the instruction stream: {inner}"),
            ));
        }
        verified_width(&insn, index, offset)?;
        let registers = register_operands(&insn, index, register_count)?;
        let next = offset.checked_add(insn.units).ok_or_else(|| {
            problem(Some(index), Some(offset), None, "CODE_OFFSET_OVERFLOW", "Instruction offset or index overflowed.".to_string())
        })?;
        position += insn.units as usize * 2;
        located.push(Located { index, offset, insn, registers });
        offset = next;
    }
    Ok(located)
}

// ---------------------------------------------------------------------------------------------
// Successors
// ---------------------------------------------------------------------------------------------

fn is_return(name: &str) -> bool {
    matches!(name, "RETURN_VOID" | "RETURN_VOID_BARRIER" | "RETURN_VOID_NO_BARRIER" | "RETURN" | "RETURN_WIDE" | "RETURN_OBJECT")
}

fn is_goto(name: &str) -> bool {
    matches!(name, "GOTO" | "GOTO_16" | "GOTO_32")
}

fn is_if(name: &str) -> bool {
    matches!(
        name,
        "IF_EQ" | "IF_NE" | "IF_LT" | "IF_GE" | "IF_GT" | "IF_LE" | "IF_EQZ" | "IF_NEZ" | "IF_LTZ" | "IF_GEZ" | "IF_GTZ" | "IF_LEZ"
    )
}

fn branch_offset_missing(item: &Located) -> Stop {
    Stop::Problem(Diagnostic::new(
        "BRANCH_OFFSET_MISSING",
        "error",
        Some(item.index),
        Some(item.offset),
        None,
        format!("{} has no verifiable branch offset.", item.name()),
    ))
}

struct Graph<'a> {
    located: &'a [Located],
}

impl Graph<'_> {
    fn at(&self, offset: i32) -> Option<&Located> {
        self.located.binary_search_by_key(&offset, |item| item.offset).ok().map(|position| &self.located[position])
    }

    fn target(&self, item: &Located, relative: i32, allow_payload: bool) -> Result<usize, Stop> {
        let absolute = item.offset.checked_add(relative).ok_or_else(|| Stop::Fail(overflow()))?;
        let Some(destination) = self.at(absolute) else {
            return Err(Stop::Problem(Diagnostic::new(
                "BRANCH_TARGET_INVALID",
                "error",
                Some(item.index),
                Some(item.offset),
                None,
                format!("{} targets code offset {absolute}, which is not an instruction boundary.", item.name()),
            )));
        };
        if !allow_payload && destination.insn.is_payload() {
            return Err(Stop::Problem(Diagnostic::new(
                "BRANCH_TARGET_PAYLOAD",
                "error",
                Some(item.index),
                Some(item.offset),
                None,
                format!("{} targets non-executable payload data at code offset {absolute}.", item.name()),
            )));
        }
        Ok(destination.index)
    }

    fn switch_targets(&self, reader: &Reader<'_>, item: &Located) -> Result<Vec<usize>, Stop> {
        let relative = item.insn.branch.ok_or_else(|| branch_offset_missing(item))?;
        let payload_offset = item.offset.checked_add(relative).ok_or_else(|| Stop::Fail(overflow()))?;
        let Some(payload) = self.at(payload_offset) else {
            return Err(Stop::Problem(Diagnostic::new(
                "BRANCH_TARGET_INVALID",
                "error",
                Some(item.index),
                Some(item.offset),
                None,
                format!("Switch payload offset {payload_offset} is not an instruction boundary."),
            )));
        };
        if !matches!(payload.insn.payload, Payload::Packed { .. } | Payload::Sparse { .. }) {
            return Err(Stop::Problem(Diagnostic::new(
                "SWITCH_PAYLOAD_INVALID",
                "error",
                Some(item.index),
                Some(item.offset),
                None,
                format!("Switch target {payload_offset} is not a switch payload."),
            )));
        }
        let mut targets = Vec::new();
        for element in switch_offsets(reader, payload.insn.payload)? {
            let absolute = item.offset.checked_add(element).ok_or_else(|| Stop::Fail(overflow()))?;
            let Some(destination) = self.at(absolute) else {
                return Err(Stop::Problem(Diagnostic::new(
                    "BRANCH_TARGET_INVALID",
                    "error",
                    Some(item.index),
                    Some(item.offset),
                    None,
                    format!("Switch case targets code offset {absolute}, which is not an instruction boundary."),
                )));
            };
            if destination.insn.is_payload() {
                return Err(Stop::Problem(Diagnostic::new(
                    "BRANCH_TARGET_PAYLOAD",
                    "error",
                    Some(item.index),
                    Some(item.offset),
                    None,
                    format!("{} targets non-executable payload data at code offset {absolute}.", item.name()),
                )));
            }
            targets.push(destination.index);
        }
        Ok(targets)
    }
}

/// `buildSuccessors`.
fn build_successors(
    reader: &Reader<'_>,
    located: &[Located],
    deadline: &Deadline,
) -> Result<Vec<Vec<usize>>, Stop> {
    let graph = Graph { located };
    let mut result: Vec<Vec<usize>> = vec![Vec::new(); located.len()];
    for item in located {
        deadline.check_every(item.index, "building control-flow successors")?;
        let name = item.insn.info.name;
        let mut next = item.index + 1;
        while next < located.len() && located[next].insn.is_payload() {
            next += 1;
        }
        let fallthrough = |list: &mut Vec<usize>| {
            if next < located.len() {
                list.push(next);
            }
        };
        let mut successors: Vec<usize> = Vec::new();
        if is_return(name) || name == "THROW" {
            // no successors
        } else if is_goto(name) {
            let relative = item.insn.branch.ok_or_else(|| branch_offset_missing(item))?;
            successors.push(graph.target(item, relative, false)?);
        } else if is_if(name) {
            let relative = item.insn.branch.ok_or_else(|| branch_offset_missing(item))?;
            successors.push(graph.target(item, relative, false)?);
            fallthrough(&mut successors);
        } else if name == "PACKED_SWITCH" || name == "SPARSE_SWITCH" {
            successors = graph.switch_targets(reader, item)?;
        } else if name == "FILL_ARRAY_DATA" {
            let relative = item.insn.branch.ok_or_else(|| branch_offset_missing(item))?;
            let payload_index = graph.target(item, relative, true)?;
            if !matches!(located[payload_index].insn.payload, Payload::Array { .. }) {
                return Err(Stop::Problem(Diagnostic::new(
                    "ARRAY_PAYLOAD_INVALID",
                    "error",
                    Some(item.index),
                    Some(item.offset),
                    None,
                    format!("fill-array-data targets offset {}, which is not an array payload.", located[payload_index].offset),
                )));
            }
            fallthrough(&mut successors);
        } else if item.insn.is_payload() {
            // payloads are not executable
        } else {
            fallthrough(&mut successors);
        }
        // `successors.distinct()`
        let mut seen: Vec<usize> = Vec::with_capacity(successors.len());
        for successor in successors {
            if !seen.contains(&successor) {
                seen.push(successor);
            }
        }
        result[item.index] = seen;
    }
    Ok(result)
}

// ---------------------------------------------------------------------------------------------
// Diagnostics collector
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Collector {
    seen: HashSet<(&'static str, Option<usize>, Option<i32>, String)>,
    errors: Vec<Diagnostic>,
    inconclusive: Vec<Diagnostic>,
}

impl Collector {
    fn key(diagnostic: &Diagnostic) -> (&'static str, Option<usize>, Option<i32>, String) {
        (diagnostic.code, diagnostic.instruction_index, diagnostic.register, diagnostic.message.clone())
    }

    fn error(&mut self, diagnostic: Diagnostic) {
        if self.seen.insert(Self::key(&diagnostic)) {
            self.errors.push(diagnostic);
        }
    }

    fn inconclusive(&mut self, diagnostic: Diagnostic) {
        if self.seen.insert(Self::key(&diagnostic)) {
            self.inconclusive.push(diagnostic);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Type values
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Uninitialized,
    Unknown,
    Conflict,
    Zero,
    Primitive32Const,
    Int,
    Float,
    Primitive64Const,
    Primitive64ConstHigh,
    Long,
    LongHigh,
    Double,
    DoubleHigh,
    Reference,
    NullReference,
    Void,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Value {
    kind: Kind,
    descriptor: Option<Rc<str>>,
}

impl Value {
    fn of(kind: Kind) -> Self {
        Self { kind, descriptor: None }
    }

    fn reference(descriptor: Option<&str>) -> Self {
        Self { kind: Kind::Reference, descriptor: descriptor.map(Rc::from) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    AnyPrimitive32,
    AnyPrimitive64,
    Int,
    Float,
    Long,
    Double,
    Reference,
}

impl Expected {
    fn name(self) -> &'static str {
        match self {
            Expected::AnyPrimitive32 => "any_primitive_32",
            Expected::AnyPrimitive64 => "any_primitive_64",
            Expected::Int => "int",
            Expected::Float => "float",
            Expected::Long => "long",
            Expected::Double => "double",
            Expected::Reference => "reference",
        }
    }
}

#[derive(Clone)]
struct State {
    registers: Vec<Value>,
    pending: Option<Value>,
}

fn is_reference_descriptor(descriptor: &str) -> bool {
    descriptor.starts_with('L') || descriptor.starts_with('[')
}

fn is_wide(descriptor: &str) -> bool {
    descriptor == "J" || descriptor == "D"
}

fn descriptor_type(descriptor: &str) -> Value {
    match descriptor {
        "V" => Value::of(Kind::Void),
        "F" => Value::of(Kind::Float),
        "J" => Value::of(Kind::Long),
        "D" => Value::of(Kind::Double),
        _ if is_reference_descriptor(descriptor) => {
            if descriptor == "null" { Value::of(Kind::NullReference) } else { Value::reference(Some(descriptor)) }
        }
        _ => Value::of(Kind::Int),
    }
}

fn is_reference(value: &Value) -> bool {
    matches!(value.kind, Kind::Reference | Kind::NullReference | Kind::Zero)
}

/// `normalizedOpcode`: the opcode's smali name, uppercased, with `-` and `/` as `_`.
fn normalized(insn: &VInsn) -> String {
    insn.info.smali.to_uppercase().replace(['-', '/'], "_")
}

fn merge_value(left: &Value, right: &Value) -> Value {
    use Kind::*;
    if left == right {
        return left.clone();
    }
    let (l, r) = (left.kind, right.kind);
    let one_of = |kind: Kind, kinds: &[Kind]| kinds.contains(&kind);
    if l == Unknown || r == Unknown {
        Value::of(Unknown)
    } else if l == Uninitialized && r == Uninitialized {
        Value::of(Uninitialized)
    } else if l == Zero && r == Zero {
        Value::of(Zero)
    } else if l == Zero && one_of(r, &[Int, Float, Primitive32Const]) {
        right.clone()
    } else if one_of(l, &[Int, Float, Primitive32Const]) && r == Zero {
        left.clone()
    } else if l == Primitive32Const && one_of(r, &[Int, Float]) {
        right.clone()
    } else if r == Primitive32Const && one_of(l, &[Int, Float]) {
        left.clone()
    } else if l == Zero && one_of(r, &[Reference, NullReference]) {
        right.clone()
    } else if one_of(l, &[Reference, NullReference]) && r == Zero {
        left.clone()
    } else if l == Int && r == Int {
        Value::of(Int)
    } else if l == Float && r == Float {
        Value::of(Float)
    } else if l == Primitive32Const && r == Primitive32Const {
        Value::of(Primitive32Const)
    } else if l == Primitive64Const && one_of(r, &[Long, Double]) {
        right.clone()
    } else if r == Primitive64Const && one_of(l, &[Long, Double]) {
        left.clone()
    } else if l == Primitive64Const && r == Primitive64Const {
        Value::of(Primitive64Const)
    } else if l == Primitive64ConstHigh && one_of(r, &[LongHigh, DoubleHigh]) {
        right.clone()
    } else if r == Primitive64ConstHigh && one_of(l, &[LongHigh, DoubleHigh]) {
        left.clone()
    } else if l == Primitive64ConstHigh && r == Primitive64ConstHigh {
        Value::of(Primitive64ConstHigh)
    } else if l == Long && r == Long {
        Value::of(Long)
    } else if l == LongHigh && r == LongHigh {
        Value::of(LongHigh)
    } else if l == Double && r == Double {
        Value::of(Double)
    } else if l == DoubleHigh && r == DoubleHigh {
        Value::of(DoubleHigh)
    } else if l == Reference && r == NullReference {
        left.clone()
    } else if l == NullReference && r == Reference {
        right.clone()
    } else if l == Reference && r == Reference {
        Value { kind: Reference, descriptor: if left.descriptor == right.descriptor { left.descriptor.clone() } else { None } }
    } else {
        Value::of(Conflict)
    }
}

fn merge_states(existing: &State, incoming: &State) -> State {
    let registers = existing.registers.iter().zip(&incoming.registers).map(|(a, b)| merge_value(a, b)).collect();
    let void = Value::of(Kind::Void);
    let pending = merge_value(existing.pending.as_ref().unwrap_or(&void), incoming.pending.as_ref().unwrap_or(&void));
    State { registers, pending: if pending.kind == Kind::Void { None } else { Some(pending) } }
}

// ---------------------------------------------------------------------------------------------
// Method context and the type flow
// ---------------------------------------------------------------------------------------------

struct Flow<'a> {
    dex: &'a DexFile,
    class: &'a str,
    return_type: String,
}

/// dexlib2's `InvalidItemIndex` surfacing as an unexpected request failure (`500 INTERNAL_ERROR`).
pub(super) fn invalid_index(kind: &str, index: u32, size: usize) -> Failure {
    Failure::new(
        "INTERNAL_ERROR",
        format!("Request failed unexpectedly: Invalid {kind} index {index}, not in [0, {size})"),
        "Retry the request; if it persists, inspect the daemon log.",
    )
    .status(500)
}

/// A resolved field reference.
struct FieldInfo {
    descriptor: String,
}

/// A resolved method reference.
struct MethodInfo {
    parameters: Vec<String>,
    return_type: String,
}

impl Flow<'_> {
    /// Whether the pool index a reference names exists; a missing one forwards (dexlib2 throws).
    fn pool_ok(&self, reference: Ref) -> bool {
        let index = reference.index as usize;
        match reference.kind {
            ReferenceKind::String => index < self.dex.strings().len(),
            ReferenceKind::Type => index < self.dex.types().len(),
            ReferenceKind::Field => index < self.dex.fields().len(),
            ReferenceKind::Method => index < self.dex.methods().len(),
            ReferenceKind::MethodProto => index < self.dex.prototypes().len(),
            ReferenceKind::MethodHandle => index < self.dex.method_handles().len(),
            ReferenceKind::CallSite => index < self.dex.call_sites().len(),
            ReferenceKind::None => false,
        }
    }

    fn type_reference(&self, loc: &Located) -> Result<Option<String>, Failure> {
        match loc.insn.reference {
            Some(reference) if reference.kind == ReferenceKind::Type => {
                if !self.pool_ok(reference) {
                    return Err(invalid_index("type", reference.index, self.dex.types().len()));
                }
                Ok(Some(self.dex.type_descriptor(TypeIdx(reference.index)).into_owned()))
            }
            _ => Ok(None),
        }
    }

    fn field_reference(&self, loc: &Located) -> Result<Option<FieldInfo>, Failure> {
        match loc.insn.reference {
            Some(reference) if reference.kind == ReferenceKind::Field => {
                if !self.pool_ok(reference) {
                    return Err(invalid_index("field", reference.index, self.dex.fields().len()));
                }
                let id = self.dex.field_id(FieldIdx(reference.index));
                Ok(Some(FieldInfo { descriptor: self.dex.type_descriptor(id.type_).into_owned() }))
            }
            _ => Ok(None),
        }
    }

    fn method_reference(&self, loc: &Located) -> Result<Option<MethodInfo>, Failure> {
        match loc.insn.reference {
            Some(reference) if reference.kind == ReferenceKind::Method => {
                if !self.pool_ok(reference) {
                    return Err(invalid_index("method", reference.index, self.dex.methods().len()));
                }
                let id = self.dex.method_id(MethodIdx(reference.index));
                let proto = self.dex.proto(id.proto);
                Ok(Some(MethodInfo {
                    parameters: proto.parameters.iter().map(|ty| self.dex.type_descriptor(*ty).into_owned()).collect(),
                    return_type: self.dex.type_descriptor(proto.return_type).into_owned(),
                }))
            }
            _ => Ok(None),
        }
    }
}

fn type_error(col: &mut Collector, loc: &Located, register: Option<i32>, message: impl Into<String>) {
    col.error(Diagnostic::new(
        "REGISTER_TYPE_MISMATCH",
        "error",
        Some(loc.index),
        Some(loc.offset),
        register.filter(|register| *register >= 0),
        message,
    ));
}

fn unmodeled(col: &mut Collector, loc: &Located, message: &str) {
    col.inconclusive(Diagnostic::new(
        "REFERENCE_ASSIGNABILITY_UNMODELED",
        "warning",
        Some(loc.index),
        Some(loc.offset),
        None,
        message,
    ));
}

/// `checkType`.
fn check_type(state: &State, register: i32, expected: Expected, loc: &Located, col: &mut Collector) {
    if register < 0 || register as usize >= state.registers.len() {
        return;
    }
    let value = &state.registers[register as usize];
    let name = loc.name();
    let expected_name = expected.name();
    let high_word = |kind: Kind| -> bool {
        state
            .registers
            .get(register as usize + 1)
            .is_some_and(|next| next.kind == kind)
    };
    match value.kind {
        Kind::Uninitialized => type_error(col, loc, Some(register), format!("Register v{register} is read before it is initialized.")),
        Kind::Conflict => type_error(
            col,
            loc,
            Some(register),
            format!("Register v{register} has incompatible types at this control-flow join."),
        ),
        Kind::Unknown => col.inconclusive(Diagnostic::new(
            "REGISTER_TYPE_UNKNOWN",
            "warning",
            Some(loc.index),
            Some(loc.offset),
            Some(register),
            format!("Register v{register} has an unknown type before {name}."),
        )),
        Kind::Zero => {
            if matches!(expected, Expected::Long | Expected::Double) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a 32-bit zero."),
                );
            }
        }
        Kind::Primitive32Const => {
            if !matches!(expected, Expected::Int | Expected::Float | Expected::AnyPrimitive32) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a 32-bit primitive constant."),
                );
            }
        }
        Kind::Reference | Kind::NullReference => {
            if expected != Expected::Reference {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects a primitive value in v{register} but found a reference."),
                );
            }
        }
        Kind::Int => {
            if !matches!(expected, Expected::Int | Expected::AnyPrimitive32) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found an int-like value."),
                );
            }
        }
        Kind::Float => {
            if !matches!(expected, Expected::Float | Expected::AnyPrimitive32) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a float."),
                );
            }
        }
        Kind::Primitive64Const => {
            if !matches!(expected, Expected::Long | Expected::Double | Expected::AnyPrimitive64) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a 64-bit primitive constant."),
                );
            } else if !state.registers.get(register as usize + 1).is_some_and(|next| {
                matches!(next.kind, Kind::Primitive64ConstHigh | Kind::LongHigh | Kind::DoubleHigh)
            }) {
                type_error(
                    col,
                    loc,
                    Some(register + 1),
                    format!("Wide value at v{register} has an invalid high word."),
                );
            }
        }
        Kind::Primitive64ConstHigh => type_error(
            col,
            loc,
            Some(register),
            format!("Register v{register} is the high word of a wide constant, not a standalone value."),
        ),
        Kind::Long => {
            if !matches!(expected, Expected::Long | Expected::AnyPrimitive64) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a wide long value."),
                );
            } else if !high_word(Kind::LongHigh) {
                type_error(col, loc, Some(register + 1), format!("Wide value at v{register} has an invalid high word."));
            }
        }
        Kind::LongHigh => type_error(
            col,
            loc,
            Some(register),
            format!("Register v{register} is the high word of a wide long value, not a standalone value."),
        ),
        Kind::Double => {
            if !matches!(expected, Expected::Double | Expected::AnyPrimitive64) {
                type_error(
                    col,
                    loc,
                    Some(register),
                    format!("{name} expects {expected_name} in v{register} but found a wide double value."),
                );
            } else if !high_word(Kind::DoubleHigh) {
                type_error(col, loc, Some(register + 1), format!("Wide value at v{register} has an invalid high word."));
            }
        }
        Kind::DoubleHigh => type_error(
            col,
            loc,
            Some(register),
            format!("Register v{register} is the high word of a wide double value, not a standalone value."),
        ),
        Kind::Void => type_error(col, loc, Some(register), format!("Register v{register} contains no value.")),
    }
}

/// `write` with a collector: a write past the register file is a type error.
fn write(state: &mut State, destination: i32, value: Value, wide: bool, loc: &Located, col: &mut Collector) {
    let len = state.registers.len() as i64;
    let destination_ok = destination >= 0 && i64::from(destination) < len;
    if !destination_ok || (wide && i64::from(destination) + 1 >= len) {
        type_error(col, loc, Some(destination), "Register write exceeds the method register count.");
        return;
    }
    let high = match value.kind {
        Kind::Double => Kind::DoubleHigh,
        Kind::Primitive64Const => Kind::Primitive64ConstHigh,
        _ => Kind::LongHigh,
    };
    state.registers[destination as usize] = value;
    if wide {
        state.registers[destination as usize + 1] = Value::of(high);
    }
}

fn first(loc: &Located) -> Option<i32> {
    loc.registers.first().copied()
}

fn second(loc: &Located) -> Option<i32> {
    loc.registers.get(1).copied()
}

impl Flow<'_> {
    /// `execute`.
    fn execute(&self, loc: &Located, input: &State, col: &mut Collector) -> Result<State, Failure> {
        let mut state = input.clone();
        let enum_name = loc.insn.info.name;
        let name = normalized(&loc.insn);
        let registers = &loc.registers;
        let pending = state.pending.take();
        let method_return = self.return_type.as_str();

        macro_rules! check {
            ($register:expr, $expected:expr) => {
                check_type(&state, $register, $expected, loc, col)
            };
        }
        macro_rules! write32 {
            ($register:expr, $value:expr) => {{
                let value = $value;
                write(&mut state, $register, value, false, loc, col)
            }};
        }
        macro_rules! write_wide {
            ($register:expr, $value:expr) => {{
                let value = $value;
                write(&mut state, $register, value, true, loc, col)
            }};
        }

        match enum_name {
            "MOVE_OBJECT" | "MOVE_OBJECT_FROM16" | "MOVE_OBJECT_16" => {
                if registers.len() >= 2 {
                    check!(registers[1], Expected::Reference);
                    let descriptor = state.registers[registers[1] as usize].descriptor.clone();
                    write32!(registers[0], Value { kind: Kind::Reference, descriptor });
                }
            }
            "MOVE_WIDE" | "MOVE_WIDE_FROM16" | "MOVE_WIDE_16" => {
                if registers.len() >= 2 {
                    let double = state.registers[registers[1] as usize].kind == Kind::Double;
                    check!(registers[1], if double { Expected::Double } else { Expected::Long });
                    let double = state.registers[registers[1] as usize].kind == Kind::Double;
                    write_wide!(registers[0], Value::of(if double { Kind::Double } else { Kind::Long }));
                }
            }
            "MOVE" | "MOVE_FROM16" | "MOVE_16" => {
                if registers.len() >= 2 {
                    check!(registers[1], Expected::AnyPrimitive32);
                    let value = state.registers[registers[1] as usize].clone();
                    write32!(registers[0], value);
                }
            }
            "MOVE_RESULT" => match &pending {
                Some(value) if value.kind != Kind::Void => {
                    if !matches!(value.kind, Kind::Int | Kind::Float | Kind::Zero | Kind::Primitive32Const) {
                        type_error(col, loc, None, "move-result received a non-32-bit primitive result.");
                    }
                    if let Some(register) = first(loc) {
                        write32!(register, value.clone());
                    }
                }
                _ => type_error(col, loc, Some(first(loc).unwrap_or(-1)), "move-result has no preceding 32-bit result."),
            },
            "MOVE_RESULT_OBJECT" => match &pending {
                Some(value) if is_reference(value) => {
                    if let Some(register) = first(loc) {
                        write32!(register, Value { kind: Kind::Reference, descriptor: value.descriptor.clone() });
                    }
                }
                _ => type_error(
                    col,
                    loc,
                    Some(first(loc).unwrap_or(-1)),
                    "move-result-object has no preceding reference result.",
                ),
            },
            "MOVE_RESULT_WIDE" => match &pending {
                Some(value) if matches!(value.kind, Kind::Long | Kind::Double) => {
                    if let Some(register) = first(loc) {
                        write_wide!(register, value.clone());
                    }
                }
                _ => type_error(
                    col,
                    loc,
                    Some(first(loc).unwrap_or(-1)),
                    "move-result-wide has no preceding wide result.",
                ),
            },
            "MOVE_EXCEPTION" => {
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(Some("Ljava/lang/Throwable;")));
                }
            }
            "RETURN_VOID" | "RETURN_VOID_BARRIER" | "RETURN_VOID_NO_BARRIER" => {
                if method_return != "V" {
                    type_error(
                        col,
                        loc,
                        None,
                        format!("{} is incompatible with method return type {method_return}.", loc.name()),
                    );
                }
            }
            "RETURN" => {
                if method_return == "V" || is_reference_descriptor(method_return) || is_wide(method_return) {
                    type_error(
                        col,
                        loc,
                        first(loc),
                        format!("return is incompatible with method return type {method_return}."),
                    );
                } else if let Some(register) = first(loc) {
                    check!(register, if method_return == "F" { Expected::Float } else { Expected::Int });
                }
            }
            "RETURN_OBJECT" => {
                if !is_reference_descriptor(method_return) {
                    type_error(
                        col,
                        loc,
                        first(loc),
                        format!("return-object is incompatible with method return type {method_return}."),
                    );
                } else if let Some(register) = first(loc) {
                    check!(register, Expected::Reference);
                }
                unmodeled(col, loc, "Reference return assignability is not modeled.");
            }
            "RETURN_WIDE" => {
                if method_return != "J" && method_return != "D" {
                    type_error(
                        col,
                        loc,
                        first(loc),
                        format!("return-wide is incompatible with method return type {method_return}."),
                    );
                } else if let Some(register) = first(loc) {
                    check!(register, if method_return == "D" { Expected::Double } else { Expected::Long });
                }
            }
            _ if name.starts_with("CONST_STRING") => {
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(Some("Ljava/lang/String;")));
                }
            }
            "CONST_CLASS" => {
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(Some("Ljava/lang/Class;")));
                }
            }
            _ if name.starts_with("CONST_WIDE") => {
                if let Some(register) = first(loc) {
                    write_wide!(register, Value::of(Kind::Primitive64Const));
                }
            }
            _ if name.starts_with("CONST") => {
                let literal = match loc.insn.literal {
                    Some(Literal::Narrow(value)) => Some(value),
                    _ => None,
                };
                let value = if literal == Some(0) { Value::of(Kind::Zero) } else { Value::of(Kind::Primitive32Const) };
                if let Some(register) = first(loc) {
                    write32!(register, value);
                }
            }
            "NEW_INSTANCE" => {
                let descriptor = self.type_reference(loc)?;
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(descriptor.as_deref()));
                }
            }
            "NEW_ARRAY" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Int);
                }
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(None));
                }
            }
            "FILLED_NEW_ARRAY" | "FILLED_NEW_ARRAY_RANGE" => {
                self.check_filled_new_array(loc, &state, col)?;
                let descriptor = self.type_reference(loc)?;
                let unresolved = match &descriptor {
                    None => true,
                    Some(descriptor) => descriptor.chars().count() < 2 || is_reference_descriptor(&descriptor[1..]),
                };
                if unresolved {
                    unmodeled(col, loc, "Filled reference-array element assignability is not modeled.");
                }
                state.pending = Some(Value::reference(None));
            }
            "CHECK_CAST" => {
                if let Some(register) = first(loc) {
                    check!(register, Expected::Reference);
                }
                let descriptor = self.type_reference(loc)?;
                if let Some(register) = first(loc) {
                    write32!(register, Value::reference(descriptor.as_deref()));
                }
            }
            "INSTANCE_OF" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Reference);
                }
                if let Some(register) = first(loc) {
                    write32!(register, Value::of(Kind::Int));
                }
            }
            "ARRAY_LENGTH" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Reference);
                }
                if let Some(register) = first(loc) {
                    write32!(register, Value::of(Kind::Int));
                }
            }
            "THROW" => {
                if let Some(register) = first(loc) {
                    check!(register, Expected::Reference);
                }
                unmodeled(col, loc, "Throwable hierarchy is not modeled.");
            }
            "MONITOR_ENTER" | "MONITOR_EXIT" => {
                if let Some(register) = first(loc) {
                    check!(register, Expected::Reference);
                }
            }
            _ if name.starts_with("IGET")
                || name.starts_with("SGET")
                || name.starts_with("IPUT")
                || name.starts_with("SPUT") =>
            {
                self.check_field_access(loc, &mut state, &name, col)?;
            }
            // Real DEX 038+ forms the API-20 JVM misreads (see `opcodes.rs`): their semantics are not modeled.
            "INVOKE_POLYMORPHIC" | "INVOKE_POLYMORPHIC_RANGE" | "INVOKE_CUSTOM" | "INVOKE_CUSTOM_RANGE"
            | "CONST_METHOD_HANDLE" | "CONST_METHOD_TYPE" => col.inconclusive(Diagnostic::new(
                "UNSUPPORTED_OPCODE",
                "warning",
                Some(loc.index),
                Some(loc.offset),
                None,
                format!("Type semantics for {} are not modeled; verification is inconclusive.", loc.name()),
            )),
            _ if name.starts_with("INVOKE_") => {
                self.check_invoke(loc, &mut state, col)?;
                let method = self.method_reference(loc)?;
                let instance = enum_name != "INVOKE_STATIC" && enum_name != "INVOKE_STATIC_RANGE";
                if let Some(method) = method
                    && (instance
                        || method.parameters.iter().any(|parameter| is_reference_descriptor(parameter))
                        || is_reference_descriptor(&method.return_type))
                {
                    unmodeled(col, loc, "Reference invoke assignability is not modeled.");
                }
            }
            _ if name.starts_with("AGET") => {
                self.check_array_get(loc, &mut state, &name, col);
                unmodeled(col, loc, "Array component compatibility is not modeled.");
            }
            _ if name.starts_with("APUT") => {
                check_array_put(loc, &state, &name, col);
                unmodeled(col, loc, "Array component compatibility is not modeled.");
            }
            "FILL_ARRAY_DATA" => {
                if let Some(register) = first(loc) {
                    check!(register, Expected::Reference);
                }
            }
            _ if is_if(enum_name) => check_if(loc, &state, &name, col),
            "PACKED_SWITCH" | "SPARSE_SWITCH" => {
                if let Some(register) = first(loc) {
                    check!(register, Expected::Int);
                }
            }
            _ if name.starts_with("CMP") => check_comparison(loc, &mut state, &name, col),
            "NEG_INT" | "NOT_INT" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Int);
                }
                if let Some(register) = first(loc) {
                    write32!(register, Value::of(Kind::Int));
                }
            }
            "NEG_FLOAT" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Float);
                }
                if let Some(register) = first(loc) {
                    write32!(register, Value::of(Kind::Float));
                }
            }
            "NEG_LONG" | "NOT_LONG" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Long);
                }
                if let Some(register) = first(loc) {
                    write_wide!(register, Value::of(Kind::Long));
                }
            }
            "NEG_DOUBLE" => {
                if let Some(register) = second(loc) {
                    check!(register, Expected::Double);
                }
                if let Some(register) = first(loc) {
                    write_wide!(register, Value::of(Kind::Double));
                }
            }
            "INT_TO_LONG" | "INT_TO_FLOAT" | "INT_TO_DOUBLE" | "LONG_TO_INT" | "LONG_TO_FLOAT" | "LONG_TO_DOUBLE"
            | "FLOAT_TO_INT" | "FLOAT_TO_LONG" | "FLOAT_TO_DOUBLE" | "DOUBLE_TO_INT" | "DOUBLE_TO_LONG"
            | "DOUBLE_TO_FLOAT" | "INT_TO_BYTE" | "INT_TO_CHAR" | "INT_TO_SHORT" => {
                check_conversion(&name, loc, &mut state, col);
            }
            _ if name.contains("_INT") || name.contains("_INT_LIT") => {
                check_arithmetic(loc, &mut state, &name, Expected::Int, Kind::Int, col);
            }
            _ if name.contains("_LONG") => check_arithmetic(loc, &mut state, &name, Expected::Long, Kind::Long, col),
            _ if name.contains("_FLOAT") => check_arithmetic(loc, &mut state, &name, Expected::Float, Kind::Float, col),
            _ if name.contains("_DOUBLE") => {
                check_arithmetic(loc, &mut state, &name, Expected::Double, Kind::Double, col);
            }
            "NOP" | "GOTO" | "GOTO_16" | "GOTO_32" | "ARRAY_PAYLOAD" | "PACKED_SWITCH_PAYLOAD"
            | "SPARSE_SWITCH_PAYLOAD" => {}
            "THROW_VERIFICATION_ERROR" => col.error(Diagnostic::new(
                "VERIFICATION_ERROR_INSTRUCTION",
                "error",
                Some(loc.index),
                Some(loc.offset),
                None,
                "DEX contains an explicit verification-error instruction.",
            )),
            _ => col.inconclusive(Diagnostic::new(
                "UNSUPPORTED_OPCODE",
                "warning",
                Some(loc.index),
                Some(loc.offset),
                None,
                format!("Type semantics for {} are not modeled; verification is inconclusive.", loc.name()),
            )),
        }
        Ok(state)
    }

    fn check_filled_new_array(&self, loc: &Located, state: &State, col: &mut Collector) -> Result<(), Failure> {
        let descriptor = self.type_reference(loc)?;
        let Some(descriptor) = descriptor.filter(|descriptor| descriptor.starts_with('[')) else {
            col.inconclusive(Diagnostic::new(
                "FILLED_ARRAY_TYPE_UNKNOWN",
                "warning",
                Some(loc.index),
                Some(loc.offset),
                None,
                "Could not resolve the filled-new-array element type.",
            ));
            return Ok(());
        };
        let component = descriptor_type(&descriptor[1..]);
        let mut index = 0;
        while index < loc.registers.len() {
            let register = loc.registers[index];
            let expected = match component.kind {
                Kind::Reference => Expected::Reference,
                Kind::Long => Expected::Long,
                Kind::Double => Expected::Double,
                Kind::Float => Expected::Float,
                _ => Expected::Int,
            };
            check_type(state, register, expected, loc, col);
            index += if matches!(component.kind, Kind::Long | Kind::Double) { 2 } else { 1 };
        }
        Ok(())
    }

    fn check_field_access(
        &self,
        loc: &Located,
        state: &mut State,
        name: &str,
        col: &mut Collector,
    ) -> Result<(), Failure> {
        let Some(field) = self.field_reference(loc)? else {
            col.inconclusive(Diagnostic::new(
                "FIELD_REFERENCE_UNKNOWN",
                "warning",
                Some(loc.index),
                Some(loc.offset),
                None,
                "Could not resolve the field reference.",
            ));
            return Ok(());
        };
        let is_get = name.starts_with("IGET") || name.starts_with("SGET");
        let is_instance = name.starts_with("IGET") || name.starts_with("IPUT");
        let value_register = first(loc);
        if is_instance && let Some(register) = second(loc) {
            check_type(state, register, Expected::Reference, loc, col);
        }
        if is_instance || is_reference_descriptor(&field.descriptor) {
            unmodeled(col, loc, "Field receiver or value assignability is not modeled.");
        }
        let value = descriptor_type(&field.descriptor);
        if is_get {
            if let Some(register) = value_register {
                let wide = matches!(value.kind, Kind::Long | Kind::Double);
                write(state, register, value, wide, loc, col);
            }
        } else {
            let expected = if is_reference_descriptor(&field.descriptor) {
                Expected::Reference
            } else if is_wide(&field.descriptor) {
                Expected::AnyPrimitive64
            } else {
                Expected::AnyPrimitive32
            };
            if let Some(register) = value_register {
                check_type(state, register, expected, loc, col);
            }
        }
        if name.contains("_OBJECT") && !is_reference_descriptor(&field.descriptor) {
            type_error(col, loc, value_register, format!("{name} reads/writes object field {}.", field.descriptor));
        }
        if name.contains("_WIDE") && field.descriptor != "J" && field.descriptor != "D" {
            type_error(col, loc, value_register, format!("{name} reads/writes non-wide field {}.", field.descriptor));
        }
        Ok(())
    }

    fn check_invoke(&self, loc: &Located, state: &mut State, col: &mut Collector) -> Result<(), Failure> {
        let Some(method) = self.method_reference(loc)? else {
            col.inconclusive(Diagnostic::new(
                "INVOKE_REFERENCE_UNKNOWN",
                "warning",
                Some(loc.index),
                Some(loc.offset),
                None,
                "Could not resolve an invoke method reference.",
            ));
            return Ok(());
        };
        let enum_name = loc.insn.info.name;
        let instance = enum_name != "INVOKE_STATIC" && enum_name != "INVOKE_STATIC_RANGE";
        let mut register_index = 0usize;
        if instance {
            if let Some(register) = loc.registers.get(register_index) {
                check_type(state, *register, Expected::Reference, loc, col);
            }
            register_index += 1;
        }
        for descriptor in &method.parameters {
            let value = descriptor_type(descriptor);
            match loc.registers.get(register_index) {
                None => col.error(Diagnostic::new(
                    "INVOKE_REGISTER_COUNT",
                    "error",
                    Some(loc.index),
                    Some(loc.offset),
                    None,
                    "Invoke has fewer registers than the referenced method parameters.",
                )),
                Some(register) => {
                    let required = match value.kind {
                        Kind::Reference => Expected::Reference,
                        Kind::Long => Expected::Long,
                        Kind::Double => Expected::Double,
                        Kind::Float => Expected::Float,
                        _ => Expected::Int,
                    };
                    check_type(state, *register, required, loc, col);
                }
            }
            register_index += if is_wide(descriptor) { 2 } else { 1 };
        }
        if register_index != loc.registers.len() {
            col.error(Diagnostic::new(
                "INVOKE_REGISTER_COUNT",
                "error",
                Some(loc.index),
                Some(loc.offset),
                None,
                format!(
                    "Invoke register count {} does not match the referenced method's {register_index} words.",
                    loc.registers.len()
                ),
            ));
        }
        let result = descriptor_type(&method.return_type);
        state.pending = if result.kind == Kind::Void { None } else { Some(result) };
        Ok(())
    }

    fn check_array_get(&self, loc: &Located, state: &mut State, name: &str, col: &mut Collector) {
        let array_register = second(loc);
        if let Some(register) = array_register {
            check_type(state, register, Expected::Reference, loc, col);
        }
        if let Some(register) = loc.registers.get(2) {
            check_type(state, *register, Expected::Int, loc, col);
        }
        let array_descriptor: Option<Rc<str>> = array_register
            .and_then(|register| state.registers.get(register as usize))
            .and_then(|value| value.descriptor.clone());
        let Some(destination) = first(loc) else { return };
        if name.contains("_OBJECT") {
            let element = array_descriptor.as_deref().filter(|descriptor| descriptor.starts_with('[')).map(|d| &d[1..]);
            write(state, destination, Value::reference(element), false, loc, col);
        } else if name.contains("_WIDE") {
            let kind = match array_descriptor.as_deref() {
                Some("[D") => Kind::Double,
                Some("[J") => Kind::Long,
                _ => Kind::Primitive64Const,
            };
            write(state, destination, Value::of(kind), true, loc, col);
        } else {
            let kind = match array_descriptor.as_deref() {
                Some("[F") => Kind::Float,
                Some("[I" | "[Z" | "[B" | "[S" | "[C") => Kind::Int,
                _ => Kind::Primitive32Const,
            };
            write(state, destination, Value::of(kind), false, loc, col);
        }
    }
}

fn check_array_put(loc: &Located, state: &State, name: &str, col: &mut Collector) {
    if let Some(register) = second(loc) {
        check_type(state, register, Expected::Reference, loc, col);
    }
    if let Some(register) = loc.registers.get(2) {
        check_type(state, *register, Expected::Int, loc, col);
    }
    let expected = if name.contains("_OBJECT") {
        Expected::Reference
    } else if name.contains("_WIDE") {
        Expected::AnyPrimitive64
    } else {
        Expected::AnyPrimitive32
    };
    if let Some(register) = first(loc) {
        check_type(state, register, expected, loc, col);
    }
}

fn check_if(loc: &Located, state: &State, name: &str, col: &mut Collector) {
    let allowed = |kind: Kind| {
        matches!(
            kind,
            Kind::Int | Kind::Primitive32Const | Kind::Reference | Kind::NullReference | Kind::Zero | Kind::Unknown
        )
    };
    if name == "IF_EQZ" || name == "IF_NEZ" {
        if let Some(register) = first(loc)
            && let Some(value) = state.registers.get(register as usize)
            && !allowed(value.kind)
        {
            type_error(col, loc, Some(register), format!("{name} requires an int-like or reference value."));
        }
    } else if name == "IF_EQ" || name == "IF_NE" {
        let operands: Vec<i32> = loc.registers.iter().copied().take(2).collect();
        for register in &operands {
            if let Some(value) = state.registers.get(*register as usize)
                && !allowed(value.kind)
            {
                type_error(col, loc, Some(*register), format!("{name} requires int-like or reference operands."));
            }
        }
        let lookup = |position: usize| {
            operands.get(position).and_then(|register| state.registers.get(*register as usize))
        };
        if let (Some(left), Some(right)) = (lookup(0), lookup(1)) {
            let comparable =
                |kind: Kind| matches!(kind, Kind::Int | Kind::Primitive32Const | Kind::Reference | Kind::NullReference);
            if left.kind != Kind::Zero
                && right.kind != Kind::Zero
                && comparable(left.kind)
                && comparable(right.kind)
                && is_reference(left) != is_reference(right)
            {
                type_error(
                    col,
                    loc,
                    operands.get(1).copied(),
                    format!("{name} requires two primitive operands or two reference operands."),
                );
            }
        }
    } else {
        for register in loc.registers.iter().take(2) {
            check_type(state, *register, Expected::Int, loc, col);
        }
    }
}

fn check_comparison(loc: &Located, state: &mut State, name: &str, col: &mut Collector) {
    let expected = if name.contains("FLOAT") {
        Expected::Float
    } else if name.contains("DOUBLE") {
        Expected::Double
    } else {
        Expected::Long
    };
    for register in loc.registers.iter().skip(1) {
        check_type(state, *register, expected, loc, col);
    }
    if let Some(register) = first(loc) {
        write(state, register, Value::of(Kind::Int), false, loc, col);
    }
}

fn check_conversion(name: &str, loc: &Located, state: &mut State, col: &mut Collector) {
    let source_expected = if name.starts_with("INT_TO_") {
        Expected::Int
    } else if name.starts_with("LONG_TO_") {
        Expected::Long
    } else if name.starts_with("FLOAT_TO_") {
        Expected::Float
    } else {
        Expected::Double
    };
    if let Some(register) = second(loc) {
        check_type(state, register, source_expected, loc, col);
    }
    let output = if name.ends_with("TO_LONG") {
        Kind::Long
    } else if name.ends_with("TO_DOUBLE") {
        Kind::Double
    } else if name.ends_with("TO_FLOAT") {
        Kind::Float
    } else {
        Kind::Int
    };
    if let Some(register) = first(loc) {
        write(state, register, Value::of(output), matches!(output, Kind::Long | Kind::Double), loc, col);
    }
}

fn check_arithmetic(loc: &Located, state: &mut State, name: &str, expected: Expected, output: Kind, col: &mut Collector) {
    let is_shift_long = name.starts_with("SHL_LONG") || name.starts_with("SHR_LONG") || name.starts_with("USHR_LONG");
    let two_address = name.ends_with("_2ADDR");
    if is_shift_long {
        let source = if two_address { first(loc) } else { second(loc) };
        let amount = if two_address { second(loc) } else { loc.registers.get(2).copied() };
        if let Some(register) = source {
            check_type(state, register, Expected::Long, loc, col);
        }
        if let Some(register) = amount {
            check_type(state, register, Expected::Int, loc, col);
        }
    } else {
        let sources: Vec<i32> = if two_address {
            loc.registers.iter().copied().take(2).collect()
        } else {
            loc.registers.iter().copied().skip(1).collect()
        };
        for register in sources {
            check_type(state, register, expected, loc, col);
        }
    }
    if let Some(register) = first(loc) {
        write(state, register, Value::of(output), matches!(output, Kind::Long | Kind::Double), loc, col);
    }
}

/// `initialState`. Parameters are laid out from the end of the register file.
fn initial_state(
    flow: &Flow<'_>,
    entry: &MethodEntry,
    parameters: &[String],
    register_count: u32,
) -> Result<State, Stop> {
    let mut registers = vec![Value::of(Kind::Uninitialized); register_count as usize];
    let parameter_count: u32 = parameters.iter().map(|p| if is_wide(p) { 2 } else { 1 }).sum::<u32>()
        + u32::from(entry.flags & 0x8 == 0);
    if parameter_count > register_count {
        return Err(problem(
            None,
            None,
            None,
            "REGISTER_LAYOUT_INVALID",
            format!("Parameter registers {parameter_count} exceed register count {register_count}."),
        ));
    }
    let mut register = (register_count - parameter_count) as usize;
    if entry.flags & 0x8 == 0 {
        registers[register] = Value::reference(Some(flow.class));
        register += 1;
    }
    for descriptor in parameters {
        let value = descriptor_type(descriptor);
        let wide = is_wide(descriptor);
        let high = match value.kind {
            Kind::Double => Kind::DoubleHigh,
            _ => Kind::LongHigh,
        };
        registers[register] = value;
        if wide {
            registers[register + 1] = Value::of(high);
        }
        register += if wide { 2 } else { 1 };
    }
    Ok(State { registers, pending: None })
}

/// `runTypeFlow`.
fn run_type_flow(
    flow: &Flow<'_>,
    located: &[Located],
    successors: &[Vec<usize>],
    initial: State,
    col: &mut Collector,
    deadline: &Deadline,
) -> Result<(), Abort> {
    if located.is_empty() {
        return Ok(());
    }
    let mut states: Vec<Option<State>> = vec![None; located.len()];
    states[0] = Some(initial);
    let mut queue: VecDeque<usize> = VecDeque::new();
    queue.push_back(0);
    let mut processed = 0usize;
    while let Some(index) = queue.pop_front() {
        if let Err(timeout) = deadline.check("running register type flow") {
            return Err(Abort::Timeout(timeout.0));
        }
        let before = processed;
        processed += 1;
        if before > MAX_FLOW_STATES {
            col.inconclusive(Diagnostic::global(
                "TYPE_FLOW_BOUNDED",
                "warning",
                "Type-flow state exploration reached the bounded verifier limit.",
            ));
            return Ok(());
        }
        let Some(state) = states[index].as_ref() else { continue };
        let next = flow.execute(&located[index], state, col)?;
        for successor in &successors[index] {
            let successor = *successor;
            let merged = match &states[successor] {
                None => Some(next.clone()),
                Some(existing) => {
                    let merged = merge_states(existing, &next);
                    (existing.pending != merged.pending || existing.registers != merged.registers).then_some(merged)
                }
            };
            if let Some(merged) = merged {
                states[successor] = Some(merged);
                queue.push_back(successor);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// verifyMethodBody
// ---------------------------------------------------------------------------------------------

/// The pool indices of a reference instruction, validated like `Reference.validateReference`.
fn validate_references(
    flow: &Flow<'_>,
    located: &[Located],
    col: &mut Collector,
    deadline: &Deadline,
) -> Result<(), Abort> {
    for item in located {
        if let Err(timeout) = deadline.check_every(item.index, "validating references") {
            return Err(Abort::Timeout(timeout.0));
        }
        if let Some(offset) = item.insn.bad_index_offset {
            return Err(Abort::Failure(small_uint_failure(offset)));
        }
        let Some(reference) = item.insn.reference else { continue };
        if reference.kind == ReferenceKind::None {
            continue;
        }
        if !flow.pool_ok(reference) {
            col.error(Diagnostic::new(
                "REFERENCE_INVALID",
                "error",
                Some(item.index),
                Some(item.offset),
                None,
                format!("{} contains an invalid reference: Invalid reference", item.name()),
            ));
        }
    }
    Ok(())
}

/// `verifyMethodBody`.
pub(super) fn verify_method_body(
    apk: &str,
    dex: &DexFile,
    class: &str,
    entry: &MethodEntry,
    deadline: &Deadline,
) -> Result<MethodResult, Abort> {
    let signature = entry.signature(dex);
    if !entry.has_bytecode() {
        return Ok(failure_result(
            apk,
            class,
            &signature,
            0,
            0,
            Diagnostic::global("NO_IMPLEMENTATION", "warning", "The method has no concrete DEX code item to verify."),
            Status::Inconclusive,
        ));
    }
    let buf = dex.raw_buffer().ok_or_else(|| internal("the DEX has no backing buffer"))?;
    let reader = Reader { buf };
    let code_off = entry.code_off as usize;
    let register_count = u32::from(reader.u16(code_off)?);
    let tries_size = reader.u16(code_off + 6)?;

    let mut collector = Collector::default();
    let located = match collect_instructions(&reader, code_off, register_count, deadline, &format!("{class}->{signature}")) {
        Ok(located) => located,
        Err(Stop::Inconclusive(diagnostic)) => {
            return Ok(failure_result(apk, class, &signature, 0, register_count, diagnostic, Status::Inconclusive));
        }
        Err(Stop::Problem(diagnostic)) => {
            return Ok(failure_result(apk, class, &signature, 0, register_count, diagnostic, Status::Invalid));
        }
        Err(Stop::Timeout(stage)) => {
            return Ok(timeout_result(apk, class, &signature, &stage, 0, register_count));
        }
        Err(Stop::Fail(failure)) => return Err(Abort::Failure(failure)),
    };
    if located.is_empty() {
        collector.inconclusive(Diagnostic::global(
            "EMPTY_CODE",
            "warning",
            "The method contains no executable instructions.",
        ));
    }

    let successors = match build_successors(&reader, &located, deadline) {
        Ok(successors) => successors,
        Err(Stop::Problem(diagnostic) | Stop::Inconclusive(diagnostic)) => {
            return Ok(failure_result(apk, class, &signature, located.len(), register_count, diagnostic, Status::Invalid));
        }
        Err(Stop::Timeout(stage)) => {
            return Ok(timeout_result(apk, class, &signature, &stage, located.len(), register_count));
        }
        Err(Stop::Fail(failure)) => return Err(Abort::Failure(failure)),
    };

    let id = dex.method_id(entry.method);
    let proto = dex.proto(id.proto);
    let parameters: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let flow = Flow { dex, class, return_type: dex.type_descriptor(proto.return_type).into_owned() };

    match validate_references(&flow, &located, &mut collector, deadline) {
        Ok(()) => {}
        Err(Abort::Timeout(stage)) => {
            return Ok(timeout_result(apk, class, &signature, &stage, located.len(), register_count));
        }
        Err(failure) => return Err(failure),
    }
    if tries_size > 0 {
        collector.inconclusive(Diagnostic::global(
            "EXCEPTION_FLOW_UNMODELED",
            "warning",
            "The method has exception handlers; handler register flow is not modeled by this pass.",
        ));
    }

    let initial = match initial_state(&flow, entry, &parameters, register_count) {
        Ok(state) => state,
        Err(Stop::Problem(diagnostic) | Stop::Inconclusive(diagnostic)) => {
            return Ok(failure_result(apk, class, &signature, located.len(), register_count, diagnostic, Status::Invalid));
        }
        Err(Stop::Timeout(stage)) => {
            return Ok(timeout_result(apk, class, &signature, &stage, located.len(), register_count));
        }
        Err(Stop::Fail(failure)) => return Err(Abort::Failure(failure)),
    };
    match run_type_flow(&flow, &located, &successors, initial, &mut collector, deadline) {
        Ok(()) => {}
        Err(Abort::Timeout(stage)) => {
            return Ok(timeout_result(apk, class, &signature, &stage, located.len(), register_count));
        }
        Err(failure) => return Err(failure),
    }

    let register_type_flow = !collector
        .inconclusive
        .iter()
        .any(|diagnostic| diagnostic.code == "UNSUPPORTED_OPCODE" || diagnostic.code == "EXCEPTION_FLOW_UNMODELED");
    let status = if !collector.errors.is_empty() {
        Status::Invalid
    } else if !collector.inconclusive.is_empty() {
        Status::Inconclusive
    } else {
        Status::Valid
    };
    let diagnostics: Vec<Diagnostic> =
        collector.errors.into_iter().chain(collector.inconclusive).take(MAX_DIAGNOSTICS).collect();
    if let Err(timeout) = deadline.check("finalizing method verification") {
        return Err(Abort::Timeout(timeout.0));
    }
    Ok(MethodResult {
        apk: apk.to_string(),
        class: class.to_string(),
        signature,
        status,
        valid: status == Status::Valid,
        instruction_count: located.len(),
        register_count,
        diagnostics,
        checks: [true, true, true, true, register_type_flow],
    })
}
