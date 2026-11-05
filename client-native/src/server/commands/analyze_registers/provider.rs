//! `RegisterProvider.kt` and `RegisterInsnMapper.kt`: the register-allocation compatibility provider.
//!
//! The provider scans forward from an instruction for registers that are written before they are read.
//! It is deliberately a faithful port of a quirky algorithm: the per-index cache holds the set that the
//! scan itself filled (not the merged result it returns), a cache hit during a cycle sees a partial set,
//! and a branch at instruction 0 is an error. The recursion follows the Kotlin one; its depth is capped and
//! a deeper method is answered by the JVM daemon.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::server::commands::cfg::Body;
use crate::server::wire::Failure;

const FOUR_BIT_LIMIT: u32 = 16;
/// Recursion depth beyond which the request is answered by the JVM daemon (its own stack decides there).
const MAX_SCAN_DEPTH: usize = 20_000;
/// Stack for the thread that runs the scan, sized for [`MAX_SCAN_DEPTH`] frames.
pub(super) const SCAN_STACK_BYTES: usize = 96 * 1024 * 1024;

/// `ProviderInsn`: the part of a decoded instruction the provider observes.
pub(super) struct ProviderInsn {
    pub is_return_or_throw: bool,
    pub is_switch: bool,
    pub is_goto: bool,
    pub is_conditional: bool,
    pub branch_offset: i32,
    pub code_units: i32,
    pub registers_used: Vec<u32>,
    pub write_register: Option<u32>,
    pub is_payload: bool,
}

/// `RegisterInsnMapper.toProviderInsns`.
pub(super) fn provider_insns(body: &Body) -> Vec<ProviderInsn> {
    (0..body.len())
        .map(|index| {
            let name = body.name(index);
            let is_goto = matches!(name, "GOTO" | "GOTO_16" | "GOTO_32");
            let is_conditional = matches!(
                name,
                "IF_EQ"
                    | "IF_NE"
                    | "IF_LT"
                    | "IF_GE"
                    | "IF_GT"
                    | "IF_LE"
                    | "IF_EQZ"
                    | "IF_NEZ"
                    | "IF_LTZ"
                    | "IF_GEZ"
                    | "IF_GTZ"
                    | "IF_LEZ"
            );
            let is_switch = matches!(name, "PACKED_SWITCH" | "SPARSE_SWITCH");
            let branch_offset = if is_goto || is_conditional {
                body.instruction(index).branch_offset().unwrap_or(0)
            } else if is_switch {
                match body.instruction(index) {
                    reseam_dex::Instruction::PackedSwitch { payload_offset, .. }
                    | reseam_dex::Instruction::SparseSwitch { payload_offset, .. } => *payload_offset,
                    _ => 0,
                }
            } else {
                0
            };
            // `Format.size / 2`; the payload formats have no size and count as one unit.
            let width = body.info(index).format.width() as i32;
            let registers_used = body.registers_of(index);
            let write_register = if is_write_opcode(name) { registers_used.first().copied() } else { None };
            ProviderInsn {
                is_return_or_throw: matches!(
                    name,
                    "RETURN_VOID" | "RETURN" | "RETURN_WIDE" | "RETURN_OBJECT" | "RETURN_VOID_NO_BARRIER" | "THROW"
                ),
                is_switch,
                is_goto,
                is_conditional,
                branch_offset,
                code_units: if width > 0 { width } else { 1 },
                registers_used,
                write_register,
                is_payload: body.is_payload(index),
            }
        })
        .collect()
}

/// `RegisterInsnMapper.WRITE_OPCODES`.
fn is_write_opcode(name: &str) -> bool {
    matches!(
        name,
        "ARRAY_LENGTH" | "INSTANCE_OF" | "NEW_INSTANCE" | "NEW_ARRAY" | "MOVE" | "MOVE_FROM16" | "MOVE_16"
            | "MOVE_WIDE" | "MOVE_WIDE_FROM16" | "MOVE_WIDE_16" | "MOVE_OBJECT" | "MOVE_OBJECT_FROM16"
            | "MOVE_OBJECT_16" | "MOVE_RESULT" | "MOVE_RESULT_WIDE" | "MOVE_RESULT_OBJECT" | "MOVE_EXCEPTION"
            | "CONST" | "CONST_4" | "CONST_16" | "CONST_HIGH16" | "CONST_WIDE_16" | "CONST_WIDE_32" | "CONST_WIDE"
            | "CONST_WIDE_HIGH16" | "CONST_STRING" | "CONST_STRING_JUMBO" | "CONST_CLASS" | "IGET" | "IGET_WIDE"
            | "IGET_OBJECT" | "IGET_BOOLEAN" | "IGET_BYTE" | "IGET_CHAR" | "IGET_SHORT" | "IGET_VOLATILE"
            | "IGET_WIDE_VOLATILE" | "IGET_OBJECT_VOLATILE" | "SGET" | "SGET_WIDE" | "SGET_OBJECT"
            | "SGET_BOOLEAN" | "SGET_BYTE" | "SGET_CHAR" | "SGET_SHORT" | "SGET_VOLATILE" | "SGET_WIDE_VOLATILE"
            | "SGET_OBJECT_VOLATILE" | "AGET" | "AGET_WIDE" | "AGET_OBJECT" | "AGET_BOOLEAN" | "AGET_BYTE"
            | "AGET_CHAR" | "AGET_SHORT" | "ADD_DOUBLE_2ADDR" | "ADD_DOUBLE" | "ADD_FLOAT_2ADDR" | "ADD_FLOAT"
            | "ADD_INT_2ADDR" | "ADD_INT_LIT8" | "ADD_INT" | "ADD_LONG_2ADDR" | "ADD_LONG" | "ADD_INT_LIT16"
            | "AND_INT_2ADDR" | "AND_INT_LIT8" | "AND_INT_LIT16" | "AND_INT" | "AND_LONG_2ADDR" | "AND_LONG"
            | "DIV_DOUBLE_2ADDR" | "DIV_DOUBLE" | "DIV_FLOAT_2ADDR" | "DIV_FLOAT" | "DIV_INT_2ADDR"
            | "DIV_INT_LIT16" | "DIV_INT_LIT8" | "DIV_INT" | "DIV_LONG_2ADDR" | "DIV_LONG" | "DOUBLE_TO_FLOAT"
            | "DOUBLE_TO_INT" | "DOUBLE_TO_LONG" | "FLOAT_TO_DOUBLE" | "FLOAT_TO_INT" | "FLOAT_TO_LONG"
            | "INT_TO_BYTE" | "INT_TO_CHAR" | "INT_TO_DOUBLE" | "INT_TO_FLOAT" | "INT_TO_LONG" | "INT_TO_SHORT"
            | "LONG_TO_DOUBLE" | "LONG_TO_FLOAT" | "LONG_TO_INT" | "MUL_DOUBLE_2ADDR" | "MUL_DOUBLE"
            | "MUL_FLOAT_2ADDR" | "MUL_FLOAT" | "MUL_INT_2ADDR" | "MUL_INT_LIT16" | "MUL_INT_LIT8" | "MUL_INT"
            | "MUL_LONG_2ADDR" | "MUL_LONG" | "NEG_DOUBLE" | "NEG_FLOAT" | "NEG_INT" | "NEG_LONG" | "NOT_INT"
            | "NOT_LONG" | "OR_INT_2ADDR" | "OR_INT_LIT16" | "OR_INT_LIT8" | "OR_INT" | "OR_LONG_2ADDR"
            | "OR_LONG" | "REM_DOUBLE_2ADDR" | "REM_DOUBLE" | "REM_FLOAT_2ADDR" | "REM_FLOAT" | "REM_INT_2ADDR"
            | "REM_INT_LIT16" | "REM_INT_LIT8" | "REM_INT" | "REM_LONG_2ADDR" | "REM_LONG" | "RSUB_INT_LIT8"
            | "RSUB_INT" | "SHL_INT_2ADDR" | "SHL_INT_LIT8" | "SHL_INT" | "SHL_LONG_2ADDR" | "SHL_LONG"
            | "SHR_INT_2ADDR" | "SHR_INT_LIT8" | "SHR_INT" | "SHR_LONG_2ADDR" | "SHR_LONG" | "SUB_DOUBLE_2ADDR"
            | "SUB_DOUBLE" | "SUB_FLOAT_2ADDR" | "SUB_FLOAT" | "SUB_INT_2ADDR" | "SUB_INT" | "SUB_LONG_2ADDR"
            | "SUB_LONG" | "USHR_INT_2ADDR" | "USHR_INT_LIT8" | "USHR_INT" | "USHR_LONG_2ADDR" | "USHR_LONG"
            | "XOR_INT_2ADDR" | "XOR_INT_LIT16" | "XOR_INT_LIT8" | "XOR_INT" | "XOR_LONG_2ADDR" | "XOR_LONG"
    )
}

/// A provider exception (`RegisterProviderException`).
#[derive(Clone)]
struct ProviderException {
    kind: &'static str,
    message: String,
}

impl ProviderException {
    fn state(message: String) -> Self {
        Self { kind: "IllegalStateException", message }
    }

    fn argument(message: String) -> Self {
        Self { kind: "IllegalArgumentException", message }
    }

    fn to_json(&self) -> Value {
        json!({"type": self.kind, "message": self.message})
    }
}

/// One simulated `getFreeRegister4Bit` call.
struct Pop {
    register: Option<u32>,
    accepted: bool,
    exception: Option<ProviderException>,
}

impl Pop {
    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("api".into(), json!("getFreeRegister4Bit"));
        map.insert("register".into(), json!(self.register));
        map.insert("accepted".into(), json!(self.accepted));
        if let Some(exception) = &self.exception {
            map.insert("exception".into(), exception.to_json());
        }
        Value::Object(map)
    }
}

/// `RegisterProviderResult`.
pub(super) struct ProviderResult {
    requested_count: i32,
    candidate_queue: Vec<u32>,
    pops: Vec<Pop>,
    allocated: Vec<u32>,
    threshold_4bit_count: usize,
    constructor_ok: bool,
    exception: Option<ProviderException>,
    status: &'static str,
}

impl ProviderResult {
    fn failed(requested_count: i32, exception: ProviderException) -> Self {
        Self {
            requested_count,
            candidate_queue: Vec::new(),
            pops: Vec::new(),
            allocated: Vec::new(),
            threshold_4bit_count: 0,
            constructor_ok: false,
            exception: Some(exception),
            status: "CONSTRUCTOR_FAILED",
        }
    }

    /// `RegisterProviderResult.toMap()`.
    pub(super) fn to_json(&self) -> Value {
        let mut constructor = Map::new();
        constructor.insert("status".into(), json!(if self.constructor_ok { "SUCCESS" } else { "FAILED" }));
        constructor.insert("candidate_queue".into(), json!(self.candidate_queue));
        if !self.constructor_ok
            && let Some(exception) = &self.exception
        {
            constructor.insert("exception".into(), exception.to_json());
        }
        json!({
            "requested_count": self.requested_count,
            "threshold_4bit_count": self.threshold_4bit_count,
            "constructor": Value::Object(constructor),
            "pops": self.pops.iter().map(Pop::to_json).collect::<Vec<_>>(),
            "allocated_registers": self.allocated,
            "status": self.status,
        })
    }
}

/// An insertion-ordered set of registers (`LinkedHashSet<Int>`).
#[derive(Default)]
struct OrderedSet {
    order: Vec<u32>,
    members: HashSet<u32>,
    four_bit: usize,
}

impl OrderedSet {
    fn add(&mut self, register: u32) {
        if self.members.insert(register) {
            self.order.push(register);
            if register < FOUR_BIT_LIMIT {
                self.four_bit += 1;
            }
        }
    }
}

enum ScanError {
    /// A Kotlin `RuntimeException` the provider reports as a construction failure.
    Provider(ProviderException),
    /// Recursion deeper than the native scan supports.
    TooDeep,
}

impl From<ProviderException> for ScanError {
    fn from(value: ProviderException) -> Self {
        ScanError::Provider(value)
    }
}

struct Search<'a> {
    register_count: u32,
    insns: &'a [ProviderInsn],
    requested_count: i32,
    offsets: Vec<i32>,
    index_by_offset: HashMap<i32, usize>,
    label: &'a str,
    /// `foundFreeRegistersAtIndex`: instruction index to an entry of `sets`.
    cache: HashMap<usize, usize>,
    sets: Vec<OrderedSet>,
    depth: usize,
}

impl Search<'_> {
    fn scan(&mut self, start: usize, current_depth: u32, used: &HashSet<u32>) -> Result<Vec<u32>, ScanError> {
        if start >= self.insns.len() {
            return Err(ProviderException::state(format!(
                "startIndex out of bounds: {start} methodInstructionCount: {}",
                self.insns.len()
            ))
            .into());
        }
        if let Some(cached) = self.cache.get(&start) {
            return Ok(self.sets[*cached].order.iter().copied().filter(|register| !used.contains(register)).collect());
        }
        if self.depth >= MAX_SCAN_DEPTH {
            return Err(ScanError::TooDeep);
        }
        self.depth += 1;
        let result = self.scan_body(start, current_depth, used);
        self.depth -= 1;
        result
    }

    fn scan_body(&mut self, start: usize, current_depth: u32, used: &HashSet<u32>) -> Result<Vec<u32>, ScanError> {
        let set_id = self.sets.len();
        self.sets.push(OrderedSet::default());
        self.cache.insert(start, set_id);
        let mut used_for_path = used.clone();
        let insns = self.insns;

        for index in start..insns.len() {
            let instruction = &insns[index];
            if let Some(write) = instruction.write_register
                && !used_for_path.contains(&write)
                && instruction.registers_used.iter().filter(|register| **register == write).count() <= 1
            {
                self.sets[set_id].add(write);
                if current_depth == 0 && self.sets[set_id].four_bit as i64 >= i64::from(self.requested_count) {
                    return Ok(self.sets[set_id].order.clone());
                }
            }
            used_for_path.extend(instruction.registers_used.iter().copied());

            if instruction.is_return_or_throw {
                for register in 0..self.register_count {
                    if !used_for_path.contains(&register) {
                        self.sets[set_id].add(register);
                    }
                }
                return Ok(self.sets[set_id].order.clone());
            }
            if instruction.is_switch {
                return Ok(self.sets[set_id].order.clone());
            }
            if instruction.is_goto {
                let target = self.resolve_branch_target(index)?;
                let scanned = self.scan(target, current_depth, &used_for_path)?;
                return Ok(merge(&self.sets[set_id].order, &scanned));
            }
            if instruction.is_conditional {
                let target = self.resolve_branch_target(index)?;
                let branch = self.scan(target, current_depth + 1, &used_for_path)?;
                let fall_through = self.scan(index + 1, current_depth + 1, &used_for_path)?;
                let fall_through: HashSet<u32> = fall_through.into_iter().collect();
                let mut intersection = OrderedSet::default();
                for register in branch {
                    if fall_through.contains(&register) {
                        intersection.add(register);
                    }
                }
                return Ok(merge(&self.sets[set_id].order, &intersection.order));
            }
        }
        Err(ProviderException::argument(format!("Start index is outside normal control flow: {start}")).into())
    }

    fn resolve_branch_target(&self, index: usize) -> Result<usize, ProviderException> {
        if !(index > 0 && index < self.offsets.len()) {
            return Err(ProviderException::state(format!("Invalid index: {index}")));
        }
        let target = self.offsets[index].wrapping_add(self.insns[index].branch_offset);
        self.index_by_offset.get(&target).copied().ok_or_else(|| {
            ProviderException::argument(format!(
                "Could not find exact instruction offset for method: {} at offset: {target}. Please file a bug report",
                self.label
            ))
        })
    }
}

fn merge(first: &[u32], second: &[u32]) -> Vec<u32> {
    let mut merged = OrderedSet::default();
    for register in first.iter().chain(second) {
        merged.add(*register);
    }
    merged.order
}

/// `RegisterProvider.emulate`. `Err` (a forward) means the scan nested deeper than the native stack allows.
pub(super) fn emulate(
    register_count: u32,
    insns: &[ProviderInsn],
    start_index: usize,
    requested_count: i32,
    exclude_registers: &[u32],
    method_label: &str,
) -> Result<ProviderResult, Failure> {
    if start_index >= insns.len() {
        return Ok(ProviderResult::failed(
            requested_count,
            ProviderException::state(format!(
                "startIndex out of bounds: {start_index} methodInstructionCount: {}",
                insns.len()
            )),
        ));
    }

    let mut offsets = vec![-1i32; insns.len()];
    let mut index_by_offset = HashMap::new();
    let mut current = 0i32;
    for (index, instruction) in insns.iter().enumerate() {
        if !instruction.is_payload {
            offsets[index] = current;
            index_by_offset.entry(current).or_insert(index);
            current = current.wrapping_add(if instruction.code_units > 0 { instruction.code_units } else { 1 });
        }
    }
    let mut search = Search {
        register_count,
        insns,
        requested_count,
        offsets,
        index_by_offset,
        label: method_label,
        cache: HashMap::new(),
        sets: Vec::new(),
        depth: 0,
    };
    let used: HashSet<u32> = exclude_registers.iter().copied().collect();
    let discovered = match search.scan(start_index, 0, &used) {
        Ok(discovered) => discovered,
        // The JVM overflows its stack here (an `Error`, not a `RuntimeException`), which no handler catches.
        Err(ScanError::TooDeep) => {
            return Err(crate::server::commands::disasm::internal_error("stack overflow while scanning register flow"));
        }
        Err(ScanError::Provider(exception)) => return Ok(ProviderResult::failed(requested_count, exception)),
    };
    if discovered.is_empty() {
        let excluded: Vec<String> = exclude_registers.iter().map(u32::to_string).collect();
        return Ok(ProviderResult::failed(
            requested_count,
            ProviderException::argument(format!(
                "Could not find a free register from startIndex: {start_index} excluding: [{}]",
                excluded.join(", ")
            )),
        ));
    }

    let mut queue: Vec<u32> = discovered.iter().copied().filter(|register| *register < FOUR_BIT_LIMIT).collect();
    queue.extend(discovered.iter().copied().filter(|register| *register >= FOUR_BIT_LIMIT));
    let threshold = queue.iter().filter(|register| **register < FOUR_BIT_LIMIT).count();

    let mut remaining = queue.iter().copied();
    let mut pops = Vec::new();
    let mut allocated = Vec::new();
    let mut direct: Option<ProviderException> = None;
    for _ in 0..requested_count {
        let Some(register) = remaining.next() else {
            let failure = ProviderException::state("No free registers available".to_string());
            pops.push(Pop { register: None, accepted: false, exception: Some(failure.clone()) });
            direct = Some(failure);
            break;
        };
        allocated.push(register);
        if register >= FOUR_BIT_LIMIT {
            let failure = ProviderException::state(format!("Lowest free register is: {register}"));
            pops.push(Pop { register: Some(register), accepted: false, exception: Some(failure.clone()) });
            direct = Some(failure);
            break;
        }
        pops.push(Pop { register: Some(register), accepted: true, exception: None });
    }
    Ok(ProviderResult {
        requested_count,
        candidate_queue: queue,
        pops,
        allocated,
        threshold_4bit_count: threshold,
        constructor_ok: true,
        status: if direct.is_none() { "SUCCESS" } else { "ALLOCATION_FAILED" },
        exception: direct,
    })
}
