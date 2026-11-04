//! `SoundCfgMapper.kt`: the conservative semantic CFG consumed by liveness.

use std::collections::BTreeSet;

use reseam_dex::Instruction;

use super::{Body, Pools, format_name};

/// The dexlib2-free instruction view consumed by liveness (`SoundInsn`).
///
/// Register numbers in `def` and `use_` are semantic register words. A wide operand is described in
/// `wide_pairs` so that, when either word is present in a definition or use, both participate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SoundInsn {
    pub def: BTreeSet<u32>,
    pub use_: BTreeSet<u32>,
    /// Successor instruction indices in insertion order, without duplicates.
    pub successors: Vec<usize>,
    /// Wide pairs in insertion order, without duplicates.
    pub wide_pairs: Vec<(u32, u32)>,
}

/// The instructions and their dexlib2 `Format` names (`SoundCfgMapping`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SoundCfgMapping {
    pub insns: Vec<SoundInsn>,
    pub formats: Vec<&'static str>,
}

impl SoundCfgMapping {
    pub(crate) fn format_of(&self, index: usize) -> &'static str {
        self.formats[index]
    }
}

/// `toSoundInsns`. `Err` carries the message of the exception Kotlin throws for malformed branches.
pub(crate) fn to_sound_insns(body: &Body, pools: &dyn Pools) -> Result<Vec<SoundInsn>, String> {
    to_sound_insns_with_formats(body, pools).map(|mapping| mapping.insns)
}

/// `toSoundInsnsWithFormats`: successors for normal and exceptional flow, plus semantic def/use.
pub(crate) fn to_sound_insns_with_formats(body: &Body, pools: &dyn Pools) -> Result<SoundCfgMapping, String> {
    let count = body.len();
    if count == 0 {
        return Ok(SoundCfgMapping::default());
    }
    let mut successors: Vec<Vec<usize>> = vec![Vec::new(); count];
    for index in 0..count {
        let name = body.name(index);
        if body.is_payload(index) || is_return(name) || name == "THROW" {
            continue;
        }
        if is_goto(name) {
            let relative = body.instruction(index).branch_offset().unwrap_or(0);
            push_unique(&mut successors[index], normal_target(body, index, relative)?);
        } else if is_conditional(name) {
            let relative = body.instruction(index).branch_offset().unwrap_or(0);
            push_unique(&mut successors[index], normal_target(body, index, relative)?);
            if let Some(next) = next_normal_index(body, index) {
                push_unique(&mut successors[index], next);
            }
        } else if is_switch(name) {
            for target in switch_targets(body, index)? {
                push_unique(&mut successors[index], target);
            }
        } else if let Some(next) = next_normal_index(body, index) {
            push_unique(&mut successors[index], next);
        }
    }
    add_exceptional_edges(body, &mut successors);

    let mut insns = Vec::with_capacity(count);
    for (index, successors) in successors.into_iter().enumerate() {
        let (def, use_, wide_pairs) = semantic_use_def(body, pools, index);
        insns.push(SoundInsn { def, use_, successors, wide_pairs });
    }
    let formats = (0..count).map(|index| format_name(body.info(index).format)).collect();
    Ok(SoundCfgMapping { insns, formats })
}

fn push_unique(list: &mut Vec<usize>, value: usize) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// `Math.addExact(offsets[index], relative)` followed by the offset lookup.
fn target_offset(body: &Body, index: usize, relative: i32) -> Result<i32, String> {
    let base = i32::try_from(body.offset(index)).map_err(|_| "integer overflow".to_string())?;
    base.checked_add(relative).ok_or_else(|| "integer overflow".to_string())
}

fn normal_target(body: &Body, index: usize, relative: i32) -> Result<usize, String> {
    let target = target_offset(body, index, relative)?;
    body.index_at_offset(i64::from(target))
        .ok_or_else(|| format!("No instruction at code-unit offset {target}"))
}

fn switch_targets(body: &Body, index: usize) -> Result<Vec<usize>, String> {
    let payload_relative = match body.instruction(index) {
        Instruction::PackedSwitch { payload_offset, .. } | Instruction::SparseSwitch { payload_offset, .. } => {
            *payload_offset
        }
        _ => 0,
    };
    let payload_offset = target_offset(body, index, payload_relative)?;
    let payload_index = body
        .index_at_offset(i64::from(payload_offset))
        .ok_or_else(|| format!("No switch payload at code-unit offset {payload_offset}"))?;
    let elements: Vec<i32> = match body.instruction(payload_index) {
        Instruction::PackedSwitchPayload(data) => data.targets.clone(),
        Instruction::SparseSwitchPayload(data) => data.keys_and_targets.iter().map(|(_, target)| *target).collect(),
        _ => {
            return Err(format!(
                "Switch at index {index} targets {}, not a switch payload",
                body.info(payload_index).smali
            ));
        }
    };
    let mut result = Vec::new();
    if let Some(next) = next_normal_index(body, index) {
        push_unique(&mut result, next);
    }
    for element in elements {
        let target_offset = target_offset(body, index, element)?;
        let target = body
            .index_at_offset(i64::from(target_offset))
            .ok_or_else(|| format!("No switch case at code-unit offset {target_offset}"))?;
        if body.is_payload(target) {
            return Err(format!("Switch case targets payload index {target}"));
        }
        push_unique(&mut result, target);
    }
    Ok(result)
}

/// The next instruction after `index` that is not a payload.
fn next_normal_index(body: &Body, index: usize) -> Option<usize> {
    let mut next = index + 1;
    while next < body.len() && body.is_payload(next) {
        next += 1;
    }
    (next < body.len()).then_some(next)
}

/// Every instruction inside a try range may transfer to each of its handlers.
fn add_exceptional_edges(body: &Body, successors: &mut [Vec<usize>]) {
    let code = body.code();
    for item in code.tries() {
        let start = i64::from(item.start_addr);
        let end = start + i64::from(item.insn_count);
        let Some(handler) = code.catch_handlers().get(item.handler_idx) else {
            continue;
        };
        let addresses = handler.typed_catches.iter().map(|catch| catch.addr).chain(handler.catch_all_addr);
        let handlers: Vec<usize> = addresses.filter_map(|address| body.index_at_offset(i64::from(address))).collect();
        if handlers.is_empty() {
            continue;
        }
        let offsets = body.offsets();
        let first = offsets.partition_point(|offset| i64::from(*offset) < start);
        let last = offsets.partition_point(|offset| i64::from(*offset) < end);
        for list in &mut successors[first..last] {
            for handler in &handlers {
                push_unique(list, *handler);
            }
        }
    }
}

fn is_return(name: &str) -> bool {
    matches!(
        name,
        "RETURN_VOID" | "RETURN_VOID_BARRIER" | "RETURN_VOID_NO_BARRIER" | "RETURN" | "RETURN_WIDE" | "RETURN_OBJECT"
    )
}

fn is_goto(name: &str) -> bool {
    matches!(name, "GOTO" | "GOTO_16" | "GOTO_32")
}

fn is_conditional(name: &str) -> bool {
    matches!(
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
    )
}

fn is_switch(name: &str) -> bool {
    matches!(name, "PACKED_SWITCH" | "SPARSE_SWITCH")
}

fn add_words(target: &mut BTreeSet<u32>, start: u32, width: u32) {
    for word in 0..width {
        target.insert(start + word);
    }
}

fn add_wide_pair(start: u32, pairs: &mut Vec<(u32, u32)>, target: &mut BTreeSet<u32>) {
    let pair = (start, start + 1);
    if !pairs.contains(&pair) {
        pairs.push(pair);
    }
    target.insert(pair.0);
    target.insert(pair.1);
}

/// `semanticUseDef`: the register words an instruction defines and uses, and its wide pairs.
fn semantic_use_def(body: &Body, pools: &dyn Pools, index: usize) -> (BTreeSet<u32>, BTreeSet<u32>, Vec<(u32, u32)>) {
    let registers = body.registers_of(index);
    let definition_width = if body.sets_wide_register(index) {
        2
    } else if body.sets_register(index) {
        1
    } else {
        0
    };
    let mut definitions = BTreeSet::new();
    let mut uses: BTreeSet<u32> = registers.iter().copied().collect();
    let mut wide_pairs = Vec::new();
    let destination = registers.first().copied();

    if let Some(destination) = destination
        && definition_width > 0
    {
        add_words(&mut definitions, destination, definition_width);
        for word in &definitions {
            uses.remove(word);
        }
    }

    let name = body.name(index);
    if name.ends_with("_2ADDR") || name == "CHECK_CAST" {
        if let Some(destination) = destination {
            uses.insert(destination);
        }
    }

    if definition_width == 2
        && let Some(destination) = destination
    {
        add_wide_pair(destination, &mut wide_pairs, &mut definitions);
    }

    for start in wide_source_starts(body, pools, index, &registers) {
        add_wide_pair(start, &mut wide_pairs, &mut uses);
    }
    (definitions, uses, wide_pairs)
}

/// `wideValueStarts`: the first register of each wide value an instruction reads.
pub(crate) fn wide_value_starts(body: &Body, pools: &dyn Pools, index: usize) -> Vec<u32> {
    wide_source_starts(body, pools, index, &body.registers_of(index))
}

fn wide_source_starts(body: &Body, pools: &dyn Pools, index: usize, registers: &[u32]) -> Vec<u32> {
    let name = body.name(index);
    let indexed = |indices: &[usize]| -> Vec<u32> { indices.iter().filter_map(|i| registers.get(*i).copied()).collect() };
    let two_addr = name.ends_with("_2ADDR");
    match name {
        "MOVE_WIDE" | "MOVE_WIDE_FROM16" | "MOVE_WIDE_16" => indexed(&[1]),
        "RETURN_WIDE" => indexed(&[0]),
        "APUT_WIDE" | "IPUT_WIDE" | "SPUT_WIDE" => indexed(&[0]),
        "CMP_LONG" | "CMPL_DOUBLE" | "CMPG_DOUBLE" => indexed(&[1, 2]),
        "SHL_LONG" | "SHL_LONG_2ADDR" | "SHR_LONG" | "SHR_LONG_2ADDR" | "USHR_LONG" | "USHR_LONG_2ADDR" => {
            if two_addr { indexed(&[0]) } else { indexed(&[1]) }
        }
        "ADD_DOUBLE" | "ADD_DOUBLE_2ADDR" | "ADD_LONG" | "ADD_LONG_2ADDR" | "AND_LONG" | "AND_LONG_2ADDR"
        | "DIV_DOUBLE" | "DIV_DOUBLE_2ADDR" | "DIV_LONG" | "DIV_LONG_2ADDR" | "MUL_DOUBLE" | "MUL_DOUBLE_2ADDR"
        | "MUL_LONG" | "MUL_LONG_2ADDR" | "OR_LONG" | "OR_LONG_2ADDR" | "REM_DOUBLE" | "REM_DOUBLE_2ADDR"
        | "REM_LONG" | "REM_LONG_2ADDR" | "SUB_DOUBLE" | "SUB_DOUBLE_2ADDR" | "SUB_LONG" | "SUB_LONG_2ADDR"
        | "XOR_LONG" | "XOR_LONG_2ADDR" => {
            if two_addr { indexed(&[0, 1]) } else { indexed(&[1, 2]) }
        }
        "NEG_DOUBLE" | "NEG_LONG" | "NOT_LONG" => indexed(&[1]),
        "DOUBLE_TO_FLOAT" | "DOUBLE_TO_INT" | "DOUBLE_TO_LONG" | "LONG_TO_DOUBLE" | "LONG_TO_FLOAT"
        | "LONG_TO_INT" => indexed(&[1]),
        "FILLED_NEW_ARRAY" | "FILLED_NEW_ARRAY_RANGE" => {
            let wide_array = body
                .instruction(index)
                .type_ref()
                .map(|ty| pools.type_descriptor(ty))
                .is_some_and(|ty| ty == "[J" || ty == "[D");
            if wide_array {
                registers.iter().enumerate().filter(|(i, _)| i % 2 == 0).map(|(_, register)| *register).collect()
            } else {
                Vec::new()
            }
        }
        _ if name.starts_with("INVOKE_") => invoke_wide_sources(body, pools, index, registers),
        _ => Vec::new(),
    }
}

/// The first register of each `long` or `double` argument of an invoke.
fn invoke_wide_sources(body: &Body, pools: &dyn Pools, index: usize, registers: &[u32]) -> Vec<u32> {
    let Some(method) = body.instruction(index).method_ref() else {
        return Vec::new();
    };
    let parameter_types = pools.method_params(method);
    let name = body.name(index);
    let mut cursor = if matches!(name, "INVOKE_STATIC" | "INVOKE_STATIC_RANGE") { 0 } else { 1 };
    let mut result = Vec::new();
    for parameter_type in &parameter_types {
        let wide = parameter_type == "J" || parameter_type == "D";
        if wide && let Some(start) = registers.get(cursor) {
            result.push(*start);
        }
        cursor += if wide { 2 } else { 1 };
    }
    result
}
