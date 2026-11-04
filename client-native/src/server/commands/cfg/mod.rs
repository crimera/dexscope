//! The conservative control-flow graph and backwards liveness that dexscope's own analyses share.
//!
//! Ports `SoundCfgMapper.kt` and `SoundLiveness.kt`. Neither uses dexlib2's `MethodAnalyzer`: the
//! mapper turns a method body into [`SoundInsn`] records (semantic def/use register words, wide
//! register pairs, successor indices) and [`analyze`] runs a converging backwards fixpoint over them.
//! `trace_arg` and `ctor_fields` use it today; `analyze_registers` will reuse it.
//!
//! The Kotlin code reads dexlib2 instruction objects decoded with `Opcodes.getDefault()` (API 20).
//! Here an instruction is a reseam [`Instruction`] paired with its API-20 [`OpcodeInfo`] ([`Body`]),
//! so opcode names, formats, and the dexlib2 `Opcode` flags match what the JVM sees. A body holding
//! an opcode that the API-20 table decodes differently from reseam (0xe3-0xff, or an undecodable
//! byte) cannot be reproduced, and [`Body::new`] answers `Failure::forward_to_jvm`.
//!
//! Register numbers are `u32` (Kotlin `Int`), so the high word of a wide pair at v65535 is still
//! representable.

#![allow(dead_code)]

mod liveness;
mod mapper;

#[allow(unused_imports)]
pub(crate) use liveness::{
    LiveSets, SoundFormatCheck, SoundResult, SoundSafeAt, analyze, classify_format, live_sets,
};
#[allow(unused_imports)]
pub(crate) use mapper::{
    SoundCfgMapping, SoundInsn, to_sound_insns, to_sound_insns_with_formats, wide_value_starts,
};

use reseam_dex::{CodeItem, DexFile, Instruction, MethodIdx, TypeIdx};

use super::opcodes::{self, Format, OpcodeInfo};
use crate::server::wire::Failure;

/// The pool lookups the mapper needs from a DEX file. `DexFile` implements it; tests stub it.
pub(crate) trait Pools {
    /// The parameter type descriptors of the method a method reference names.
    fn method_params(&self, method: MethodIdx) -> Vec<String>;
    /// The descriptor of a type pool entry.
    fn type_descriptor(&self, ty: TypeIdx) -> String;
}

impl Pools for DexFile {
    fn method_params(&self, method: MethodIdx) -> Vec<String> {
        let id = self.method_id(method);
        let proto = self.proto(id.proto);
        proto.parameters.iter().map(|ty| DexFile::type_descriptor(self, *ty).into_owned()).collect()
    }

    fn type_descriptor(&self, ty: TypeIdx) -> String {
        DexFile::type_descriptor(self, ty).into_owned()
    }
}

/// A method body as dexlib2 would present it: instructions in code order (payloads included), each
/// with its API-20 opcode record and its code-unit offset.
pub(crate) struct Body<'a> {
    code: &'a CodeItem,
    infos: Vec<&'static OpcodeInfo>,
    offsets: Vec<u32>,
}

impl<'a> Body<'a> {
    /// Pairs every instruction with its dexlib2 opcode record. Answers `forward_to_jvm` when an
    /// instruction decodes differently under the API-20 table (the ODEX range 0xe3-0xff or an
    /// unknown byte), or when the offsets overflow.
    pub(crate) fn new(code: &'a CodeItem) -> Result<Self, Failure> {
        let instructions = code.instructions();
        let mut infos = Vec::with_capacity(instructions.len());
        let mut offsets = Vec::with_capacity(instructions.len());
        let mut offset: u32 = 0;
        for instruction in instructions {
            let op = instruction.opcode().ok_or_else(Failure::forward_to_jvm)?;
            if (0xe3..0x100).contains(&op) {
                return Err(Failure::forward_to_jvm());
            }
            let info = opcodes::dexlib2_opcode_info(op).ok_or_else(Failure::forward_to_jvm)?;
            infos.push(info);
            offsets.push(offset);
            offset = offset.checked_add(instruction.code_units()).ok_or_else(Failure::forward_to_jvm)?;
        }
        Ok(Self { code, infos, offsets })
    }

    pub(crate) fn code(&self) -> &'a CodeItem {
        self.code
    }

    /// `implementation.registerCount`.
    pub(crate) fn register_count(&self) -> u32 {
        u32::from(self.code.registers_size())
    }

    pub(crate) fn len(&self) -> usize {
        self.infos.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.infos.is_empty()
    }

    pub(crate) fn instruction(&self, index: usize) -> &'a Instruction {
        &self.code.instructions()[index]
    }

    pub(crate) fn info(&self, index: usize) -> &'static OpcodeInfo {
        self.infos[index]
    }

    /// dexlib2's `Opcode` constant name, as `opcode.toString()` and `normalizedOpcodeName()` give it.
    pub(crate) fn name(&self, index: usize) -> &'static str {
        self.infos[index].name
    }

    /// The code-unit offset of each instruction, in instruction order.
    pub(crate) fn offsets(&self) -> &[u32] {
        &self.offsets
    }

    pub(crate) fn offset(&self, index: usize) -> u32 {
        self.offsets[index]
    }

    /// The index of the instruction that starts at `offset`.
    pub(crate) fn index_at_offset(&self, offset: i64) -> Option<usize> {
        let offset = u32::try_from(offset).ok()?;
        self.offsets.binary_search(&offset).ok()
    }

    /// `instruction.opcode.format.isPayloadFormat`.
    pub(crate) fn is_payload(&self, index: usize) -> bool {
        matches!(
            self.infos[index].format,
            Format::ArrayPayload | Format::PackedSwitchPayload | Format::SparseSwitchPayload
        )
    }

    /// `instruction is TwoRegisterInstruction` (which includes the three-register formats).
    pub(crate) fn is_two_register(&self, index: usize) -> bool {
        matches!(
            self.infos[index].format,
            Format::F12x
                | Format::F22b
                | Format::F22c
                | Format::F22cs
                | Format::F22s
                | Format::F22t
                | Format::F22x
                | Format::F23x
                | Format::F32x
        )
    }

    /// `SoundCfgMapper.registersOf`: the operand registers in encoding order, then an invoke's
    /// argument registers (an invoke has no operand registers of its own).
    pub(crate) fn registers_of(&self, index: usize) -> Vec<u32> {
        self.instruction(index).registers_used().iter().map(|register| u32::from(*register)).collect()
    }

    /// `opcode.setsRegister()`.
    pub(crate) fn sets_register(&self, index: usize) -> bool {
        sets_register(self.name(index))
    }

    /// `opcode.setsWideRegister()`.
    pub(crate) fn sets_wide_register(&self, index: usize) -> bool {
        sets_wide_register(self.name(index))
    }
}

/// `Opcode.setsWideRegister()`, dumped from dexlib2 3.0.10.
pub(crate) fn sets_wide_register(name: &str) -> bool {
    matches!(
        name,
        "MOVE_WIDE"
            | "MOVE_WIDE_FROM16"
            | "MOVE_WIDE_16"
            | "MOVE_RESULT_WIDE"
            | "CONST_WIDE_16"
            | "CONST_WIDE_32"
            | "CONST_WIDE"
            | "CONST_WIDE_HIGH16"
            | "AGET_WIDE"
            | "IGET_WIDE"
            | "SGET_WIDE"
            | "NEG_LONG"
            | "NOT_LONG"
            | "NEG_DOUBLE"
            | "INT_TO_LONG"
            | "INT_TO_DOUBLE"
            | "LONG_TO_DOUBLE"
            | "FLOAT_TO_LONG"
            | "FLOAT_TO_DOUBLE"
            | "DOUBLE_TO_LONG"
            | "ADD_LONG"
            | "SUB_LONG"
            | "MUL_LONG"
            | "DIV_LONG"
            | "REM_LONG"
            | "AND_LONG"
            | "OR_LONG"
            | "XOR_LONG"
            | "SHL_LONG"
            | "SHR_LONG"
            | "USHR_LONG"
            | "ADD_DOUBLE"
            | "SUB_DOUBLE"
            | "MUL_DOUBLE"
            | "DIV_DOUBLE"
            | "REM_DOUBLE"
            | "ADD_LONG_2ADDR"
            | "SUB_LONG_2ADDR"
            | "MUL_LONG_2ADDR"
            | "DIV_LONG_2ADDR"
            | "REM_LONG_2ADDR"
            | "AND_LONG_2ADDR"
            | "OR_LONG_2ADDR"
            | "XOR_LONG_2ADDR"
            | "SHL_LONG_2ADDR"
            | "SHR_LONG_2ADDR"
            | "USHR_LONG_2ADDR"
            | "ADD_DOUBLE_2ADDR"
            | "SUB_DOUBLE_2ADDR"
            | "MUL_DOUBLE_2ADDR"
            | "DIV_DOUBLE_2ADDR"
            | "REM_DOUBLE_2ADDR"
            | "IGET_WIDE_VOLATILE"
            | "SGET_WIDE_VOLATILE"
            | "IGET_WIDE_QUICK"
    )
}

/// `Opcode.setsRegister()`, dumped from dexlib2 3.0.10: every opcode except the ones listed here.
pub(crate) fn sets_register(name: &str) -> bool {
    !matches!(
        name,
        "NOP"
            | "RETURN_VOID"
            | "RETURN"
            | "RETURN_WIDE"
            | "RETURN_OBJECT"
            | "MONITOR_ENTER"
            | "MONITOR_EXIT"
            | "FILLED_NEW_ARRAY"
            | "FILLED_NEW_ARRAY_RANGE"
            | "FILL_ARRAY_DATA"
            | "THROW"
            | "GOTO"
            | "GOTO_16"
            | "GOTO_32"
            | "PACKED_SWITCH"
            | "SPARSE_SWITCH"
            | "IF_EQ"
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
            | "APUT"
            | "APUT_WIDE"
            | "APUT_OBJECT"
            | "APUT_BOOLEAN"
            | "APUT_BYTE"
            | "APUT_CHAR"
            | "APUT_SHORT"
            | "IPUT"
            | "IPUT_WIDE"
            | "IPUT_OBJECT"
            | "IPUT_BOOLEAN"
            | "IPUT_BYTE"
            | "IPUT_CHAR"
            | "IPUT_SHORT"
            | "SPUT"
            | "SPUT_WIDE"
            | "SPUT_OBJECT"
            | "SPUT_BOOLEAN"
            | "SPUT_BYTE"
            | "SPUT_CHAR"
            | "SPUT_SHORT"
            | "INVOKE_VIRTUAL"
            | "INVOKE_SUPER"
            | "INVOKE_DIRECT"
            | "INVOKE_STATIC"
            | "INVOKE_INTERFACE"
            | "INVOKE_VIRTUAL_RANGE"
            | "INVOKE_SUPER_RANGE"
            | "INVOKE_DIRECT_RANGE"
            | "INVOKE_STATIC_RANGE"
            | "INVOKE_INTERFACE_RANGE"
            | "IPUT_VOLATILE"
            | "SPUT_VOLATILE"
            | "IPUT_WIDE_VOLATILE"
            | "SPUT_WIDE_VOLATILE"
            | "THROW_VERIFICATION_ERROR"
            | "EXECUTE_INLINE"
            | "EXECUTE_INLINE_RANGE"
            | "INVOKE_DIRECT_EMPTY"
            | "INVOKE_OBJECT_INIT_RANGE"
            | "RETURN_VOID_BARRIER"
            | "RETURN_VOID_NO_BARRIER"
            | "IPUT_QUICK"
            | "IPUT_WIDE_QUICK"
            | "IPUT_OBJECT_QUICK"
            | "IPUT_BOOLEAN_QUICK"
            | "IPUT_BYTE_QUICK"
            | "IPUT_CHAR_QUICK"
            | "IPUT_SHORT_QUICK"
            | "INVOKE_VIRTUAL_QUICK"
            | "INVOKE_VIRTUAL_QUICK_RANGE"
            | "INVOKE_SUPER_QUICK"
            | "INVOKE_SUPER_QUICK_RANGE"
            | "IPUT_OBJECT_VOLATILE"
            | "SPUT_OBJECT_VOLATILE"
            | "PACKED_SWITCH_PAYLOAD"
            | "SPARSE_SWITCH_PAYLOAD"
            | "ARRAY_PAYLOAD"
            | "INVOKE_POLYMORPHIC"
            | "INVOKE_POLYMORPHIC_RANGE"
            | "INVOKE_CUSTOM"
            | "INVOKE_CUSTOM_RANGE"
    )
}

/// `Format.name` of dexlib2's `Format` enum, as `SoundCfgMapping.formats` records it.
pub(crate) fn format_name(format: Format) -> &'static str {
    match format {
        Format::ArrayPayload => "ArrayPayload",
        Format::F10t => "Format10t",
        Format::F10x => "Format10x",
        Format::F11n => "Format11n",
        Format::F11x => "Format11x",
        Format::F12x => "Format12x",
        Format::F20bc => "Format20bc",
        Format::F20t => "Format20t",
        Format::F21c => "Format21c",
        Format::F21ih => "Format21ih",
        Format::F21lh => "Format21lh",
        Format::F21s => "Format21s",
        Format::F21t => "Format21t",
        Format::F22b => "Format22b",
        Format::F22c => "Format22c",
        Format::F22cs => "Format22cs",
        Format::F22s => "Format22s",
        Format::F22t => "Format22t",
        Format::F22x => "Format22x",
        Format::F23x => "Format23x",
        Format::F30t => "Format30t",
        Format::F31c => "Format31c",
        Format::F31i => "Format31i",
        Format::F31t => "Format31t",
        Format::F32x => "Format32x",
        Format::F35c => "Format35c",
        Format::F35mi => "Format35mi",
        Format::F35ms => "Format35ms",
        Format::F3rc => "Format3rc",
        Format::F3rmi => "Format3rmi",
        Format::F3rms => "Format3rms",
        Format::F45cc => "Format45cc",
        Format::F4rcc => "Format4rcc",
        Format::F51l => "Format51l",
        Format::PackedSwitchPayload => "PackedSwitchPayload",
        Format::SparseSwitchPayload => "SparseSwitchPayload",
    }
}

#[cfg(test)]
mod tests;
