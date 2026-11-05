//! The instruction decoder `VerifyBytecode.kt` relies on: dexlib2's `DexBackedInstruction.readFrom`
//! over the raw code item, with the formats exposing the same operand views as dexlib2's interfaces.
//!
//! Unlike the inspect decoder this one never fails on a width or register problem: it only reports
//! what dexlib2 would hand to the verifier (the verifier turns widths and registers into
//! diagnostics itself). A pool index above `i32::MAX` is reported with dexlib2's own text. A read past
//! the DEX buffer is `INTERNAL_ERROR` like the JVM's uncaught `ArrayIndexOutOfBoundsException`; the text
//! is `Index N out of bounds for length L`, which is Java's wording for the first byte past the end but
//! may name a different byte than dexlib2's multi-byte read would.
//!
//! INTENTIONAL DIVERGENCE FROM THE JVM: 0xfa-0xff decode as `invoke-polymorphic(/range)`,
//! `invoke-custom(/range)`, `const-method-handle` and `const-method-type` (see `opcodes.rs`).

use super::super::opcodes::{Format, OpcodeInfo, ReferenceKind, dexlib2_opcode_info};
use crate::server::wire::Failure;

/// The register operands of an instruction, as dexlib2's register interfaces expose them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    None,
    One(u32),
    Two(u32, u32),
    Three(u32, u32, u32),
    /// `FiveRegisterInstruction`: the register count (0..=15 on the wire) and registers C..G.
    Five { count: u8, regs: [u32; 5] },
    /// `RegisterRangeInstruction`.
    Range { start: u32, count: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Literal {
    Narrow(i32),
    Wide(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ref {
    pub kind: ReferenceKind,
    pub index: u32,
}

/// Payload pseudo-instructions. Only the header is read; element data is read on demand.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Payload {
    None,
    Array { width: u16 },
    /// `position` is the start of the payload instruction.
    Packed { count: u16, position: usize },
    Sparse { count: u16, position: usize },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct VInsn {
    pub info: &'static OpcodeInfo,
    /// `instruction.codeUnits`, as Java `int` arithmetic gives it.
    pub units: i32,
    pub shape: Shape,
    pub literal: Option<Literal>,
    /// `OffsetInstruction.codeOffset`.
    pub branch: Option<i32>,
    /// `ReferenceInstruction.reference`.
    pub reference: Option<Ref>,
    pub payload: Payload,
    /// dexlib2 `UnknownInstruction` (opcode `nop`, one code unit).
    pub unknown: bool,
    /// The buffer offset of a pool index that `readSmallUint` rejects (above `i32::MAX`); reading the
    /// instruction's reference throws there.
    pub bad_index_offset: Option<usize>,
    /// The text of the exception dexlib2 throws while reading this instruction (`Could not walk the
    /// instruction stream: ...`).
    pub walk_error: Option<WalkError>,
}

/// An exception dexlib2 throws while reading an instruction.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WalkError {
    SmallUint(usize),
    ArrayOverflow,
}

impl WalkError {
    pub(crate) fn message(self) -> String {
        match self {
            WalkError::SmallUint(offset) => {
                format!("Encountered small uint that is out of range at offset 0x{offset:x}")
            }
            WalkError::ArrayOverflow => "Invalid array-payload instruction: element width*count overflows".to_string(),
        }
    }
}

/// An uncaught JVM exception: `INTERNAL_ERROR` with status 500.
pub(crate) fn internal(message: &str) -> Failure {
    let message: String = message.chars().take(500).collect();
    Failure::new(
        "INTERNAL_ERROR",
        format!("Request failed unexpectedly: {message}"),
        "Retry the request; if it persists, inspect the daemon log.",
    )
    .status(500)
}

/// `Math.addExact` and friends on an offset that overflows.
pub(crate) fn overflow() -> Failure {
    internal("integer overflow")
}

/// The failure dexlib2's `readSmallUint` raises for a pool index above `i32::MAX`.
pub(crate) fn small_uint_failure(offset: usize) -> Failure {
    Failure::new(
        "INTERNAL_ERROR",
        format!("Request failed unexpectedly: Encountered small uint that is out of range at offset 0x{offset:x}"),
        "Retry the request; if it persists, inspect the daemon log.",
    )
    .status(500)
}

impl VInsn {
    pub(crate) fn is_payload(&self) -> bool {
        matches!(self.payload, Payload::Array { .. } | Payload::Packed { .. } | Payload::Sparse { .. })
    }
}

/// Bounds-checked little-endian reads; a read past the buffer is the JVM's `ArrayIndexOutOfBoundsException`.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    pub buf: &'a [u8],
}

impl Reader<'_> {
    fn bytes(&self, position: usize, len: usize) -> Result<&[u8], Failure> {
        let out_of_bounds = || internal(&format!("Index {} out of bounds for length {}", position.max(self.buf.len()), self.buf.len()));
        let end = position.checked_add(len).ok_or_else(out_of_bounds)?;
        self.buf.get(position..end).ok_or_else(out_of_bounds)
    }

    pub(crate) fn u8(&self, position: usize) -> Result<u8, Failure> {
        Ok(self.bytes(position, 1)?[0])
    }

    fn i8(&self, position: usize) -> Result<i8, Failure> {
        Ok(self.u8(position)? as i8)
    }

    pub(crate) fn u16(&self, position: usize) -> Result<u16, Failure> {
        let b = self.bytes(position, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn i16(&self, position: usize) -> Result<i16, Failure> {
        Ok(self.u16(position)? as i16)
    }

    pub(crate) fn i32(&self, position: usize) -> Result<i32, Failure> {
        let b = self.bytes(position, 4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u32(&self, position: usize) -> Result<u32, Failure> {
        Ok(self.i32(position)? as u32)
    }

    fn i64(&self, position: usize) -> Result<i64, Failure> {
        let b = self.bytes(position, 8)?;
        Ok(i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

/// The NOP record, which `UnknownInstruction.opcode` reports.
fn nop() -> &'static OpcodeInfo {
    dexlib2_opcode_info(0).unwrap_or_else(|| unreachable!("the API-20 table decodes 0x0000 as nop"))
}

/// `DexBackedInstruction.readFrom` at `position`.
pub(crate) fn decode_one(reader: &Reader<'_>, position: usize) -> Result<VInsn, Failure> {
    let unit = reader.u16(position)?;
    let value = if unit & 0xff == 0 { unit } else { unit & 0xff };
    let Some(info) = dexlib2_opcode_info(value) else {
        return Ok(VInsn {
            info: nop(),
            units: 1,
            shape: Shape::None,
            literal: None,
            branch: None,
            reference: None,
            payload: Payload::None,
            unknown: true,
            bad_index_offset: None,
            walk_error: None,
        });
    };
    let mut insn = VInsn {
        info,
        units: 0,
        shape: Shape::None,
        literal: None,
        branch: None,
        reference: None,
        payload: Payload::None,
        unknown: false,
        bad_index_offset: None,
        walk_error: None,
    };
    let b1 = || reader.u8(position + 1);
    let pair = |byte: u8| (u32::from(byte & 0xf), u32::from(byte >> 4));
    let reference = |index: u32| Some(Ref { kind: info.reference, index });
    match info.format {
        Format::F10x => {}
        Format::F10t => insn.branch = Some(i32::from(reader.i8(position + 1)?)),
        Format::F11n => {
            let byte = b1()?;
            insn.shape = Shape::One(u32::from(byte & 0xf));
            insn.literal = Some(Literal::Narrow(i32::from((byte as i8) >> 4)));
        }
        Format::F11x => insn.shape = Shape::One(u32::from(b1()?)),
        Format::F12x => {
            let (a, b) = pair(b1()?);
            insn.shape = Shape::Two(a, b);
        }
        Format::F20bc => {
            // `Instruction20bc`: the reference type is the top two bits of the second byte, plus one.
            let kind = match b1()? >> 6 {
                0 => ReferenceKind::Type,
                1 => ReferenceKind::Field,
                2 => ReferenceKind::Method,
                _ => ReferenceKind::MethodProto,
            };
            insn.reference = Some(Ref { kind, index: u32::from(reader.u16(position + 2)?) });
        }
        Format::F45cc => {
            // `Instruction45cc`: five-register layout, the method at +2, the prototype at +6.
            let byte = b1()?;
            let count = byte >> 4;
            let nibbles = reader.u16(position + 4)?;
            let regs = [
                u32::from(nibbles & 0xf),
                u32::from((nibbles >> 4) & 0xf),
                u32::from((nibbles >> 8) & 0xf),
                u32::from((nibbles >> 12) & 0xf),
                u32::from(byte & 0xf),
            ];
            insn.shape = Shape::Five { count, regs };
            insn.reference = reference(u32::from(reader.u16(position + 2)?));
            reader.u16(position + 6)?;
        }
        Format::F4rcc => {
            insn.shape = Shape::Range { start: u32::from(reader.u16(position + 4)?), count: u32::from(b1()?) };
            insn.reference = reference(u32::from(reader.u16(position + 2)?));
            reader.u16(position + 6)?;
        }
        Format::F20t => insn.branch = Some(i32::from(reader.i16(position + 2)?)),
        Format::F21c => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.reference = reference(u32::from(reader.u16(position + 2)?));
        }
        Format::F21ih => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?) << 16));
        }
        Format::F21lh => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.literal = Some(Literal::Wide(i64::from(reader.i16(position + 2)?) << 48));
        }
        Format::F21s => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?)));
        }
        Format::F21t => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.branch = Some(i32::from(reader.i16(position + 2)?));
        }
        Format::F22b => {
            insn.shape = Shape::Two(u32::from(b1()?), u32::from(reader.u8(position + 2)?));
            insn.literal = Some(Literal::Narrow(i32::from(reader.i8(position + 3)?)));
        }
        Format::F22c => {
            let (a, b) = pair(b1()?);
            insn.shape = Shape::Two(a, b);
            insn.reference = reference(u32::from(reader.u16(position + 2)?));
        }
        Format::F22cs => {
            let (a, b) = pair(b1()?);
            insn.shape = Shape::Two(a, b);
        }
        Format::F22s => {
            let (a, b) = pair(b1()?);
            insn.shape = Shape::Two(a, b);
            insn.literal = Some(Literal::Narrow(i32::from(reader.i16(position + 2)?)));
        }
        Format::F22t => {
            let (a, b) = pair(b1()?);
            insn.shape = Shape::Two(a, b);
            insn.branch = Some(i32::from(reader.i16(position + 2)?));
        }
        Format::F22x => insn.shape = Shape::Two(u32::from(b1()?), u32::from(reader.u16(position + 2)?)),
        Format::F23x => {
            insn.shape = Shape::Three(
                u32::from(b1()?),
                u32::from(reader.u8(position + 2)?),
                u32::from(reader.u8(position + 3)?),
            );
        }
        Format::F30t => insn.branch = Some(reader.i32(position + 2)?),
        Format::F31c => {
            insn.shape = Shape::One(u32::from(b1()?));
            let index = reader.u32(position + 2)?;
            if index > i32::MAX as u32 {
                insn.bad_index_offset = Some(position + 2);
            } else {
                insn.reference = reference(index);
            }
        }
        Format::F31i => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.literal = Some(Literal::Narrow(reader.i32(position + 2)?));
        }
        Format::F31t => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.branch = Some(reader.i32(position + 2)?);
        }
        Format::F32x => {
            insn.shape = Shape::Two(u32::from(reader.u16(position + 2)?), u32::from(reader.u16(position + 4)?));
        }
        Format::F35c | Format::F35mi | Format::F35ms => {
            let byte = b1()?;
            let count = byte >> 4;
            let nibbles = reader.u16(position + 4)?;
            let regs = [
                u32::from(nibbles & 0xf),
                u32::from((nibbles >> 4) & 0xf),
                u32::from((nibbles >> 8) & 0xf),
                u32::from((nibbles >> 12) & 0xf),
                u32::from(byte & 0xf),
            ];
            insn.shape = Shape::Five { count, regs };
            if info.format == Format::F35c {
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
            } else {
                reader.u16(position + 2)?;
            }
        }
        Format::F3rc | Format::F3rmi | Format::F3rms => {
            insn.shape = Shape::Range { start: u32::from(reader.u16(position + 4)?), count: u32::from(b1()?) };
            if info.format == Format::F3rc {
                insn.reference = reference(u32::from(reader.u16(position + 2)?));
            } else {
                reader.u16(position + 2)?;
            }
        }
        Format::F51l => {
            insn.shape = Shape::One(u32::from(b1()?));
            insn.literal = Some(Literal::Wide(reader.i64(position + 2)?));
        }
        Format::PackedSwitchPayload => {
            let count = reader.u16(position + 2)?;
            insn.payload = Payload::Packed { count, position };
            insn.units = 4 + i32::from(count) * 2;
        }
        Format::SparseSwitchPayload => {
            let count = reader.u16(position + 2)?;
            insn.payload = Payload::Sparse { count, position };
            insn.units = 2 + i32::from(count) * 4;
        }
        Format::ArrayPayload => {
            // `DexBackedArrayPayload`: width 0 reads as width 1 with no elements; otherwise the count is
            // a small uint and `width * count` must fit an `int`.
            let raw_width = reader.u16(position + 2)?;
            let (width, count) = if raw_width == 0 {
                (1u16, 0u32)
            } else {
                let raw_count = reader.u32(position + 4)?;
                if raw_count > i32::MAX as u32 {
                    insn.walk_error = Some(WalkError::SmallUint(position + 4));
                    return Ok(insn);
                }
                if u64::from(raw_width) * u64::from(raw_count) > i32::MAX as u64 {
                    insn.walk_error = Some(WalkError::ArrayOverflow);
                    return Ok(insn);
                }
                (raw_width, raw_count)
            };
            insn.payload = Payload::Array { width };
            let data = (i32::from(width) * count as i32 + 1) / 2;
            insn.units = 4i32.wrapping_add(data);
        }
    }
    if insn.units == 0 {
        insn.units = info.format.width() as i32;
    }
    Ok(insn)
}

/// The relative target offsets of a switch payload, in element order (`element.offset`).
pub(crate) fn switch_offsets(reader: &Reader<'_>, payload: Payload) -> Result<Vec<i32>, Failure> {
    match payload {
        Payload::Packed { count, position } => {
            (0..usize::from(count)).map(|element| reader.i32(position + 8 + element * 4)).collect()
        }
        Payload::Sparse { count, position } => {
            let base = position + 4 + usize::from(count) * 4;
            (0..usize::from(count)).map(|element| reader.i32(base + element * 4)).collect()
        }
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(words: &[u16]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn invoke_polymorphic_is_decoded_as_its_real_form() {
        // invoke-polymorphic {v0, v1}, method@5, proto@3
        let buf = units(&[0x20fa, 0x0005, 0x0010, 0x0003]);
        let insn = decode_one(&Reader { buf: &buf }, 0).unwrap();
        assert_eq!(insn.info.smali, "invoke-polymorphic");
        assert_eq!(insn.units, 4);
        assert!(matches!(insn.shape, Shape::Five { count: 2, regs } if regs[0] == 0 && regs[1] == 1));
        assert_eq!(insn.reference, Some(Ref { kind: ReferenceKind::Method, index: 5 }));
        // invoke-polymorphic/range {v2 .. v4}, method@7, proto@1
        let buf = units(&[0x03fb, 0x0007, 0x0002, 0x0001]);
        let insn = decode_one(&Reader { buf: &buf }, 0).unwrap();
        assert_eq!(insn.info.smali, "invoke-polymorphic/range");
        assert!(matches!(insn.shape, Shape::Range { start: 2, count: 3 }));
    }

    #[test]
    fn a_read_past_the_buffer_is_an_internal_error() {
        let buf = units(&[0x0014]);
        let failure = decode_one(&Reader { buf: &buf }, 0).unwrap_err();
        assert_eq!(failure.code, "INTERNAL_ERROR");
        assert_eq!(failure.status, 500);
    }
}
