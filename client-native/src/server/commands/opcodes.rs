//! The dexlib2 `Opcode` table, as the Kotlin daemon sees it.
//!
//! `DexRepository` reads DEX with `Opcodes.getDefault()`, which is `forApi(20)` in
//! smali-dexlib2 3.0.10. That table decodes the ODEX-only range (0xe3-0xfd) as
//! ODEX names, leaves 0xfe and 0xff undecodable, and is what `dexlib2_opcode_name`
//! answers. Filters are validated against every `Opcode` constant, whatever API
//! level it belongs to, so `is_dexlib2_opcode_name` uses the full list.
//!
//! INTENTIONAL DIVERGENCE FROM THE JVM: bytes 0xfa-0xff decode as their real DEX 038+ forms
//! (`invoke-polymorphic`, `invoke-polymorphic/range`, `invoke-custom`, `invoke-custom/range`,
//! `const-method-handle`, `const-method-type`). dexlib2's API-20 table reads them as the ODEX ops
//! `invoke-super-quick` and friends (0xfe/0xff undecodable), which is wrong for every DEX produced
//! since Android 8. The ODEX entries keep their rows but no longer have a byte value.
//!
//! Generated from `Opcode.values()` (ordinal, name, API-20 value, format, reference
//! type). Names are dexlib2's, which differ from reseam's (`CONST_4`, not `CONST4`).

#![allow(dead_code)]

/// `com.android.tools.smali.dexlib2.Format` constants that carry operands or a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    ArrayPayload,
    F10t,
    F10x,
    F11n,
    F11x,
    F12x,
    F20bc,
    F20t,
    F21c,
    F21ih,
    F21lh,
    F21s,
    F21t,
    F22b,
    F22c,
    F22cs,
    F22s,
    F22t,
    F22x,
    F23x,
    F30t,
    F31c,
    F31i,
    F31t,
    F32x,
    F35c,
    F35mi,
    F35ms,
    F3rc,
    F3rmi,
    F3rms,
    F45cc,
    F4rcc,
    F51l,
    PackedSwitchPayload,
    SparseSwitchPayload,
}

/// `ReferenceType` constants: the kind of pool index an instruction carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReferenceKind {
    None,
    String,
    Type,
    Field,
    Method,
    MethodProto,
    CallSite,
    MethodHandle,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpcodeInfo {
    pub name: &'static str,
    /// The public `name` field of dexlib2 `Opcode` (the smali spelling, e.g. `invoke-virtual/range`). Kotlin prints this, lowercased.
    pub smali: &'static str,
    /// The byte (or payload pseudo-opcode) under `Opcodes.getDefault()`, if that table decodes it.
    pub value: Option<u16>,
    pub format: Format,
    pub reference: ReferenceKind,
}

impl Format {
    /// Width in 16-bit code units for fixed-size formats. Payloads return 0; their size comes from the data.
    pub(crate) fn width(self) -> usize {
        match self {
            Self::F10x | Self::F10t | Self::F11n | Self::F11x | Self::F12x => 1,
            Self::F20t | Self::F20bc | Self::F21c | Self::F21ih | Self::F21lh | Self::F21s | Self::F21t
            | Self::F22b | Self::F22c | Self::F22cs | Self::F22s | Self::F22t | Self::F22x | Self::F23x => 2,
            Self::F30t | Self::F31c | Self::F31i | Self::F31t | Self::F32x | Self::F35c | Self::F35mi
            | Self::F35ms | Self::F3rc | Self::F3rmi | Self::F3rms => 3,
            Self::F45cc | Self::F4rcc => 4,
            Self::F51l => 5,
            Self::PackedSwitchPayload | Self::SparseSwitchPayload | Self::ArrayPayload => 0,
        }
    }
}

/// `Opcode.values()`, in ordinal order.
pub(crate) static OPCODES: [OpcodeInfo; 264] = [
    OpcodeInfo { name: "NOP", smali: "nop", value: Some(0x0000), format: Format::F10x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE", smali: "move", value: Some(0x0001), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_FROM16", smali: "move/from16", value: Some(0x0002), format: Format::F22x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_16", smali: "move/16", value: Some(0x0003), format: Format::F32x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_WIDE", smali: "move-wide", value: Some(0x0004), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_WIDE_FROM16", smali: "move-wide/from16", value: Some(0x0005), format: Format::F22x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_WIDE_16", smali: "move-wide/16", value: Some(0x0006), format: Format::F32x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_OBJECT", smali: "move-object", value: Some(0x0007), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_OBJECT_FROM16", smali: "move-object/from16", value: Some(0x0008), format: Format::F22x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_OBJECT_16", smali: "move-object/16", value: Some(0x0009), format: Format::F32x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_RESULT", smali: "move-result", value: Some(0x000a), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_RESULT_WIDE", smali: "move-result-wide", value: Some(0x000b), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_RESULT_OBJECT", smali: "move-result-object", value: Some(0x000c), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MOVE_EXCEPTION", smali: "move-exception", value: Some(0x000d), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "RETURN_VOID", smali: "return-void", value: Some(0x000e), format: Format::F10x, reference: ReferenceKind::None },
    OpcodeInfo { name: "RETURN", smali: "return", value: Some(0x000f), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "RETURN_WIDE", smali: "return-wide", value: Some(0x0010), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "RETURN_OBJECT", smali: "return-object", value: Some(0x0011), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_4", smali: "const/4", value: Some(0x0012), format: Format::F11n, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_16", smali: "const/16", value: Some(0x0013), format: Format::F21s, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST", smali: "const", value: Some(0x0014), format: Format::F31i, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_HIGH16", smali: "const/high16", value: Some(0x0015), format: Format::F21ih, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_WIDE_16", smali: "const-wide/16", value: Some(0x0016), format: Format::F21s, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_WIDE_32", smali: "const-wide/32", value: Some(0x0017), format: Format::F31i, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_WIDE", smali: "const-wide", value: Some(0x0018), format: Format::F51l, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_WIDE_HIGH16", smali: "const-wide/high16", value: Some(0x0019), format: Format::F21lh, reference: ReferenceKind::None },
    OpcodeInfo { name: "CONST_STRING", smali: "const-string", value: Some(0x001a), format: Format::F21c, reference: ReferenceKind::String },
    OpcodeInfo { name: "CONST_STRING_JUMBO", smali: "const-string/jumbo", value: Some(0x001b), format: Format::F31c, reference: ReferenceKind::String },
    OpcodeInfo { name: "CONST_CLASS", smali: "const-class", value: Some(0x001c), format: Format::F21c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "MONITOR_ENTER", smali: "monitor-enter", value: Some(0x001d), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MONITOR_EXIT", smali: "monitor-exit", value: Some(0x001e), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CHECK_CAST", smali: "check-cast", value: Some(0x001f), format: Format::F21c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "INSTANCE_OF", smali: "instance-of", value: Some(0x0020), format: Format::F22c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "ARRAY_LENGTH", smali: "array-length", value: Some(0x0021), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NEW_INSTANCE", smali: "new-instance", value: Some(0x0022), format: Format::F21c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "NEW_ARRAY", smali: "new-array", value: Some(0x0023), format: Format::F22c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "FILLED_NEW_ARRAY", smali: "filled-new-array", value: Some(0x0024), format: Format::F35c, reference: ReferenceKind::Type },
    OpcodeInfo { name: "FILLED_NEW_ARRAY_RANGE", smali: "filled-new-array/range", value: Some(0x0025), format: Format::F3rc, reference: ReferenceKind::Type },
    OpcodeInfo { name: "FILL_ARRAY_DATA", smali: "fill-array-data", value: Some(0x0026), format: Format::F31t, reference: ReferenceKind::None },
    OpcodeInfo { name: "THROW", smali: "throw", value: Some(0x0027), format: Format::F11x, reference: ReferenceKind::None },
    OpcodeInfo { name: "GOTO", smali: "goto", value: Some(0x0028), format: Format::F10t, reference: ReferenceKind::None },
    OpcodeInfo { name: "GOTO_16", smali: "goto/16", value: Some(0x0029), format: Format::F20t, reference: ReferenceKind::None },
    OpcodeInfo { name: "GOTO_32", smali: "goto/32", value: Some(0x002a), format: Format::F30t, reference: ReferenceKind::None },
    OpcodeInfo { name: "PACKED_SWITCH", smali: "packed-switch", value: Some(0x002b), format: Format::F31t, reference: ReferenceKind::None },
    OpcodeInfo { name: "SPARSE_SWITCH", smali: "sparse-switch", value: Some(0x002c), format: Format::F31t, reference: ReferenceKind::None },
    OpcodeInfo { name: "CMPL_FLOAT", smali: "cmpl-float", value: Some(0x002d), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CMPG_FLOAT", smali: "cmpg-float", value: Some(0x002e), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CMPL_DOUBLE", smali: "cmpl-double", value: Some(0x002f), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CMPG_DOUBLE", smali: "cmpg-double", value: Some(0x0030), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "CMP_LONG", smali: "cmp-long", value: Some(0x0031), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_EQ", smali: "if-eq", value: Some(0x0032), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_NE", smali: "if-ne", value: Some(0x0033), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_LT", smali: "if-lt", value: Some(0x0034), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_GE", smali: "if-ge", value: Some(0x0035), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_GT", smali: "if-gt", value: Some(0x0036), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_LE", smali: "if-le", value: Some(0x0037), format: Format::F22t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_EQZ", smali: "if-eqz", value: Some(0x0038), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_NEZ", smali: "if-nez", value: Some(0x0039), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_LTZ", smali: "if-ltz", value: Some(0x003a), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_GEZ", smali: "if-gez", value: Some(0x003b), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_GTZ", smali: "if-gtz", value: Some(0x003c), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "IF_LEZ", smali: "if-lez", value: Some(0x003d), format: Format::F21t, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET", smali: "aget", value: Some(0x0044), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_WIDE", smali: "aget-wide", value: Some(0x0045), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_OBJECT", smali: "aget-object", value: Some(0x0046), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_BOOLEAN", smali: "aget-boolean", value: Some(0x0047), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_BYTE", smali: "aget-byte", value: Some(0x0048), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_CHAR", smali: "aget-char", value: Some(0x0049), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AGET_SHORT", smali: "aget-short", value: Some(0x004a), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT", smali: "aput", value: Some(0x004b), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_WIDE", smali: "aput-wide", value: Some(0x004c), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_OBJECT", smali: "aput-object", value: Some(0x004d), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_BOOLEAN", smali: "aput-boolean", value: Some(0x004e), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_BYTE", smali: "aput-byte", value: Some(0x004f), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_CHAR", smali: "aput-char", value: Some(0x0050), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "APUT_SHORT", smali: "aput-short", value: Some(0x0051), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET", smali: "iget", value: Some(0x0052), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_WIDE", smali: "iget-wide", value: Some(0x0053), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_OBJECT", smali: "iget-object", value: Some(0x0054), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_BOOLEAN", smali: "iget-boolean", value: Some(0x0055), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_BYTE", smali: "iget-byte", value: Some(0x0056), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_CHAR", smali: "iget-char", value: Some(0x0057), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_SHORT", smali: "iget-short", value: Some(0x0058), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT", smali: "iput", value: Some(0x0059), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_WIDE", smali: "iput-wide", value: Some(0x005a), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_OBJECT", smali: "iput-object", value: Some(0x005b), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_BOOLEAN", smali: "iput-boolean", value: Some(0x005c), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_BYTE", smali: "iput-byte", value: Some(0x005d), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_CHAR", smali: "iput-char", value: Some(0x005e), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_SHORT", smali: "iput-short", value: Some(0x005f), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET", smali: "sget", value: Some(0x0060), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_WIDE", smali: "sget-wide", value: Some(0x0061), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_OBJECT", smali: "sget-object", value: Some(0x0062), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_BOOLEAN", smali: "sget-boolean", value: Some(0x0063), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_BYTE", smali: "sget-byte", value: Some(0x0064), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_CHAR", smali: "sget-char", value: Some(0x0065), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_SHORT", smali: "sget-short", value: Some(0x0066), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT", smali: "sput", value: Some(0x0067), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_WIDE", smali: "sput-wide", value: Some(0x0068), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_OBJECT", smali: "sput-object", value: Some(0x0069), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_BOOLEAN", smali: "sput-boolean", value: Some(0x006a), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_BYTE", smali: "sput-byte", value: Some(0x006b), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_CHAR", smali: "sput-char", value: Some(0x006c), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_SHORT", smali: "sput-short", value: Some(0x006d), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "INVOKE_VIRTUAL", smali: "invoke-virtual", value: Some(0x006e), format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_SUPER", smali: "invoke-super", value: Some(0x006f), format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_DIRECT", smali: "invoke-direct", value: Some(0x0070), format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_STATIC", smali: "invoke-static", value: Some(0x0071), format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_INTERFACE", smali: "invoke-interface", value: Some(0x0072), format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_VIRTUAL_RANGE", smali: "invoke-virtual/range", value: Some(0x0074), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_SUPER_RANGE", smali: "invoke-super/range", value: Some(0x0075), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_DIRECT_RANGE", smali: "invoke-direct/range", value: Some(0x0076), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_STATIC_RANGE", smali: "invoke-static/range", value: Some(0x0077), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_INTERFACE_RANGE", smali: "invoke-interface/range", value: Some(0x0078), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "NEG_INT", smali: "neg-int", value: Some(0x007b), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NOT_INT", smali: "not-int", value: Some(0x007c), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NEG_LONG", smali: "neg-long", value: Some(0x007d), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NOT_LONG", smali: "not-long", value: Some(0x007e), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NEG_FLOAT", smali: "neg-float", value: Some(0x007f), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "NEG_DOUBLE", smali: "neg-double", value: Some(0x0080), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_LONG", smali: "int-to-long", value: Some(0x0081), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_FLOAT", smali: "int-to-float", value: Some(0x0082), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_DOUBLE", smali: "int-to-double", value: Some(0x0083), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "LONG_TO_INT", smali: "long-to-int", value: Some(0x0084), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "LONG_TO_FLOAT", smali: "long-to-float", value: Some(0x0085), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "LONG_TO_DOUBLE", smali: "long-to-double", value: Some(0x0086), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "FLOAT_TO_INT", smali: "float-to-int", value: Some(0x0087), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "FLOAT_TO_LONG", smali: "float-to-long", value: Some(0x0088), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "FLOAT_TO_DOUBLE", smali: "float-to-double", value: Some(0x0089), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DOUBLE_TO_INT", smali: "double-to-int", value: Some(0x008a), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DOUBLE_TO_LONG", smali: "double-to-long", value: Some(0x008b), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DOUBLE_TO_FLOAT", smali: "double-to-float", value: Some(0x008c), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_BYTE", smali: "int-to-byte", value: Some(0x008d), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_CHAR", smali: "int-to-char", value: Some(0x008e), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "INT_TO_SHORT", smali: "int-to-short", value: Some(0x008f), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_INT", smali: "add-int", value: Some(0x0090), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_INT", smali: "sub-int", value: Some(0x0091), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_INT", smali: "mul-int", value: Some(0x0092), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_INT", smali: "div-int", value: Some(0x0093), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_INT", smali: "rem-int", value: Some(0x0094), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_INT", smali: "and-int", value: Some(0x0095), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_INT", smali: "or-int", value: Some(0x0096), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_INT", smali: "xor-int", value: Some(0x0097), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHL_INT", smali: "shl-int", value: Some(0x0098), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHR_INT", smali: "shr-int", value: Some(0x0099), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "USHR_INT", smali: "ushr-int", value: Some(0x009a), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_LONG", smali: "add-long", value: Some(0x009b), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_LONG", smali: "sub-long", value: Some(0x009c), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_LONG", smali: "mul-long", value: Some(0x009d), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_LONG", smali: "div-long", value: Some(0x009e), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_LONG", smali: "rem-long", value: Some(0x009f), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_LONG", smali: "and-long", value: Some(0x00a0), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_LONG", smali: "or-long", value: Some(0x00a1), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_LONG", smali: "xor-long", value: Some(0x00a2), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHL_LONG", smali: "shl-long", value: Some(0x00a3), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHR_LONG", smali: "shr-long", value: Some(0x00a4), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "USHR_LONG", smali: "ushr-long", value: Some(0x00a5), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_FLOAT", smali: "add-float", value: Some(0x00a6), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_FLOAT", smali: "sub-float", value: Some(0x00a7), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_FLOAT", smali: "mul-float", value: Some(0x00a8), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_FLOAT", smali: "div-float", value: Some(0x00a9), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_FLOAT", smali: "rem-float", value: Some(0x00aa), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_DOUBLE", smali: "add-double", value: Some(0x00ab), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_DOUBLE", smali: "sub-double", value: Some(0x00ac), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_DOUBLE", smali: "mul-double", value: Some(0x00ad), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_DOUBLE", smali: "div-double", value: Some(0x00ae), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_DOUBLE", smali: "rem-double", value: Some(0x00af), format: Format::F23x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_INT_2ADDR", smali: "add-int/2addr", value: Some(0x00b0), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_INT_2ADDR", smali: "sub-int/2addr", value: Some(0x00b1), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_INT_2ADDR", smali: "mul-int/2addr", value: Some(0x00b2), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_INT_2ADDR", smali: "div-int/2addr", value: Some(0x00b3), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_INT_2ADDR", smali: "rem-int/2addr", value: Some(0x00b4), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_INT_2ADDR", smali: "and-int/2addr", value: Some(0x00b5), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_INT_2ADDR", smali: "or-int/2addr", value: Some(0x00b6), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_INT_2ADDR", smali: "xor-int/2addr", value: Some(0x00b7), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHL_INT_2ADDR", smali: "shl-int/2addr", value: Some(0x00b8), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHR_INT_2ADDR", smali: "shr-int/2addr", value: Some(0x00b9), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "USHR_INT_2ADDR", smali: "ushr-int/2addr", value: Some(0x00ba), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_LONG_2ADDR", smali: "add-long/2addr", value: Some(0x00bb), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_LONG_2ADDR", smali: "sub-long/2addr", value: Some(0x00bc), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_LONG_2ADDR", smali: "mul-long/2addr", value: Some(0x00bd), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_LONG_2ADDR", smali: "div-long/2addr", value: Some(0x00be), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_LONG_2ADDR", smali: "rem-long/2addr", value: Some(0x00bf), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_LONG_2ADDR", smali: "and-long/2addr", value: Some(0x00c0), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_LONG_2ADDR", smali: "or-long/2addr", value: Some(0x00c1), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_LONG_2ADDR", smali: "xor-long/2addr", value: Some(0x00c2), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHL_LONG_2ADDR", smali: "shl-long/2addr", value: Some(0x00c3), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHR_LONG_2ADDR", smali: "shr-long/2addr", value: Some(0x00c4), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "USHR_LONG_2ADDR", smali: "ushr-long/2addr", value: Some(0x00c5), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_FLOAT_2ADDR", smali: "add-float/2addr", value: Some(0x00c6), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_FLOAT_2ADDR", smali: "sub-float/2addr", value: Some(0x00c7), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_FLOAT_2ADDR", smali: "mul-float/2addr", value: Some(0x00c8), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_FLOAT_2ADDR", smali: "div-float/2addr", value: Some(0x00c9), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_FLOAT_2ADDR", smali: "rem-float/2addr", value: Some(0x00ca), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_DOUBLE_2ADDR", smali: "add-double/2addr", value: Some(0x00cb), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "SUB_DOUBLE_2ADDR", smali: "sub-double/2addr", value: Some(0x00cc), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_DOUBLE_2ADDR", smali: "mul-double/2addr", value: Some(0x00cd), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_DOUBLE_2ADDR", smali: "div-double/2addr", value: Some(0x00ce), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_DOUBLE_2ADDR", smali: "rem-double/2addr", value: Some(0x00cf), format: Format::F12x, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_INT_LIT16", smali: "add-int/lit16", value: Some(0x00d0), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "RSUB_INT", smali: "rsub-int", value: Some(0x00d1), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_INT_LIT16", smali: "mul-int/lit16", value: Some(0x00d2), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_INT_LIT16", smali: "div-int/lit16", value: Some(0x00d3), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_INT_LIT16", smali: "rem-int/lit16", value: Some(0x00d4), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_INT_LIT16", smali: "and-int/lit16", value: Some(0x00d5), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_INT_LIT16", smali: "or-int/lit16", value: Some(0x00d6), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_INT_LIT16", smali: "xor-int/lit16", value: Some(0x00d7), format: Format::F22s, reference: ReferenceKind::None },
    OpcodeInfo { name: "ADD_INT_LIT8", smali: "add-int/lit8", value: Some(0x00d8), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "RSUB_INT_LIT8", smali: "rsub-int/lit8", value: Some(0x00d9), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "MUL_INT_LIT8", smali: "mul-int/lit8", value: Some(0x00da), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "DIV_INT_LIT8", smali: "div-int/lit8", value: Some(0x00db), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "REM_INT_LIT8", smali: "rem-int/lit8", value: Some(0x00dc), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "AND_INT_LIT8", smali: "and-int/lit8", value: Some(0x00dd), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "OR_INT_LIT8", smali: "or-int/lit8", value: Some(0x00de), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "XOR_INT_LIT8", smali: "xor-int/lit8", value: Some(0x00df), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHL_INT_LIT8", smali: "shl-int/lit8", value: Some(0x00e0), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "SHR_INT_LIT8", smali: "shr-int/lit8", value: Some(0x00e1), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "USHR_INT_LIT8", smali: "ushr-int/lit8", value: Some(0x00e2), format: Format::F22b, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_VOLATILE", smali: "iget-volatile", value: Some(0x00e3), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_VOLATILE", smali: "iput-volatile", value: Some(0x00e4), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_VOLATILE", smali: "sget-volatile", value: Some(0x00e5), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_VOLATILE", smali: "sput-volatile", value: Some(0x00e6), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_OBJECT_VOLATILE", smali: "iget-object-volatile", value: Some(0x00e7), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IGET_WIDE_VOLATILE", smali: "iget-wide-volatile", value: Some(0x00e8), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "IPUT_WIDE_VOLATILE", smali: "iput-wide-volatile", value: Some(0x00e9), format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_WIDE_VOLATILE", smali: "sget-wide-volatile", value: Some(0x00ea), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_WIDE_VOLATILE", smali: "sput-wide-volatile", value: Some(0x00eb), format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "THROW_VERIFICATION_ERROR", smali: "throw-verification-error", value: Some(0x00ed), format: Format::F20bc, reference: ReferenceKind::None },
    OpcodeInfo { name: "EXECUTE_INLINE", smali: "execute-inline", value: Some(0x00ee), format: Format::F35mi, reference: ReferenceKind::None },
    OpcodeInfo { name: "EXECUTE_INLINE_RANGE", smali: "execute-inline/range", value: Some(0x00ef), format: Format::F3rmi, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_DIRECT_EMPTY", smali: "invoke-direct-empty", value: None, format: Format::F35c, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_OBJECT_INIT_RANGE", smali: "invoke-object-init/range", value: Some(0x00f0), format: Format::F3rc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "RETURN_VOID_BARRIER", smali: "return-void-barrier", value: Some(0x00f1), format: Format::F10x, reference: ReferenceKind::None },
    OpcodeInfo { name: "RETURN_VOID_NO_BARRIER", smali: "return-void-no-barrier", value: None, format: Format::F10x, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_QUICK", smali: "iget-quick", value: Some(0x00f2), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_WIDE_QUICK", smali: "iget-wide-quick", value: Some(0x00f3), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_OBJECT_QUICK", smali: "iget-object-quick", value: Some(0x00f4), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_QUICK", smali: "iput-quick", value: Some(0x00f5), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_WIDE_QUICK", smali: "iput-wide-quick", value: Some(0x00f6), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_OBJECT_QUICK", smali: "iput-object-quick", value: Some(0x00f7), format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_BOOLEAN_QUICK", smali: "iput-boolean-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_BYTE_QUICK", smali: "iput-byte-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_CHAR_QUICK", smali: "iput-char-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_SHORT_QUICK", smali: "iput-short-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_BOOLEAN_QUICK", smali: "iget-boolean-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_BYTE_QUICK", smali: "iget-byte-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_CHAR_QUICK", smali: "iget-char-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "IGET_SHORT_QUICK", smali: "iget-short-quick", value: None, format: Format::F22cs, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_VIRTUAL_QUICK", smali: "invoke-virtual-quick", value: Some(0x00f8), format: Format::F35ms, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_VIRTUAL_QUICK_RANGE", smali: "invoke-virtual-quick/range", value: Some(0x00f9), format: Format::F3rms, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_SUPER_QUICK", smali: "invoke-super-quick", value: None, format: Format::F35ms, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_SUPER_QUICK_RANGE", smali: "invoke-super-quick/range", value: None, format: Format::F3rms, reference: ReferenceKind::None },
    OpcodeInfo { name: "IPUT_OBJECT_VOLATILE", smali: "iput-object-volatile", value: None, format: Format::F22c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SGET_OBJECT_VOLATILE", smali: "sget-object-volatile", value: None, format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "SPUT_OBJECT_VOLATILE", smali: "sput-object-volatile", value: None, format: Format::F21c, reference: ReferenceKind::Field },
    OpcodeInfo { name: "PACKED_SWITCH_PAYLOAD", smali: "packed-switch-payload", value: Some(0x0100), format: Format::PackedSwitchPayload, reference: ReferenceKind::None },
    OpcodeInfo { name: "SPARSE_SWITCH_PAYLOAD", smali: "sparse-switch-payload", value: Some(0x0200), format: Format::SparseSwitchPayload, reference: ReferenceKind::None },
    OpcodeInfo { name: "ARRAY_PAYLOAD", smali: "array-payload", value: Some(0x0300), format: Format::ArrayPayload, reference: ReferenceKind::None },
    OpcodeInfo { name: "INVOKE_POLYMORPHIC", smali: "invoke-polymorphic", value: Some(0x00fa), format: Format::F45cc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_POLYMORPHIC_RANGE", smali: "invoke-polymorphic/range", value: Some(0x00fb), format: Format::F4rcc, reference: ReferenceKind::Method },
    OpcodeInfo { name: "INVOKE_CUSTOM", smali: "invoke-custom", value: Some(0x00fc), format: Format::F35c, reference: ReferenceKind::CallSite },
    OpcodeInfo { name: "INVOKE_CUSTOM_RANGE", smali: "invoke-custom/range", value: Some(0x00fd), format: Format::F3rc, reference: ReferenceKind::CallSite },
    OpcodeInfo { name: "CONST_METHOD_HANDLE", smali: "const-method-handle", value: Some(0x00fe), format: Format::F21c, reference: ReferenceKind::MethodHandle },
    OpcodeInfo { name: "CONST_METHOD_TYPE", smali: "const-method-type", value: Some(0x00ff), format: Format::F21c, reference: ReferenceKind::MethodProto },
];

/// Largest API-20 opcode value (the payload pseudo-opcodes live at 0x100, 0x200, 0x300).
const MAX_VALUE: usize = 0x300;
const NO_INDEX: u16 = u16::MAX;

/// Byte value to `OPCODES` index, built once. Unlisted values hold `NO_INDEX`.
fn value_index() -> &'static [u16] {
    static INDEX: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let mut index = vec![NO_INDEX; MAX_VALUE + 1];
        for (position, info) in OPCODES.iter().enumerate() {
            if let Some(value) = info.value {
                index[usize::from(value)] = position as u16;
            }
        }
        index
    })
}

/// The `Opcodes.getDefault()` decoding of `op`: a byte, or a payload pseudo-opcode (0x0100, 0x0200, 0x0300).
/// `None` where dexlib2 yields an `UnknownInstruction`.
pub(crate) fn dexlib2_opcode_info(op: u16) -> Option<&'static OpcodeInfo> {
    let index = *value_index().get(usize::from(op))?;
    (index != NO_INDEX).then(|| &OPCODES[usize::from(index)])
}

/// The `Opcode` constant name of `op` under `Opcodes.getDefault()`, e.g. `Some("CONST_4")` for 0x12.
pub(crate) fn dexlib2_opcode_name(op: u16) -> Option<&'static str> {
    dexlib2_opcode_info(op).map(|info| info.name)
}

/// The smali spelling of `op` (dexlib2's public `Opcode.name` field), e.g. `Some("const/4")` for 0x12.
/// Kotlin prints this, lowercased, in instruction text; `normalize_opcode_name` maps it to `CONST_4`.
pub(crate) fn dexlib2_opcode_smali_name(op: u16) -> Option<&'static str> {
    dexlib2_opcode_info(op).map(|info| info.smali)
}

/// `DaemonServer`'s `normalizeOpcode`: trim, uppercase, and map `/` and `-` to `_`.
pub(crate) fn normalize_opcode_name(raw: &str) -> String {
    raw.trim().to_uppercase().replace(['/', '-'], "_")
}

/// The `Opcode` constant named by `name`, in any spelling `normalize_opcode_name` accepts.
/// Covers every API level, as Kotlin's filter validation does.
pub(crate) fn dexlib2_opcode_by_name(name: &str) -> Option<&'static OpcodeInfo> {
    let normalized = normalize_opcode_name(name);
    OPCODES.iter().find(|info| info.name == normalized)
}

/// Whether `name` (in any spelling `normalize_opcode_name` accepts) is a dexlib2 `Opcode` constant.
pub(crate) fn is_dexlib2_opcode_name(name: &str) -> bool {
    dexlib2_opcode_by_name(name).is_some()
}

/// The API-20 byte value of `name`, if `Opcodes.getDefault()` decodes it.
pub(crate) fn dexlib2_opcode_value(name: &str) -> Option<u16> {
    dexlib2_opcode_by_name(name).and_then(|info| info.value)
}
