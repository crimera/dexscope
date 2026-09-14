@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction

/** Converts dexlib2 instructions to the deliberately shape-based provider view. */
object RegisterInsnMapper {
    fun toProviderInsns(
        impl: MethodImplementation,
    ): List<ProviderInsn> = impl.instructions.map { instruction ->
        val opcode = instruction.opcode
        ProviderInsn(
            isReturnOrThrow = opcode in RETURN_OPCODES,
            isSwitch = opcode in SWITCH_OPCODES,
            isGoto = opcode in GOTO_OPCODES,
            isConditional = opcode in CONDITIONAL_OPCODES,
            branchOffsetCodeUnits = if (opcode in BRANCH_OPCODES) {
                (instruction as OffsetInstruction).codeOffset
            } else {
                0
            },
            codeUnits = codeUnits(instruction),
            registersUsed = registersUsed(instruction),
            writeRegister = writeRegister(instruction),
            isPayload = opcode.format.isPayloadFormat,
        )
    }

    private fun registersUsed(instruction: Instruction): List<Int> = when {
        instruction is FiveRegisterInstruction -> when (instruction.getRegisterCount()) {
            0 -> emptyList()
            1 -> listOf(instruction.registerC)
            2 -> listOf(instruction.registerC, instruction.registerD)
            3 -> listOf(instruction.registerC, instruction.registerD, instruction.registerE)
            4 -> listOf(instruction.registerC, instruction.registerD, instruction.registerE, instruction.registerF)
            else -> listOf(
                instruction.registerC,
                instruction.registerD,
                instruction.registerE,
                instruction.registerF,
                instruction.registerG,
            )
        }

        instruction is ThreeRegisterInstruction -> listOf(
            instruction.registerA,
            instruction.registerB,
            instruction.registerC,
        )

        instruction is TwoRegisterInstruction -> listOf(
            instruction.registerA,
            instruction.registerB,
        )

        instruction is OneRegisterInstruction -> listOf(instruction.registerA)

        instruction is RegisterRangeInstruction -> (
            instruction.startRegister until (instruction.startRegister + instruction.getRegisterCount())
            ).toList()

        else -> emptyList()
    }

    private fun writeRegister(instruction: Instruction): Int? {
        if (instruction.opcode !in WRITE_OPCODES) return null
        if (instruction !is OneRegisterInstruction) {
            throw IllegalStateException("Not a write instruction: $instruction")
        }
        return instruction.registerA
    }

    /** Uses the provider's format-based offset width calculation. */
    private fun codeUnits(instruction: Instruction): Int {
        val format = instruction.opcode.format
        return when {
            format.size > 0 -> format.size / 2
            format == Format.UnresolvedOdexInstruction -> 1
            else -> 1
        }
    }

    private val GOTO_OPCODES = setOf(
        Opcode.GOTO,
        Opcode.GOTO_16,
        Opcode.GOTO_32,
    )

    private val CONDITIONAL_OPCODES = setOf(
        Opcode.IF_EQ,
        Opcode.IF_NE,
        Opcode.IF_LT,
        Opcode.IF_GE,
        Opcode.IF_GT,
        Opcode.IF_LE,
        Opcode.IF_EQZ,
        Opcode.IF_NEZ,
        Opcode.IF_LTZ,
        Opcode.IF_GEZ,
        Opcode.IF_GTZ,
        Opcode.IF_LEZ,
    )

    private val SWITCH_OPCODES = setOf(
        Opcode.PACKED_SWITCH,
        Opcode.SPARSE_SWITCH,
    )

    private val BRANCH_OPCODES = GOTO_OPCODES + CONDITIONAL_OPCODES + SWITCH_OPCODES

    private val RETURN_OPCODES = setOf(
        Opcode.RETURN_VOID,
        Opcode.RETURN,
        Opcode.RETURN_WIDE,
        Opcode.RETURN_OBJECT,
        Opcode.RETURN_VOID_NO_BARRIER,
        Opcode.THROW,
    )

    /** Register-writing opcodes recognized by the compatibility provider. */
    private val WRITE_OPCODES = setOf(
        Opcode.ARRAY_LENGTH,
        Opcode.INSTANCE_OF,
        Opcode.NEW_INSTANCE,
        Opcode.NEW_ARRAY,
        Opcode.MOVE,
        Opcode.MOVE_FROM16,
        Opcode.MOVE_16,
        Opcode.MOVE_WIDE,
        Opcode.MOVE_WIDE_FROM16,
        Opcode.MOVE_WIDE_16,
        Opcode.MOVE_OBJECT,
        Opcode.MOVE_OBJECT_FROM16,
        Opcode.MOVE_OBJECT_16,
        Opcode.MOVE_RESULT,
        Opcode.MOVE_RESULT_WIDE,
        Opcode.MOVE_RESULT_OBJECT,
        Opcode.MOVE_EXCEPTION,
        Opcode.CONST,
        Opcode.CONST_4,
        Opcode.CONST_16,
        Opcode.CONST_HIGH16,
        Opcode.CONST_WIDE_16,
        Opcode.CONST_WIDE_32,
        Opcode.CONST_WIDE,
        Opcode.CONST_WIDE_HIGH16,
        Opcode.CONST_STRING,
        Opcode.CONST_STRING_JUMBO,
        Opcode.CONST_CLASS,
        Opcode.IGET,
        Opcode.IGET_WIDE,
        Opcode.IGET_OBJECT,
        Opcode.IGET_BOOLEAN,
        Opcode.IGET_BYTE,
        Opcode.IGET_CHAR,
        Opcode.IGET_SHORT,
        Opcode.IGET_VOLATILE,
        Opcode.IGET_WIDE_VOLATILE,
        Opcode.IGET_OBJECT_VOLATILE,
        Opcode.SGET,
        Opcode.SGET_WIDE,
        Opcode.SGET_OBJECT,
        Opcode.SGET_BOOLEAN,
        Opcode.SGET_BYTE,
        Opcode.SGET_CHAR,
        Opcode.SGET_SHORT,
        Opcode.SGET_VOLATILE,
        Opcode.SGET_WIDE_VOLATILE,
        Opcode.SGET_OBJECT_VOLATILE,
        Opcode.AGET,
        Opcode.AGET_WIDE,
        Opcode.AGET_OBJECT,
        Opcode.AGET_BOOLEAN,
        Opcode.AGET_BYTE,
        Opcode.AGET_CHAR,
        Opcode.AGET_SHORT,
        Opcode.ADD_DOUBLE_2ADDR,
        Opcode.ADD_DOUBLE,
        Opcode.ADD_FLOAT_2ADDR,
        Opcode.ADD_FLOAT,
        Opcode.ADD_INT_2ADDR,
        Opcode.ADD_INT_LIT8,
        Opcode.ADD_INT,
        Opcode.ADD_LONG_2ADDR,
        Opcode.ADD_LONG,
        Opcode.ADD_INT_LIT16,
        Opcode.AND_INT_2ADDR,
        Opcode.AND_INT_LIT8,
        Opcode.AND_INT_LIT16,
        Opcode.AND_INT,
        Opcode.AND_LONG_2ADDR,
        Opcode.AND_LONG,
        Opcode.DIV_DOUBLE_2ADDR,
        Opcode.DIV_DOUBLE,
        Opcode.DIV_FLOAT_2ADDR,
        Opcode.DIV_FLOAT,
        Opcode.DIV_INT_2ADDR,
        Opcode.DIV_INT_LIT16,
        Opcode.DIV_INT_LIT8,
        Opcode.DIV_INT,
        Opcode.DIV_LONG_2ADDR,
        Opcode.DIV_LONG,
        Opcode.DOUBLE_TO_FLOAT,
        Opcode.DOUBLE_TO_INT,
        Opcode.DOUBLE_TO_LONG,
        Opcode.FLOAT_TO_DOUBLE,
        Opcode.FLOAT_TO_INT,
        Opcode.FLOAT_TO_LONG,
        Opcode.INT_TO_BYTE,
        Opcode.INT_TO_CHAR,
        Opcode.INT_TO_DOUBLE,
        Opcode.INT_TO_FLOAT,
        Opcode.INT_TO_LONG,
        Opcode.INT_TO_SHORT,
        Opcode.LONG_TO_DOUBLE,
        Opcode.LONG_TO_FLOAT,
        Opcode.LONG_TO_INT,
        Opcode.MUL_DOUBLE_2ADDR,
        Opcode.MUL_DOUBLE,
        Opcode.MUL_FLOAT_2ADDR,
        Opcode.MUL_FLOAT,
        Opcode.MUL_INT_2ADDR,
        Opcode.MUL_INT_LIT16,
        Opcode.MUL_INT_LIT8,
        Opcode.MUL_INT,
        Opcode.MUL_LONG_2ADDR,
        Opcode.MUL_LONG,
        Opcode.NEG_DOUBLE,
        Opcode.NEG_FLOAT,
        Opcode.NEG_INT,
        Opcode.NEG_LONG,
        Opcode.NOT_INT,
        Opcode.NOT_LONG,
        Opcode.OR_INT_2ADDR,
        Opcode.OR_INT_LIT16,
        Opcode.OR_INT_LIT8,
        Opcode.OR_INT,
        Opcode.OR_LONG_2ADDR,
        Opcode.OR_LONG,
        Opcode.REM_DOUBLE_2ADDR,
        Opcode.REM_DOUBLE,
        Opcode.REM_FLOAT_2ADDR,
        Opcode.REM_FLOAT,
        Opcode.REM_INT_2ADDR,
        Opcode.REM_INT_LIT16,
        Opcode.REM_INT_LIT8,
        Opcode.REM_INT,
        Opcode.REM_LONG_2ADDR,
        Opcode.REM_LONG,
        Opcode.RSUB_INT_LIT8,
        Opcode.RSUB_INT,
        Opcode.SHL_INT_2ADDR,
        Opcode.SHL_INT_LIT8,
        Opcode.SHL_INT,
        Opcode.SHL_LONG_2ADDR,
        Opcode.SHL_LONG,
        Opcode.SHR_INT_2ADDR,
        Opcode.SHR_INT_LIT8,
        Opcode.SHR_INT,
        Opcode.SHR_LONG_2ADDR,
        Opcode.SHR_LONG,
        Opcode.SUB_DOUBLE_2ADDR,
        Opcode.SUB_DOUBLE,
        Opcode.SUB_FLOAT_2ADDR,
        Opcode.SUB_FLOAT,
        Opcode.SUB_INT_2ADDR,
        Opcode.SUB_INT,
        Opcode.SUB_LONG_2ADDR,
        Opcode.SUB_LONG,
        Opcode.USHR_INT_2ADDR,
        Opcode.USHR_INT_LIT8,
        Opcode.USHR_INT,
        Opcode.USHR_LONG_2ADDR,
        Opcode.USHR_LONG,
        Opcode.XOR_INT_2ADDR,
        Opcode.XOR_INT_LIT16,
        Opcode.XOR_INT_LIT8,
        Opcode.XOR_INT,
        Opcode.XOR_LONG_2ADDR,
        Opcode.XOR_LONG,
    )
}
