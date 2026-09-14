@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/** Builds the conservative semantic CFG consumed by [SoundLiveness]. */
object SoundCfgMapper {
    data class SoundCfgMapping(
        val insns: List<SoundInsn>,
        val formats: List<String>,
    ) {
        init {
            require(insns.size == formats.size) {
                "Sound instruction and format counts must match."
            }
        }

        fun formatOf(index: Int): String = formats[index]
    }

    fun toSoundInsns(
        impl: MethodImplementation,
    ): List<SoundInsn> = toSoundInsnsWithFormats(impl).insns

    fun toSoundInsnsWithFormats(
        impl: MethodImplementation,
    ): SoundCfgMapping {
        val instructions = impl.instructions.toList()
        if (instructions.isEmpty()) return SoundCfgMapping(emptyList(), emptyList())

        val offsets = instructionOffsets(instructions)
        val indexByOffset = offsets.withIndex().associate { (index, offset) -> offset to index }
        val successors = Array(instructions.size) { LinkedHashSet<Int>() }

        instructions.forEachIndexed { index, instruction ->
            val opcode = instruction.opcode
            when {
                isPayload(instruction) || opcode in RETURN_OPCODES || opcode == Opcode.THROW -> Unit

                opcode in GOTO_OPCODES -> {
                    successors[index] += normalTarget(
                        index = index,
                        relativeOffset = (instruction as OffsetInstruction).codeOffset,
                        offsets = offsets,
                        indexByOffset = indexByOffset,
                    )
                }

                opcode in CONDITIONAL_OPCODES -> {
                    successors[index] += normalTarget(
                        index = index,
                        relativeOffset = (instruction as OffsetInstruction).codeOffset,
                        offsets = offsets,
                        indexByOffset = indexByOffset,
                    )
                    nextNormalIndex(index, instructions)?.let { successors[index] += it }
                }

                opcode in SWITCH_OPCODES -> {
                    successors[index] += switchTargets(
                        index = index,
                        instruction = instruction,
                        instructions = instructions,
                        offsets = offsets,
                        indexByOffset = indexByOffset,
                    )
                }

                else -> nextNormalIndex(index, instructions)?.let { successors[index] += it }
            }
        }

        addExceptionalEdges(
            impl = impl,
            instructions = instructions,
            offsets = offsets,
            indexByOffset = indexByOffset,
            successors = successors,
        )

        return SoundCfgMapping(
            insns = instructions.mapIndexed { index, instruction ->
                val semantic = semanticUseDef(instruction)
                SoundInsn(
                    def = semantic.def,
                    use = semantic.use,
                    successors = successors[index].toList(),
                    widePairs = semantic.widePairs.toList(),
                )
            },
            formats = instructions.map { it.opcode.format.name },
        )
    }

    private fun instructionOffsets(instructions: List<Instruction>): IntArray {
        val offsets = IntArray(instructions.size)
        var offset = 0
        instructions.forEachIndexed { index, instruction ->
            offsets[index] = offset
            offset = Math.addExact(offset, codeUnits(instruction))
        }
        return offsets
    }

    private fun codeUnits(instruction: Instruction): Int {
        val format = instruction.opcode.format
        return when (format) {
            Format.ArrayPayload -> {
                val payload = instruction as ArrayPayload
                4 + ceilDivide(payload.elementWidth * payload.arrayElements.size, 2)
            }

            Format.PackedSwitchPayload -> {
                val payload = instruction as PackedSwitchPayload
                4 + payload.switchElements.size * 2
            }

            Format.SparseSwitchPayload -> {
                val payload = instruction as SparseSwitchPayload
                2 + payload.switchElements.size * 4
            }

            else -> when {
                format.size > 0 -> format.size / 2
                format == Format.UnresolvedOdexInstruction -> 1
                else -> instruction.codeUnits.coerceAtLeast(1)
            }
        }
    }

    private fun ceilDivide(value: Int, divisor: Int): Int =
        if (value == 0) 0 else (value - 1) / divisor + 1

    private fun normalTarget(
        index: Int,
        relativeOffset: Int,
        offsets: IntArray,
        indexByOffset: Map<Int, Int>,
    ): Int {
        val targetOffset = Math.addExact(offsets[index], relativeOffset)
        val target = indexByOffset[targetOffset]
            ?: throw IllegalArgumentException("No instruction at code-unit offset $targetOffset")
        return target
    }

    private fun switchTargets(
        index: Int,
        instruction: Instruction,
        instructions: List<Instruction>,
        offsets: IntArray,
        indexByOffset: Map<Int, Int>,
    ): List<Int> {
        val offsetInstruction = instruction as OffsetInstruction
        val payloadOffset = Math.addExact(offsets[index], offsetInstruction.codeOffset)
        val payloadIndex = indexByOffset[payloadOffset]
            ?: throw IllegalArgumentException("No switch payload at code-unit offset $payloadOffset")
        val payload = instructions[payloadIndex]
        val elements = when (payload) {
            is PackedSwitchPayload -> payload.switchElements
            is SparseSwitchPayload -> payload.switchElements
            else -> throw IllegalArgumentException(
                "Switch at index $index targets ${payload.opcode.name}, not a switch payload",
            )
        }

        val result = LinkedHashSet<Int>()
        nextNormalIndex(index, instructions)?.let(result::add)
        elements.forEach { element ->
            val targetOffset = Math.addExact(offsets[index], element.offset)
            val target = indexByOffset[targetOffset]
                ?: throw IllegalArgumentException("No switch case at code-unit offset $targetOffset")
            if (isPayload(instructions[target])) {
                throw IllegalArgumentException("Switch case targets payload index $target")
            }
            result += target
        }
        return result.toList()
    }

    private fun nextNormalIndex(index: Int, instructions: List<Instruction>): Int? {
        var next = index + 1
        while (next < instructions.size && isPayload(instructions[next])) next++
        return next.takeIf { it < instructions.size }
    }

    private fun addExceptionalEdges(
        impl: MethodImplementation,
        instructions: List<Instruction>,
        offsets: IntArray,
        indexByOffset: Map<Int, Int>,
        successors: Array<LinkedHashSet<Int>>,
    ) {
        impl.tryBlocks.forEach { tryBlock ->
            val start = tryBlock.startCodeAddress
            val end = Math.addExact(start, tryBlock.codeUnitCount)
            val handlers = tryBlock.exceptionHandlers.mapNotNull { handler ->
                indexByOffset[handler.handlerCodeAddress]
            }
            if (handlers.isEmpty()) return@forEach

            instructions.indices
                .filter { offsets[it] >= start && offsets[it] < end }
                .forEach { index -> successors[index].addAll(handlers) }
        }
    }

    private fun isPayload(instruction: Instruction): Boolean =
        instruction.opcode.format.isPayloadFormat

    private data class SemanticUseDef(
        val def: Set<Int>,
        val use: Set<Int>,
        val widePairs: Set<Pair<Int, Int>>,
    )

    private fun semanticUseDef(instruction: Instruction): SemanticUseDef {
        val registers = operandRegisters(instruction)
        val definitionWidth = when {
            instruction.opcode.setsWideRegister() -> 2
            instruction.opcode.setsRegister() -> 1
            else -> 0
        }
        val definitions = LinkedHashSet<Int>()
        val uses = LinkedHashSet(registers)
        val widePairs = LinkedHashSet<Pair<Int, Int>>()
        val destination = registers.firstOrNull()

        if (destination != null && definitionWidth > 0) {
            addWords(definitions, destination, definitionWidth)
            uses.removeAll(definitions)
        }

        val name = instruction.opcode.toString()
        if (name.endsWith("_2ADDR") || name == "CHECK_CAST") {
            destination?.let(uses::add)
        }

        if (definitionWidth == 2) {
            destination?.let { addWidePair(it, widePairs, definitions) }
        }

        wideSourceStarts(instruction, registers).forEach { start ->
            addWidePair(start, widePairs, uses)
        }

        return SemanticUseDef(
            def = definitions,
            use = uses,
            widePairs = widePairs,
        )
    }

    private fun operandRegisters(instruction: Instruction): List<Int> = when {
        instruction is RegisterRangeInstruction -> (
            instruction.startRegister until (instruction.startRegister + instruction.getRegisterCount())
            ).toList()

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

        else -> emptyList()
    }

    private fun addWords(target: MutableSet<Int>, start: Int, width: Int) {
        repeat(width) { word -> target += start + word }
    }

    private fun addWidePair(
        start: Int,
        pairs: MutableSet<Pair<Int, Int>>,
        target: MutableSet<Int>,
    ) {
        val pair = start to (start + 1)
        pairs += pair
        target += pair.first
        target += pair.second
    }

    fun wideValueStarts(instruction: Instruction): List<Int> =
        wideSourceStarts(instruction, operandRegisters(instruction))

    private fun wideSourceStarts(
        instruction: Instruction,
        registers: List<Int>,
    ): List<Int> {
        val name = instruction.opcode.toString()
        val indexed = fun(indices: List<Int>): List<Int> =
            indices.mapNotNull { registers.getOrNull(it) }

        return when {
            name == "MOVE_WIDE" || name == "MOVE_WIDE_FROM16" || name == "MOVE_WIDE_16" ->
                indexed(listOf(1))

            name == "RETURN_WIDE" -> indexed(listOf(0))

            name == "APUT_WIDE" || name == "IPUT_WIDE" || name == "SPUT_WIDE" ->
                indexed(listOf(0))

            name in WIDE_COMPARE_OPCODES -> indexed(listOf(1, 2))

            name in WIDE_SHIFT_OPCODES -> indexed(if (name.endsWith("_2ADDR")) listOf(0) else listOf(1))

            name in WIDE_BINARY_OPCODES -> indexed(
                if (name.endsWith("_2ADDR")) listOf(0, 1) else listOf(1, 2),
            )

            name in WIDE_UNARY_OPCODES -> indexed(listOf(1))

            name in WIDE_SOURCE_CONVERSION_OPCODES -> indexed(listOf(1))

            name == "FILLED_NEW_ARRAY" || name == "FILLED_NEW_ARRAY_RANGE" ->
                filledArrayWideSources(instruction, registers)

            name.startsWith("INVOKE_") -> invokeWideSources(instruction, registers)

            else -> emptyList()
        }
    }

    private fun filledArrayWideSources(
        instruction: Instruction,
        registers: List<Int>,
    ): List<Int> {
        val type = ((instruction as? ReferenceInstruction)?.reference as? TypeReference)?.type
        if (type != "[J" && type != "[D") return emptyList()
        return registers.indices.filter { it % 2 == 0 }.map { registers[it] }
    }

    private fun invokeWideSources(
        instruction: Instruction,
        registers: List<Int>,
    ): List<Int> {
        val name = instruction.opcode.name
        val reference = (instruction as? ReferenceInstruction)?.reference
        val parameterTypes = if (name == "INVOKE_POLYMORPHIC" || name == "INVOKE_POLYMORPHIC_RANGE") {
            ((instruction as? DualReferenceInstruction)?.reference2 as? MethodProtoReference)
                ?.parameterTypes
                ?.map(CharSequence::toString)
                ?: (reference as? MethodReference)?.parameterTypes?.map(CharSequence::toString)
        } else {
            when (reference) {
                is MethodReference -> reference.parameterTypes.map(CharSequence::toString)
                is CallSiteReference -> reference.methodProto.parameterTypes.map(CharSequence::toString)
                else -> null
            }
        } ?: return emptyList()

        var cursor = if (name == "INVOKE_STATIC" ||
            name == "INVOKE_STATIC_RANGE" ||
            name == "INVOKE_CUSTOM" ||
            name == "INVOKE_CUSTOM_RANGE"
        ) {
            0
        } else {
            1
        }
        val result = mutableListOf<Int>()
        parameterTypes.forEach { parameterType ->
            val wide = isWideDescriptor(parameterType)
            val start = registers.getOrNull(cursor)
            if (start != null && wide) result += start
            cursor += if (wide) 2 else 1
        }
        return result
    }

    private fun isWideDescriptor(descriptor: String): Boolean = descriptor == "J" || descriptor == "D"

    private val RETURN_OPCODES = setOf(
        Opcode.RETURN_VOID,
        Opcode.RETURN_VOID_BARRIER,
        Opcode.RETURN_VOID_NO_BARRIER,
        Opcode.RETURN,
        Opcode.RETURN_WIDE,
        Opcode.RETURN_OBJECT,
    )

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

    private val WIDE_COMPARE_OPCODES = setOf(
        "CMP_LONG",
        "CMPL_DOUBLE",
        "CMPG_DOUBLE",
    )

    private val WIDE_SHIFT_OPCODES = setOf(
        "SHL_LONG",
        "SHL_LONG_2ADDR",
        "SHR_LONG",
        "SHR_LONG_2ADDR",
        "USHR_LONG",
        "USHR_LONG_2ADDR",
    )

    private val WIDE_BINARY_OPCODES = setOf(
        "ADD_DOUBLE",
        "ADD_DOUBLE_2ADDR",
        "ADD_LONG",
        "ADD_LONG_2ADDR",
        "AND_LONG",
        "AND_LONG_2ADDR",
        "DIV_DOUBLE",
        "DIV_DOUBLE_2ADDR",
        "DIV_LONG",
        "DIV_LONG_2ADDR",
        "MUL_DOUBLE",
        "MUL_DOUBLE_2ADDR",
        "MUL_LONG",
        "MUL_LONG_2ADDR",
        "OR_LONG",
        "OR_LONG_2ADDR",
        "REM_DOUBLE",
        "REM_DOUBLE_2ADDR",
        "REM_LONG",
        "REM_LONG_2ADDR",
        "SUB_DOUBLE",
        "SUB_DOUBLE_2ADDR",
        "SUB_LONG",
        "SUB_LONG_2ADDR",
        "XOR_LONG",
        "XOR_LONG_2ADDR",
    )

    private val WIDE_UNARY_OPCODES = setOf(
        "NEG_DOUBLE",
        "NEG_LONG",
        "NOT_LONG",
    )

    private val WIDE_SOURCE_CONVERSION_OPCODES = setOf(
        "DOUBLE_TO_FLOAT",
        "DOUBLE_TO_INT",
        "DOUBLE_TO_LONG",
        "LONG_TO_DOUBLE",
        "LONG_TO_FLOAT",
        "LONG_TO_INT",
    )
}
