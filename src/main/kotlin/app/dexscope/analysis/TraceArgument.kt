package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import com.android.tools.smali.dexlib2.util.TypeUtils

/** Backward reaching-definition traces built on the shared sound CFG and liveness mapper. */
class TraceArgument(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val atOffset: Int? = null,
        val atIndex: Int? = null,
        val register: Int,
    )

    data class ReachingDefinition(
        val chain: List<String>,
        val source: String,
        val sourceKind: String,
        val definitionIndex: Int?,
        val parameterIndex: Int?,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "chain" to chain,
            "source" to source,
            "source_kind" to sourceKind,
            "definition_index" to definitionIndex,
            "parameter_index" to parameterIndex,
        )
    }

    data class Result(
        val classDescriptor: String,
        val methodSignature: String,
        val instructionIndex: Int,
        val codeOffset: Int,
        val register: Int,
        val width: Int,
        val liveRegisters: List<Int>,
        val definitions: List<ReachingDefinition>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "method" to methodSignature,
            "at_index" to instructionIndex,
            "at_offset" to codeOffset,
            "register" to "v$register",
            "width" to width,
            "live_registers" to liveRegisters,
            "definitions" to definitions.map(ReachingDefinition::toMap),
        )
    }

    fun trace(request: Request): Result {
        validateRequest(request)
        val loadedApk = dexRepository.load(request.apk)
        val classDef = resolveClass(loadedApk.classes, request)
        val method = resolveMethod(classDef, request)
        val implementation = method.implementation ?: throw failure(
            "METHOD_NO_IMPLEMENTATION",
            "Method '${request.methodSignature}' has no inspectable bytecode implementation.",
            "Choose a concrete, non-native method with a DEX code item.",
        )
        val instructions = implementation.instructions.toList()
        val targetIndex = resolveTargetIndex(instructions, request)
        if (request.register !in 0 until implementation.registerCount) {
            throw failure(
                "INVALID_ARGUMENT",
                "Register v${request.register} is outside the method register range 0..${implementation.registerCount - 1}.",
                "Use a physical register present in the selected method.",
            )
        }

        val mapping = try {
            SoundCfgMapper.toSoundInsnsWithFormats(implementation)
        } catch (error: RuntimeException) {
            throw failure(
                "TRACE_FAILED",
                "Could not build control flow for '${classDef.type}->${canonicalSignature(method)}': ${safeMessage(error)}",
                "Use a readable method with verifiable instruction and branch offsets.",
                error,
            )
        }
        val liveness = try {
            SoundLiveness.analyze(implementation.registerCount, mapping.insns)
        } catch (error: RuntimeException) {
            throw failure(
                "TRACE_FAILED",
                "Could not analyze register liveness: ${safeMessage(error)}",
                "Use a readable method with a valid register layout and control-flow graph.",
                error,
            )
        }

        val predecessors = Array(instructions.size) { mutableListOf<Int>() }
        mapping.insns.forEachIndexed { index, instruction ->
            instruction.successors.forEach { successor ->
                if (successor < predecessors.size) predecessors[successor] += index
            }
        }
        predecessors.forEach { it.sort() }

        val widePair = mapping.insns[targetIndex].widePairs.firstOrNull { pair ->
            request.register == pair.first || request.register == pair.second
        }
        val targetWideStart = wideArgumentStart(instructions[targetIndex], request.register)
        val wideSource = targetWideStart ?: SoundCfgMapper.wideValueStarts(instructions[targetIndex])
            .firstOrNull { it == request.register }
        val startRegister = widePair?.first ?: wideSource ?: request.register
        val width = if (widePair != null || wideSource != null) 2 else 1
        val paths = traceBefore(
            instructions = instructions,
            soundInsns = mapping.insns,
            predecessors = predecessors,
            method = method,
            index = targetIndex,
            register = startRegister,
            width = width,
            visited = HashSet(),
            chain = emptyList(),
            depth = 0,
        ).distinctBy { listOf(it.chain, it.source, it.sourceKind, it.definitionIndex, it.parameterIndex) }
            .take(MAX_DEFINITIONS)

        val targetOffset = instructionOffsets(instructions)[targetIndex]
        return Result(
            classDescriptor = classDef.type,
            methodSignature = canonicalSignature(method),
            instructionIndex = targetIndex,
            codeOffset = targetOffset,
            register = startRegister,
            width = width,
            liveRegisters = liveness.liveIn[targetIndex].sorted(),
            definitions = paths,
        )
    }

    private fun traceBefore(
        instructions: List<Instruction>,
        soundInsns: List<SoundInsn>,
        predecessors: Array<MutableList<Int>>,
        method: Method,
        index: Int,
        register: Int,
        width: Int,
        visited: MutableSet<TraceState>,
        chain: List<String>,
        depth: Int,
    ): List<ReachingDefinition> {
        if (depth >= MAX_TRACE_DEPTH) return listOf(loopResult(chain, register, index))
        if (!visited.add(TraceState(index, register, width))) return listOf(loopResult(chain, register, index))

        val previous = predecessors[index]
        if (previous.isEmpty()) return listOf(parameterOrUnknown(method, register, width, chain))

        val results = ArrayList<ReachingDefinition>()
        for (predecessor in previous) {
            val semantic = soundInsns[predecessor]
            val trackedWords = (register until register + width).toSet()
            val clobbered = semantic.def.intersect(trackedWords)
            if (clobbered.isEmpty()) {
                results += traceBefore(
                    instructions, soundInsns, predecessors, method, predecessor,
                    register, width, HashSet(visited), chain, depth + 1,
                )
                continue
            }

            val instruction = instructions[predecessor]
            val opcode = instruction.normalizedOpcodeName()
            if (opcode.startsWith("MOVE") && instruction is TwoRegisterInstruction) {
                val moveWidth = if (opcode.startsWith("MOVE_WIDE")) 2 else 1
                val move = "v$register <- ${opcode.lowercase().replace('_', '-')} v${instruction.registerB}"
                results += traceBefore(
                    instructions, soundInsns, predecessors, method, predecessor,
                    instruction.registerB, moveWidth, HashSet(visited), chain + move, depth + 1,
                )
                continue
            }

            results += terminalDefinition(instructions, method, predecessor, register, width, chain)
        }
        return results
    }

    private fun terminalDefinition(
        instructions: List<Instruction>,
        method: Method,
        index: Int,
        register: Int,
        width: Int,
        chain: List<String>,
    ): ReachingDefinition {
        val instruction = instructions[index]
        val opcode = instruction.normalizedOpcodeName()
        val reference = (instruction as? ReferenceInstruction)?.reference
        val (source, kind) = when {
            instruction.opcode in setOf(Opcode.MOVE_RESULT, Opcode.MOVE_RESULT_WIDE, Opcode.MOVE_RESULT_OBJECT) -> {
                val invokeIndex = (index - 1 downTo 0).firstOrNull { !instructions[it].opcode.format.isPayloadFormat }
                val invoked = invokeIndex?.let { instructions[it] as? ReferenceInstruction }
                    ?.reference as? MethodReference
                if (invoked != null) {
                    "invoke result ${methodReferenceSignature(invoked)}" to "invoke_result"
                } else {
                    "${opcode.lowercase().replace('_', '-')} into v$register" to "unknown"
                }
            }
            opcode.startsWith("CONST_STRING") && reference is StringReference ->
                "${opcode.lowercase().replace('_', '-')} \"${reference.string}\"" to "constant"
            opcode.startsWith("CONST_WIDE") && instruction is WideLiteralInstruction ->
                "${opcode.lowercase().replace('_', '-')} ${instruction.wideLiteral}" to "constant"
            opcode.startsWith("CONST") && instruction is NarrowLiteralInstruction ->
                "${opcode.lowercase().replace('_', '-')} ${instruction.narrowLiteral}" to "constant"
            opcode.startsWith("SGET") && reference is FieldReference ->
                "static field ${fieldDescriptor(reference)}" to "static_field"
            opcode.startsWith("IGET") && reference is FieldReference && instruction is TwoRegisterInstruction ->
                "instance field ${fieldDescriptor(reference)} from object v${instruction.registerB}" to "instance_field"
            opcode == "NEW_INSTANCE" && reference is TypeReference ->
                "new instance ${reference.type}" to "new_instance"
            opcode == "MOVE_EXCEPTION" -> "caught exception" to "exception"
            else -> "${opcode.lowercase().replace('_', '-')} defines v$register" to "operation"
        }
        return ReachingDefinition(chain, source, kind, index, null)
    }

    private fun parameterOrUnknown(
        method: Method,
        register: Int,
        width: Int,
        chain: List<String>,
    ): ReachingDefinition {
        val implementation = method.implementation ?: return ReachingDefinition(chain, "no implementation", "unknown", null, null)
        val parameters = method.parameterTypes.map(CharSequence::toString)
        val parameterRegisters = try {
            MethodUtil.getParameterRegisterCount(method)
        } catch (_: RuntimeException) {
            return ReachingDefinition(chain, "parameter layout unavailable at v$register", "unknown", null, null)
        }
        var nextRegister = implementation.registerCount - parameterRegisters
        if (!MethodUtil.isStatic(method)) {
            if (register == nextRegister || (width == 2 && register + 1 == nextRegister)) {
                return ReachingDefinition(chain, "receiver p0 (v$nextRegister): ${method.definingClass}", "parameter", -1, -1)
            }
            nextRegister++
        }
        parameters.forEachIndexed { index, descriptor ->
            val parameterWidth = if (TypeUtils.isWideType(descriptor)) 2 else 1
            if (register == nextRegister || (width == 2 && register + 1 == nextRegister)) {
                val alias = nextRegister - (implementation.registerCount - parameterRegisters)
                return ReachingDefinition(
                    chain,
                    "parameter p$alias (v$nextRegister${if (parameterWidth == 2) "..v${nextRegister + 1}" else ""}): $descriptor",
                    "parameter",
                    null,
                    index,
                )
            }
            nextRegister += parameterWidth
        }
        return ReachingDefinition(chain, "no reaching definition for v$register", "unresolved", null, null)
    }

    private fun loopResult(chain: List<String>, register: Int, index: Int): ReachingDefinition =
        ReachingDefinition(chain, "loop or trace-depth limit while tracing v$register before instruction $index", "cycle", null, null)

    private fun resolveTargetIndex(instructions: List<Instruction>, request: Request): Int {
        if (instructions.isEmpty()) throw failure("TRACE_FAILED", "Method has no instructions.", "Choose a concrete method with instructions.")
        val index = request.atIndex ?: run {
            val offsets = instructionOffsets(instructions)
            val offset = request.atOffset ?: throw failure(
                "INVALID_ARGUMENT",
                "at_offset must be provided when at_index is omitted.",
                "Use exactly one instruction location.",
            )
            offsets.indexOf(offset).takeIf { it >= 0 } ?: throw failure(
                "INVALID_ARGUMENT",
                "No instruction exists at code-unit offset ${request.atOffset}.",
                "Use an exact instruction offset reported by inspect-method.",
            )
        }
        if (index !in instructions.indices || instructions[index].opcode.format.isPayloadFormat) {
            throw failure(
                "INVALID_ARGUMENT",
                "Instruction index $index is outside the method or identifies a payload.",
                "Use an index of an executable instruction.",
            )
        }
        return index
    }

    private fun resolveClass(classes: List<ClassDef>, request: Request): ClassDef {
        val matches = classes.filter { it.type == request.classDescriptor }
        return when (matches.size) {
            0 -> throw failure("CLASS_NOT_FOUND", "Class '${request.classDescriptor}' was not found.", "Use an exact class descriptor.")
            1 -> matches.single()
            else -> throw failure("CLASS_AMBIGUOUS", "Class '${request.classDescriptor}' has multiple definitions.", "Use an APK with one definition.")
        }
    }

    private fun resolveMethod(classDef: ClassDef, request: Request): Method {
        val signature = request.methodSignature
        val matches = classDef.methods.filter { method ->
            if (signature.contains('(')) canonicalSignature(method) == signature else method.name == signature
        }
        return when {
            matches.isEmpty() -> throw failure("METHOD_NOT_FOUND", "Method '$signature' was not found in '${classDef.type}'.", "Use an exact method name or signature.")
            matches.size > 1 -> throw failure(
                "OVERLOADED_METHOD",
                "Method '$signature' in '${classDef.type}' is overloaded: ${matches.joinToString { canonicalSignature(it) }}.",
                "Use one of the candidate full signatures.",
            )
            else -> matches.single()
        }
    }

    private fun validateRequest(request: Request) {
        if (request.apk.isBlank()) throw failure("INVALID_ARGUMENT", "apk must be a non-empty path.", "Provide an APK path.")
        if (!request.classDescriptor.startsWith('L') || !request.classDescriptor.endsWith(';')) {
            throw failure("INVALID_ARGUMENT", "class must be a class descriptor.", "Use Lpackage/Class; syntax.")
        }
        if (request.register < 0) throw failure("INVALID_ARGUMENT", "reg must be a non-negative physical register.", "Use --reg vN.")
        if ((request.atOffset == null) == (request.atIndex == null)) {
            throw failure("INVALID_ARGUMENT", "Provide exactly one of at_offset or at_index.", "Use --at-offset HEX or --at-index N.")
        }
        if (request.atOffset != null && request.atOffset < 0 || request.atIndex != null && request.atIndex < 0) {
            throw failure("INVALID_ARGUMENT", "Instruction offset and index must be non-negative.", "Use a valid method instruction location.")
        }
        val signature = request.methodSignature
        if (signature.isBlank() || signature.any(Char::isWhitespace)) {
            throw failure("INVALID_ARGUMENT", "method must be a non-empty method name or signature.", "Use Lclass;->method(args)return.")
        }
    }

    private fun instructionOffsets(instructions: List<Instruction>): IntArray {
        val offsets = IntArray(instructions.size)
        var offset = 0
        instructions.forEachIndexed { index, instruction ->
            offsets[index] = offset
            offset = Math.addExact(offset, instruction.codeUnits)
        }
        return offsets
    }

    private fun wideArgumentStart(instruction: Instruction, register: Int): Int? {
        val reference = (instruction as? ReferenceInstruction)?.reference as? MethodReference ?: return null
        val registers = SoundCfgMapper.registersOf(instruction)
        var cursor = if (instruction.normalizedOpcodeName().startsWith("INVOKE_STATIC")) 0 else 1
        reference.parameterTypes.forEach { type ->
            val start = registers.getOrNull(cursor)
            if ((type.toString() == "J" || type.toString() == "D") && (register == start || register == start?.plus(1))) {
                return start
            }
            cursor += if (type.toString() == "J" || type.toString() == "D") 2 else 1
        }
        return null
    }

    private fun canonicalSignature(method: Method): String = ReferenceUtil.getMethodDescriptor(method, true)

    private fun methodReferenceSignature(reference: MethodReference): String =
        "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"

    private fun fieldDescriptor(field: FieldReference): String =
        "${field.definingClass}->${field.name}:${field.type}"

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(code, message, recovery, retryable = false, cause = cause)

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName

    private data class TraceState(val index: Int, val register: Int, val width: Int)

    companion object {
        private const val MAX_TRACE_DEPTH = 512
        private const val MAX_DEFINITIONS = 256
        private const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}
