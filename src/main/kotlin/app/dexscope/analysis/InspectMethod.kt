package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.PayloadInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FieldOffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.InlineIndexInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VtableIndexInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VerificationErrorInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.UnknownInstruction
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodHandleReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import com.android.tools.smali.dexlib2.util.TypeUtils
import java.util.Locale
import java.util.regex.PatternSyntaxException

enum class OutputFormat(val wireName: String) {
    COMPACT("compact"),
    @Deprecated("Structured output is no longer supported; use compact output.")
    STRUCTURED("structured");

    companion object {
        /**
         * Format is retained as a compatibility input, but compact is the
         * only supported wire representation. Unknown legacy values,
         * including "structured", therefore fall back to compact.
         */
        @Suppress("UNUSED_PARAMETER")
        fun fromString(value: String?): OutputFormat = COMPACT
    }
}

sealed interface InspectionResult {
    fun toStructuredContent(): Map<String, Any?>
}

/**
 * Resolves and renders one method from the unified DEX namespace exposed by
 * [DexRepository]. The response is deliberately made from dexlib2
 * interfaces, rather than smali text or decompiled source.
 */
class InspectMethod(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val aroundOffset: Int? = null,
        val limit: Int? = null,
        val cursor: Int? = null,
        val format: OutputFormat = OutputFormat.COMPACT,
        val pattern: String? = null,
        val contextLines: Int = DEFAULT_CONTEXT_LINES,
        val all: Boolean = false,
        val includeInstructionDetails: Boolean = true,
        val enumCases: Boolean = false,
    )

    internal data class RenderedInstruction(
        val index: Int,
        val codeOffset: Int,
        val opcode: String,
        val text: String,
        val instruction: Instruction,
    )

    data class Inspection(
        val method: MethodInfo,
        val instructions: List<InstructionInfo>,
        val focus: Focus?,
        val nextCursor: String?,
    ) : InspectionResult {
        override fun toStructuredContent(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "method" to method.toMap(),
            "instructions" to instructions.map { it.toMap() },
        ).also { result ->
            focus?.let { result["focus"] = it.toMap() }
            nextCursor?.let { result["next_cursor"] = it }
        }
    }

    data class CompactInspection(
        val method: CompactMethodInfo,
        val instructions: List<String>,
        val instructionDetails: List<InstructionInfo>,
        val focus: CompactFocus?,
        val nextCursor: String?,
    ) : InspectionResult {
        override fun toStructuredContent(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "format" to OutputFormat.COMPACT.wireName,
            "method" to method.toMap(),
            "instructions" to instructions,
            "instruction_details" to instructionDetails.map { it.toMap() },
        ).also { result ->
            focus?.let { result["focus"] = it.toMap() }
            nextCursor?.let { result["next_cursor"] = it }
        }
    }

    data class CompactMethodInfo(
        val classDescriptor: String,
        val signature: String,
        val accessFlags: List<String>,
        val registers: CompactRegisterSummary,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "signature" to signature,
            "access_flags" to accessFlags,
            "registers" to registers.toMap(),
        )
    }

    data class CompactRegisterSummary(
        val total: Int,
        val parameters: Int,
        val locals: Int,
        val receiver: String?,
        val params: List<String>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "total" to total,
            "parameters" to parameters,
            "locals" to locals,
            "receiver" to receiver,
            "params" to params,
        )
    }

    data class CompactFocus(
        val codeOffset: Int,
        val codeOffsetHex: String,
        val instructionIndex: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "code_offset" to codeOffset,
            "code_offset_hex" to codeOffsetHex,
            "instruction_index" to instructionIndex,
        )
    }

    data class MethodInfo(
        val classDescriptor: String,
        val signature: String,
        val accessFlags: List<String>,
        val registerLayout: RegisterLayout,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "signature" to signature,
            "access_flags" to accessFlags,
            "register_layout" to registerLayout.toMap(),
        )
    }

    data class RegisterLayout(
        val registerCount: Int,
        val parameterRegisterCount: Int,
        val receiver: RegisterInfo?,
        val parameters: List<ParameterInfo>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "register_count" to registerCount,
            "parameter_register_count" to parameterRegisterCount,
            "receiver" to receiver?.toMap(),
            "parameters" to parameters.map { it.toMap() },
        )
    }

    data class RegisterInfo(
        val descriptor: String,
        val register: Int,
        val registerName: String,
        val width: Int,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "descriptor" to descriptor,
            "register" to register,
            "register_name" to registerName,
            "width" to width,
        )
    }

    data class ParameterInfo(
        val index: Int,
        val descriptor: String,
        val register: Int,
        val registerName: String,
        val width: Int,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "index" to index,
            "descriptor" to descriptor,
            "register" to register,
            "register_name" to registerName,
            "width" to width,
        )
    }

    data class InstructionInfo(
        val index: Int,
        val codeOffset: Int,
        val opcode: String,
        val codeUnits: Int,
        val operands: Map<String, Any?>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "index" to index,
            "code_offset" to codeOffset,
            "opcode" to opcode,
            "code_units" to codeUnits,
            "operands" to operands,
        )
    }

    data class Focus(val codeOffset: Int, val instructionIndex: Int) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "code_offset" to codeOffset,
            "instruction_index" to instructionIndex,
        )
    }

    private data class LocatedInstruction(
        val index: Int,
        val codeOffset: Int,
        val instruction: Instruction,
        val codeUnits: Int,
        val registers: RegisterOperands,
    )

    private data class RegisterOperands(
        val registers: List<Int>? = null,
        val rangeStart: Int? = null,
        val rangeCount: Int? = null,
    )

    private data class BranchLabels(
        val labelsByTarget: Map<Int, String>,
        val switchBaseByPayload: Map<Int, Int>,
        val enumNamesByPayloadKey: Map<Int, Map<Int, String>>,
    ) {
        fun labelFor(target: Int): String? = labelsByTarget[target]
    }

    private data class BranchEdge(
        val target: Int,
        val labelPrefix: String,
    )

    private data class InstructionSelection(
        val slices: List<IntRangeExclusive>,
        val nextCursor: String?,
    )

    fun inspect(request: Request): InspectionResult {
        val patternRegex = validateRequest(request)

        val loadedApk = dexRepository.load(request.apk)
        val classMatches = loadedApk.findClasses(request.classDescriptor)
        val classDef = when {
            classMatches.isEmpty() -> throw failure(
                code = "CLASS_NOT_FOUND",
                message = "Class '${request.classDescriptor}' was not found in APK '${request.apk}'.",
                recovery = "Use the exact class value returned by search_anchors.",
            )
            classMatches.size > 1 -> throw failure(
                code = "CLASS_AMBIGUOUS",
                message = "Class '${request.classDescriptor}' appears in multiple DEX entries in APK '${request.apk}'.",
                recovery = "Use an APK with one definition for the requested class.",
            )
            else -> classMatches.single()
        }

        val method = resolveMethod(classDef, request)
        val implementation = method.implementation
        if (
            implementation == null ||
            AccessFlags.ABSTRACT.isSet(method.accessFlags) ||
            AccessFlags.NATIVE.isSet(method.accessFlags)
        ) {
            throw failure(
                code = "METHOD_NO_IMPLEMENTATION",
                message = "Method '${request.methodSignature}' in class '${request.classDescriptor}' has no inspectable bytecode implementation.",
                recovery = "Choose a concrete, non-native method with a DEX code item.",
            )
        }

        val concreteImplementation = implementation
            ?: throw IllegalStateException("Method implementation disappeared during inspection")
        val registerLayout = buildRegisterLayout(method, concreteImplementation.registerCount, request)
        val locatedInstructions = collectInstructions(
            classDef = classDef,
            method = method,
            implementation = concreteImplementation,
        )
        val limit = if (request.all) {
            Int.MAX_VALUE
        } else {
            request.limit?.coerceAtMost(MAX_LIMIT) ?: if (request.aroundOffset != null) {
                DEFAULT_FOCUSED_LIMIT
            } else {
                DEFAULT_LIMIT
            }
        }
        val branchLabels = buildBranchLabels(
            classDef = classDef,
            method = method,
            instructions = locatedInstructions,
            classes = loadedApk.classes,
            annotateEnumCases = request.enumCases,
        )

        val formatter = DisassemblyFormatter(
            classDef = classDef,
            method = method,
            registerLayout = registerLayout,
            instructionOffsets = locatedInstructions.mapTo(HashSet(locatedInstructions.size)) { it.codeOffset },
            branchLabels = branchLabels,
            fullPayload = request.all,
        )

        val focusIndex = request.aroundOffset?.let { offset ->
            if (locatedInstructions.isEmpty()) {
                null
            } else {
                val exact = locatedInstructions.indexOfFirst { it.codeOffset == offset }
                if (exact >= 0) {
                    exact
                } else {
                    locatedInstructions.indexOfLast { it.codeOffset <= offset }
                        .takeIf { it >= 0 }
                        ?: 0
                }
            }
        }

        val selection = if (patternRegex != null) {
            selectPatternInstructions(
                locatedInstructions = locatedInstructions,
                slices = findPatternSlices(
                    locatedInstructions = locatedInstructions,
                    formatter = formatter,
                    pattern = patternRegex,
                    contextLines = request.contextLines,
                ),
                focusIndex = focusIndex,
                cursor = request.cursor,
                limit = limit,
                request = request,
            )
        } else {
            val selectedRange = when {
                focusIndex != null -> focusedRange(
                    instructionCount = locatedInstructions.size,
                    focusIndex = focusIndex,
                    limit = limit,
                )
                else -> sequentialRange(
                    instructionCount = locatedInstructions.size,
                    cursor = request.cursor ?: 0,
                    limit = limit,
                    request = request,
                )
            }
            InstructionSelection(
                slices = listOf(selectedRange),
                nextCursor = if (focusIndex == null && selectedRange.last < locatedInstructions.size) {
                    selectedRange.last.toString()
                } else {
                    null
                },
            )
        }

        val methodInfo = MethodInfo(
            classDescriptor = classDef.type,
            signature = canonicalMethodSignature(method),
            accessFlags = AccessFlags.getAccessFlagsForMethod(method.accessFlags).map { it.name },
            registerLayout = registerLayout,
        )

        val compactFocus = focusIndex
            ?.takeIf { index -> selection.slices.any { it.contains(index) } }
            ?.let { index ->
                val offset = locatedInstructions[index].codeOffset
                CompactFocus(
                    codeOffset = offset,
                    codeOffsetHex = "0x${formatHexOffset(offset)}",
                    instructionIndex = index,
                )
            }
        return CompactInspection(
            method = CompactMethodInfo(
                classDescriptor = methodInfo.classDescriptor,
                signature = methodInfo.signature,
                accessFlags = methodInfo.accessFlags,
                registers = compactRegisters(registerLayout),
            ),
            instructions = formatSlices(
                locatedInstructions = locatedInstructions,
                slices = selection.slices,
                formatter = formatter,
                focusIndex = focusIndex,
            ),
            instructionDetails = if (request.includeInstructionDetails) {
                selection.slices.flatMap { slice ->
                    (slice.first until slice.last).map { index ->
                        renderInstruction(classDef, method, locatedInstructions[index], branchLabels)
                    }
                }
            } else {
                emptyList()
            },
            focus = compactFocus,
            nextCursor = selection.nextCursor,
        )
    }

    /** Formats a complete method with the same disassembly formatter used by inspect-method. */
    internal fun renderAllInstructions(classDef: ClassDef, method: Method): List<RenderedInstruction> {
        val implementation = method.implementation ?: return emptyList()
        val canonicalSignature = canonicalMethodSignature(method)
        val request = Request(
            apk = "<loaded>",
            classDescriptor = classDef.type,
            methodSignature = canonicalSignature,
            limit = MAX_LIMIT,
        )
        val registerLayout = buildRegisterLayout(method, implementation.registerCount, request)
        val located = collectInstructions(classDef, method, implementation)
        val labels = buildBranchLabels(classDef, method, located, emptyList(), annotateEnumCases = false)
        val formatter = DisassemblyFormatter(
            classDef = classDef,
            method = method,
            registerLayout = registerLayout,
            instructionOffsets = located.mapTo(HashSet(located.size)) { it.codeOffset },
            branchLabels = labels,
            fullPayload = false,
        )
        return located.map { instruction ->
            RenderedInstruction(
                index = instruction.index,
                codeOffset = instruction.codeOffset,
                opcode = instruction.instruction.opcode.name,
                text = formatter.format(instruction, isFocused = false),
                instruction = instruction.instruction,
            )
        }
    }

    private fun validateRequest(request: Request): Regex? {
        if (request.apk.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "apk must be a non-empty APK/container path.",
                recovery = "Provide an absolute or relative path to an existing readable container file.",
            )
        }
        if (!isValidClassDescriptor(request.classDescriptor)) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "class_descriptor must be a valid class descriptor.",
                recovery = "Use a descriptor such as Lcom/example/Renderer;.",
            )
        }
        if (!isValidMethodSignature(request.methodSignature)) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "method_signature must be a method name or use name(parameter-descriptors)return-descriptor format.",
                recovery = "Use a method name such as render, or an exact value such as render(Landroid/content/Context;)V.",
            )
        }
        if (request.limit != null && request.limit < 1) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be at least 1.",
                recovery = "Use a positive limit; values above $MAX_LIMIT are clamped.",
            )
        }
        if (request.aroundOffset != null && request.aroundOffset < 0) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "around_offset must be a non-negative Dalvik code-unit offset.",
                recovery = "Use an exact non-negative code_offset or omit around_offset.",
            )
        }
        if (request.cursor != null && request.cursor < 0) {
            throw failure(
                code = "INVALID_CURSOR",
                message = "cursor must be a non-negative instruction index.",
                recovery = "Restart sequential pagination from the first page by omitting cursor.",
            )
        }
        if (request.aroundOffset != null && request.cursor != null) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "around_offset and cursor are mutually exclusive.",
                recovery = "Use around_offset for a focused view or cursor for sequential pagination, not both.",
            )
        }

        if (request.contextLines < 0) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "context_lines must be non-negative.",
                recovery = "Use zero or a positive number of instruction context lines.",
            )
        }

        return request.pattern?.let(::compilePattern)
    }

    private fun resolveMethod(classDef: ClassDef, request: Request): Method {
        val matches = try {
            if (request.methodSignature.contains('(')) {
                classDef.methods.filter { method -> canonicalMethodSignature(method) == request.methodSignature }
            } else {
                classDef.methods.filter { method -> method.name == request.methodSignature }
            }
        } catch (error: RuntimeException) {
            throw failure(
                code = "INSPECTION_FAILED",
                message = "Could not resolve a method in '${request.classDescriptor}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
                retryable = false,
                cause = error,
            )
        }

        return when {
            matches.isEmpty() -> throw failure(
                code = "METHOD_NOT_FOUND",
                message = "Method '${request.methodSignature}' was not found in class '${request.classDescriptor}'.",
                recovery = "Use the exact class and method values returned by search_anchors.",
            )
            matches.size > 1 -> {
                val candidates = matches
                    .map { "${classDef.type}->${canonicalMethodSignature(it)}" }
                    .sorted()
                throw failure(
                    code = if (request.methodSignature.contains('(')) "METHOD_AMBIGUOUS" else "OVERLOADED_METHOD",
                    message = buildString {
                        if (request.methodSignature.contains('(')) {
                            append("Multiple methods with signature '${request.methodSignature}' were found in class '${request.classDescriptor}'.")
                        } else {
                            append("Method '${request.methodSignature}' in '${classDef.type}' is overloaded with ")
                            append(candidates.size)
                            append(" candidates. Specify the exact signature:")
                            candidates.forEach { candidate ->
                                append('\n').append("  ").append(candidate)
                            }
                        }
                    },
                    recovery = if (request.methodSignature.contains('(')) {
                        "Use a well-formed APK with unique method signatures."
                    } else {
                        "Use one of the candidate signatures listed above."
                    },
                    diagnostics = if (request.methodSignature.contains('(')) {
                        null
                    } else {
                        mapOf("candidate_signatures" to candidates)
                    },
                )
            }
            else -> matches.single()
        }
    }

    private fun buildRegisterLayout(method: Method, registerCount: Int, request: Request): RegisterLayout {
        if (registerCount < 0) {
            throw registerAmbiguity(method, request, "DEX reported a negative register count.")
        }

        val parameterTypes = try {
            method.parameterTypes.map(CharSequence::toString)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(method, request, "Could not read parameter descriptors: ${safeMessage(error)}", error)
        }

        val parameterWidths = parameterTypes.map { descriptor ->
            if (!isValidTypeDescriptor(descriptor, allowVoid = false)) {
                throw registerAmbiguity(method, request, "Invalid parameter descriptor '$descriptor'.")
            }
            try {
                if (TypeUtils.isWideType(descriptor)) 2 else 1
            } catch (error: RuntimeException) {
                throw registerAmbiguity(method, request, "Could not determine the width of parameter '$descriptor'.", error)
            }
        }
        val expectedParameterWords = try {
            parameterWidths.fold(0, Math::addExact)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(method, request, "Parameter register count overflowed.", error)
        }

        val isStatic = try {
            MethodUtil.isStatic(method)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(method, request, "Could not determine whether the method is static.", error)
        }
        val parameterRegisterCount = try {
            MethodUtil.getParameterRegisterCount(method)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(method, request, "dexlib2 could not calculate the parameter register count.", error)
        }
        val expectedParameterRegisterCount = try {
            Math.addExact(expectedParameterWords, if (isStatic) 0 else 1)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(method, request, "Parameter register count overflowed.", error)
        }
        if (parameterRegisterCount != expectedParameterRegisterCount) {
            throw registerAmbiguity(
                method,
                request,
                "dexlib2 reported $parameterRegisterCount parameter registers, expected $expectedParameterRegisterCount.",
            )
        }
        if (parameterRegisterCount > registerCount) {
            throw registerAmbiguity(
                method,
                request,
                "Parameter registers ($parameterRegisterCount) exceed the method register count ($registerCount).",
            )
        }

        val firstParameterRegister = registerCount - parameterRegisterCount
        var nextRegister = firstParameterRegister
        var nextParameterAlias = 0
        val receiver = if (isStatic) {
            null
        } else {
            val receiverRegister = nextRegister
            nextRegister = checkedRegisterAdvance(nextRegister, 1, registerCount, method, request)
            nextParameterAlias = 1
            RegisterInfo(
                descriptor = method.definingClass,
                register = receiverRegister,
                registerName = "p0",
                width = 1,
            )
        }

        val parameters = parameterTypes.mapIndexed { index, descriptor ->
            val width = parameterWidths[index]
            val register = nextRegister
            nextRegister = checkedRegisterAdvance(nextRegister, width, registerCount, method, request)
            val info = ParameterInfo(
                index = index,
                descriptor = descriptor,
                register = register,
                registerName = "p$nextParameterAlias",
                width = width,
            )
            nextParameterAlias = checkedAliasAdvance(nextParameterAlias, width, method, request)
            info
        }

        if (nextRegister != registerCount) {
            throw registerAmbiguity(
                method,
                request,
                "Parameter layout ended at v$nextRegister, but the method has $registerCount registers.",
            )
        }

        return RegisterLayout(
            registerCount = registerCount,
            parameterRegisterCount = parameterRegisterCount,
            receiver = receiver,
            parameters = parameters,
        )
    }

    private fun collectInstructions(
        classDef: ClassDef,
        method: Method,
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
    ): List<LocatedInstruction> {
        val registerCount = implementation.registerCount
        if (registerCount < 0) {
            throw inspectionFailure(classDef, method, 0, "DEX reported a negative implementation register count.")
        }

        val located = ArrayList<LocatedInstruction>()
        var codeOffset = 0
        var index = 0
        try {
            for (instruction in implementation.instructions) {
                val currentOffset = codeOffset
                val codeUnits = verifiedCodeUnits(instruction, classDef, method, currentOffset)
                val registers = registerOperands(instruction, registerCount, classDef, method, currentOffset)
                located += LocatedInstruction(
                    index = index,
                    codeOffset = currentOffset,
                    instruction = instruction,
                    codeUnits = codeUnits,
                    registers = registers,
                )
                codeOffset = Math.addExact(codeOffset, codeUnits)
                index = Math.addExact(index, 1)
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw inspectionFailure(classDef, method, codeOffset, "Instruction offset or ordinal overflowed.", error)
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, codeOffset, "Could not walk the instruction stream: ${safeMessage(error)}", error)
        }
        return located
    }

    private fun verifiedCodeUnits(
        instruction: Instruction,
        classDef: ClassDef,
        method: Method,
        codeOffset: Int,
    ): Int {
        if (instruction is UnknownInstruction) {
            throw inspectionFailure(classDef, method, codeOffset, "dexlib2 reported an unknown opcode.")
        }

        val width = try {
            instruction.codeUnits
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, codeOffset, "Could not read instruction width: ${safeMessage(error)}", error)
        }
        if (width <= 0) {
            throw inspectionFailure(classDef, method, codeOffset, "Instruction width $width is not verifiable.")
        }

        val format = instruction.opcode.format
        try {
            when (format) {
                Format.ArrayPayload -> {
                    val payload = instruction as? ArrayPayload
                        ?: throw inspectionFailure(classDef, method, codeOffset, "ARRAY_PAYLOAD has no array payload interface.")
                    val elementWidth = payload.elementWidth
                    if (elementWidth !in setOf(1, 2, 4, 8)) {
                        throw inspectionFailure(classDef, method, codeOffset, "Array payload element width $elementWidth is invalid.")
                    }
                    val dataUnits = ceilDivide(Math.multiplyExact(elementWidth, payload.arrayElements.size), 2)
                    val expected = Math.addExact(4, dataUnits)
                    if (width != expected) {
                        throw inspectionFailure(classDef, method, codeOffset, "Array payload width $width does not match verified width $expected.")
                    }
                }
                Format.PackedSwitchPayload -> {
                    val payload = instruction as? PackedSwitchPayload
                        ?: throw inspectionFailure(classDef, method, codeOffset, "PACKED_SWITCH_PAYLOAD has no packed-switch payload interface.")
                    val expected = Math.addExact(4, Math.multiplyExact(payload.switchElements.size, 2))
                    if (width != expected) {
                        throw inspectionFailure(classDef, method, codeOffset, "Packed-switch payload width $width does not match verified width $expected.")
                    }
                }
                Format.SparseSwitchPayload -> {
                    val payload = instruction as? SparseSwitchPayload
                        ?: throw inspectionFailure(classDef, method, codeOffset, "SPARSE_SWITCH_PAYLOAD has no sparse-switch payload interface.")
                    val expected = Math.addExact(2, Math.multiplyExact(payload.switchElements.size, 4))
                    if (width != expected) {
                        throw inspectionFailure(classDef, method, codeOffset, "Sparse-switch payload width $width does not match verified width $expected.")
                    }
                }
                else -> {
                    val formatSize = format.size
                    val widthInBytes = Math.multiplyExact(width, 2)
                    if (format.isPayloadFormat || formatSize <= 0 || widthInBytes != formatSize) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            codeOffset,
                            "Instruction width $width code units does not match dexlib2 format ${format.name} (${formatSize} bytes).",
                        )
                    }
                }
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw inspectionFailure(classDef, method, codeOffset, "Instruction width calculation overflowed.", error)
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, codeOffset, "Could not verify instruction width: ${safeMessage(error)}", error)
        }
        return width
    }

    private fun registerOperands(
        instruction: Instruction,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
        codeOffset: Int,
    ): RegisterOperands {
        fun checkRegister(register: Int) {
            if (register < 0 || register >= registerCount) {
                throw inspectionFailure(
                    classDef,
                    method,
                    codeOffset,
                    "Instruction references v$register outside register count $registerCount.",
                )
            }
        }

        try {
            if (instruction is RegisterRangeInstruction) {
                val count = instruction.getRegisterCount()
                val start = instruction.startRegister
                if (count < 0 || start < 0) {
                    throw inspectionFailure(classDef, method, codeOffset, "Register range has a negative start or count.")
                }
                val endExclusive = Math.addExact(start, count)
                if (endExclusive > registerCount) {
                    throw inspectionFailure(
                        classDef,
                        method,
                        codeOffset,
                        "Register range v$start..v${endExclusive - 1} exceeds register count $registerCount.",
                    )
                }
                return RegisterOperands(rangeStart = start, rangeCount = count)
            }

            if (instruction is FiveRegisterInstruction) {
                val count = instruction.getRegisterCount()
                if (count !in 0..5) {
                    throw inspectionFailure(classDef, method, codeOffset, "Five-register instruction reported invalid register count $count.")
                }
                val values = listOf(
                    instruction.registerC,
                    instruction.registerD,
                    instruction.registerE,
                    instruction.registerF,
                    instruction.registerG,
                ).take(count)
                values.forEach(::checkRegister)
                return RegisterOperands(registers = values)
            }

            if (instruction is ThreeRegisterInstruction) {
                val values = listOf(instruction.registerA, instruction.registerB, instruction.registerC)
                values.forEach(::checkRegister)
                return RegisterOperands(registers = values)
            }
            if (instruction is TwoRegisterInstruction) {
                val values = listOf(instruction.registerA, instruction.registerB)
                values.forEach(::checkRegister)
                return RegisterOperands(registers = values)
            }
            if (instruction is OneRegisterInstruction) {
                val value = instruction.registerA
                checkRegister(value)
                return RegisterOperands(registers = listOf(value))
            }
            if (instruction is VariableRegisterInstruction) {
                throw inspectionFailure(classDef, method, codeOffset, "Register-bearing instruction has an unsupported register shape.")
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw inspectionFailure(classDef, method, codeOffset, "Register range overflowed.", error)
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, codeOffset, "Could not validate instruction registers: ${safeMessage(error)}", error)
        }
        return RegisterOperands()
    }

    private fun compactRegisters(layout: RegisterLayout): CompactRegisterSummary = CompactRegisterSummary(
        total = layout.registerCount,
        parameters = layout.parameterRegisterCount,
        locals = layout.registerCount - layout.parameterRegisterCount,
        receiver = layout.receiver?.let { "${it.registerName} (v${it.register})" },
        params = layout.parameters.map { parameter ->
            val startAlias = parameter.registerName.removePrefix("p").toInt()
            val endAlias = startAlias + parameter.width - 1
            val endRegister = parameter.register + parameter.width - 1
            val alias = if (parameter.width == 1) {
                "p$startAlias"
            } else {
                "p$startAlias..p$endAlias"
            }
            val physical = if (parameter.width == 1) {
                "v${parameter.register}"
            } else {
                "v${parameter.register}..v$endRegister"
            }
            "$alias ($physical): ${parameter.descriptor}"
        },
    )

    private fun formatHexOffset(value: Int): String = value.toLong().toString(16).padStart(4, '0')

    private fun formatHexValue(value: Int): String =
        "0x${value.toLong().and(0xffffffffL).toString(16)}"

    private inner class DisassemblyFormatter(
        private val classDef: ClassDef,
        private val method: Method,
        private val registerLayout: RegisterLayout,
        private val instructionOffsets: Set<Int>,
        private val branchLabels: BranchLabels,
        private val fullPayload: Boolean,
    ) {
        private val firstParameterRegister =
            registerLayout.registerCount - registerLayout.parameterRegisterCount

        fun matches(located: LocatedInstruction, pattern: Regex): Boolean {
            val opcode = located.instruction.opcode.name
            val formattedOpcode = formatOpcode(opcode)
            val operands = formatOperands(located)
            return pattern.containsMatchIn(opcode) ||
                pattern.containsMatchIn(formattedOpcode) ||
                pattern.containsMatchIn(operands)
        }

        fun format(located: LocatedInstruction, isFocused: Boolean): String {
            val operands = formatOperands(located)
            return buildString(64 + operands.length) {
                branchLabels.labelFor(located.codeOffset)?.let { label ->
                    append(label)
                    append('\n')
                }
                append('[')
                append(formatHexOffset(located.codeOffset))
                append("] (")
                append(located.index.toString().padStart(2, '0'))
                append(") ")
                if (isFocused) append("--> ")
                append(formatOpcode(located.instruction.opcode.name))
                if (operands.isNotEmpty()) {
                    append(' ')
                    append(operands)
                }
            }
        }

        private fun formatOperands(located: LocatedInstruction): String {
            val instruction = located.instruction
            val parts = ArrayList<String>(4)

            formatRegisters(located)?.let(parts::add)

            when (instruction) {
                is NarrowLiteralInstruction -> parts += formatNarrowLiteral(instruction.narrowLiteral)
                is WideLiteralInstruction -> parts += formatWideLiteral(instruction.wideLiteral)
            }

            (instruction as? ReferenceInstruction)?.let { referenceInstruction ->
                parts += formatReference(referenceInstruction.reference, located.codeOffset)
                (instruction as? DualReferenceInstruction)?.let { dual ->
                    parts += formatReference(dual.reference2, located.codeOffset)
                }
            }

            (instruction as? OffsetInstruction)?.let { offsetInstruction ->
                val branchOffset = offsetInstruction.codeOffset
                val target = try {
                    Math.addExact(located.codeOffset, branchOffset)
                } catch (error: ArithmeticException) {
                    throw inspectionFailure(classDef, method, located.codeOffset, "Branch target overflowed.", error)
                }
                if (target !in instructionOffsets) {
                    throw inspectionFailure(
                        classDef,
                        method,
                        located.codeOffset,
                        "Branch target $target is not an instruction boundary.",
                    )
                }
                parts += branchLabels.labelFor(target) ?: throw inspectionFailure(
                    classDef,
                    method,
                    located.codeOffset,
                    "Branch target $target has no assigned label.",
                )
            }

            (instruction as? FieldOffsetInstruction)?.let { parts += "field@${formatHexValue(it.fieldOffset)}" }
            (instruction as? InlineIndexInstruction)?.let { parts += "inline@${formatHexValue(it.inlineIndex)}" }
            (instruction as? VtableIndexInstruction)?.let { parts += "vtable@${formatHexValue(it.vtableIndex)}" }
            (instruction as? VerificationErrorInstruction)?.let { parts += formatHexValue(it.verificationError) }

            formatPayload(instruction, located.codeOffset)?.let(parts::add)
            return parts.joinToString(", ")
        }

        private fun formatRegisters(located: LocatedInstruction): String? {
            val registers = located.registers.registers
            val rangeStart = located.registers.rangeStart
            val rangeCount = located.registers.rangeCount
            if (rangeStart != null && rangeCount != null) {
                val end = rangeStart + rangeCount - 1
                return if (rangeCount == 0) {
                    "{}"
                } else if (rangeCount == 1) {
                    "{${formatRegister(rangeStart)}}"
                } else {
                    "{${formatRegister(rangeStart)} .. ${formatRegister(end)}}"
                }
            }
            if (registers == null) return null

            val rendered = registers.joinToString(", ", transform = ::formatRegister)
            return if (usesRegisterList(located.instruction)) "{$rendered}" else rendered
        }

        private fun usesRegisterList(instruction: Instruction): Boolean {
            val opcodeName = instruction.opcode.name
            return opcodeName.startsWith("INVOKE_") ||
                opcodeName.startsWith("FILLED_NEW_ARRAY") ||
                opcodeName.startsWith("EXECUTE_INLINE")
        }

        private fun formatRegister(register: Int): String = if (register >= firstParameterRegister) {
            "p${register - firstParameterRegister}"
        } else {
            "v$register"
        }

        private fun formatReference(reference: Reference, codeOffset: Int): String {
            try {
                reference.validateReference()
                return when (reference) {
                    is StringReference -> "\"${escapeString(reference.string)}\""
                    is TypeReference -> boundedReference(reference.type)
                    is FieldReference -> boundedReference(ReferenceUtil.getFieldDescriptor(reference))
                    is MethodReference -> boundedReference(ReferenceUtil.getMethodDescriptor(reference))
                    is MethodProtoReference -> boundedReference(ReferenceUtil.getMethodProtoDescriptor(reference))
                    is MethodHandleReference -> boundedReference(ReferenceUtil.getMethodHandleString(reference))
                    is CallSiteReference -> boundedReference(ReferenceUtil.getCallSiteString(reference))
                    else -> throw inspectionFailure(
                        classDef,
                        method,
                        codeOffset,
                        "Unsupported dexlib2 reference type ${reference.javaClass.name}.",
                    )
                }
            } catch (failure: DexAnalysisFailure) {
                throw failure
            } catch (error: Reference.InvalidReferenceException) {
                throw inspectionFailure(classDef, method, codeOffset, "Reference validation failed: ${safeMessage(error)}", error)
            } catch (error: RuntimeException) {
                throw inspectionFailure(classDef, method, codeOffset, "Could not format reference: ${safeMessage(error)}", error)
            }
        }

        private fun escapeString(value: String): String = buildString(minOf(value.length + 8, MAX_REFERENCE_VALUE_LENGTH + 8)) {
            val bounded = value.take(MAX_REFERENCE_VALUE_LENGTH)
            for (character in bounded) {
                when (character) {
                    '\b' -> append("\\b")
                    '\u000c' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    else -> if (character in ' '..'~') {
                        append(character)
                    } else {
                        append("\\u")
                        append(character.code.toString(16).padStart(4, '0'))
                    }
                }
            }
            if (value.length > MAX_REFERENCE_VALUE_LENGTH) append("...")
        }

        private fun boundedReference(value: String): String = if (value.length <= MAX_REFERENCE_VALUE_LENGTH) {
            value
        } else {
            value.take(MAX_REFERENCE_VALUE_LENGTH) + "..."
        }

        private fun formatNarrowLiteral(value: Int): String {
            if (value in -8..8) return value.toString()
            val unsigned = value.toLong() and 0xffffffffL
            if (unsigned in 0x7f000000L..0x7fffffffL) {
                return "0x${unsigned.toString(16).padStart(8, '0')}"
            }
            return if (value < 0) {
                "-0x${(-value.toLong()).toString(16)}"
            } else {
                "0x${value.toString(16)}"
            }
        }

        private fun formatWideLiteral(value: Long): String {
            if (value in -8L..8L) return value.toString()
            val negative = value < 0
            val magnitude = value.toString(16).removePrefix("-").padStart(16, '0')
            return if (negative) "-0x${magnitude}L" else "0x${magnitude}L"
        }

        private fun formatPayload(instruction: Instruction, baseOffset: Int): String? = when (instruction) {
            is ArrayPayload -> {
                val elements = instruction.arrayElements
                val rendered = elements.take(MAX_PAYLOAD_ELEMENTS).joinToString(", ") { element ->
                    formatPayloadElement(element, instruction.elementWidth)
                }
                val suffix = if (elements.size > MAX_PAYLOAD_ELEMENTS) {
                    ", ... (${elements.size - MAX_PAYLOAD_ELEMENTS} more)"
                } else {
                    ""
                }
                "array-payload (width: ${instruction.elementWidth}, count: ${elements.size}) [$rendered$suffix]"
            }

            is PackedSwitchPayload -> {
                val elements = instruction.switchElements
                val enumNames = branchLabels.enumNamesByPayloadKey[baseOffset].orEmpty()
                val renderedElements = if (fullPayload) {
                    elements
                } else {
                    selectSwitchElements(elements, enumNames) { it.key }
                }
                val switchBase = branchLabels.switchBaseByPayload[baseOffset]
                    ?: throw inspectionFailure(
                        classDef,
                        method,
                        baseOffset,
                        "Packed-switch payload has no uniquely resolved packed-switch branch.",
                    )
                val rendered = renderedElements.joinToString(", ") { element ->
                    val target = checkedPayloadTarget(switchBase, element.offset)
                    val label = branchLabels.labelFor(target) ?: throw inspectionFailure(
                        classDef,
                        method,
                        baseOffset,
                        "Packed-switch target $target has no assigned label.",
                    )
                    val enumName = enumNames[element.key]
                    "${element.key}${enumName?.let { " ($it)" }.orEmpty()} -> $label"
                }
                val suffix = if (!fullPayload && elements.size > renderedElements.size) {
                    ", ... (${elements.size - renderedElements.size} more)"
                } else {
                    ""
                }
                "packed-switch-payload { $rendered$suffix }"
            }

            is SparseSwitchPayload -> {
                val elements = instruction.switchElements
                val enumNames = branchLabels.enumNamesByPayloadKey[baseOffset].orEmpty()
                val renderedElements = if (fullPayload) {
                    elements
                } else {
                    selectSwitchElements(elements, enumNames) { it.key }
                }
                val switchBase = branchLabels.switchBaseByPayload[baseOffset]
                    ?: throw inspectionFailure(
                        classDef,
                        method,
                        baseOffset,
                        "Sparse-switch payload has no uniquely resolved sparse-switch branch.",
                    )
                val rendered = renderedElements.joinToString(", ") { element ->
                    val target = checkedPayloadTarget(switchBase, element.offset)
                    val label = branchLabels.labelFor(target) ?: throw inspectionFailure(
                        classDef,
                        method,
                        baseOffset,
                        "Sparse-switch target $target has no assigned label.",
                    )
                    val enumName = enumNames[element.key]
                    "0x${element.key.toLong().and(0xffffffffL).toString(16)}${enumName?.let { " ($it)" }.orEmpty()} -> $label"
                }
                val suffix = if (!fullPayload && elements.size > renderedElements.size) {
                    ", ... (${elements.size - renderedElements.size} more)"
                } else {
                    ""
                }
                "sparse-switch-payload { $rendered$suffix }"
            }

            is PayloadInstruction -> throw inspectionFailure(
                classDef,
                method,
                baseOffset,
                "Unsupported payload instruction ${instruction.opcode.name}.",
            )

            else -> null
        }

        private fun <T> selectSwitchElements(
            elements: List<T>,
            enumNames: Map<Int, String>,
            keyOf: (T) -> Int,
        ): List<T> {
            if (enumNames.isEmpty()) return elements.take(MAX_PAYLOAD_ELEMENTS)
            val selectedKeys = HashSet<Int>()
            elements.take(MAX_PAYLOAD_ELEMENTS).forEach { selectedKeys += keyOf(it) }
            enumNames.keys.asSequence().take(MAX_ENUM_CASE_ANNOTATIONS).forEach(selectedKeys::add)
            return elements.filter { keyOf(it) in selectedKeys }
        }

        private fun checkedPayloadTarget(baseOffset: Int, relativeOffset: Int): Int = try {
            Math.addExact(baseOffset, relativeOffset)
        } catch (error: ArithmeticException) {
            throw inspectionFailure(classDef, method, baseOffset, "Payload target overflowed.", error)
        }

        private fun formatPayloadElement(element: Number, elementWidth: Int): String {
            val value = element.toLong()
            val digits = (elementWidth * 2).coerceAtMost(16)
            val magnitude = value.toString(16).removePrefix("-").padStart(digits, '0')
            return if (value < 0) "-0x$magnitude" else "0x$magnitude"
        }

        private fun formatOpcode(name: String): String {
            val slashSuffix = when {
                name.endsWith("_FROM16") -> "_FROM16" to "/from16"
                name.endsWith("_JUMBO") -> "_JUMBO" to "/jumbo"
                name.endsWith("_RANGE") -> "_RANGE" to "/range"
                name.endsWith("_2ADDR") -> "_2ADDR" to "/2addr"
                name.endsWith("_LIT16") -> "_LIT16" to "/lit16"
                name.endsWith("_LIT8") -> "_LIT8" to "/lit8"
                name.endsWith("_HIGH16") -> "_HIGH16" to "/high16"
                name.endsWith("_16") -> "_16" to "/16"
                name.endsWith("_32") -> "_32" to "/32"
                else -> null
            }
            val normalized = if (slashSuffix == null) {
                name
            } else {
                name.removeSuffix(slashSuffix.first) + slashSuffix.second
            }
            return normalized.lowercase(Locale.ROOT).replace('_', '-')
        }
    }

    private fun compilePattern(pattern: String): Regex = try {
        Regex(pattern, RegexOption.IGNORE_CASE)
    } catch (error: PatternSyntaxException) {
        throw failure(
            code = "INVALID_ARGUMENT",
            message = "pattern is not a valid regular expression: ${safeMessage(error)}",
            recovery = "Correct the regular expression or use a plain substring pattern.",
            cause = error,
        )
    } catch (error: IllegalArgumentException) {
        throw failure(
            code = "INVALID_ARGUMENT",
            message = "pattern is not a valid regular expression: ${safeMessage(error)}",
            recovery = "Correct the regular expression or use a plain substring pattern.",
            cause = error,
        )
    }

    private fun findPatternSlices(
        locatedInstructions: List<LocatedInstruction>,
        formatter: DisassemblyFormatter,
        pattern: Regex,
        contextLines: Int,
    ): List<IntRangeExclusive> {
        if (locatedInstructions.isEmpty()) return emptyList()

        val matchingIndexes = locatedInstructions.indices.filter { index ->
            formatter.matches(locatedInstructions[index], pattern)
        }
        if (matchingIndexes.isEmpty()) return emptyList()

        val slices = ArrayList<IntRangeExclusive>()
        matchingIndexes.forEach { index ->
            val first = (index.toLong() - contextLines.toLong()).coerceAtLeast(0L).toInt()
            val last = minOf(
                locatedInstructions.size.toLong(),
                index.toLong() + contextLines.toLong() + 1L,
            ).toInt()
            val previous = slices.lastOrNull()
            if (previous != null && first <= previous.last) {
                slices[slices.lastIndex] = IntRangeExclusive(previous.first, maxOf(previous.last, last))
            } else {
                slices += IntRangeExclusive(first, last)
            }
        }
        return slices
    }

    private fun selectPatternInstructions(
        locatedInstructions: List<LocatedInstruction>,
        slices: List<IntRangeExclusive>,
        focusIndex: Int?,
        cursor: Int?,
        limit: Int,
        request: Request,
    ): InstructionSelection {
        val requestedCursor = cursor ?: 0
        if (requestedCursor > locatedInstructions.size) {
            throw failure(
                code = "INVALID_CURSOR",
                message = "cursor $requestedCursor is past the end of '${request.classDescriptor}->${request.methodSignature}'.",
                recovery = "Restart sequential pagination from the first page by omitting cursor.",
            )
        }

        val focused = focusIndex?.let {
            focusedRange(
                instructionCount = locatedInstructions.size,
                focusIndex = it,
                limit = limit,
            )
        }
        val clipped = slices.mapNotNull { slice ->
            val first = maxOf(slice.first, requestedCursor, focused?.first ?: 0)
            val last = minOf(slice.last, focused?.last ?: locatedInstructions.size)
            if (first < last) IntRangeExclusive(first, last) else null
        }
        if (focused != null) {
            return InstructionSelection(slices = clipped, nextCursor = null)
        }

        val limited = limitSlices(clipped, limit)
        val totalInstructionCount = clipped.sumOf { it.last - it.first }
        val selectedInstructionCount = limited.sumOf { it.last - it.first }
        val nextCursor = if (selectedInstructionCount < totalInstructionCount) {
            limited.lastOrNull()?.last?.toString()
        } else {
            null
        }
        return InstructionSelection(slices = limited, nextCursor = nextCursor)
    }

    private fun limitSlices(slices: List<IntRangeExclusive>, limit: Int): List<IntRangeExclusive> {
        var remaining = limit
        val limited = ArrayList<IntRangeExclusive>(slices.size)
        for (slice in slices) {
            if (remaining == 0) break
            val length = slice.last - slice.first
            val count = minOf(length, remaining)
            limited += IntRangeExclusive(slice.first, slice.first + count)
            remaining -= count
        }
        return limited
    }

    private fun formatSlices(
        locatedInstructions: List<LocatedInstruction>,
        slices: List<IntRangeExclusive>,
        formatter: DisassemblyFormatter,
        focusIndex: Int?,
    ): List<String> = buildList {
        slices.forEachIndexed { sliceIndex, slice ->
            if (sliceIndex > 0) add("---")
            for (instructionIndex in slice.first until slice.last) {
                val located = locatedInstructions[instructionIndex]
                add(formatter.format(located, isFocused = located.index == focusIndex))
            }
        }
    }

    private fun buildBranchLabels(
        classDef: ClassDef,
        method: Method,
        instructions: List<LocatedInstruction>,
        classes: List<ClassDef>,
        annotateEnumCases: Boolean,
    ): BranchLabels {
        val offsets = instructions.mapTo(HashSet(instructions.size)) { it.codeOffset }
        val byOffset = instructions.associateBy { it.codeOffset }
        val switchBaseByPayload = HashMap<Int, Int>()
        val edges = ArrayList<BranchEdge>()

        instructions.forEach { located ->
            val opcode = try {
                located.instruction.opcode
            } catch (error: RuntimeException) {
                throw inspectionFailure(classDef, method, located.codeOffset, "Could not read opcode: ${safeMessage(error)}", error)
            }
            val offsetInstruction = located.instruction as? OffsetInstruction
            if (opcode in BRANCH_OPCODES && offsetInstruction == null) {
                throw inspectionFailure(
                    classDef,
                    method,
                    located.codeOffset,
                    "${opcode.name} does not expose a verifiable branch offset.",
                )
            }
            if (offsetInstruction == null) return@forEach
            val branchOffset = try {
                offsetInstruction.codeOffset
            } catch (error: RuntimeException) {
                throw inspectionFailure(classDef, method, located.codeOffset, "Could not read branch offset: ${safeMessage(error)}", error)
            }
            val target = checkedBranchTarget(
                classDef = classDef,
                method = method,
                baseOffset = located.codeOffset,
                relativeOffset = branchOffset,
                detail = "Branch target",
            )
            if (target !in offsets) {
                throw inspectionFailure(
                    classDef,
                    method,
                    located.codeOffset,
                    "Branch target $target is not an instruction boundary.",
                )
            }

            when (opcode) {
                Opcode.PACKED_SWITCH -> {
                    if (byOffset[target]?.instruction !is PackedSwitchPayload) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Packed-switch target $target is not a packed-switch payload.",
                        )
                    }
                    recordSwitchPayloadSource(
                        classDef = classDef,
                        method = method,
                        payloadOffset = target,
                        switchOffset = located.codeOffset,
                        switchBaseByPayload = switchBaseByPayload,
                    )
                }

                Opcode.SPARSE_SWITCH -> {
                    if (byOffset[target]?.instruction !is SparseSwitchPayload) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Sparse-switch target $target is not a sparse-switch payload.",
                        )
                    }
                    recordSwitchPayloadSource(
                        classDef = classDef,
                        method = method,
                        payloadOffset = target,
                        switchOffset = located.codeOffset,
                        switchBaseByPayload = switchBaseByPayload,
                    )
                }

                Opcode.FILL_ARRAY_DATA -> {
                    if (byOffset[target]?.instruction !is ArrayPayload) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "fill-array-data target $target is not an array payload.",
                        )
                    }
                }

                else -> Unit
            }
            edges += BranchEdge(target = target, labelPrefix = branchLabelPrefix(opcode))
        }

        instructions.forEach { located ->
            when (val payload = located.instruction) {
                is PackedSwitchPayload -> {
                    val switchOffset = switchBaseByPayload[located.codeOffset]
                        ?: throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Packed-switch payload is not referenced by a uniquely resolved packed-switch instruction.",
                        )
                    val elements = try {
                        payload.switchElements
                    } catch (error: RuntimeException) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Could not read packed-switch elements: ${safeMessage(error)}",
                            error,
                        )
                    }
                    elements.forEach { element ->
                        val target = checkedBranchTarget(
                            classDef = classDef,
                            method = method,
                            baseOffset = switchOffset,
                            relativeOffset = element.offset,
                            detail = "Packed-switch target",
                        )
                        if (target !in offsets) {
                            throw inspectionFailure(
                                classDef,
                                method,
                                located.codeOffset,
                                "Packed-switch target $target is not an instruction boundary.",
                            )
                        }
                        edges += BranchEdge(target = target, labelPrefix = "pswitch")
                    }
                }

                is SparseSwitchPayload -> {
                    val switchOffset = switchBaseByPayload[located.codeOffset]
                        ?: throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Sparse-switch payload is not referenced by a uniquely resolved sparse-switch instruction.",
                        )
                    val elements = try {
                        payload.switchElements
                    } catch (error: RuntimeException) {
                        throw inspectionFailure(
                            classDef,
                            method,
                            located.codeOffset,
                            "Could not read sparse-switch elements: ${safeMessage(error)}",
                            error,
                        )
                    }
                    elements.forEach { element ->
                        val target = checkedBranchTarget(
                            classDef = classDef,
                            method = method,
                            baseOffset = switchOffset,
                            relativeOffset = element.offset,
                            detail = "Sparse-switch target",
                        )
                        if (target !in offsets) {
                            throw inspectionFailure(
                                classDef,
                                method,
                                located.codeOffset,
                                "Sparse-switch target $target is not an instruction boundary.",
                            )
                        }
                        edges += BranchEdge(target = target, labelPrefix = "sswitch")
                    }
                }
            }
        }

        val labels = LinkedHashMap<Int, String>()
        val counters = HashMap<String, Int>()
        edges.forEach { edge ->
            if (edge.target !in labels) {
                val number = counters[edge.labelPrefix] ?: 0
                labels[edge.target] = ":${edge.labelPrefix}_$number"
                counters[edge.labelPrefix] = number + 1
            }
        }
        val enumNamesByPayloadKey = if (annotateEnumCases) {
            val resolver = EnumCaseResolver(classes)
            val methodInstructions = instructions.map { it.instruction }
            switchBaseByPayload.mapNotNull { (payloadOffset, switchOffset) ->
                val switchIndex = byOffset[switchOffset]?.index ?: return@mapNotNull null
                val names = try {
                    resolver.namesForSwitch(method, methodInstructions, switchIndex)
                } catch (error: RuntimeException) {
                    throw inspectionFailure(
                        classDef,
                        method,
                        switchOffset,
                        "Could not resolve enum switch cases: ${safeMessage(error)}",
                        error,
                    )
                }
                if (names.isEmpty()) null else payloadOffset to names
            }.toMap()
        } else {
            emptyMap()
        }
        return BranchLabels(
            labelsByTarget = labels,
            switchBaseByPayload = switchBaseByPayload,
            enumNamesByPayloadKey = enumNamesByPayloadKey,
        )
    }

    private fun recordSwitchPayloadSource(
        classDef: ClassDef,
        method: Method,
        payloadOffset: Int,
        switchOffset: Int,
        switchBaseByPayload: MutableMap<Int, Int>,
    ) {
        val previous = switchBaseByPayload[payloadOffset]
        if (previous != null && previous != switchOffset) {
            throw inspectionFailure(
                classDef,
                method,
                switchOffset,
                "Switch payload $payloadOffset is referenced by multiple switch instructions ($previous and $switchOffset).",
            )
        }
        switchBaseByPayload[payloadOffset] = switchOffset
    }

    private fun checkedBranchTarget(
        classDef: ClassDef,
        method: Method,
        baseOffset: Int,
        relativeOffset: Int,
        detail: String,
    ): Int = try {
        Math.addExact(baseOffset, relativeOffset)
    } catch (error: ArithmeticException) {
        throw inspectionFailure(classDef, method, baseOffset, "$detail overflowed.", error)
    }

    private fun branchLabelPrefix(opcode: Opcode): String {
        val opcodeName = opcode.name.lowercase(Locale.ROOT).replace('_', '-')
        return when {
            opcodeName.startsWith("if-") -> "cond"
            opcodeName.startsWith("goto") -> "goto"
            opcode == Opcode.PACKED_SWITCH -> "pswitch_data"
            opcode == Opcode.SPARSE_SWITCH -> "sswitch_data"
            opcode == Opcode.FILL_ARRAY_DATA -> "array_data"
            else -> "branch"
        }
    }

    private fun renderInstruction(
        classDef: ClassDef,
        method: Method,
        located: LocatedInstruction,
        branchLabels: BranchLabels,
    ): InstructionInfo {
        val instruction = located.instruction
        val operands = linkedMapOf<String, Any?>()
        located.registers.registers?.let { operands["registers"] = it }
        if (located.registers.rangeStart != null && located.registers.rangeCount != null) {
            operands["register_range"] = linkedMapOf(
                "start" to located.registers.rangeStart,
                "count" to located.registers.rangeCount,
            )
        }

        try {
            when (instruction) {
                is NarrowLiteralInstruction -> operands["narrow_literal"] = instruction.narrowLiteral
                is WideLiteralInstruction -> operands["wide_literal"] = instruction.wideLiteral
            }

            (instruction as? ReferenceInstruction)?.let { referenceInstruction ->
                operands["reference"] = renderReference(referenceInstruction.reference, classDef, method, located.codeOffset)
                (instruction as? DualReferenceInstruction)?.let { dual ->
                    operands["reference2"] = renderReference(dual.reference2, classDef, method, located.codeOffset)
                }
            }

            (instruction as? OffsetInstruction)?.let { offsetInstruction ->
                val branchOffset = offsetInstruction.codeOffset
                operands["branch_offset"] = branchOffset
                operands["branch_target"] = Math.addExact(located.codeOffset, branchOffset)
            }

            (instruction as? FieldOffsetInstruction)?.let { operands["field_offset"] = it.fieldOffset }
            (instruction as? InlineIndexInstruction)?.let { operands["inline_index"] = it.inlineIndex }
            (instruction as? VtableIndexInstruction)?.let { operands["vtable_index"] = it.vtableIndex }
            (instruction as? VerificationErrorInstruction)?.let { operands["verification_error"] = it.verificationError }

            payloadOperands(instruction, located.codeOffset, branchLabels, operands)
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw inspectionFailure(classDef, method, located.codeOffset, "Operand value overflowed.", error)
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, located.codeOffset, "Could not decode operands: ${safeMessage(error)}", error)
        }

        val opcode = instruction.opcode.name
            .uppercase(Locale.ROOT)
            .replace('-', '_')
            .replace('/', '_')
        return InstructionInfo(
            index = located.index,
            codeOffset = located.codeOffset,
            opcode = opcode,
            codeUnits = located.codeUnits,
            operands = operands,
        )
    }

    private fun renderReference(
        reference: Reference,
        classDef: ClassDef,
        method: Method,
        codeOffset: Int,
    ): Map<String, Any?> {
        try {
            reference.validateReference()
        } catch (error: Reference.InvalidReferenceException) {
            throw inspectionFailure(classDef, method, codeOffset, "Reference validation failed: ${safeMessage(error)}", error)
        } catch (error: RuntimeException) {
            throw inspectionFailure(classDef, method, codeOffset, "Reference validation failed: ${safeMessage(error)}", error)
        }

        val kind: String
        val value: String
        when (reference) {
            is StringReference -> {
                kind = "string"
                value = reference.string
            }
            is TypeReference -> {
                kind = "type"
                value = reference.type
            }
            is FieldReference -> {
                kind = "field"
                value = ReferenceUtil.getFieldDescriptor(reference)
            }
            is MethodReference -> {
                kind = "method"
                value = ReferenceUtil.getMethodDescriptor(reference)
            }
            is MethodProtoReference -> {
                kind = "method_proto"
                value = ReferenceUtil.getMethodProtoDescriptor(reference)
            }
            is MethodHandleReference -> {
                kind = "method_handle"
                value = ReferenceUtil.getMethodHandleString(reference)
            }
            is CallSiteReference -> {
                kind = "call_site"
                value = ReferenceUtil.getCallSiteString(reference)
            }
            else -> throw inspectionFailure(classDef, method, codeOffset, "Unsupported dexlib2 reference type ${reference.javaClass.name}.")
        }

        val bounded = value.take(MAX_REFERENCE_VALUE_LENGTH)
        val result = linkedMapOf<String, Any?>(
            "kind" to kind,
            "value" to bounded,
        )
        if (value.length > MAX_REFERENCE_VALUE_LENGTH) {
            result["truncated"] = true
            result["length"] = value.length
        }
        return result
    }

    private fun payloadOperands(
        instruction: Instruction,
        payloadOffset: Int,
        branchLabels: BranchLabels,
        operands: MutableMap<String, Any?>,
    ) {
        when (instruction) {
            is ArrayPayload -> {
                val elements = instruction.arrayElements
                val payload = linkedMapOf<String, Any?>(
                    "kind" to "array",
                    "element_width" to instruction.elementWidth,
                    "element_count" to elements.size,
                    "elements" to elements.take(MAX_PAYLOAD_ELEMENTS),
                )
                if (elements.size > MAX_PAYLOAD_ELEMENTS) payload["truncated"] = true
                operands["payload"] = payload
            }
            is PackedSwitchPayload -> {
                val elements = instruction.switchElements
                val switchBase = branchLabels.switchBaseByPayload[payloadOffset]
                    ?: throw IllegalStateException("Packed-switch payload at $payloadOffset has no switch instruction")
                val labels = elements.associate { element ->
                    val target = Math.addExact(switchBase, element.offset)
                    element.key.toString() to (branchLabels.labelFor(target)
                        ?: throw IllegalStateException("Packed-switch target $target has no label"))
                }
                val payload = linkedMapOf<String, Any?>(
                    "kind" to "packed_switch",
                    "element_count" to elements.size,
                    "elements" to elements.map { element ->
                        val target = Math.addExact(switchBase, element.offset)
                        linkedMapOf<String, Any?>(
                            "key" to element.key,
                            "offset" to element.offset,
                            "code_offset" to target,
                            "label" to labels.getValue(element.key.toString()),
                        )
                    },
                    "key_to_label" to labels,
                )
                operands["payload"] = payload
            }
            is SparseSwitchPayload -> {
                val elements = instruction.switchElements
                val switchBase = branchLabels.switchBaseByPayload[payloadOffset]
                    ?: throw IllegalStateException("Sparse-switch payload at $payloadOffset has no switch instruction")
                val labels = elements.associate { element ->
                    val target = Math.addExact(switchBase, element.offset)
                    element.key.toString() to (branchLabels.labelFor(target)
                        ?: throw IllegalStateException("Sparse-switch target $target has no label"))
                }
                val payload = linkedMapOf<String, Any?>(
                    "kind" to "sparse_switch",
                    "element_count" to elements.size,
                    "elements" to elements.map { element ->
                        val target = Math.addExact(switchBase, element.offset)
                        linkedMapOf<String, Any?>(
                            "key" to element.key,
                            "offset" to element.offset,
                            "code_offset" to target,
                            "label" to labels.getValue(element.key.toString()),
                        )
                    },
                    "key_to_label" to labels,
                )
                operands["payload"] = payload
            }
            is PayloadInstruction -> throw IllegalStateException("Unsupported payload instruction ${instruction.opcode.name}")
        }
    }

    private fun focusedRange(instructionCount: Int, focusIndex: Int, limit: Int): IntRangeExclusive {
        if (instructionCount == 0) return IntRangeExclusive(0, 0)
        val windowSize = minOf(instructionCount, limit)
        val centeredStart = focusIndex - limit / 2
        val start = centeredStart.coerceIn(0, instructionCount - windowSize)
        return IntRangeExclusive(start, start + windowSize)
    }

    private fun sequentialRange(
        instructionCount: Int,
        cursor: Int,
        limit: Int,
        request: Request,
    ): IntRangeExclusive {
        if (cursor > instructionCount) {
            throw failure(
                code = "INVALID_CURSOR",
                message = "cursor $cursor is past the end of '${request.classDescriptor}->${request.methodSignature}'.",
                recovery = "Restart sequential pagination from the first page by omitting cursor.",
            )
        }
        val end = minOf(instructionCount.toLong(), cursor.toLong() + limit.toLong()).toInt()
        return IntRangeExclusive(cursor, end)
    }

    private fun checkedRegisterAdvance(
        register: Int,
        width: Int,
        registerCount: Int,
        method: Method,
        request: Request,
    ): Int {
        val end = try {
            Math.addExact(register, width)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(method, request, "Parameter register layout overflowed.", error)
        }
        if (register < 0 || end > registerCount) {
            throw registerAmbiguity(method, request, "Parameter register v$register..v${end - 1} exceeds register count $registerCount.")
        }
        return end
    }

    private fun checkedAliasAdvance(alias: Int, width: Int, method: Method, request: Request): Int = try {
        Math.addExact(alias, width)
    } catch (error: ArithmeticException) {
        throw registerAmbiguity(method, request, "Parameter alias layout overflowed.", error)
    }

    private fun registerAmbiguity(method: Method, request: Request, detail: String, cause: Throwable? = null): DexAnalysisFailure =
        failure(
            code = "REGISTER_LAYOUT_AMBIGUOUS",
            message = "Could not verify registers for '${request.classDescriptor}->${canonicalMethodSignature(method)}': $detail",
            recovery = "Use a readable APK with a valid DEX register layout, then retry inspection.",
            retryable = false,
            cause = cause,
        )

    private fun inspectionFailure(
        classDef: ClassDef,
        method: Method,
        codeOffset: Int,
        detail: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = failure(
        code = "INSPECTION_FAILED",
        message = "Could not inspect '${classDef.type}->${canonicalMethodSignature(method)}' at code offset $codeOffset: $detail",
        recovery = "Replace or re-obtain the APK, then retry inspection.",
        retryable = false,
        cause = cause,
    )

    private fun canonicalMethodSignature(method: Method): String = ReferenceUtil.getMethodDescriptor(method, true)

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        retryable: Boolean = false,
        cause: Throwable? = null,
        diagnostics: Map<String, Any?>? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(code, message, recovery, retryable, cause, diagnostics)

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun isValidClassDescriptor(descriptor: String): Boolean =
        descriptor.startsWith("L") && isValidTypeDescriptor(descriptor, allowVoid = false) && descriptor.endsWith(";")

    private fun isValidMethodSignature(signature: String): Boolean {
        if (!signature.contains('(')) {
            return signature.isNotEmpty() && signature.none {
                it.isWhitespace() || it == ';' || it == '[' || it == ']' || it == ')' || it == '('
            }
        }

        val open = signature.indexOf('(')
        val close = signature.indexOf(')', open + 1)
        if (open <= 0 || close < open || close == signature.length - 1 || signature.indexOf('(', open + 1) >= 0) return false
        val name = signature.substring(0, open)
        if (name.any { it.isWhitespace() || it == ';' || it == '[' }) return false

        var position = open + 1
        while (position < close) {
            val end = descriptorEnd(signature, position, close, allowVoid = false) ?: return false
            position = end
        }
        return descriptorEnd(signature, close + 1, signature.length, allowVoid = true) == signature.length
    }

    private fun isValidTypeDescriptor(descriptor: String, allowVoid: Boolean): Boolean =
        descriptorEnd(descriptor, 0, descriptor.length, allowVoid) == descriptor.length

    private fun descriptorEnd(value: String, start: Int, limit: Int, allowVoid: Boolean): Int? {
        if (start >= limit) return null
        var position = start
        while (position < limit && value[position] == '[') position++
        if (position >= limit) return null
        return when (value[position]) {
            'V' -> if (allowVoid && position == start) position + 1 else null
            'Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D' -> position + 1
            'L' -> {
                val semicolon = value.indexOf(';', position + 1)
                if (semicolon < 0 || semicolon >= limit || semicolon == position + 1) return null
                val body = value.substring(position + 1, semicolon)
                if (body.any { it.isWhitespace() || it == '[' || it == ']' || it == ';' }) return null
                semicolon + 1
            }
            else -> null
        }?.takeIf { it <= limit }
    }

    private fun ceilDivide(value: Int, divisor: Int): Int =
        Math.addExact(value, divisor - 1) / divisor

    private data class IntRangeExclusive(val first: Int, val last: Int) {
        fun contains(index: Int): Boolean = index >= first && index < last
    }

    companion object {
        const val DEFAULT_LIMIT = 32
        const val DEFAULT_FOCUSED_LIMIT = 20
        const val DEFAULT_CONTEXT_LINES = 5
        const val MAX_LIMIT = 500
        const val DEFAULT_INSTRUCTION_LIMIT = DEFAULT_LIMIT
        const val DEFAULT_FOCUSED_INSTRUCTION_LIMIT = DEFAULT_FOCUSED_LIMIT
        const val MAX_INSTRUCTION_LIMIT = MAX_LIMIT
        private const val MAX_PAYLOAD_ELEMENTS = 32
        private const val MAX_ENUM_CASE_ANNOTATIONS = 512
        private const val MAX_REFERENCE_VALUE_LENGTH = 4096
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private val BRANCH_OPCODES = setOf(
            Opcode.GOTO,
            Opcode.GOTO_16,
            Opcode.GOTO_32,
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
            Opcode.PACKED_SWITCH,
            Opcode.SPARSE_SWITCH,
        )
    }
}
