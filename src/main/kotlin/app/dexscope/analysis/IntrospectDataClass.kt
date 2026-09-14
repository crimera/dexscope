package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.UnknownInstruction
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import java.util.Locale

/**
 * Correlates data-class labels with the instance fields read while formatting
 * a model. The implementation deliberately consumes dexlib2 interfaces rather
 * than smali text so multidex loading and instruction semantics stay shared
 * with the other MCP primitives.
 */
class IntrospectDataClass(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String = DEFAULT_METHOD_SIGNATURE,
        val labels: List<String>? = null,
    )

    data class Result(
        val classDescriptor: String,
        val methodSignature: String,
        val fields: List<FieldInfo>,
        val unmappedLabels: List<String>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "method" to methodSignature,
            "fields" to fields.map { it.toMap() },
            "unmapped_labels" to unmappedLabels,
        )
    }

    data class FieldInfo(
        val label: String,
        val rawLiteral: String,
        val fieldName: String,
        val fieldType: String,
        val definingClass: String,
        val accessFlags: List<String>,
        val opcode: String,
        val getter: GetterInfo?,
        val accessorRecommendation: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "label" to label,
            "raw_literal" to rawLiteral,
            "field_name" to fieldName,
            "field_type" to fieldType,
            "defining_class" to definingClass,
            "access_flags" to accessFlags,
            "opcode" to opcode,
            "getter" to getter?.toMap(),
            "accessor_recommendation" to accessorRecommendation,
        )
    }

    data class GetterInfo(
        val name: String,
        val signature: String,
        val accessFlags: List<String>,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "name" to name,
            "signature" to signature,
            "access_flags" to accessFlags,
        )
    }

    private data class LabelCandidate(
        val label: String,
        val rawLiteral: String,
        val instructionIndex: Int,
        val register: Int,
    )

    private data class FieldRead(
        val field: FieldReference,
        val destinationRegister: Int,
    )

    fun introspect(request: Request): Result {
        validateRequest(request)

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

        val instructions = readInstructions(classDef, method, implementation)
        val allCandidates = discoverLabels(instructions, implementation.registerCount, classDef, method)
        val selectedCandidates = selectCandidates(allCandidates, request.labels, classDef, method)
        if (allCandidates.isEmpty()) {
            throw failure(
                code = "NO_FIELDS_FOUND",
                message = "No recognizable data-class labels were found in '${classDef.type}->${methodSignature(method)}'.",
                recovery = "Choose a data-class formatter or serializer method containing label string literals.",
            )
        }
        if (selectedCandidates.size > MAX_DISCOVERED_LABELS) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "The selected labels for '${classDef.type}->${methodSignature(method)}' exceed the bounded limit of $MAX_DISCOVERED_LABELS.",
                recovery = "Use a narrower formatter method or request a smaller model surface.",
            )
        }
        val groupedCandidates = LinkedHashMap<String, MutableList<LabelCandidate>>()
        selectedCandidates.forEach { candidate ->
            groupedCandidates.getOrPut(candidate.label) { mutableListOf() }.add(candidate)
        }

        val fields = ArrayList<FieldInfo>(groupedCandidates.size)
        val unmappedLabels = ArrayList<String>()
        groupedCandidates.forEach { (label, candidates) ->
            val fieldCandidates = candidates.flatMap { candidate ->
                correlateField(
                    candidate = candidate,
                    allCandidates = allCandidates,
                    instructions = instructions,
                    classDef = classDef,
                    method = method,
                    registerCount = implementation.registerCount,
                )
            }.distinctBy(::fieldKey)

            when {
                fieldCandidates.size > 1 -> throw failure(
                    code = "INTROSPECTION_FAILED",
                    message = "Label '$label' in '${classDef.type}->${methodSignature(method)}' maps to conflicting fields: ${fieldCandidates.joinToString { fieldKey(it) }}.",
                    recovery = "Choose a formatter method with one unambiguous field access per label.",
                )
                fieldCandidates.isEmpty() -> unmappedLabels += label
                else -> fields += buildFieldInfo(
                    label = label,
                    rawLiteral = candidates.first().rawLiteral,
                    field = fieldCandidates.single(),
                    classDef = classDef,
                    method = method,
                )
            }
        }

        if (fields.size > MAX_OUTPUT_FIELDS) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Introspection would return more than $MAX_OUTPUT_FIELDS fields for '${classDef.type}->${methodSignature(method)}'.",
                recovery = "Request a bounded subset through the labels argument.",
            )
        }

        return Result(
            classDescriptor = classDef.type,
            methodSignature = methodSignature(method),
            fields = fields,
            unmappedLabels = unmappedLabels,
        )
    }

    private fun validateRequest(request: Request) {
        if (request.apk.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "apk must be a non-empty APK path.",
                recovery = "Provide an absolute or relative path to an existing APK/container file.",
            )
        }
        if (request.apk.length > MAX_APK_LENGTH) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "apk path exceeds the supported length.",
                recovery = "Use an explicit APK path within the supported length limit.",
            )
        }
        if (!isValidClassDescriptor(request.classDescriptor)) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "class_descriptor must be a valid class descriptor.",
                recovery = "Use a descriptor such as Lcom/example/Model;.",
            )
        }
        if (request.classDescriptor.length > MAX_DESCRIPTOR_LENGTH) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "class_descriptor exceeds the supported descriptor length.",
                recovery = "Use the exact class descriptor returned by search_anchors.",
            )
        }
        if (request.methodSignature.length > MAX_METHOD_SIGNATURE_LENGTH || !isValidMethodSignature(request.methodSignature)) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "method_signature must use name(parameter-descriptors)return-descriptor format.",
                recovery = "Use toString()Ljava/lang/String; or the exact formatter signature returned by search_anchors.",
            )
        }
        request.labels?.forEach { label ->
            if (label.isEmpty() || label.length > MAX_LABEL_LENGTH) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "labels must contain non-empty strings no longer than $MAX_LABEL_LENGTH characters.",
                    recovery = "Provide semantic labels or omit labels to discover all fields.",
                )
            }
        }
        if (request.labels != null && request.labels.size > MAX_REQUEST_LABELS) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "labels may contain at most $MAX_REQUEST_LABELS values.",
                recovery = "Request a smaller bounded subset of labels.",
            )
        }
    }

    private fun resolveMethod(classDef: ClassDef, request: Request): Method {
        val matches = try {
            classDef.methods.filter { method -> methodSignature(method) == request.methodSignature }
        } catch (error: RuntimeException) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Could not resolve a method in '${request.classDescriptor}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry introspection.",
                cause = error,
            )
        }

        return when {
            matches.isEmpty() -> throw failure(
                code = "METHOD_NOT_FOUND",
                message = "Method '${request.methodSignature}' was not found in class '${request.classDescriptor}'.",
                recovery = "Use the exact class and method values returned by search_anchors.",
            )
            matches.size > 1 -> throw failure(
                code = "METHOD_AMBIGUOUS",
                message = "Multiple methods with signature '${request.methodSignature}' were found in class '${request.classDescriptor}'.",
                recovery = "Use a well-formed APK with unique method signatures.",
            )
            else -> matches.single()
        }
    }

    private fun readInstructions(
        classDef: ClassDef,
        method: Method,
        implementation: MethodImplementation,
    ): List<Instruction> {
        val registerCount = implementation.registerCount
        if (registerCount < 0) {
            throw introspectionFailure(classDef, method, 0, "DEX reported a negative implementation register count.")
        }

        val instructions = ArrayList<Instruction>()
        var index = 0
        try {
            for (instruction in implementation.instructions) {
                if (instructions.size >= MAX_INSTRUCTIONS) {
                    throw introspectionFailure(
                        classDef,
                        method,
                        index,
                        "Instruction stream exceeds the bounded limit of $MAX_INSTRUCTIONS.",
                    )
                }
                verifyInstructionWidth(instruction, classDef, method, index)
                verifyInstructionRegisters(instruction, registerCount, classDef, method, index)
                instructions += instruction
                index++
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw introspectionFailure(classDef, method, index, "Instruction width or register range overflowed.", error)
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, index, "Could not walk the instruction stream: ${safeMessage(error)}", error)
        }
        return instructions
    }

    private fun verifyInstructionWidth(
        instruction: Instruction,
        classDef: ClassDef,
        method: Method,
        index: Int,
    ) {
        if (instruction is UnknownInstruction) {
            throw introspectionFailure(classDef, method, index, "dexlib2 reported an unknown opcode.")
        }
        val width = try {
            instruction.codeUnits
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, index, "Could not read instruction width: ${safeMessage(error)}", error)
        }
        if (width <= 0) {
            throw introspectionFailure(classDef, method, index, "Instruction width $width is not verifiable.")
        }

        try {
            when (val format = instruction.opcode.format) {
                Format.ArrayPayload -> {
                    val payload = instruction as? ArrayPayload
                        ?: throw introspectionFailure(classDef, method, index, "ARRAY_PAYLOAD has no array payload interface.")
                    if (payload.elementWidth !in setOf(1, 2, 4, 8)) {
                        throw introspectionFailure(classDef, method, index, "Array payload element width ${payload.elementWidth} is invalid.")
                    }
                    val dataUnits = ceilDivide(Math.multiplyExact(payload.elementWidth, payload.arrayElements.size), 2)
                    val expected = Math.addExact(4, dataUnits)
                    if (width != expected) {
                        throw introspectionFailure(classDef, method, index, "Array payload width $width does not match verified width $expected.")
                    }
                }
                Format.PackedSwitchPayload -> {
                    val payload = instruction as? PackedSwitchPayload
                        ?: throw introspectionFailure(classDef, method, index, "PACKED_SWITCH_PAYLOAD has no packed-switch payload interface.")
                    val expected = Math.addExact(4, Math.multiplyExact(payload.switchElements.size, 2))
                    if (width != expected) {
                        throw introspectionFailure(classDef, method, index, "Packed-switch payload width $width does not match verified width $expected.")
                    }
                }
                Format.SparseSwitchPayload -> {
                    val payload = instruction as? SparseSwitchPayload
                        ?: throw introspectionFailure(classDef, method, index, "SPARSE_SWITCH_PAYLOAD has no sparse-switch payload interface.")
                    val expected = Math.addExact(2, Math.multiplyExact(payload.switchElements.size, 4))
                    if (width != expected) {
                        throw introspectionFailure(classDef, method, index, "Sparse-switch payload width $width does not match verified width $expected.")
                    }
                }
                else -> {
                    val formatSize = format.size
                    val widthInBytes = Math.multiplyExact(width, 2)
                    if (format.isPayloadFormat || formatSize <= 0 || widthInBytes != formatSize) {
                        throw introspectionFailure(
                            classDef,
                            method,
                            index,
                            "Instruction width $width code units does not match dexlib2 format ${format.name} (${formatSize} bytes).",
                        )
                    }
                }
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw introspectionFailure(classDef, method, index, "Instruction width calculation overflowed.", error)
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, index, "Could not verify instruction width: ${safeMessage(error)}", error)
        }
    }

    private fun verifyInstructionRegisters(
        instruction: Instruction,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
        index: Int,
    ) {
        fun checkRegister(register: Int) {
            if (register < 0 || register >= registerCount) {
                throw introspectionFailure(
                    classDef,
                    method,
                    index,
                    "Instruction references v$register outside register count $registerCount.",
                )
            }
        }

        try {
            if (instruction is RegisterRangeInstruction) {
                val count = instruction.registerCount
                val start = instruction.startRegister
                if (count < 0 || start < 0) {
                    throw introspectionFailure(classDef, method, index, "Register range has a negative start or count.")
                }
                val endExclusive = Math.addExact(start, count)
                if (endExclusive > registerCount) {
                    throw introspectionFailure(
                        classDef,
                        method,
                        index,
                        "Register range v$start..v${endExclusive - 1} exceeds register count $registerCount.",
                    )
                }
                return
            }

            if (instruction is FiveRegisterInstruction) {
                val count = instruction.registerCount
                if (count !in 0..5) {
                    throw introspectionFailure(classDef, method, index, "Five-register instruction reported invalid register count $count.")
                }
                listOf(
                    instruction.registerC,
                    instruction.registerD,
                    instruction.registerE,
                    instruction.registerF,
                    instruction.registerG,
                ).take(count).forEach(::checkRegister)
                return
            }

            if (instruction is ThreeRegisterInstruction) {
                listOf(instruction.registerA, instruction.registerB, instruction.registerC).forEach(::checkRegister)
                return
            }
            if (instruction is TwoRegisterInstruction) {
                listOf(instruction.registerA, instruction.registerB).forEach(::checkRegister)
                return
            }
            if (instruction is OneRegisterInstruction) {
                checkRegister(instruction.registerA)
                return
            }
            if (instruction is VariableRegisterInstruction) {
                throw introspectionFailure(classDef, method, index, "Register-bearing instruction has an unsupported register shape.")
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw introspectionFailure(classDef, method, index, "Register range overflowed.", error)
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, index, "Could not validate instruction registers: ${safeMessage(error)}", error)
        }
    }

    private fun discoverLabels(
        instructions: List<Instruction>,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
    ): List<LabelCandidate> {
        val candidates = ArrayList<LabelCandidate>()
        instructions.forEachIndexed { index, instruction ->
            if (instruction.opcode != Opcode.CONST_STRING && instruction.opcode != Opcode.CONST_STRING_JUMBO) return@forEachIndexed
            val stringReference = reference<StringReference>(instruction) ?: return@forEachIndexed
            val literal = try {
                stringReference.validateReference()
                stringReference.string
            } catch (error: Reference.InvalidReferenceException) {
                throw introspectionFailure(classDef, method, index, "Const-string reference validation failed: ${safeMessage(error)}", error)
            } catch (error: RuntimeException) {
                throw introspectionFailure(classDef, method, index, "Could not read const-string reference: ${safeMessage(error)}", error)
            }
            val label = extractDataClassLabel(literal) ?: return@forEachIndexed
            if (literal.length > MAX_RAW_LITERAL_LENGTH) {
                throw introspectionFailure(
                    classDef,
                    method,
                    index,
                    "Recognizable label literal exceeds the bounded output length of $MAX_RAW_LITERAL_LENGTH.",
                )
            }
            val oneRegister = instruction as? OneRegisterInstruction
                ?: throw introspectionFailure(classDef, method, index, "Recognizable label literal has no one-register const-string layout.")
            val register = oneRegister.registerA
            if (register < 0 || register >= registerCount) {
                throw introspectionFailure(classDef, method, index, "Label register v$register is outside register count $registerCount.")
            }
            candidates += LabelCandidate(
                label = label,
                rawLiteral = literal,
                instructionIndex = index,
                register = register,
            )
        }
        return candidates
    }

    private fun extractDataClassLabel(literal: String): String? {
        val openParen = literal.indexOf('(')
        val equalsIndex = literal.indexOf('=')
        if (openParen > 0 && equalsIndex > openParen + 1) {
            val className = literal.substring(0, openParen)
            val fieldName = literal.substring(openParen + 1, equalsIndex)
            if (isValidIdentifier(className) && isValidIdentifier(fieldName)) return fieldName
        }

        if (literal.startsWith(',')) {
            var fieldStart = 1
            while (fieldStart < literal.length && literal[fieldStart].isWhitespace()) fieldStart++
            val delimiterEqualsIndex = literal.indexOf('=', fieldStart)
            if (delimiterEqualsIndex > fieldStart) {
                val fieldName = literal.substring(fieldStart, delimiterEqualsIndex)
                if (isValidIdentifier(fieldName)) return fieldName
            }
        }

        if (equalsIndex > 0) {
            val fieldName = literal.substring(0, equalsIndex)
            if (isValidIdentifier(fieldName)) return fieldName
        }

        return null
    }

    private fun isValidIdentifier(value: String): Boolean {
        if (value.isEmpty()) return false
        return value.all { character ->
            character in 'a'..'z' ||
                character in 'A'..'Z' ||
                character in '0'..'9' ||
                character == '_' ||
                character == '$'
        }
    }

    private fun selectCandidates(
        allCandidates: List<LabelCandidate>,
        requestedLabels: List<String>?,
        classDef: ClassDef,
        method: Method,
    ): List<LabelCandidate> {
        if (requestedLabels == null || requestedLabels.isEmpty()) return allCandidates

        val missing = requestedLabels.filter { requested ->
            allCandidates.none { candidate -> candidate.label == requested || candidate.rawLiteral == requested }
        }.distinct()
        if (missing.isNotEmpty()) {
            throw failure(
                code = "LABEL_NOT_FOUND",
                message = "Requested label(s) ${missing.joinToString(prefix = "'", postfix = "'", separator = "', '")} were not found in '${classDef.type}->${methodSignature(method)}'.",
                recovery = "Use labels returned by the formatter's const-string literals or omit labels.",
            )
        }

        return allCandidates.filter { candidate ->
            requestedLabels.any { requested -> candidate.label == requested || candidate.rawLiteral == requested }
        }
    }

    private fun correlateField(
        candidate: LabelCandidate,
        allCandidates: List<LabelCandidate>,
        instructions: List<Instruction>,
        classDef: ClassDef,
        method: Method,
        registerCount: Int,
    ): List<FieldReference> {
        val evidence = ArrayList<FieldReference>()
        fun addEvidence(field: FieldReference?) {
            if (field != null) evidence += field
        }
        val labelConsumerIndex = instructions.withIndex()
            .drop(candidate.instructionIndex + 1)
            .firstOrNull { (_, instruction) ->
                val methodReference = reference<MethodReference>(instruction) ?: return@firstOrNull false
                if (!isStringBuilderLabelConsumer(methodReference)) return@firstOrNull false
                val arguments = invokeArgumentRegisters(instruction, methodReference, registerCount, classDef, method)
                arguments.getOrNull(1) == candidate.register
            }
            ?.index

        if (labelConsumerIndex != null) {
            val valueAppend = instructions.withIndex()
                .drop(labelConsumerIndex + 1)
                .firstOrNull { (_, instruction) ->
                    val methodReference = reference<MethodReference>(instruction) ?: return@firstOrNull false
                    isStringBuilderValueAppend(methodReference)
                }
            if (valueAppend != null) {
                val methodReference = reference<MethodReference>(valueAppend.value)
                    ?: throw introspectionFailure(classDef, method, valueAppend.index, "StringBuilder append has no method reference.")
                val arguments = invokeArgumentRegisters(valueAppend.value, methodReference, registerCount, classDef, method)
                val valueRegister = arguments.getOrNull(1)
                if (valueRegister != null) {
                    addEvidence(findFieldForRegister(
                        register = valueRegister,
                        fromIndex = labelConsumerIndex + 1,
                        untilIndex = valueAppend.index,
                        instructions = instructions,
                        classDef = classDef,
                        method = method,
                        registerCount = registerCount,
                    ))
                    addEvidence(findFieldForRegister(
                        register = valueRegister,
                        fromIndex = 0,
                        untilIndex = candidate.instructionIndex,
                        instructions = instructions,
                        classDef = classDef,
                        method = method,
                        registerCount = registerCount,
                    ))
                }
            }
        }

        instructions.withIndex().drop(candidate.instructionIndex + 1).forEach { (helperIndex, instruction) ->
            val methodReference = reference<MethodReference>(instruction) ?: return@forEach
            val arguments = invokeArgumentRegisters(instruction, methodReference, registerCount, classDef, method)
            val labelArgumentIndex = arguments.indexOf(candidate.register)
            if (labelArgumentIndex < 0 || labelArgumentIndex + 1 >= arguments.size) return@forEach
            val valueRegister = arguments[labelArgumentIndex + 1]
            addEvidence(findFieldForRegister(
                register = valueRegister,
                fromIndex = candidate.instructionIndex + 1,
                untilIndex = helperIndex,
                instructions = instructions,
                classDef = classDef,
                method = method,
                registerCount = registerCount,
            ))
            addEvidence(findFieldForRegister(
                register = valueRegister,
                fromIndex = 0,
                untilIndex = candidate.instructionIndex,
                instructions = instructions,
                classDef = classDef,
                method = method,
                registerCount = registerCount,
            ))
        }

        if (evidence.isEmpty()) {
            val nextLabelIndex = allCandidates.asSequence()
                .map { it.instructionIndex }
                .filter { it > candidate.instructionIndex }
                .minOrNull()
                ?: instructions.size
            evidence += findFieldReadsBetween(
                fromIndex = candidate.instructionIndex + 1,
                untilIndex = nextLabelIndex,
                instructions = instructions,
                classDef = classDef,
                method = method,
                registerCount = registerCount,
            )
        }

        // Kotlin's boolean formatter can place the iget-boolean before the
        // const-string. This is the same conservative single-field fallback
        // used by SemanticIntrospection's boolean path.
        if (evidence.isEmpty()) {
            val booleanFields = instructions.mapNotNull { instruction ->
                val fieldRead = decodeFieldRead(instruction, registerCount, classDef, method, -1) ?: return@mapNotNull null
                fieldRead.field.takeIf { it.definingClass == classDef.type && it.type == "Z" }
            }.distinctBy(::fieldKey)
            if (booleanFields.size == 1) evidence += booleanFields.single()
        }

        return evidence.distinctBy(::fieldKey)
    }

    private fun findFieldForRegister(
        register: Int,
        fromIndex: Int,
        untilIndex: Int,
        instructions: List<Instruction>,
        classDef: ClassDef,
        method: Method,
        registerCount: Int,
    ): FieldReference? {
        if (fromIndex !in 0..instructions.size || untilIndex !in 0..instructions.size || fromIndex > untilIndex) {
            throw introspectionFailure(classDef, method, 0, "Invalid register-trace instruction range.")
        }

        var currentRegister = register
        var currentUntil = untilIndex
        var traceSteps = 0
        while (true) {
            var movedToSource = false
            for (index in (currentUntil - 1) downTo fromIndex) {
                val instruction = instructions[index]
                val fieldRead = decodeFieldRead(instruction, registerCount, classDef, method, index)
                if (fieldRead != null && fieldRead.destinationRegister == currentRegister) {
                    return fieldRead.field.takeIf { it.definingClass == classDef.type }
                }

                if (!writesRegister(instruction, currentRegister)) continue
                val moveSource = moveSourceRegister(instruction, currentRegister)
                if (moveSource == null) return null
                currentRegister = moveSource
                currentUntil = index
                traceSteps++
                if (traceSteps > MAX_REGISTER_TRACE_STEPS) {
                    throw introspectionFailure(classDef, method, index, "Register trace exceeded the bounded depth of $MAX_REGISTER_TRACE_STEPS.")
                }
                movedToSource = true
                break
            }
            if (!movedToSource) return null
        }
    }

    private fun findFieldReadsBetween(
        fromIndex: Int,
        untilIndex: Int,
        instructions: List<Instruction>,
        classDef: ClassDef,
        method: Method,
        registerCount: Int,
    ): List<FieldReference> {
        if (fromIndex !in 0..instructions.size || untilIndex !in 0..instructions.size || fromIndex > untilIndex) {
            throw introspectionFailure(classDef, method, 0, "Invalid label-boundary instruction range.")
        }
        return instructions.subList(fromIndex, untilIndex).mapNotNull { instruction ->
            decodeFieldRead(instruction, registerCount, classDef, method, -1)
                ?.field
                ?.takeIf { it.definingClass == classDef.type }
        }.distinctBy(::fieldKey)
    }

    private fun decodeFieldRead(
        instruction: Instruction,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
        index: Int,
    ): FieldRead? {
        if (!instruction.opcode.name.startsWith("IGET")) return null
        val field = reference<FieldReference>(instruction) ?: return null
        val twoRegisters = instruction as? TwoRegisterInstruction
            ?: throw introspectionFailure(classDef, method, index, "${instruction.opcode.name} field read has no two-register layout.")
        try {
            field.validateReference()
        } catch (error: Reference.InvalidReferenceException) {
            throw introspectionFailure(classDef, method, index, "Field reference validation failed: ${safeMessage(error)}", error)
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, index, "Field reference validation failed: ${safeMessage(error)}", error)
        }
        val width = fieldWidth(field.type)
        checkRegisterRange(twoRegisters.registerA, width, registerCount, classDef, method, index, "field destination")
        checkRegisterRange(twoRegisters.registerB, 1, registerCount, classDef, method, index, "field receiver")
        if (!isCompatibleFieldOpcode(field.type, instruction.opcode.name)) {
            throw introspectionFailure(
                classDef,
                method,
                index,
                "${instruction.opcode.name} is incompatible with field type ${field.type}; field width cannot be verified.",
            )
        }
        return FieldRead(
            field = field,
            destinationRegister = twoRegisters.registerA,
        )
    }

    private fun writesRegister(instruction: Instruction, register: Int): Boolean {
        if (!instruction.opcode.setsRegister()) return false
        val oneRegister = instruction as? OneRegisterInstruction
            ?: throw IllegalStateException("${instruction.opcode.name} sets a register without a one-register layout")
        return oneRegister.registerA == register
    }

    private fun moveSourceRegister(instruction: Instruction, destinationRegister: Int): Int? {
        if (!instruction.opcode.name.startsWith("MOVE")) return null
        val twoRegisters = instruction as? TwoRegisterInstruction ?: return null
        if (twoRegisters.registerA != destinationRegister) return null
        return twoRegisters.registerB
    }

    private fun invokeArgumentRegisters(
        instruction: Instruction,
        methodReference: MethodReference,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
    ): List<Int> {
        if (!instruction.opcode.name.startsWith("INVOKE")) return emptyList()
        try {
            methodReference.validateReference()
        } catch (error: Reference.InvalidReferenceException) {
            throw introspectionFailure(classDef, method, -1, "Method reference validation failed: ${safeMessage(error)}", error)
        } catch (error: RuntimeException) {
            throw introspectionFailure(classDef, method, -1, "Method reference validation failed: ${safeMessage(error)}", error)
        }

        val parameterTypes = methodReference.parameterTypes.map(CharSequence::toString)
        parameterTypes.forEach { descriptor ->
            if (!isValidTypeDescriptor(descriptor, allowVoid = false)) {
                throw introspectionFailure(classDef, method, -1, "Method reference contains invalid parameter descriptor '$descriptor'.")
            }
        }
        val isStatic = instruction.opcode.name.startsWith("INVOKE_STATIC")
        val argumentTypes = buildList {
            if (!isStatic) add(null)
            parameterTypes.forEach(::add)
        }

        fun checkArgumentRegister(register: Int, descriptor: String?) {
            checkRegisterRange(
                register = register,
                width = if (descriptor != null && (descriptor == "J" || descriptor == "D")) 2 else 1,
                registerCount = registerCount,
                classDef = classDef,
                method = method,
                index = -1,
                kind = "invoke argument",
            )
        }

        if (instruction is FiveRegisterInstruction) {
            val count = instruction.registerCount
            if (count !in 0..5 || count != argumentTypes.size) {
                throw introspectionFailure(classDef, method, -1, "Five-register invoke argument count $count does not match method reference arity ${argumentTypes.size}.")
            }
            val registers = listOf(
                instruction.registerC,
                instruction.registerD,
                instruction.registerE,
                instruction.registerF,
                instruction.registerG,
            ).take(count)
            registers.forEachIndexed { index, register -> checkArgumentRegister(register, argumentTypes[index]) }
            return registers
        }

        if (instruction is RegisterRangeInstruction) {
            val count = instruction.registerCount
            val start = instruction.startRegister
            if (count < 0 || start < 0) {
                throw introspectionFailure(classDef, method, -1, "Invoke register range has a negative start or count.")
            }
            val expectedWords = argumentTypes.fold(0) { total, descriptor ->
                total + if (descriptor == "J" || descriptor == "D") 2 else 1
            }
            if (count != expectedWords) {
                throw introspectionFailure(classDef, method, -1, "Invoke register range count $count does not match verified argument width $expectedWords.")
            }
            val registers = ArrayList<Int>(argumentTypes.size)
            var nextRegister = start
            argumentTypes.forEach { descriptor ->
                registers += nextRegister
                checkArgumentRegister(nextRegister, descriptor)
                nextRegister = Math.addExact(nextRegister, if (descriptor == "J" || descriptor == "D") 2 else 1)
            }
            return registers
        }

        throw introspectionFailure(classDef, method, -1, "Invoke instruction has an unsupported register shape.")
    }

    private fun buildFieldInfo(
        label: String,
        rawLiteral: String,
        field: FieldReference,
        classDef: ClassDef,
        method: Method,
    ): FieldInfo {
        val definitions = classDef.fields.filter { candidate ->
            candidate.definingClass == field.definingClass &&
                candidate.name == field.name &&
                candidate.type == field.type
        }
        if (definitions.size != 1) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Field '${fieldKey(field)}' has ${definitions.size} definitions in '${classDef.type}'.",
                recovery = "Use an APK with one complete definition for the resolved model field.",
            )
        }

        val definition = definitions.single()
        val suffix = field.name.replaceFirstChar { character -> character.uppercaseChar() }
        val getterNames = if (field.type == "Z") {
            listOf(field.name, "is$suffix", "get$suffix").distinct()
        } else {
            listOf("get$suffix")
        }
        val getterMatches = classDef.methods.filter { candidate ->
            candidate.name in getterNames &&
                candidate.parameterTypes.isEmpty() &&
                candidate.returnType == field.type
        }
        if (getterMatches.size > 1) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Field '${fieldKey(field)}' has conflicting getter methods: ${getterMatches.joinToString { methodSignature(it) }}.",
                recovery = "Use a model class with one unambiguous zero-argument getter.",
            )
        }

        val getter = getterMatches.singleOrNull()?.let { getterMethod ->
            GetterInfo(
                name = getterMethod.name,
                signature = methodSignature(getterMethod),
                accessFlags = AccessFlags.getAccessFlagsForMethod(getterMethod.accessFlags).map { it.name },
            )
        }
        val opcode = opcodeForType(field.type)
        val recommendation = when {
            getter != null -> "invoke-virtual {p0}, ${field.definingClass}->${getter.signature}"
            AccessFlags.PUBLIC.isSet(definition.accessFlags) -> "${smaliOpcode(opcode)} p0, p0, ${fieldKey(field)}"
            else -> throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Private or non-public field '${fieldKey(field)}' has no matching getter.",
                recovery = "Choose a model with a getter or a public field accessor.",
            )
        }

        return FieldInfo(
            label = label,
            rawLiteral = rawLiteral,
            fieldName = field.name,
            fieldType = field.type,
            definingClass = field.definingClass,
            accessFlags = AccessFlags.getAccessFlagsForField(definition.accessFlags).map { it.name },
            opcode = opcode,
            getter = getter,
            accessorRecommendation = recommendation,
        )
    }

    private fun isStringBuilderLabelConsumer(reference: MethodReference): Boolean =
        reference.definingClass == STRING_BUILDER_DESCRIPTOR &&
            reference.parameterTypes.map(CharSequence::toString) == listOf(STRING_DESCRIPTOR) &&
            (reference.name == "<init>" || reference.name == "append")

    private fun isStringBuilderValueAppend(reference: MethodReference): Boolean =
        reference.definingClass == STRING_BUILDER_DESCRIPTOR &&
            reference.name == "append" &&
            reference.parameterTypes.size == 1

    private fun opcodeForType(type: String): String = when {
        type == "Z" -> "IGET_BOOLEAN"
        type == "J" || type == "D" -> "IGET_WIDE"
        type.startsWith("L") || type.startsWith("[") -> "IGET_OBJECT"
        type in setOf("I", "F", "S", "C", "B") -> "IGET"
        else -> throw failure(
            code = "INTROSPECTION_FAILED",
            message = "Field type '$type' has no verifiable instance-field opcode.",
            recovery = "Use a readable APK with valid field descriptors.",
        )
    }

    private fun smaliOpcode(opcode: String): String = opcode.lowercase(Locale.ROOT).replace('_', '-')

    private fun isCompatibleFieldOpcode(type: String, actualOpcode: String): Boolean {
        if (!actualOpcode.startsWith("IGET")) return false
        return when {
            type == "Z" -> actualOpcode == "IGET_BOOLEAN" || actualOpcode == "IGET_VOLATILE"
            type == "J" || type == "D" -> actualOpcode == "IGET_WIDE" || actualOpcode == "IGET_WIDE_VOLATILE"
            type.startsWith("L") || type.startsWith("[") -> actualOpcode == "IGET_OBJECT" || actualOpcode == "IGET_OBJECT_VOLATILE"
            type == "B" -> actualOpcode == "IGET" || actualOpcode == "IGET_BYTE" || actualOpcode == "IGET_VOLATILE"
            type == "C" -> actualOpcode == "IGET" || actualOpcode == "IGET_CHAR" || actualOpcode == "IGET_VOLATILE"
            type == "S" -> actualOpcode == "IGET" || actualOpcode == "IGET_SHORT" || actualOpcode == "IGET_VOLATILE"
            type == "I" || type == "F" -> actualOpcode == "IGET" || actualOpcode == "IGET_VOLATILE"
            else -> false
        }
    }

    private fun fieldWidth(type: String): Int {
        if (!isValidTypeDescriptor(type, allowVoid = false)) {
            throw failure(
                code = "INTROSPECTION_FAILED",
                message = "Field descriptor '$type' is invalid; field width cannot be verified.",
                recovery = "Use a readable APK with valid DEX field descriptors.",
            )
        }
        return if (type == "J" || type == "D") 2 else 1
    }

    private fun checkRegisterRange(
        register: Int,
        width: Int,
        registerCount: Int,
        classDef: ClassDef,
        method: Method,
        index: Int,
        kind: String,
    ) {
        val endExclusive = try {
            Math.addExact(register, width)
        } catch (error: ArithmeticException) {
            throw introspectionFailure(classDef, method, index, "$kind register range overflowed.", error)
        }
        if (register < 0 || width <= 0 || endExclusive > registerCount) {
            throw introspectionFailure(
                classDef,
                method,
                index,
                "$kind v$register..v${endExclusive - 1} exceeds register count $registerCount.",
            )
        }
    }

    private fun fieldKey(field: FieldReference): String =
        "${field.definingClass}->${field.name}:${field.type}"

    private inline fun <reified T : Reference> reference(instruction: Instruction): T? =
        (instruction as? ReferenceInstruction)?.reference as? T

    private fun methodSignature(method: Method): String = ReferenceUtil.getMethodDescriptor(method, true)

    private fun introspectionFailure(
        classDef: ClassDef,
        method: Method,
        index: Int,
        detail: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = failure(
        code = "INTROSPECTION_FAILED",
        message = "Could not introspect '${classDef.type}->${methodSignature(method)}'${if (index >= 0) " at instruction $index" else ""}: $detail",
        recovery = "Replace or re-obtain the APK, then retry introspection.",
        cause = cause,
    )

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(code, message, recovery, retryable = false, cause = cause)

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun isValidClassDescriptor(descriptor: String): Boolean =
        descriptor.startsWith("L") && descriptor.endsWith(";") &&
            isValidTypeDescriptor(descriptor, allowVoid = false)

    private fun isValidMethodSignature(signature: String): Boolean {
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

    private fun ceilDivide(value: Int, divisor: Int): Int = Math.addExact(value, divisor - 1) / divisor

    companion object {
        const val DEFAULT_METHOD_SIGNATURE = "toString()Ljava/lang/String;"
        const val MAX_REQUEST_LABELS = 256
        const val MAX_OUTPUT_FIELDS = 256
        private const val MAX_INSTRUCTIONS = 10_000
        private const val MAX_DISCOVERED_LABELS = 256
        private const val MAX_REGISTER_TRACE_STEPS = 64
        private const val MAX_RAW_LITERAL_LENGTH = 4_096
        private const val MAX_LABEL_LENGTH = 256
        private const val MAX_APK_LENGTH = 512
        private const val MAX_DESCRIPTOR_LENGTH = 1_024
        private const val MAX_METHOD_SIGNATURE_LENGTH = 2_048
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val STRING_DESCRIPTOR = "Ljava/lang/String;"
        private const val STRING_BUILDER_DESCRIPTOR = "Ljava/lang/StringBuilder;"
    }
}
