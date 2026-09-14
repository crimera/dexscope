@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.UnknownInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import com.android.tools.smali.dexlib2.util.TypeUtils
import java.util.ArrayDeque
import java.util.Locale

/**
 * Performs a conservative, dexlib2-backed verifier pass over existing DEX
 * code. It checks instruction widths, register bounds, branch targets,
 * reference validity, and the register type categories needed by ART's
 * verifier (including object-vs-primitive moves and invoke/return contracts).
 *
 * This is deliberately not a patcher and it never claims a full ART result
 * for semantics it cannot model. Unsupported opcodes or exception-handler
 * flow produce INCONCLUSIVE rather than a false VALID result.
 */
class VerifyBytecode(private val dexRepository: DexRepository) {
    enum class Status { VALID, INVALID, INCONCLUSIVE }

    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS,
    )

    data class ClassRequest(
        val apk: String,
        val classDescriptor: String,
        val timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS,
    )

    data class DiffRequest(
        val sourceApk: String,
        val targetApk: String,
        val timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS,
        val maxMethods: Int = DEFAULT_MAX_DIFF_METHODS,
    )

    data class Diagnostic(
        val code: String,
        val severity: String,
        val instructionIndex: Int?,
        val codeOffset: Int?,
        val register: Int?,
        val message: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "code" to code,
            "severity" to severity,
            "instruction_index" to instructionIndex,
            "code_offset" to codeOffset,
            "register" to register,
            "message" to message,
        )
    }

    data class MethodResult(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val status: Status,
        val valid: Boolean,
        val instructionCount: Int,
        val registerCount: Int,
        val diagnostics: List<Diagnostic>,
        val checks: Map<String, Any?>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "class" to classDescriptor,
            "method" to methodSignature,
            "status" to status.name,
            "valid" to valid,
            "instruction_count" to instructionCount,
            "register_count" to registerCount,
            "diagnostics" to diagnostics.map(Diagnostic::toMap),
            "checks" to checks,
        )
    }

    data class ClassResult(
        val apk: String,
        val classDescriptor: String,
        val status: Status,
        val valid: Boolean,
        val methods: List<MethodResult>,
        val skippedMethods: Int,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "class" to classDescriptor,
            "status" to status.name,
            "valid" to valid,
            "method_count" to methods.size,
            "skipped_methods" to skippedMethods,
            "invalid_methods" to methods.count { it.status == Status.INVALID },
            "inconclusive_methods" to methods.count { it.status == Status.INCONCLUSIVE },
            "methods" to methods.map(MethodResult::toStructuredContent),
        )
    }

    data class DiffResult(
        val sourceApk: String,
        val targetApk: String,
        val status: Status,
        val valid: Boolean,
        val modifiedMethodsCount: Int,
        val invalidMethodsCount: Int,
        val inconclusiveMethodsCount: Int,
        val validMethodsCount: Int,
        val invalidMethods: List<MethodResult>,
        val sampleMethods: List<MethodResult> = emptyList(),
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "source_apk" to sourceApk,
            "target_apk" to targetApk,
            "status" to status.name,
            "valid" to valid,
            "modified_methods_count" to modifiedMethodsCount,
            "invalid_methods_count" to invalidMethodsCount,
            "inconclusive_methods_count" to inconclusiveMethodsCount,
            "valid_methods_count" to validMethodsCount,
            "invalid_methods" to invalidMethods.take(64).map(MethodResult::toStructuredContent),
            "sample_methods" to sampleMethods.take(64).map(MethodResult::toStructuredContent),
        )
    }

    private enum class ValueKind {
        UNINITIALIZED,
        UNKNOWN,
        CONFLICT,
        ZERO,
        PRIMITIVE_32_CONST,
        INT,
        FLOAT,
        PRIMITIVE_64_CONST,
        PRIMITIVE_64_CONST_HIGH,
        LONG,
        LONG_HIGH,
        DOUBLE,
        DOUBLE_HIGH,
        REFERENCE,
        NULL_REFERENCE,
        VOID,
    }

    private data class ValueType(val kind: ValueKind, val descriptor: String? = null) {
        companion object {
            val UNINITIALIZED = ValueType(ValueKind.UNINITIALIZED)
            val UNKNOWN = ValueType(ValueKind.UNKNOWN)
            val CONFLICT = ValueType(ValueKind.CONFLICT)
            val ZERO = ValueType(ValueKind.ZERO)
            val PRIMITIVE_32_CONST = ValueType(ValueKind.PRIMITIVE_32_CONST)
            val INT = ValueType(ValueKind.INT)
            val FLOAT = ValueType(ValueKind.FLOAT)
            val PRIMITIVE_64_CONST = ValueType(ValueKind.PRIMITIVE_64_CONST)
            val PRIMITIVE_64_CONST_HIGH = ValueType(ValueKind.PRIMITIVE_64_CONST_HIGH)
            val LONG = ValueType(ValueKind.LONG)
            val LONG_HIGH = ValueType(ValueKind.LONG_HIGH)
            val DOUBLE = ValueType(ValueKind.DOUBLE)
            val DOUBLE_HIGH = ValueType(ValueKind.DOUBLE_HIGH)
            val NULL_REFERENCE = ValueType(ValueKind.NULL_REFERENCE)
            val VOID = ValueType(ValueKind.VOID)

            fun reference(descriptor: String? = null): ValueType = ValueType(ValueKind.REFERENCE, descriptor)
        }
    }

    private enum class Expected { ANY_PRIMITIVE_32, ANY_PRIMITIVE_64, INT, FLOAT, LONG, DOUBLE, REFERENCE }

    private data class Located(
        val index: Int,
        val codeOffset: Int,
        val codeUnits: Int,
        val instruction: Instruction,
        val registers: List<Int>,
    )

    private data class RegisterOperands(
        val registers: List<Int> = emptyList(),
        val rangeStart: Int? = null,
        val rangeCount: Int? = null,
    )

    private data class State(
        val registers: Array<ValueType>,
        var pendingResult: ValueType? = null,
    ) {
        fun copyState(): State = State(registers.copyOf(), pendingResult)
    }

    private class VerificationProblem(val diagnostic: Diagnostic) : RuntimeException(diagnostic.message)

    private class InconclusiveProblem(val diagnostic: Diagnostic) : RuntimeException(diagnostic.message)

    private class DiagnosticCollector {
        private val seen = linkedSetOf<String>()
        val errors = mutableListOf<Diagnostic>()
        val inconclusive = mutableListOf<Diagnostic>()

        fun error(diagnostic: Diagnostic) {
            if (seen.add(key(diagnostic))) errors += diagnostic
        }

        fun inconclusive(diagnostic: Diagnostic) {
            if (seen.add(key(diagnostic))) this.inconclusive += diagnostic
        }

        private fun key(diagnostic: Diagnostic): String =
            "${diagnostic.code}:${diagnostic.instructionIndex}:${diagnostic.register}:${diagnostic.message}"
    }

    private class Deadline(private val timeoutMillis: Long) {
        val deadlineNanos = System.nanoTime() + timeoutMillis * 1_000_000L

        fun check(stage: String) {
            if (System.nanoTime() >= deadlineNanos) throw TimeoutException(stage)
        }

        fun checkEvery(index: Int, stage: String) {
            if ((index and 0x3ff) == 0) check(stage)
        }
    }

    private class TimeoutException(stage: String) : RuntimeException(stage)

    fun verifyMethod(request: Request): MethodResult {
        validateRequest(request.apk, request.classDescriptor, request.methodSignature, request.timeoutMillis)
        val deadline = Deadline(request.timeoutMillis)
        val loaded = dexRepository.loadBounded(
            apk = request.apk,
            deadlineNanos = deadline.deadlineNanos,
            timeoutCode = "VERIFIER_TIMEOUT",
            timeoutMillis = request.timeoutMillis,
        )
        try {
            deadline.check("loading APK")
        } catch (timeout: TimeoutException) {
            throw timeoutFailure(request.apk, request.classDescriptor, request.methodSignature, request.timeoutMillis, timeout)
        }
        val classDef = resolveClass(loaded.classes, request.classDescriptor)
        val method = resolveMethod(classDef, request.methodSignature)
        return try {
            verifyMethodBody(request.apk, classDef, method, deadline)
        } catch (timeout: TimeoutException) {
            throw timeoutFailure(request.apk, request.classDescriptor, request.methodSignature, request.timeoutMillis, timeout)
        }
    }

    fun verifyClass(request: ClassRequest): ClassResult {
        validateRequest(request.apk, request.classDescriptor, null, request.timeoutMillis)
        val deadline = Deadline(request.timeoutMillis)
        val loaded = dexRepository.loadBounded(
            apk = request.apk,
            deadlineNanos = deadline.deadlineNanos,
            timeoutCode = "VERIFIER_TIMEOUT",
            timeoutMillis = request.timeoutMillis,
        )
        try {
            deadline.check("loading APK")
        } catch (timeout: TimeoutException) {
            throw timeoutFailure(request.apk, request.classDescriptor, null, request.timeoutMillis, timeout)
        }
        val classDef = resolveClass(loaded.classes, request.classDescriptor)
        val methods = mutableListOf<MethodResult>()
        var skipped = 0
        val orderedMethods = classDef.methods.sortedBy { safeMethodSignature(it) }
        for ((index, method) in orderedMethods.withIndex()) {
            if (index >= MAX_CLASS_METHOD_RESULTS) {
                skipped += orderedMethods.size - index
                break
            }
            try {
                deadline.check("resolving class methods")
                val implementation = try {
                    method.implementation
                } catch (error: RuntimeException) {
                    methods += methodResultForFailure(
                        request.apk,
                        classDef,
                        method,
                        0,
                        0,
                        Diagnostic(
                            "DEX_IMPLEMENTATION_UNREADABLE",
                            "error",
                            null,
                            null,
                            null,
                            "Could not read the method implementation: ${safeMessage(error)}",
                        ),
                    )
                    continue
                }
                if (implementation == null || AccessFlags.ABSTRACT.isSet(method.accessFlags) || AccessFlags.NATIVE.isSet(method.accessFlags)) {
                    skipped++
                    continue
                }
                methods += verifyMethodBody(request.apk, classDef, method, deadline)
            } catch (timeout: TimeoutException) {
                methods += timeoutResult(request.apk, classDef, method, timeout.message ?: "resolving class methods")
                break
            }
        }
        val status = when {
            methods.any { it.status == Status.INVALID } -> Status.INVALID
            methods.any { it.status == Status.INCONCLUSIVE } || skipped > 0 -> Status.INCONCLUSIVE
            else -> Status.VALID
        }
        try {
            deadline.check("finalizing class verification")
        } catch (timeout: TimeoutException) {
            throw timeoutFailure(request.apk, request.classDescriptor, null, request.timeoutMillis, timeout)
        }
        return ClassResult(
            apk = request.apk,
            classDescriptor = classDef.type,
            status = status,
            valid = status == Status.VALID,
            methods = methods,
            skippedMethods = skipped,
        )
    }

    fun verifyDiff(request: DiffRequest): DiffResult {
        validateDiffRequest(request.sourceApk, request.targetApk, request.timeoutMillis)
        val deadline = Deadline(request.timeoutMillis)
        val sourceLoaded = dexRepository.loadBounded(
            apk = request.sourceApk,
            deadlineNanos = deadline.deadlineNanos,
            timeoutCode = "VERIFIER_TIMEOUT",
            timeoutMillis = request.timeoutMillis,
        )
        val targetLoaded = dexRepository.loadBounded(
            apk = request.targetApk,
            deadlineNanos = deadline.deadlineNanos,
            timeoutCode = "VERIFIER_TIMEOUT",
            timeoutMillis = request.timeoutMillis,
        )
        try {
            deadline.check("comparing classes across APKs")
        } catch (timeout: TimeoutException) {
            throw timeoutFailure(request.targetApk, "<diff>", null, request.timeoutMillis, timeout)
        }
        val sourceClasses = sourceLoaded.classes.associateBy { it.type }
        val modifiedMethods = mutableListOf<Pair<ClassDef, Method>>()
        for (targetClass in targetLoaded.classes) {
            deadline.checkEvery(modifiedMethods.size, "scanning target classes")
            val sourceClass = sourceClasses[targetClass.type]
            if (sourceClass == null) {
                for (method in targetClass.methods) {
                    if (hasVerifiableImplementation(method)) {
                        modifiedMethods += targetClass to method
                    }
                }
            } else {
                val sourceMethods = sourceClass.methods.associateBy { safeMethodSignature(it) }
                for (method in targetClass.methods) {
                    if (!hasVerifiableImplementation(method)) continue
                    val sourceMethod = sourceMethods[safeMethodSignature(method)]
                    if (sourceMethod == null || isMethodModified(sourceMethod, method)) {
                        modifiedMethods += targetClass to method
                    }
                }
            }
        }

        val methodsToVerify = modifiedMethods.take(request.maxMethods)
        val results = mutableListOf<MethodResult>()
        for ((clazz, method) in methodsToVerify) {
            try {
                deadline.check("verifying modified method")
                results += verifyMethodBody(request.targetApk, clazz, method, deadline)
            } catch (timeout: TimeoutException) {
                results += timeoutResult(request.targetApk, clazz, method, timeout.message ?: "verifying modified method")
                break
            }
        }

        val invalidCount = results.count { it.status == Status.INVALID }
        val inconclusiveCount = results.count { it.status == Status.INCONCLUSIVE }
        val validCount = results.count { it.status == Status.VALID }
        val status = when {
            invalidCount > 0 -> Status.INVALID
            inconclusiveCount > 0 -> Status.INCONCLUSIVE
            else -> Status.VALID
        }

        val invalidList = results.filter { it.status == Status.INVALID }
        val sampleList = results.take(64)

        return DiffResult(
            sourceApk = request.sourceApk,
            targetApk = request.targetApk,
            status = status,
            valid = status == Status.VALID,
            modifiedMethodsCount = modifiedMethods.size,
            invalidMethodsCount = invalidCount,
            inconclusiveMethodsCount = inconclusiveCount,
            validMethodsCount = validCount,
            invalidMethods = invalidList,
            sampleMethods = sampleList,
        )
    }

    private fun hasVerifiableImplementation(method: Method): Boolean {
        if (AccessFlags.ABSTRACT.isSet(method.accessFlags) || AccessFlags.NATIVE.isSet(method.accessFlags)) return false
        return try {
            method.implementation != null
        } catch (_: RuntimeException) {
            true
        }
    }

    private fun isMethodModified(source: Method, target: Method): Boolean {
        val sourceImpl = try { source.implementation } catch (_: RuntimeException) { return true }
        val targetImpl = try { target.implementation } catch (_: RuntimeException) { return true }
        if (sourceImpl == null && targetImpl == null) return false
        if (sourceImpl == null || targetImpl == null) return true
        if (sourceImpl.registerCount != targetImpl.registerCount) return true
        val sourceInstructions = sourceImpl.instructions.toList()
        val targetInstructions = targetImpl.instructions.toList()
        if (sourceInstructions.size != targetInstructions.size) return true
        for (i in sourceInstructions.indices) {
            val s = sourceInstructions[i]
            val t = targetInstructions[i]
            if (!instructionsEqual(s, t)) return true
        }
        return false
    }

    private fun instructionsEqual(s: Instruction, t: Instruction): Boolean {
        if (s.opcode != t.opcode) return false
        if (s.codeUnits != t.codeUnits) return false
        if (s is OneRegisterInstruction && t is OneRegisterInstruction && s.registerA != t.registerA) return false
        if (s is TwoRegisterInstruction && t is TwoRegisterInstruction && (s.registerA != t.registerA || s.registerB != t.registerB)) return false
        if (s is ThreeRegisterInstruction && t is ThreeRegisterInstruction && (s.registerA != t.registerA || s.registerB != t.registerB || s.registerC != t.registerC)) return false
        if (s is FiveRegisterInstruction && t is FiveRegisterInstruction) {
            if (s.registerCount != t.registerCount) return false
            val sRegs = listOf(s.registerC, s.registerD, s.registerE, s.registerF, s.registerG).take(s.registerCount)
            val tRegs = listOf(t.registerC, t.registerD, t.registerE, t.registerF, t.registerG).take(t.registerCount)
            if (sRegs != tRegs) return false
        }
        if (s is RegisterRangeInstruction && t is RegisterRangeInstruction && (s.startRegister != t.startRegister || s.registerCount != t.registerCount)) return false
        if (s is NarrowLiteralInstruction && t is NarrowLiteralInstruction && s.narrowLiteral != t.narrowLiteral) return false
        if (s is WideLiteralInstruction && t is WideLiteralInstruction && s.wideLiteral != t.wideLiteral) return false
        if (s is OffsetInstruction && t is OffsetInstruction && s.codeOffset != t.codeOffset) return false
        if (s is ReferenceInstruction && t is ReferenceInstruction && s.reference != t.reference) return false
        return true
    }

    private fun validateDiffRequest(sourceApk: String, targetApk: String, timeoutMillis: Long) {
        if (sourceApk.isBlank()) throw DexAnalysisFailure("INVALID_ARGUMENT", "source_apk must be non-empty.", "Provide an existing source APK path.", false)
        if (targetApk.isBlank()) throw DexAnalysisFailure("INVALID_ARGUMENT", "target_apk must be non-empty.", "Provide an existing target APK path.", false)
        if (timeoutMillis !in 1..MAX_TIMEOUT_MILLIS) throw DexAnalysisFailure("INVALID_ARGUMENT", "timeout_millis must be between 1 and $MAX_TIMEOUT_MILLIS.", "Use a bounded positive timeout.", false)
    }

    private fun verifyMethodBody(
        apk: String,
        classDef: ClassDef,
        method: Method,
        deadline: Deadline,
    ): MethodResult {
        val signature = safeMethodSignature(method)
        val implementation = try {
            method.implementation
        } catch (error: RuntimeException) {
            return methodResultForFailure(
                apk,
                classDef,
                method,
                0,
                0,
                Diagnostic("DEX_IMPLEMENTATION_UNREADABLE", "error", null, null, null, "Could not read the method implementation: ${safeMessage(error)}"),
            )
        }
        if (implementation == null || AccessFlags.ABSTRACT.isSet(method.accessFlags) || AccessFlags.NATIVE.isSet(method.accessFlags)) {
            return methodResultForFailure(
                apk,
                classDef,
                method,
                0,
                0,
                Diagnostic("NO_IMPLEMENTATION", "warning", null, null, null, "The method has no concrete DEX code item to verify."),
                status = Status.INCONCLUSIVE,
            )
        }

        val collector = DiagnosticCollector()
        val located = try {
            collectInstructions(classDef, method, implementation, deadline)
        } catch (inconclusive: InconclusiveProblem) {
            return methodResultForFailure(
                apk,
                classDef,
                method,
                0,
                implementation.registerCount,
                inconclusive.diagnostic,
                status = Status.INCONCLUSIVE,
            )
        } catch (problem: VerificationProblem) {
            return methodResultForFailure(apk, classDef, method, 0, implementation.registerCount, problem.diagnostic)
        } catch (timeout: TimeoutException) {
            return timeoutResult(
                apk,
                classDef,
                method,
                timeout.message ?: "verifying instructions",
                registerCount = implementation.registerCount,
            )
        }
        if (located.isEmpty()) {
            collector.inconclusive(
                Diagnostic("EMPTY_CODE", "warning", null, null, null, "The method contains no executable instructions."),
            )
        }

        val byOffset = located.associateBy { it.codeOffset }
        val successors = try {
            buildSuccessors(located, byOffset, deadline)
        } catch (problem: VerificationProblem) {
            return methodResultForFailure(apk, classDef, method, located.size, implementation.registerCount, problem.diagnostic)
        } catch (timeout: TimeoutException) {
            return timeoutResult(
                apk,
                classDef,
                method,
                timeout.message ?: "building control-flow successors",
                instructionCount = located.size,
                registerCount = implementation.registerCount,
            )
        }
        try {
            validateReferences(located, collector, deadline)
        } catch (timeout: TimeoutException) {
            return timeoutResult(
                apk,
                classDef,
                method,
                timeout.message ?: "validating references",
                instructionCount = located.size,
                registerCount = implementation.registerCount,
            )
        }
        if (implementation.tryBlocks.iterator().hasNext()) {
            collector.inconclusive(
                Diagnostic(
                    "EXCEPTION_FLOW_UNMODELED",
                    "warning",
                    null,
                    null,
                    null,
                    "The method has exception handlers; handler register flow is not modeled by this pass.",
                ),
            )
        }

        val initialState = try {
            initialState(method, implementation.registerCount)
        } catch (problem: VerificationProblem) {
            return methodResultForFailure(apk, classDef, method, located.size, implementation.registerCount, problem.diagnostic)
        }
        try {
            runTypeFlow(classDef, method, located, successors, initialState, collector, deadline)
        } catch (timeout: TimeoutException) {
            return timeoutResult(
                apk,
                classDef,
                method,
                timeout.message ?: "verifying type flow",
                instructionCount = located.size,
                registerCount = implementation.registerCount,
            )
        }

        val diagnostics = (collector.errors + collector.inconclusive).take(MAX_DIAGNOSTICS)
        deadline.check("finalizing method verification")
        val status = when {
            collector.errors.isNotEmpty() -> Status.INVALID
            collector.inconclusive.isNotEmpty() -> Status.INCONCLUSIVE
            else -> Status.VALID
        }
        return MethodResult(
            apk = apk,
            classDescriptor = classDef.type,
            methodSignature = signature,
            status = status,
            valid = status == Status.VALID,
            instructionCount = located.size,
            registerCount = implementation.registerCount,
            diagnostics = diagnostics,
            checks = linkedMapOf(
                "instruction_widths" to true,
                "register_bounds" to true,
                "branch_targets" to true,
                "reference_indices" to true,
                "register_type_flow" to (collector.inconclusive.none { it.code == "UNSUPPORTED_OPCODE" || it.code == "EXCEPTION_FLOW_UNMODELED" }),
            ),
        )
    }

    private fun methodResultForFailure(
        apk: String,
        classDef: ClassDef,
        method: Method,
        instructionCount: Int,
        registerCount: Int,
        diagnostic: Diagnostic,
        status: Status = Status.INVALID,
    ): MethodResult = MethodResult(
        apk = apk,
        classDescriptor = classDef.type,
        methodSignature = safeMethodSignature(method),
        status = status,
        valid = false,
        instructionCount = instructionCount,
        registerCount = registerCount,
        diagnostics = listOf(diagnostic),
        checks = linkedMapOf(
            "instruction_widths" to false,
            "register_bounds" to false,
            "branch_targets" to false,
            "reference_indices" to false,
            "register_type_flow" to false,
        ),
    )

    private fun timeoutResult(
        apk: String,
        classDef: ClassDef,
        method: Method,
        stage: String,
        instructionCount: Int = 0,
        registerCount: Int = 0,
    ): MethodResult =
        methodResultForFailure(
            apk,
            classDef,
            method,
            instructionCount,
            registerCount,
            Diagnostic("VERIFIER_TIMEOUT", "warning", null, null, null, "Verification exceeded its bounded timeout while $stage."),
            status = Status.INCONCLUSIVE,
        )

    private fun timeoutFailure(
        apk: String,
        classDescriptor: String,
        methodSignature: String?,
        timeoutMillis: Long,
        timeout: TimeoutException,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = "VERIFIER_TIMEOUT",
        message = "Verification exceeded its bounded timeout while ${timeout.message ?: "loading APK"}.",
        recovery = "Use a larger bounded timeout or verify a narrower method request.",
        retryable = true,
        diagnostics = linkedMapOf<String, Any?>(
            "apk" to apk,
            "class" to classDescriptor,
            "method" to methodSignature,
            "timeout_millis" to timeoutMillis,
        ),
    )

    private fun collectInstructions(
        classDef: ClassDef,
        method: Method,
        implementation: MethodImplementation,
        deadline: Deadline,
    ): List<Located> {
        if (implementation.registerCount !in 0..MAX_REGISTERS) {
            problem(classDef, method, null, null, null, "INVALID_REGISTER_COUNT", "DEX reported register count ${implementation.registerCount}.")
        }
        val result = mutableListOf<Located>()
        var offset = 0
        var index = 0
        try {
            for (instruction in implementation.instructions) {
                deadline.checkEvery(index, "walking instruction stream")
                val width = verifiedWidth(classDef, method, instruction, index, offset)
                val operands = registerOperands(classDef, method, instruction, index, implementation.registerCount)
                result += Located(index, offset, width, instruction, operands.registers)
                offset = Math.addExact(offset, width)
                index = Math.addExact(index, 1)
            }
        } catch (problem: VerificationProblem) {
            throw problem
        } catch (inconclusive: InconclusiveProblem) {
            throw inconclusive
        } catch (timeout: TimeoutException) {
            throw timeout
        } catch (error: ArithmeticException) {
            problem(classDef, method, index, offset, null, "CODE_OFFSET_OVERFLOW", "Instruction offset or index overflowed.")
        } catch (error: RuntimeException) {
            problem(classDef, method, index, offset, null, "DEX_INSTRUCTION_UNREADABLE", "Could not walk the instruction stream: ${safeMessage(error)}")
        }
        return result
    }

    private fun verifiedWidth(
        classDef: ClassDef,
        method: Method,
        instruction: Instruction,
        index: Int,
        offset: Int,
    ): Int {
        if (instruction is UnknownInstruction) {
            throw InconclusiveProblem(
                Diagnostic(
                    "UNKNOWN_OPCODE",
                    "warning",
                    index,
                    offset,
                    null,
                    "${instruction.opcode.name} is not verifiable; verification is inconclusive.",
                ),
            )
        }
        val width = try {
            instruction.codeUnits
        } catch (error: RuntimeException) {
            problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "Could not read ${instruction.opcode.name} width: ${safeMessage(error)}")
        }
        if (width <= 0) problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "${instruction.opcode.name} has width $width.")
        try {
            when (instruction.opcode.format) {
                Format.ArrayPayload -> {
                    val payload = instruction as? ArrayPayload
                        ?: problem(classDef, method, index, offset, null, "INVALID_PAYLOAD", "Array payload interface is missing.")
                    val elementWidth = payload.elementWidth
                    if (elementWidth !in setOf(1, 2, 4, 8)) problem(classDef, method, index, offset, null, "INVALID_PAYLOAD", "Array element width $elementWidth is invalid.")
                    val expected = 4 + ((elementWidth * payload.arrayElements.size + 1) / 2)
                    if (width != expected) problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "Array payload width $width does not match $expected.")
                }
                Format.PackedSwitchPayload -> {
                    val payload = instruction as? PackedSwitchPayload
                        ?: problem(classDef, method, index, offset, null, "INVALID_PAYLOAD", "Packed-switch payload interface is missing.")
                    val expected = 4 + payload.switchElements.size * 2
                    if (width != expected) problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "Packed-switch payload width $width does not match $expected.")
                }
                Format.SparseSwitchPayload -> {
                    val payload = instruction as? SparseSwitchPayload
                        ?: problem(classDef, method, index, offset, null, "INVALID_PAYLOAD", "Sparse-switch payload interface is missing.")
                    val expected = 2 + payload.switchElements.size * 4
                    if (width != expected) problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "Sparse-switch payload width $width does not match $expected.")
                }
                else -> {
                    val formatSize = instruction.opcode.format.size
                    if (formatSize <= 0 || instruction.opcode.format.isPayloadFormat || width * 2 != formatSize) {
                        problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "${instruction.opcode.name} width $width is incompatible with ${instruction.opcode.format.name}.")
                    }
                }
            }
        } catch (problem: VerificationProblem) {
            throw problem
        } catch (error: ArithmeticException) {
            problem(classDef, method, index, offset, null, "INVALID_INSTRUCTION_WIDTH", "${instruction.opcode.name} width calculation overflowed.")
        }
        return width
    }

    private fun registerOperands(
        classDef: ClassDef,
        method: Method,
        instruction: Instruction,
        index: Int,
        registerCount: Int,
    ): RegisterOperands {
        fun check(register: Int) {
            if (register !in 0 until registerCount) {
                problem(classDef, method, index, null, register, "REGISTER_OUT_OF_RANGE", "${instruction.opcode.name} references v$register outside register count $registerCount.")
            }
        }
        try {
            if (instruction is RegisterRangeInstruction) {
                val count = instruction.getRegisterCount()
                val start = instruction.startRegister
                if (count < 0 || start < 0) problem(classDef, method, index, null, start, "REGISTER_RANGE_INVALID", "${instruction.opcode.name} has a negative register range.")
                val end = Math.addExact(start, count)
                if (end > registerCount) problem(classDef, method, index, null, start, "REGISTER_OUT_OF_RANGE", "${instruction.opcode.name} references v$start..v${end - 1} outside register count $registerCount.")
                return RegisterOperands((start until end).toList().onEach(::check), start, count)
            }
            if (instruction is FiveRegisterInstruction) {
                val count = instruction.getRegisterCount()
                if (count !in 0..5) problem(classDef, method, index, null, null, "REGISTER_COUNT_INVALID", "${instruction.opcode.name} has register count $count.")
                val registers = listOf(instruction.registerC, instruction.registerD, instruction.registerE, instruction.registerF, instruction.registerG)
                    .take(count)
                    .onEach(::check)
                return RegisterOperands(registers)
            }
            if (instruction is ThreeRegisterInstruction) {
                return RegisterOperands(listOf(instruction.registerA, instruction.registerB, instruction.registerC).onEach(::check))
            }
            if (instruction is TwoRegisterInstruction) {
                return RegisterOperands(listOf(instruction.registerA, instruction.registerB).onEach(::check))
            }
            if (instruction is OneRegisterInstruction) {
                return RegisterOperands(listOf(instruction.registerA).onEach(::check))
            }
            if (instruction is VariableRegisterInstruction) {
                problem(classDef, method, index, null, null, "REGISTER_SHAPE_UNSUPPORTED", "${instruction.opcode.name} has an unsupported register shape.")
            }
        } catch (problem: VerificationProblem) {
            throw problem
        } catch (error: ArithmeticException) {
            problem(classDef, method, index, null, null, "REGISTER_RANGE_OVERFLOW", "${instruction.opcode.name} register range overflowed.")
        }
        return RegisterOperands()
    }

    private fun buildSuccessors(
        located: List<Located>,
        byOffset: Map<Int, Located>,
        deadline: Deadline,
    ): Array<IntArray> {
        val result = Array(located.size) { emptyList<Int>().toIntArray() }
        located.forEach { item ->
            deadline.checkEvery(item.index, "building control-flow successors")
            val opcode = item.instruction.opcode
            var next = item.index + 1
            while (next < located.size && located[next].instruction.opcode.isPayloadOpcode) next++
            fun target(relative: Int, allowPayload: Boolean = false): Int {
                val absolute = Math.addExact(item.codeOffset, relative)
                val destination = byOffset[absolute] ?: throw VerificationProblem(
                    Diagnostic("BRANCH_TARGET_INVALID", "error", item.index, item.codeOffset, null, "${opcode.name} targets code offset $absolute, which is not an instruction boundary."),
                )
                if (!allowPayload && destination.instruction.opcode.isPayloadOpcode) {
                    throw VerificationProblem(
                        Diagnostic("BRANCH_TARGET_PAYLOAD", "error", item.index, item.codeOffset, null, "${opcode.name} targets non-executable payload data at code offset $absolute."),
                    )
                }
                return destination.index
            }
            val successors = when {
                opcode in RETURN_OPCODES || opcode == Opcode.THROW -> emptyList()
                opcode in GOTO_OPCODES -> listOf(target((item.instruction as? OffsetInstruction)?.codeOffset ?: invalidBranch(item)))
                opcode in IF_OPCODES -> listOf(target((item.instruction as? OffsetInstruction)?.getCodeOffset() ?: invalidBranch(item))) + if (next < located.size) listOf(next) else emptyList()
                opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH -> switchTargets(item, byOffset)
                opcode == Opcode.FILL_ARRAY_DATA -> {
                    val payloadIndex = target((item.instruction as? OffsetInstruction)?.getCodeOffset() ?: invalidBranch(item), allowPayload = true)
                    if (located[payloadIndex].instruction !is ArrayPayload) {
                        throw VerificationProblem(
                            Diagnostic(
                                "ARRAY_PAYLOAD_INVALID",
                                "error",
                                item.index,
                                item.codeOffset,
                                null,
                                "fill-array-data targets offset ${located[payloadIndex].codeOffset}, which is not an array payload.",
                            ),
                        )
                    }
                    if (next < located.size) listOf(next) else emptyList()
                }
                opcode.isPayloadOpcode -> emptyList()
                next < located.size -> listOf(next)
                else -> emptyList()
            }
            result[item.index] = successors.distinct().toIntArray()
        }
        return result
    }

    private fun switchTargets(item: Located, byOffset: Map<Int, Located>): List<Int> {
        val offsetInstruction = item.instruction as? OffsetInstruction ?: invalidBranch(item)
        val payloadOffset = Math.addExact(item.codeOffset, offsetInstruction.getCodeOffset())
        val payload = byOffset[payloadOffset]
            ?: throw VerificationProblem(Diagnostic("BRANCH_TARGET_INVALID", "error", item.index, item.codeOffset, null, "Switch payload offset $payloadOffset is not an instruction boundary."))
        val elements = when (val instruction = payload.instruction) {
            is PackedSwitchPayload -> instruction.switchElements
            is SparseSwitchPayload -> instruction.switchElements
            else -> throw VerificationProblem(Diagnostic("SWITCH_PAYLOAD_INVALID", "error", item.index, item.codeOffset, null, "Switch target $payloadOffset is not a switch payload."))
        }
        return elements.map { element ->
            val absolute = Math.addExact(item.codeOffset, element.offset)
            val destination = byOffset[absolute] ?: throw VerificationProblem(
                Diagnostic("BRANCH_TARGET_INVALID", "error", item.index, item.codeOffset, null, "Switch case targets code offset $absolute, which is not an instruction boundary."),
            )
            if (destination.instruction.opcode.isPayloadOpcode) {
                throw VerificationProblem(
                    Diagnostic("BRANCH_TARGET_PAYLOAD", "error", item.index, item.codeOffset, null, "${item.instruction.opcode.name} targets non-executable payload data at code offset $absolute."),
                )
            }
            destination.index
        }
    }

    private fun invalidBranch(item: Located): Nothing = throw VerificationProblem(
        Diagnostic("BRANCH_OFFSET_MISSING", "error", item.index, item.codeOffset, null, "${item.instruction.opcode.name} has no verifiable branch offset."),
    )

    private fun validateReferences(located: List<Located>, collector: DiagnosticCollector, deadline: Deadline) {
        located.forEach { item ->
            deadline.checkEvery(item.index, "validating references")
            val reference = (item.instruction as? ReferenceInstruction)?.reference ?: return@forEach
            try {
                reference.validateReference()
            } catch (error: Reference.InvalidReferenceException) {
                collector.error(
                    Diagnostic("REFERENCE_INVALID", "error", item.index, item.codeOffset, null, "${item.instruction.opcode.name} contains an invalid reference: ${safeMessage(error)}"),
                )
            } catch (error: RuntimeException) {
                collector.inconclusive(
                    Diagnostic("REFERENCE_UNVERIFIED", "warning", item.index, item.codeOffset, null, "Could not validate the reference: ${safeMessage(error)}"),
                )
            }
        }
    }

    private fun initialState(method: Method, registerCount: Int): State {
        val registers = Array(registerCount) { ValueType.UNINITIALIZED }
        val parameterCount = MethodUtil.getParameterRegisterCount(method)
        if (parameterCount > registerCount) {
            problem(null, method, null, null, null, "REGISTER_LAYOUT_INVALID", "Parameter registers $parameterCount exceed register count $registerCount.")
        }
        var register = registerCount - parameterCount
        if (!MethodUtil.isStatic(method)) {
            write(registers, register, ValueType.reference(method.definingClass), wide = false, null, method)
            register++
        }
        method.parameterTypes.forEach { descriptor ->
            val type = descriptorType(descriptor.toString())
            write(registers, register, type, wide = isWide(descriptor.toString()), null, method)
            register += if (isWide(descriptor.toString())) 2 else 1
        }
        if (register != registerCount) {
            problem(null, method, null, null, null, "REGISTER_LAYOUT_INVALID", "Parameter layout ended at v$register, expected v$registerCount.")
        }
        return State(registers)
    }

    private fun runTypeFlow(
        classDef: ClassDef,
        method: Method,
        located: List<Located>,
        successors: Array<IntArray>,
        initial: State,
        collector: DiagnosticCollector,
        deadline: Deadline,
    ) {
        if (located.isEmpty()) return
        val states = arrayOfNulls<State>(located.size)
        states[0] = initial
        val queue = ArrayDeque<Int>()
        queue += 0
        var processed = 0
        while (queue.isNotEmpty()) {
            deadline.check("running register type flow")
            if (processed++ > MAX_FLOW_STATES) {
                collector.inconclusive(
                    Diagnostic("TYPE_FLOW_BOUNDED", "warning", null, null, null, "Type-flow state exploration reached the bounded verifier limit."),
                )
                return
            }
            val index = queue.removeFirst()
            val state = states[index] ?: continue
            val next = execute(classDef, method, located[index], state, collector)
            successors[index].forEach { successor ->
                val existing = states[successor]
                val merged = if (existing == null) next.copyState() else mergeStates(existing, next, located[successor], collector)
                if (existing == null || !sameState(existing, merged)) {
                    states[successor] = merged
                    queue += successor
                }
            }
        }
    }

    private fun execute(
        classDef: ClassDef,
        method: Method,
        located: Located,
        input: State,
        collector: DiagnosticCollector,
    ): State {
        val state = input.copyState()
        val opcode = located.instruction.opcode
        val name = opcode.name.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')
        val registers = located.registers
        val pending = state.pendingResult
        state.pendingResult = null

        fun check(register: Int, expected: Expected) = checkType(state, register, expected, located, collector)
        fun checkWide(register: Int, expected: Expected) = check(register, expected)
        fun write32(register: Int, type: ValueType) = write(state.registers, register, type, wide = false, located, method, collector)
        fun writeWide(register: Int, type: ValueType) = write(state.registers, register, type, wide = true, located, method, collector)

        when {
            opcode in MOVE_OBJECT_OPCODES -> {
                if (registers.size >= 2) {
                    check(registers[1], Expected.REFERENCE)
                    write32(registers[0], ValueType.reference(state.registers[registers[1]].descriptor))
                }
            }
            opcode in MOVE_WIDE_OPCODES -> {
                if (registers.size >= 2) {
                    checkWide(registers[1], if (state.registers[registers[1]].kind == ValueKind.DOUBLE) Expected.DOUBLE else Expected.LONG)
                    writeWide(registers[0], if (state.registers[registers[1]].kind == ValueKind.DOUBLE) ValueType.DOUBLE else ValueType.LONG)
                }
            }
            opcode in MOVE_OPCODES -> {
                if (registers.size >= 2) {
                    check(registers[1], Expected.ANY_PRIMITIVE_32)
                    write32(registers[0], state.registers[registers[1]])
                }
            }
            opcode == Opcode.MOVE_RESULT -> {
                if (pending == null || pending.kind == ValueKind.VOID) typeError(collector, located, registers.firstOrNull() ?: -1, "move-result has no preceding 32-bit result.")
                else {
                    checkPendingPrimitive(pending, located, collector)
                    registers.firstOrNull()?.let { write32(it, pending) }
                }
            }
            opcode == Opcode.MOVE_RESULT_OBJECT -> {
                if (pending == null || !isReference(pending)) typeError(collector, located, registers.firstOrNull() ?: -1, "move-result-object has no preceding reference result.")
                else registers.firstOrNull()?.let { write32(it, ValueType.reference(pending.descriptor)) }
            }
            opcode == Opcode.MOVE_RESULT_WIDE -> {
                if (pending == null || pending.kind !in setOf(ValueKind.LONG, ValueKind.DOUBLE)) typeError(collector, located, registers.firstOrNull() ?: -1, "move-result-wide has no preceding wide result.")
                else registers.firstOrNull()?.let { writeWide(it, pending) }
            }
            opcode == Opcode.MOVE_EXCEPTION -> registers.firstOrNull()?.let { write32(it, ValueType.reference("Ljava/lang/Throwable;")) }
            opcode in RETURN_VOID_OPCODES -> {
                if (method.returnType != "V") typeError(collector, located, null, "${opcode.name} is incompatible with method return type ${method.returnType}.")
            }
            opcode == Opcode.RETURN -> {
                if (method.returnType == "V" || isReferenceDescriptor(method.returnType) || isWide(method.returnType)) typeError(collector, located, registers.firstOrNull(), "return is incompatible with method return type ${method.returnType}.")
                else registers.firstOrNull()?.let { check(it, if (method.returnType == "F") Expected.FLOAT else Expected.INT) }
            }
            opcode == Opcode.RETURN_OBJECT -> {
                if (!isReferenceDescriptor(method.returnType)) typeError(collector, located, registers.firstOrNull(), "return-object is incompatible with method return type ${method.returnType}.")
                else registers.firstOrNull()?.let { check(it, Expected.REFERENCE) }
                referenceAssignabilityInconclusive(located, collector, "Reference return assignability is not modeled.")
            }
            opcode == Opcode.RETURN_WIDE -> {
                if (method.returnType !in setOf("J", "D")) typeError(collector, located, registers.firstOrNull(), "return-wide is incompatible with method return type ${method.returnType}.")
                else registers.firstOrNull()?.let { checkWide(it, if (method.returnType == "D") Expected.DOUBLE else Expected.LONG) }
            }
            name.startsWith("CONST_STRING") -> registers.firstOrNull()?.let { write32(it, ValueType.reference("Ljava/lang/String;")) }
            opcode == Opcode.CONST_CLASS -> registers.firstOrNull()?.let { write32(it, ValueType.reference("Ljava/lang/Class;")) }
            name.startsWith("CONST_WIDE") -> registers.firstOrNull()?.let { writeWide(it, ValueType.PRIMITIVE_64_CONST) }
            name.startsWith("CONST") -> {
                val literal = (located.instruction as? NarrowLiteralInstruction)?.narrowLiteral
                val value = if (literal == 0) ValueType.ZERO else ValueType.PRIMITIVE_32_CONST
                registers.firstOrNull()?.let { write32(it, value) }
            }
            opcode == Opcode.NEW_INSTANCE -> registers.firstOrNull()?.let { write32(it, ValueType.reference((located.instruction as? ReferenceInstruction)?.reference?.let { ref -> (ref as? TypeReference)?.type })) }
            opcode == Opcode.NEW_ARRAY -> {
                registers.getOrNull(1)?.let { check(it, Expected.INT) }
                registers.firstOrNull()?.let { write32(it, ValueType.reference()) }
            }
            opcode == Opcode.FILLED_NEW_ARRAY || opcode == Opcode.FILLED_NEW_ARRAY_RANGE -> {
                checkFilledNewArray(located, state, collector)
                val type = ((located.instruction as? ReferenceInstruction)?.reference as? TypeReference)?.type
                if (type == null || type.length < 2 || isReferenceDescriptor(type.substring(1))) {
                    referenceAssignabilityInconclusive(located, collector, "Filled reference-array element assignability is not modeled.")
                }
                state.pendingResult = ValueType.reference()
            }
            opcode == Opcode.CHECK_CAST -> {
                registers.firstOrNull()?.let { check(it, Expected.REFERENCE) }
                registers.firstOrNull()?.let { write32(it, ValueType.reference((located.instruction as? ReferenceInstruction)?.reference.let { it as? TypeReference }?.type)) }
            }
            opcode == Opcode.INSTANCE_OF -> {
                registers.getOrNull(1)?.let { check(it, Expected.REFERENCE) }
                registers.firstOrNull()?.let { write32(it, ValueType.INT) }
            }
            opcode == Opcode.ARRAY_LENGTH -> {
                registers.getOrNull(1)?.let { check(it, Expected.REFERENCE) }
                registers.firstOrNull()?.let { write32(it, ValueType.INT) }
            }
            opcode == Opcode.THROW -> {
                registers.firstOrNull()?.let { check(it, Expected.REFERENCE) }
                referenceAssignabilityInconclusive(located, collector, "Throwable hierarchy is not modeled.")
            }
            opcode == Opcode.MONITOR_ENTER || opcode == Opcode.MONITOR_EXIT -> registers.firstOrNull()?.let { check(it, Expected.REFERENCE) }
            name.startsWith("IGET") || name.startsWith("SGET") || name.startsWith("IPUT") || name.startsWith("SPUT") -> checkFieldAccess(located, state, method, collector)
            name.startsWith("INVOKE_") -> {
                checkInvoke(located, state, collector)
                val reference = (located.instruction as? ReferenceInstruction)?.reference as? MethodReference
                val instance = opcode !in STATIC_INVOKE_OPCODES
                if (reference != null && (instance || reference.parameterTypes.any { isReferenceDescriptor(it.toString()) } || isReferenceDescriptor(reference.returnType.toString()))) {
                    referenceAssignabilityInconclusive(located, collector, "Reference invoke assignability is not modeled.")
                }
            }
            name.startsWith("AGET") -> {
                checkArrayGet(located, state, method, collector)
                referenceAssignabilityInconclusive(located, collector, "Array component compatibility is not modeled.")
            }
            name.startsWith("APUT") -> {
                checkArrayPut(located, state, collector)
                referenceAssignabilityInconclusive(located, collector, "Array component compatibility is not modeled.")
            }
            opcode == Opcode.FILL_ARRAY_DATA -> registers.firstOrNull()?.let { check(it, Expected.REFERENCE) }
            opcode in IF_EQ_OPCODES -> checkIf(located, state, collector)
            opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH -> registers.firstOrNull()?.let { check(it, Expected.INT) }
            name.startsWith("CMP") -> checkComparison(located, state, method, collector)
            name in UNARY_INT_OPCODES -> registers.getOrNull(1)?.let { check(it, Expected.INT) }.also { registers.firstOrNull()?.let { write32(it, ValueType.INT) } }
            name in UNARY_FLOAT_OPCODES -> registers.getOrNull(1)?.let { check(it, Expected.FLOAT) }.also { registers.firstOrNull()?.let { write32(it, ValueType.FLOAT) } }
            name in UNARY_LONG_OPCODES -> registers.getOrNull(1)?.let { checkWide(it, Expected.LONG) }.also { registers.firstOrNull()?.let { writeWide(it, ValueType.LONG) } }
            name in UNARY_DOUBLE_OPCODES -> registers.getOrNull(1)?.let { checkWide(it, Expected.DOUBLE) }.also { registers.firstOrNull()?.let { writeWide(it, ValueType.DOUBLE) } }
            name in CONVERSION_OPCODES -> checkConversion(name, located, state, method, collector)
            name.contains("_INT") || name.contains("_INT_LIT") -> checkArithmetic(located, state, method, Expected.INT, ValueType.INT, collector)
            name.contains("_LONG") -> checkArithmetic(located, state, method, Expected.LONG, ValueType.LONG, collector)
            name.contains("_FLOAT") -> checkArithmetic(located, state, method, Expected.FLOAT, ValueType.FLOAT, collector)
            name.contains("_DOUBLE") -> checkArithmetic(located, state, method, Expected.DOUBLE, ValueType.DOUBLE, collector)
            opcode == Opcode.NOP || opcode in GOTO_OPCODES || opcode.isPayloadOpcode -> Unit
            opcode == Opcode.THROW_VERIFICATION_ERROR -> collector.error(Diagnostic("VERIFICATION_ERROR_INSTRUCTION", "error", located.index, located.codeOffset, null, "DEX contains an explicit verification-error instruction."))
            else -> collector.inconclusive(Diagnostic("UNSUPPORTED_OPCODE", "warning", located.index, located.codeOffset, null, "Type semantics for ${opcode.name} are not modeled; verification is inconclusive."))
        }
        return state
    }

    private fun checkType(state: State, register: Int, expected: Expected, located: Located, collector: DiagnosticCollector) {
        if (register < 0 || register >= state.registers.size) return
        val value = state.registers[register]
        when (value.kind) {
            ValueKind.UNINITIALIZED -> typeError(collector, located, register, "Register v$register is read before it is initialized.")
            ValueKind.CONFLICT -> typeError(collector, located, register, "Register v$register has incompatible types at this control-flow join.")
            ValueKind.UNKNOWN -> collector.inconclusive(Diagnostic("REGISTER_TYPE_UNKNOWN", "warning", located.index, located.codeOffset, register, "Register v$register has an unknown type before ${located.instruction.opcode.name}."))
            ValueKind.ZERO -> if (expected in setOf(Expected.LONG, Expected.DOUBLE)) typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a 32-bit zero.")
            ValueKind.PRIMITIVE_32_CONST -> if (expected !in setOf(Expected.INT, Expected.FLOAT, Expected.ANY_PRIMITIVE_32)) {
                typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a 32-bit primitive constant.")
            }
            ValueKind.REFERENCE, ValueKind.NULL_REFERENCE -> if (expected != Expected.REFERENCE) typeError(collector, located, register, "${located.instruction.opcode.name} expects a primitive value in v$register but found a reference.")
            ValueKind.INT -> if (expected !in setOf(Expected.INT, Expected.ANY_PRIMITIVE_32)) typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found an int-like value.")
            ValueKind.FLOAT -> if (expected !in setOf(Expected.FLOAT, Expected.ANY_PRIMITIVE_32)) typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a float.")
            ValueKind.PRIMITIVE_64_CONST -> {
                if (expected !in setOf(Expected.LONG, Expected.DOUBLE, Expected.ANY_PRIMITIVE_64)) {
                    typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a 64-bit primitive constant.")
                } else if (state.registers.getOrNull(register + 1)?.kind !in setOf(ValueKind.PRIMITIVE_64_CONST_HIGH, ValueKind.LONG_HIGH, ValueKind.DOUBLE_HIGH)) {
                    typeError(collector, located, register + 1, "Wide value at v$register has an invalid high word.")
                }
            }
            ValueKind.PRIMITIVE_64_CONST_HIGH -> typeError(collector, located, register, "Register v$register is the high word of a wide constant, not a standalone value.")
            ValueKind.LONG -> {
                if (expected !in setOf(Expected.LONG, Expected.ANY_PRIMITIVE_64)) {
                    typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a wide long value.")
                } else if (state.registers.getOrNull(register + 1)?.kind != ValueKind.LONG_HIGH) {
                    typeError(collector, located, register + 1, "Wide value at v$register has an invalid high word.")
                }
            }
            ValueKind.LONG_HIGH -> typeError(collector, located, register, "Register v$register is the high word of a wide long value, not a standalone value.")
            ValueKind.DOUBLE -> {
                if (expected !in setOf(Expected.DOUBLE, Expected.ANY_PRIMITIVE_64)) {
                    typeError(collector, located, register, "${located.instruction.opcode.name} expects ${expected.name.lowercase()} in v$register but found a wide double value.")
                } else if (state.registers.getOrNull(register + 1)?.kind != ValueKind.DOUBLE_HIGH) {
                    typeError(collector, located, register + 1, "Wide value at v$register has an invalid high word.")
                }
            }
            ValueKind.DOUBLE_HIGH -> typeError(collector, located, register, "Register v$register is the high word of a wide double value, not a standalone value.")
            ValueKind.VOID -> typeError(collector, located, register, "Register v$register contains no value.")
        }
    }

    private fun checkPendingPrimitive(value: ValueType, located: Located, collector: DiagnosticCollector) {
        if (value.kind !in setOf(ValueKind.INT, ValueKind.FLOAT, ValueKind.ZERO, ValueKind.PRIMITIVE_32_CONST)) typeError(collector, located, null, "move-result received a non-32-bit primitive result.")
    }

    private fun typeError(collector: DiagnosticCollector, located: Located, register: Int?, message: String) {
        collector.error(Diagnostic("REGISTER_TYPE_MISMATCH", "error", located.index, located.codeOffset, register?.takeIf { it >= 0 }, message))
    }

    private fun referenceAssignabilityInconclusive(located: Located, collector: DiagnosticCollector, message: String) {
        collector.inconclusive(
            Diagnostic(
                "REFERENCE_ASSIGNABILITY_UNMODELED",
                "warning",
                located.index,
                located.codeOffset,
                null,
                message,
            ),
        )
    }

    private fun write(
        registers: Array<ValueType>,
        destination: Int,
        type: ValueType,
        wide: Boolean,
        located: Located?,
        method: Method,
        collector: DiagnosticCollector? = null,
    ) {
        if (destination !in registers.indices || (wide && destination + 1 !in registers.indices)) {
            if (located != null && collector != null) typeError(collector, located, destination, "Register write exceeds the method register count.")
            else problem(null, method, null, null, destination, "REGISTER_OUT_OF_RANGE", "Register write exceeds the method register count.")
            return
        }
        registers[destination] = type
        if (wide) registers[destination + 1] = when (type.kind) {
            ValueKind.DOUBLE -> ValueType.DOUBLE_HIGH
            ValueKind.PRIMITIVE_64_CONST -> ValueType.PRIMITIVE_64_CONST_HIGH
            else -> ValueType.LONG_HIGH
        }
    }

    private fun mergeStates(existing: State, incoming: State, location: Located, collector: DiagnosticCollector): State {
        val registers = Array(existing.registers.size) { index ->
            mergeValue(existing.registers[index], incoming.registers[index])
        }
        val pending = mergeValue(existing.pendingResult ?: ValueType.VOID, incoming.pendingResult ?: ValueType.VOID)
        return State(registers, pending.takeUnless { it.kind == ValueKind.VOID })
    }

    private fun mergeValue(left: ValueType, right: ValueType): ValueType = when {
        left == right -> left
        left.kind == ValueKind.UNKNOWN || right.kind == ValueKind.UNKNOWN -> ValueType.UNKNOWN
        left.kind == ValueKind.UNINITIALIZED && right.kind == ValueKind.UNINITIALIZED -> ValueType.UNINITIALIZED
        left.kind == ValueKind.ZERO && right.kind == ValueKind.ZERO -> ValueType.ZERO
        left.kind == ValueKind.ZERO && right.kind == ValueKind.INT -> right
        left.kind == ValueKind.INT && right.kind == ValueKind.ZERO -> left
        left.kind == ValueKind.ZERO && right.kind == ValueKind.FLOAT -> right
        left.kind == ValueKind.FLOAT && right.kind == ValueKind.ZERO -> left
        left.kind == ValueKind.ZERO && right.kind == ValueKind.PRIMITIVE_32_CONST -> right
        left.kind == ValueKind.PRIMITIVE_32_CONST && right.kind == ValueKind.ZERO -> left
        left.kind == ValueKind.PRIMITIVE_32_CONST && right.kind in setOf(ValueKind.INT, ValueKind.FLOAT) -> right
        right.kind == ValueKind.PRIMITIVE_32_CONST && left.kind in setOf(ValueKind.INT, ValueKind.FLOAT) -> left
        left.kind == ValueKind.ZERO && right.kind in setOf(ValueKind.REFERENCE, ValueKind.NULL_REFERENCE) -> right
        left.kind in setOf(ValueKind.REFERENCE, ValueKind.NULL_REFERENCE) && right.kind == ValueKind.ZERO -> left
        left.kind == ValueKind.INT && right.kind == ValueKind.INT -> ValueType.INT
        left.kind == ValueKind.FLOAT && right.kind == ValueKind.FLOAT -> ValueType.FLOAT
        left.kind == ValueKind.PRIMITIVE_32_CONST && right.kind == ValueKind.PRIMITIVE_32_CONST -> ValueType.PRIMITIVE_32_CONST
        left.kind == ValueKind.PRIMITIVE_64_CONST && right.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE) -> right
        right.kind == ValueKind.PRIMITIVE_64_CONST && left.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE) -> left
        left.kind == ValueKind.PRIMITIVE_64_CONST && right.kind == ValueKind.PRIMITIVE_64_CONST -> ValueType.PRIMITIVE_64_CONST
        left.kind == ValueKind.PRIMITIVE_64_CONST_HIGH && right.kind in setOf(ValueKind.LONG_HIGH, ValueKind.DOUBLE_HIGH) -> right
        right.kind == ValueKind.PRIMITIVE_64_CONST_HIGH && left.kind in setOf(ValueKind.LONG_HIGH, ValueKind.DOUBLE_HIGH) -> left
        left.kind == ValueKind.PRIMITIVE_64_CONST_HIGH && right.kind == ValueKind.PRIMITIVE_64_CONST_HIGH -> ValueType.PRIMITIVE_64_CONST_HIGH
        left.kind == ValueKind.LONG && right.kind == ValueKind.LONG -> ValueType.LONG
        left.kind == ValueKind.LONG_HIGH && right.kind == ValueKind.LONG_HIGH -> ValueType.LONG_HIGH
        left.kind == ValueKind.DOUBLE && right.kind == ValueKind.DOUBLE -> ValueType.DOUBLE
        left.kind == ValueKind.DOUBLE_HIGH && right.kind == ValueKind.DOUBLE_HIGH -> ValueType.DOUBLE_HIGH
        left.kind == ValueKind.REFERENCE && right.kind == ValueKind.NULL_REFERENCE -> left
        left.kind == ValueKind.NULL_REFERENCE && right.kind == ValueKind.REFERENCE -> right
        left.kind == ValueKind.REFERENCE && right.kind == ValueKind.REFERENCE -> ValueType.reference(left.descriptor.takeIf { it == right.descriptor })
        else -> ValueType.CONFLICT
    }

    private fun sameState(left: State, right: State): Boolean =
        left.pendingResult == right.pendingResult && left.registers.indices.all { left.registers[it] == right.registers[it] }

    private fun checkFilledNewArray(located: Located, state: State, collector: DiagnosticCollector) {
        val type = ((located.instruction as? ReferenceInstruction)?.reference as? TypeReference)?.type
        if (type == null || !type.startsWith("[")) {
            collector.inconclusive(Diagnostic("FILLED_ARRAY_TYPE_UNKNOWN", "warning", located.index, located.codeOffset, null, "Could not resolve the filled-new-array element type."))
            return
        }
        val component = descriptorType(type.substring(1))
        var registerIndex = 0
        while (registerIndex < located.registers.size) {
            val register = located.registers[registerIndex]
            when (component.kind) {
                ValueKind.REFERENCE -> checkType(state, register, Expected.REFERENCE, located, collector)
                ValueKind.LONG -> checkType(state, register, Expected.LONG, located, collector)
                ValueKind.DOUBLE -> checkType(state, register, Expected.DOUBLE, located, collector)
                ValueKind.FLOAT -> checkType(state, register, Expected.FLOAT, located, collector)
                else -> checkType(state, register, Expected.INT, located, collector)
            }
            registerIndex += if (component.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE)) 2 else 1
        }
    }

    private fun checkFieldAccess(located: Located, state: State, method: Method, collector: DiagnosticCollector) {
        val field = ((located.instruction as? ReferenceInstruction)?.reference as? FieldReference)
        if (field == null) {
            collector.inconclusive(Diagnostic("FIELD_REFERENCE_UNKNOWN", "warning", located.index, located.codeOffset, null, "Could not resolve the field reference."))
            return
        }
        val name = normalizedOpcode(located.instruction)
        val isGet = name.startsWith("IGET") || name.startsWith("SGET")
        val isInstance = name.startsWith("IGET") || name.startsWith("IPUT")
        val valueRegister = located.registers.firstOrNull()
        if (isInstance) located.registers.getOrNull(1)?.let { checkType(state, it, Expected.REFERENCE, located, collector) }
        if (isInstance || isReferenceDescriptor(field.type)) {
            referenceAssignabilityInconclusive(located, collector, "Field receiver or value assignability is not modeled.")
        }
        val type = descriptorType(field.type)
        if (isGet) {
            valueRegister?.let { writeFieldResult(state, it, type, located, method, collector) }
        } else {
            val expectedKind = when {
                isReferenceDescriptor(field.type) -> Expected.REFERENCE
                isWide(field.type) -> Expected.ANY_PRIMITIVE_64
                else -> Expected.ANY_PRIMITIVE_32
            }
            valueRegister?.let { checkType(state, it, expectedKind, located, collector) }
        }
        if (name.contains("_OBJECT") && !isReferenceDescriptor(field.type)) typeError(collector, located, valueRegister, "${name} reads/writes object field ${field.type}.")
        if (name.contains("_WIDE") && field.type !in setOf("J", "D")) typeError(collector, located, valueRegister, "${name} reads/writes non-wide field ${field.type}.")
    }

    private fun writeFieldResult(state: State, register: Int, type: ValueType, located: Located, method: Method, collector: DiagnosticCollector) {
        write(state.registers, register, type, type.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE), located, method, collector)
    }

    private fun checkInvoke(located: Located, state: State, collector: DiagnosticCollector) {
        val reference = (located.instruction as? ReferenceInstruction)?.reference as? MethodReference
        if (reference == null) {
            collector.inconclusive(Diagnostic("INVOKE_REFERENCE_UNKNOWN", "warning", located.index, located.codeOffset, null, "Could not resolve an invoke method reference."))
            return
        }
        val instance = located.instruction.opcode !in STATIC_INVOKE_OPCODES
        var registerIndex = 0
        if (instance) {
            located.registers.getOrNull(registerIndex)?.let { checkType(state, it, Expected.REFERENCE, located, collector) }
            registerIndex++
        }
        reference.parameterTypes.forEach { descriptor ->
            val type = descriptorType(descriptor.toString())
            val register = located.registers.getOrNull(registerIndex)
            if (register == null) {
                collector.error(Diagnostic("INVOKE_REGISTER_COUNT", "error", located.index, located.codeOffset, null, "Invoke has fewer registers than the referenced method parameters."))
            } else {
                checkDescriptorType(state, register, type, located, collector)
            }
            registerIndex += if (isWide(descriptor.toString())) 2 else 1
        }
        if (registerIndex != located.registers.size) {
            collector.error(Diagnostic("INVOKE_REGISTER_COUNT", "error", located.index, located.codeOffset, null, "Invoke register count ${located.registers.size} does not match the referenced method's $registerIndex words."))
        }
        state.pendingResult = descriptorType(reference.returnType).takeUnless { it.kind == ValueKind.VOID }
    }

    private fun checkDescriptorType(state: State, register: Int, expected: ValueType, located: Located, collector: DiagnosticCollector) {
        val required = when (expected.kind) {
            ValueKind.REFERENCE -> Expected.REFERENCE
            ValueKind.LONG -> Expected.LONG
            ValueKind.DOUBLE -> Expected.DOUBLE
            ValueKind.FLOAT -> Expected.FLOAT
            else -> Expected.INT
        }
        checkType(state, register, required, located, collector)
    }

    private fun checkArrayGet(located: Located, state: State, method: Method, collector: DiagnosticCollector) {
        val arrayReg = located.registers.getOrNull(1)
        arrayReg?.let { checkType(state, it, Expected.REFERENCE, located, collector) }
        located.registers.getOrNull(2)?.let { checkType(state, it, Expected.INT, located, collector) }
        val arrayDesc = arrayReg?.let { state.registers.getOrNull(it)?.descriptor }
        val opcodeName = normalizedOpcode(located.instruction)
        val destination = located.registers.firstOrNull() ?: return
        when {
            opcodeName.contains("_OBJECT") -> {
                val elementDesc = arrayDesc?.takeIf { it.startsWith("[") }?.substring(1)
                write(state.registers, destination, ValueType.reference(elementDesc), false, located, method, collector)
            }
            opcodeName.contains("_WIDE") -> {
                val valueType = when (arrayDesc) {
                    "[D" -> ValueType.DOUBLE
                    "[J" -> ValueType.LONG
                    else -> ValueType.PRIMITIVE_64_CONST
                }
                write(state.registers, destination, valueType, true, located, method, collector)
            }
            else -> {
                val valueType = when (arrayDesc) {
                    "[F" -> ValueType.FLOAT
                    "[I", "[Z", "[B", "[S", "[C" -> ValueType.INT
                    else -> ValueType.PRIMITIVE_32_CONST
                }
                write(state.registers, destination, valueType, false, located, method, collector)
            }
        }
    }

    private fun checkArrayPut(located: Located, state: State, collector: DiagnosticCollector) {
        located.registers.getOrNull(1)?.let { checkType(state, it, Expected.REFERENCE, located, collector) }
        located.registers.getOrNull(2)?.let { checkType(state, it, Expected.INT, located, collector) }
        val opcodeName = normalizedOpcode(located.instruction)
        val expected = when {
            opcodeName.contains("_OBJECT") -> Expected.REFERENCE
            opcodeName.contains("_WIDE") -> Expected.ANY_PRIMITIVE_64
            else -> Expected.ANY_PRIMITIVE_32
        }
        located.registers.firstOrNull()?.let { checkType(state, it, expected, located, collector) }
    }

    private fun checkIf(located: Located, state: State, collector: DiagnosticCollector) {
        val name = normalizedOpcode(located.instruction)
        if (name == "IF_EQZ" || name == "IF_NEZ") {
            located.registers.firstOrNull()?.let { register ->
                val type = state.registers.getOrNull(register)
                if (type != null && type.kind !in setOf(ValueKind.INT, ValueKind.PRIMITIVE_32_CONST, ValueKind.REFERENCE, ValueKind.NULL_REFERENCE, ValueKind.ZERO, ValueKind.UNKNOWN)) {
                    typeError(collector, located, register, "${name} requires an int-like or reference value.")
                }
            }
        } else if (name == "IF_EQ" || name == "IF_NE") {
            val operands = located.registers.take(2)
            operands.forEach { register ->
                val type = state.registers.getOrNull(register)
                if (type != null && type.kind !in setOf(ValueKind.INT, ValueKind.PRIMITIVE_32_CONST, ValueKind.REFERENCE, ValueKind.NULL_REFERENCE, ValueKind.ZERO, ValueKind.UNKNOWN)) {
                    typeError(collector, located, register, "${name} requires int-like or reference operands.")
                }
            }
            val left = state.registers.getOrNull(operands.getOrNull(0) ?: -1)
            val right = state.registers.getOrNull(operands.getOrNull(1) ?: -1)
            if (
                left != null && right != null &&
                left.kind != ValueKind.ZERO && right.kind != ValueKind.ZERO &&
                left.kind in setOf(ValueKind.INT, ValueKind.PRIMITIVE_32_CONST, ValueKind.REFERENCE, ValueKind.NULL_REFERENCE) &&
                right.kind in setOf(ValueKind.INT, ValueKind.PRIMITIVE_32_CONST, ValueKind.REFERENCE, ValueKind.NULL_REFERENCE) &&
                isReference(left) != isReference(right)
            ) {
                typeError(collector, located, operands.getOrNull(1), "${name} requires two primitive operands or two reference operands.")
            }
        } else {
            located.registers.take(2).forEach { checkType(state, it, Expected.INT, located, collector) }
        }
    }

    private fun checkComparison(located: Located, state: State, method: Method, collector: DiagnosticCollector) {
        val expected = when {
            normalizedOpcode(located.instruction).contains("FLOAT") -> Expected.FLOAT
            normalizedOpcode(located.instruction).contains("DOUBLE") -> Expected.DOUBLE
            else -> Expected.LONG
        }
        located.registers.drop(1).forEach { checkType(state, it, expected, located, collector) }
        located.registers.firstOrNull()?.let { write(state.registers, it, ValueType.INT, false, located, method, collector) }
    }

    private fun checkConversion(name: String, located: Located, state: State, method: Method, collector: DiagnosticCollector) {
        val source = located.registers.getOrNull(1)
        val sourceExpected = when {
            name.startsWith("INT_TO_") -> Expected.INT
            name.startsWith("LONG_TO_") -> Expected.LONG
            name.startsWith("FLOAT_TO_") -> Expected.FLOAT
            else -> Expected.DOUBLE
        }
        source?.let { if (sourceExpected in setOf(Expected.LONG, Expected.DOUBLE)) checkType(state, it, sourceExpected, located, collector) else checkType(state, it, sourceExpected, located, collector) }
        val output = when {
            name.endsWith("TO_LONG") -> ValueType.LONG
            name.endsWith("TO_DOUBLE") -> ValueType.DOUBLE
            name.endsWith("TO_FLOAT") -> ValueType.FLOAT
            else -> ValueType.INT
        }
        located.registers.firstOrNull()?.let { write(state.registers, it, output, output.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE), located, method, collector) }
    }

    private fun checkArithmetic(located: Located, state: State, method: Method, expected: Expected, output: ValueType, collector: DiagnosticCollector) {
        val opcode = normalizedOpcode(located.instruction)
        val isShiftLong = opcode.startsWith("SHL_LONG") || opcode.startsWith("SHR_LONG") || opcode.startsWith("USHR_LONG")
        if (isShiftLong) {
            val sourceRegister = if (opcode.endsWith("_2ADDR")) located.registers.firstOrNull() else located.registers.getOrNull(1)
            val shiftAmountRegister = if (opcode.endsWith("_2ADDR")) located.registers.getOrNull(1) else located.registers.getOrNull(2)
            sourceRegister?.let { checkType(state, it, Expected.LONG, located, collector) }
            shiftAmountRegister?.let { checkType(state, it, Expected.INT, located, collector) }
        } else {
            val sourceRegisters = if (opcode.endsWith("_2ADDR")) located.registers.take(2) else located.registers.drop(1)
            sourceRegisters.forEach { checkType(state, it, expected, located, collector) }
        }
        located.registers.firstOrNull()?.let { write(state.registers, it, output, output.kind in setOf(ValueKind.LONG, ValueKind.DOUBLE), located, method, collector) }
    }

    private fun resolveClass(classes: List<ClassDef>, descriptor: String): ClassDef = classes.singleOrNull { it.type == descriptor }
        ?: if (classes.any { it.type == descriptor }) {
            throw DexAnalysisFailure("CLASS_AMBIGUOUS", "Class '$descriptor' appears more than once in the APK.", "Use an APK with one class definition.", false)
        } else {
            throw DexAnalysisFailure("CLASS_NOT_FOUND", "Class '$descriptor' was not found in the APK.", "Use an exact class descriptor from search-classes.", false)
        }

    private fun resolveMethod(classDef: ClassDef, signature: String): Method {
        val matches = if (signature.contains('(')) {
            classDef.methods.filter { safeMethodSignature(it) == signature }
        } else {
            classDef.methods.filter { it.name == signature }
        }
        return when {
            matches.isEmpty() -> throw DexAnalysisFailure("METHOD_NOT_FOUND", "Method '$signature' was not found in '${classDef.type}'.", "Use an exact method signature from inspect-class.", false)
            matches.size > 1 -> throw DexAnalysisFailure("METHOD_AMBIGUOUS", "Method '$signature' is overloaded in '${classDef.type}'.", "Use the complete name(parameters)return signature.", false)
            else -> matches.single()
        }
    }

    private fun validateRequest(apk: String, classDescriptor: String, methodSignature: String?, timeoutMillis: Long) {
        if (apk.isBlank()) throw DexAnalysisFailure("INVALID_ARGUMENT", "apk must be non-empty.", "Provide an APK/container path.", false)
        if (!classDescriptor.startsWith("L") || !classDescriptor.endsWith(";")) throw DexAnalysisFailure("INVALID_ARGUMENT", "class_descriptor must be a class descriptor.", "Use Lcom/example/Class;.", false)
        if (methodSignature != null && methodSignature.isBlank()) throw DexAnalysisFailure("INVALID_ARGUMENT", "method_signature must be non-empty.", "Provide a complete method signature.", false)
        if (timeoutMillis !in 1..MAX_TIMEOUT_MILLIS) throw DexAnalysisFailure("INVALID_ARGUMENT", "timeout_millis must be between 1 and $MAX_TIMEOUT_MILLIS.", "Use a bounded positive timeout.", false)
    }

    private fun safeMethodSignature(method: Method): String = try {
        ReferenceUtil.getMethodDescriptor(method, true)
    } catch (_: RuntimeException) {
        "${method.name}(${method.parameterTypes.joinToString("")})${method.returnType}"
    }

    private fun normalizedOpcode(instruction: Instruction): String =
        instruction.opcode.name.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')

    private fun descriptorType(descriptor: String): ValueType = when {
        descriptor == "V" -> ValueType.VOID
        descriptor == "F" -> ValueType.FLOAT
        descriptor == "J" -> ValueType.LONG
        descriptor == "D" -> ValueType.DOUBLE
        isReferenceDescriptor(descriptor) -> if (descriptor == "null") ValueType.NULL_REFERENCE else ValueType.reference(descriptor)
        else -> ValueType.INT
    }

    private fun isReference(value: ValueType): Boolean =
        value.kind == ValueKind.REFERENCE || value.kind == ValueKind.NULL_REFERENCE || value.kind == ValueKind.ZERO

    private fun isReferenceDescriptor(descriptor: String): Boolean = descriptor.startsWith("L") || descriptor.startsWith("[")

    private fun isWide(descriptor: String): Boolean = descriptor == "J" || descriptor == "D"

    private fun problem(
        classDef: ClassDef?,
        method: Method,
        instructionIndex: Int?,
        codeOffset: Int?,
        register: Int?,
        code: String,
        message: String,
    ): Nothing = throw VerificationProblem(
        Diagnostic(code, "error", instructionIndex, codeOffset, register, message),
    )

    private fun safeMessage(error: Throwable): String = error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName

    private val Opcode.isPayloadOpcode: Boolean
        get() = this == Opcode.ARRAY_PAYLOAD || this == Opcode.PACKED_SWITCH_PAYLOAD || this == Opcode.SPARSE_SWITCH_PAYLOAD

    companion object {
        const val DEFAULT_TIMEOUT_MILLIS = 30_000L
        const val DEFAULT_MAX_DIFF_METHODS = 10_000
        private const val MAX_TIMEOUT_MILLIS = 120_000L
        private const val MAX_REGISTERS = 65_536
        private const val MAX_FLOW_STATES = 65_536
        private const val MAX_DIAGNOSTICS = 64
        private const val MAX_CLASS_METHOD_RESULTS = 256
        private const val MAX_DIAGNOSTIC_LENGTH = 500

        private val MOVE_OBJECT_OPCODES = setOf(Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16)
        private val MOVE_WIDE_OPCODES = setOf(Opcode.MOVE_WIDE, Opcode.MOVE_WIDE_FROM16, Opcode.MOVE_WIDE_16)
        private val MOVE_OPCODES = setOf(Opcode.MOVE, Opcode.MOVE_FROM16, Opcode.MOVE_16)
        private val STATIC_INVOKE_OPCODES = setOf(Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE)
        private val RETURN_VOID_OPCODES = setOf(Opcode.RETURN_VOID, Opcode.RETURN_VOID_BARRIER, Opcode.RETURN_VOID_NO_BARRIER)
        private val RETURN_OPCODES = RETURN_VOID_OPCODES + setOf(Opcode.RETURN, Opcode.RETURN_WIDE, Opcode.RETURN_OBJECT)
        private val GOTO_OPCODES = setOf(Opcode.GOTO, Opcode.GOTO_16, Opcode.GOTO_32)
        private val IF_OPCODES = setOf(
            Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_GT, Opcode.IF_LE,
            Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_GTZ, Opcode.IF_LEZ,
        )
        private val IF_EQ_OPCODES = IF_OPCODES
        private val UNARY_INT_OPCODES = setOf("NEG_INT", "NOT_INT")
        private val UNARY_FLOAT_OPCODES = setOf("NEG_FLOAT")
        private val UNARY_LONG_OPCODES = setOf("NEG_LONG", "NOT_LONG")
        private val UNARY_DOUBLE_OPCODES = setOf("NEG_DOUBLE")
        private val CONVERSION_OPCODES = setOf(
            "INT_TO_LONG", "INT_TO_FLOAT", "INT_TO_DOUBLE", "LONG_TO_INT", "LONG_TO_FLOAT", "LONG_TO_DOUBLE",
            "FLOAT_TO_INT", "FLOAT_TO_LONG", "FLOAT_TO_DOUBLE", "DOUBLE_TO_INT", "DOUBLE_TO_LONG", "DOUBLE_TO_FLOAT",
            "INT_TO_BYTE", "INT_TO_CHAR", "INT_TO_SHORT",
        )
    }
}
