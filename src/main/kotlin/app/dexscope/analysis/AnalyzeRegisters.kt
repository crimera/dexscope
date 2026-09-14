@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.UnknownInstruction
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import com.android.tools.smali.dexlib2.util.TypeUtils
import java.math.BigInteger
import java.util.BitSet
import java.util.Locale

/**
 * Computes the register and compiler-argument layout of one concrete DEX
 * method. The analyzer deliberately works from dexlib2 method metadata and
 * does not consult smali or decompiled source.
 */
class AnalyzeRegisters(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val targetParamIndex: Int? = null,
        val overrideValue: String = DEFAULT_OVERRIDE_VALUE,
        val timeoutMillis: Long = configuredRegisterAnalysisTimeoutMillis(),
    )

    data class Analysis(
        private val method: MethodAnalysis,
        private val diagnostics: Diagnostics,
        private val kotlinDefaults: KotlinDefaults,
        private val targetParamAnalysis: TargetParamAnalysis?,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "method" to method.toMap(),
            "diagnostics" to diagnostics.toMap(),
            "kotlin_defaults" to kotlinDefaults.toMap(),
            "target_param_analysis" to targetParamAnalysis?.toMap(),
        )
    }

    data class MethodAnalysis(
        val classDescriptor: String,
        val signature: String,
        val isStatic: Boolean,
        val totalRegisters: Int,
        val parameterRegisters: Int,
        val localRegisters: Int,
        val availableLocals: List<Int>,
        val receiver: RegisterInfo?,
        val parameters: List<ParameterInfo>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "signature" to signature,
            "is_static" to isStatic,
            "total_registers" to totalRegisters,
            "parameter_registers" to parameterRegisters,
            "local_registers" to localRegisters,
            "available_locals" to availableLocals,
            "receiver" to receiver?.toMap(),
            "parameters" to parameters.map { it.toMap() },
        )
    }

    data class RegisterInfo(
        val name: String,
        val register: Int,
        val descriptor: String,
        val width: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "name" to name,
            "register" to register,
            "descriptor" to descriptor,
            "is_wide" to (width == 2),
            "is_4bit" to (register <= FOUR_BIT_MAX),
            "is_8bit" to (register <= EIGHT_BIT_MAX),
        )
    }

    data class ParameterInfo(
        val index: Int,
        val name: String,
        val register: Int,
        val descriptor: String,
        val width: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "index" to index,
            "name" to name,
            "register" to register,
            "descriptor" to descriptor,
            "is_wide" to (width == 2),
            "is_4bit" to (register <= FOUR_BIT_MAX),
            "is_8bit" to (register <= EIGHT_BIT_MAX),
        )
    }

    data class Diagnostics(
        val hasRegistersExceeding4Bit: Boolean,
        val hasRegistersExceeding8Bit: Boolean,
        val maxRegisterUsed: Int,
        val scratchRegisterAvailable: Boolean,
        val recommendedScratchRegister: Int?,
        val safeScratchRegisters: List<Int>,
        val aliasedParameterRegisters: List<Int>,
        val safetyWarnings: List<String>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "has_registers_exceeding_4bit" to hasRegistersExceeding4Bit,
            "has_registers_exceeding_8bit" to hasRegistersExceeding8Bit,
            "max_register_used" to maxRegisterUsed,
            "scratch_register_available" to scratchRegisterAvailable,
            "recommended_scratch_register" to recommendedScratchRegister,
            "safe_scratch_registers" to safeScratchRegisters,
            "aliased_parameter_registers" to aliasedParameterRegisters,
            "safety_warnings" to safetyWarnings,
        )
    }

    data class KotlinDefaults(
        val isComposeMethod: Boolean,
        val composerParameterIndex: Int?,
        val composerRegister: Int?,
        val changedParameterIndices: List<Int>,
        val defaultMaskParameters: List<DefaultMaskParameter>,
        val syntheticParameterIndices: Set<Int>,
        val maskBitWidth: Int,
        val sourceParameterCount: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "is_compose_method" to isComposeMethod,
            "composer_parameter_index" to composerParameterIndex,
            "composer_register" to composerRegister,
            "changed_parameter_indices" to changedParameterIndices,
            "default_mask_parameters" to defaultMaskParameters.map { it.toMap() },
        )
    }

    data class DefaultMaskParameter(
        val paramIndex: Int,
        val paramName: String,
        val register: Int,
        val maskIndex: Int,
        val coversParamRange: IntRange,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "param_index" to paramIndex,
            "param_name" to paramName,
            "register" to register,
            "mask_index" to maskIndex,
            "covers_param_range" to listOf(coversParamRange.first, coversParamRange.last),
        )
    }

    data class DefaultMaskAnalysis(
        val maskParamIndex: Int,
        val maskRegister: Int,
        val bitIndex: Int,
        val bitValue: Int,
        val clearMask: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "mask_param_index" to maskParamIndex,
            "mask_register" to maskRegister,
            "bit_index" to bitIndex,
            "bit_value_hex" to formatUnsignedHex(bitValue),
            "clear_mask_hex" to formatUnsignedHex(clearMask, padded = true),
            "clear_mask_signed" to clearMask,
            "fits_signed_16bit" to (clearMask in SIGNED_16BIT_RANGE),
        )
    }

    data class InjectionRecipe(
        val safeInjectionIndex: Int,
        val requiresScratchRegister: Boolean,
        val scratchRegister: Int?,
        val feasibleWithoutRegisterExpansion: Boolean,
        val recommendedRegisterExpansion: Int?,
        val warning: String?,
        val reason: String,
        val suggestedSmali: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "safe_injection_index" to safeInjectionIndex,
            "requires_scratch_register" to requiresScratchRegister,
            "scratch_register" to scratchRegister,
            "feasible_without_register_expansion" to feasibleWithoutRegisterExpansion,
        ).also { result ->
            recommendedRegisterExpansion?.let { result["recommended_register_expansion"] = it }
            warning?.let { result["warning"] = it }
            result["reason"] = reason
            result["suggested_smali"] = suggestedSmali
        }
    }

    data class TargetParamAnalysis(
        val index: Int,
        val name: String,
        val register: Int,
        val descriptor: String,
        val isFourBit: Boolean,
        val defaultMask: DefaultMaskAnalysis?,
        val injectionRecipe: InjectionRecipe,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "index" to index,
            "name" to name,
            "register" to register,
            "descriptor" to descriptor,
            "is_4bit" to isFourBit,
            "default_mask" to defaultMask?.toMap(),
            "injection_recipe" to injectionRecipe.toMap(),
        )
    }

    data class ParsedOverride(val value: Long)

    data class RegisterLayout(
        val totalRegisters: Int,
        val parameterRegisters: Int,
        val localRegisters: Int,
        val availableLocals: List<Int>,
        val receiver: RegisterInfo?,
        val parameters: List<ParameterInfo>,
    )

    private data class RegisterSafety(
        val aliasedParameterRegisters: List<Int>,
        val safeScratchRegisters: List<Int>,
        val safetyWarnings: List<String>,
    )

    private data class InstructionRegisterUse(
        val allRegisters: List<Int>,
        val definedRegisters: Set<Int>,
        val usedRegisters: Set<Int>,
        val referenceReceiverRegisters: Set<Int>,
    )

    fun analyze(request: Request): Analysis {
        validateRequest(request)
        val deadline = RegisterAnalysisDeadline(request.timeoutMillis)
        deadline.check(request, "starting register analysis")

        val loadedApk = dexRepository.loadBounded(
            apk = request.apk,
            deadlineNanos = deadline.deadlineNanos,
            timeoutCode = "REGISTER_ANALYSIS_TIMEOUT",
            timeoutMillis = request.timeoutMillis,
        )
        deadline.check(request, "loading APK")
        val classDef = resolveClass(loadedApk, request, deadline)
        val method = resolveMethod(classDef, request)
        val implementation = try {
            method.implementation
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not read the method implementation: ${safeMessage(error)}",
                error,
            )
        } ?: throw failure(
            code = "METHOD_NO_IMPLEMENTATION",
            message = "Method '${request.methodSignature}' in class '${request.classDescriptor}' has no inspectable bytecode implementation.",
            recovery = "Choose a concrete, non-native method with a DEX code item.",
        )

        if (AccessFlags.ABSTRACT.isSet(method.accessFlags) || AccessFlags.NATIVE.isSet(method.accessFlags)) {
            throw failure(
                code = "METHOD_NO_IMPLEMENTATION",
                message = "Method '${request.methodSignature}' in class '${request.classDescriptor}' has no inspectable bytecode implementation.",
                recovery = "Choose a concrete, non-native method with a DEX code item.",
            )
        }

        deadline.check(request, "resolving method")
        val layout = buildRegisterLayout(method, implementation.registerCount, request, deadline)
        val methodAnalysis = MethodAnalysis(
            classDescriptor = classDef.type,
            signature = canonicalMethodSignature(method, request),
            isStatic = isStatic(method, request),
            totalRegisters = layout.totalRegisters,
            parameterRegisters = layout.parameterRegisters,
            localRegisters = layout.localRegisters,
            availableLocals = layout.availableLocals,
            receiver = layout.receiver,
            parameters = layout.parameters,
        )
        val kotlinDefaults = detectKotlinDefaults(method, layout.parameters, request, deadline)
        val registerSafety = analyzeRegisterSafety(
            method = method,
            implementation = implementation,
            layout = layout,
            request = request,
            deadline = deadline,
        )
        val maxRegisterUsed = if (layout.totalRegisters == 0) -1 else layout.totalRegisters - 1
        val diagnostics = Diagnostics(
            hasRegistersExceeding4Bit = maxRegisterUsed > FOUR_BIT_MAX,
            hasRegistersExceeding8Bit = maxRegisterUsed > EIGHT_BIT_MAX,
            maxRegisterUsed = maxRegisterUsed,
            scratchRegisterAvailable = registerSafety.safeScratchRegisters.isNotEmpty(),
            recommendedScratchRegister = registerSafety.safeScratchRegisters.firstOrNull(),
            safeScratchRegisters = registerSafety.safeScratchRegisters,
            aliasedParameterRegisters = registerSafety.aliasedParameterRegisters,
            safetyWarnings = registerSafety.safetyWarnings,
        )

        val targetAnalysis = request.targetParamIndex?.let { targetIndex ->
            analyzeTarget(
                targetIndex = targetIndex,
                overrideValue = request.overrideValue,
                layout = layout,
                kotlinDefaults = kotlinDefaults,
                request = request,
                safeScratchRegisters = registerSafety.safeScratchRegisters,
            )
        }

        deadline.check(request, "finalizing register analysis")
        return Analysis(
            method = methodAnalysis,
            diagnostics = diagnostics,
            kotlinDefaults = kotlinDefaults,
            targetParamAnalysis = targetAnalysis,
        )
    }

    private fun resolveClass(
        loadedApk: DexRepository.LoadedApk,
        request: Request,
        deadline: RegisterAnalysisDeadline,
    ): ClassDef {
        deadline.check(request, "resolving class")
        val matches = loadedApk.findClasses(request.classDescriptor)
        return when {
            matches.isEmpty() -> throw failure(
                code = "CLASS_NOT_FOUND",
                message = "Class '${request.classDescriptor}' was not found in APK '${request.apk}'.",
                recovery = "Use the exact class value returned by search_anchors.",
            )
            matches.size > 1 -> throw failure(
                code = "CLASS_AMBIGUOUS",
                message = "Class '${request.classDescriptor}' appears in multiple DEX entries in APK '${request.apk}'.",
                recovery = "Use an APK with one definition for the requested class.",
            )
            else -> matches.single()
        }
    }

    private fun resolveMethod(classDef: ClassDef, request: Request): Method {
        val matches = try {
            classDef.methods.filter { method ->
                canonicalMethodSignature(method, request) == request.methodSignature
            }
        } catch (error: RuntimeException) {
            throw failure(
                code = "METHOD_NOT_FOUND",
                message = "Could not resolve method '${request.methodSignature}' in class '${request.classDescriptor}': ${safeMessage(error)}",
                recovery = "Use the exact method value returned by search_anchors.",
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

    private fun buildRegisterLayout(
        method: Method,
        registerCount: Int,
        request: Request,
        deadline: RegisterAnalysisDeadline,
    ): RegisterLayout {
        if (registerCount < 0 || registerCount > MAX_DEX_REGISTERS) {
            throw registerAmbiguity(request, method, "DEX reported an invalid register count $registerCount.")
        }

        val parameterTypes = try {
            method.parameterTypes.mapIndexed { index, type ->
                deadline.checkEvery(request, index, "reading parameter descriptors")
                type.toString()
            }
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not read parameter descriptors: ${safeMessage(error)}",
                error,
            )
        }
        val widths = parameterTypes.mapIndexed { index, descriptor ->
            deadline.checkEvery(request, index, "calculating parameter widths")
            if (!isValidTypeDescriptor(descriptor, allowVoid = false)) {
                throw registerAmbiguity(request, method, "Invalid parameter descriptor '$descriptor'.")
            }
            try {
                if (TypeUtils.isWideType(descriptor)) 2 else 1
            } catch (error: RuntimeException) {
                throw registerAmbiguity(
                    request,
                    method,
                    "Could not determine the width of parameter '$descriptor'.",
                    error,
                )
            }
        }

        val expectedParameterWords = try {
            widths.fold(0) { total, width -> Math.addExact(total, width) }
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(request, method, "Parameter register count overflowed.", error)
        }
        val static = isStatic(method, request)
        val parameterRegisterCount = try {
            MethodUtil.getParameterRegisterCount(method)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "dexlib2 could not calculate the parameter register count.",
                error,
            )
        }
        val expectedParameterRegisterCount = try {
            Math.addExact(expectedParameterWords, if (static) 0 else 1)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(request, method, "Parameter register count overflowed.", error)
        }

        if (parameterRegisterCount != expectedParameterRegisterCount) {
            throw registerAmbiguity(
                request,
                method,
                "dexlib2 reported $parameterRegisterCount parameter registers, expected $expectedParameterRegisterCount.",
            )
        }
        if (parameterRegisterCount < 0 || parameterRegisterCount > registerCount) {
            throw registerAmbiguity(
                request,
                method,
                "Parameter registers ($parameterRegisterCount) exceed the method register count ($registerCount).",
            )
        }

        val localRegisters = registerCount - parameterRegisterCount
        val availableLocals = (0 until localRegisters).toList()
        var nextRegister = localRegisters
        var nextParameterAlias = 0
        val receiver = if (static) {
            null
        } else {
            val receiverRegister = nextRegister
            nextRegister = checkedRegisterAdvance(
                nextRegister,
                1,
                registerCount,
                request,
                method,
            )
            nextParameterAlias = 1
            RegisterInfo(
                name = "p0",
                register = receiverRegister,
                descriptor = method.definingClass,
                width = 1,
            )
        }

        val parameters = parameterTypes.mapIndexed { index, descriptor ->
            deadline.checkEvery(request, index, "building parameter layout")
            val width = widths[index]
            val register = nextRegister
            nextRegister = checkedRegisterAdvance(
                nextRegister,
                width,
                registerCount,
                request,
                method,
            )
            val info = ParameterInfo(
                index = index,
                name = "p$nextParameterAlias",
                register = register,
                descriptor = descriptor,
                width = width,
            )
            nextParameterAlias = checkedAliasAdvance(nextParameterAlias, width, request, method)
            info
        }

        if (nextRegister != registerCount) {
            throw registerAmbiguity(
                request,
                method,
                "Parameter layout ended at v$nextRegister, but the method has $registerCount registers.",
            )
        }

        return RegisterLayout(
            totalRegisters = registerCount,
            parameterRegisters = parameterRegisterCount,
            localRegisters = localRegisters,
            availableLocals = availableLocals,
            receiver = receiver,
            parameters = parameters,
        )
    }

    /**
     * Finds registers that must not be reused for injected scratch values.
     *
     * The physical register range is deliberately used here instead of only
     * the pN aliases. A compiler-generated prologue can copy p0/p1/etc. into
     * a low vN register before the first patch anchor; that low register is
     * still an alias of a live parameter and overwriting it changes the type
     * seen by the verifier.
     */
    private fun analyzeRegisterSafety(
        method: Method,
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        layout: RegisterLayout,
        request: Request,
        deadline: RegisterAnalysisDeadline,
    ): RegisterSafety {
        val parameterRegisters = buildParameterRegisterSet(layout, request, method)
        val parameterAliases = linkedSetOf<Int>().apply { addAll(parameterRegisters) }
        val aliased = linkedSetOf<Int>()
        val receiverRegisters = linkedSetOf<Int>()
        val branchIndices = ArrayList<Int>()
        val definitions = ArrayList<Set<Int>>()
        val uses = ArrayList<Set<Int>>()

        try {
            var instructionIndex = 0
            for (instruction in implementation.instructions) {
                deadline.checkEvery(request, instructionIndex, "analyzing instruction registers")
                val opcode = instruction.opcode
                if (instruction is UnknownInstruction) {
                    throw registerAmbiguity(
                        request,
                        method,
                        "${opcode.name} at instruction $instructionIndex is an unknown opcode.",
                    )
                }
                verifyInstructionWidth(
                    instruction = instruction,
                    opcode = opcode,
                    method = method,
                    request = request,
                    instructionIndex = instructionIndex,
                )
                val registerUse = analyzeInstructionRegisters(
                    instruction = instruction,
                    opcode = opcode,
                    registerCount = layout.totalRegisters,
                    method = method,
                    request = request,
                    instructionIndex = instructionIndex,
                )
                definitions += registerUse.definedRegisters
                uses += registerUse.usedRegisters
                receiverRegisters += registerUse.referenceReceiverRegisters

                if (opcode in MOVE_OPCODES) {
                    val registers = registerUse.allRegisters
                    if (registers.size != 2) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex does not expose exactly two move registers.",
                        )
                    }
                    val source = registers[1]
                    if (source in parameterAliases) {
                        val width = if (opcode in WIDE_MOVE_OPCODES) 2 else 1
                        addRegisterSpan(
                            destination = registers[0],
                            width = width,
                            registerCount = layout.totalRegisters,
                            target = aliased,
                            method = method,
                            request = request,
                            detail = "${opcode.name} at instruction $instructionIndex",
                        )
                        addRegisterSpan(
                            destination = registers[0],
                            width = width,
                            registerCount = layout.totalRegisters,
                            target = parameterAliases,
                            method = method,
                            request = request,
                            detail = "${opcode.name} alias at instruction $instructionIndex",
                        )
                    }
                }

                if (opcode in BRANCH_OPCODES) branchIndices += instructionIndex
                instructionIndex = checkedInstructionAdvance(instructionIndex, method, request)
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not inspect instruction register usage: ${safeMessage(error)}",
                error,
            )
        }

        deadline.check(request, "calculating branch liveness")
        val branchLive = findRegistersLiveAcrossBranches(
            definitions = definitions,
            uses = uses,
            branchIndices = branchIndices,
        )
        val candidates = layout.availableLocals
        val protected = HashSet<Int>(
            aliased.size + parameterRegisters.size + receiverRegisters.size + branchLive.size,
        ).apply {
            addAll(aliased)
            addAll(parameterRegisters)
            addAll(receiverRegisters)
            addAll(branchLive)
        }
        val safeScratchRegisters = candidates.filterNot(protected::contains)

        val safetyWarnings = buildSafetyWarnings(
            candidates = candidates,
            aliased = aliased,
            parameterRegisters = parameterRegisters,
            receiverRegisters = receiverRegisters,
            branchLive = branchLive,
            safeScratchRegisters = safeScratchRegisters,
        )
        return RegisterSafety(
            aliasedParameterRegisters = aliased.toList().sorted(),
            safeScratchRegisters = safeScratchRegisters,
            safetyWarnings = safetyWarnings,
        )
    }

    private fun buildParameterRegisterSet(
        layout: RegisterLayout,
        request: Request,
        method: Method,
    ): Set<Int> = linkedSetOf<Int>().apply {
        layout.receiver?.let {
            addRegisterSpan(
                destination = it.register,
                width = it.width,
                registerCount = layout.totalRegisters,
                target = this,
                method = method,
                request = request,
                detail = "receiver layout",
            )
        }
        layout.parameters.forEach { parameter ->
            addRegisterSpan(
                destination = parameter.register,
                width = parameter.width,
                registerCount = layout.totalRegisters,
                target = this,
                method = method,
                request = request,
                detail = "parameter p${parameter.name.removePrefix("p")}",
            )
        }
    }

    private fun analyzeInstructionRegisters(
        instruction: Instruction,
        opcode: Opcode,
        registerCount: Int,
        method: Method,
        request: Request,
        instructionIndex: Int,
    ): InstructionRegisterUse {
        val registers = instructionRegisters(
            instruction = instruction,
            registerCount = registerCount,
            method = method,
            request = request,
            instructionIndex = instructionIndex,
        )
        val definitionWidth = when {
            opcode.setsWideRegister() -> 2
            opcode.setsRegister() -> 1
            else -> 0
        }
        val defined = linkedSetOf<Int>()
        if (definitionWidth > 0) {
            val destination = registers.firstOrNull()
                ?: throw registerAmbiguity(
                    request,
                    method,
                    "${opcode.name} at instruction $instructionIndex sets a register but exposes none.",
                )
            addRegisterSpan(
                destination = destination,
                width = definitionWidth,
                registerCount = registerCount,
                target = defined,
                method = method,
                request = request,
                detail = "${opcode.name} at instruction $instructionIndex",
            )
        }

        val used = linkedSetOf<Int>().apply {
            addAll(registers)
            removeAll(defined)
        }
        if (opcode in TWO_ADDRESS_OPCODES || opcode == Opcode.CHECK_CAST) {
            registers.firstOrNull()?.let(used::add)
        }
        if (opcode in WIDE_MOVE_OPCODES && registers.size == 2) {
            addRegisterSpan(
                destination = registers[1],
                width = 2,
                registerCount = registerCount,
                target = used,
                method = method,
                request = request,
                detail = "${opcode.name} source at instruction $instructionIndex",
            )
        }
        val referenceReceivers = linkedSetOf<Int>()
        val opcodeName = opcode.name.lowercase(Locale.ROOT).replace('_', '-')
        when {
            opcodeName.startsWith("iget") || opcodeName.startsWith("iput") ->
                registers.getOrNull(1)?.let(referenceReceivers::add)
            opcodeName.startsWith("aget") ->
                registers.getOrNull(1)?.let(referenceReceivers::add)
            opcodeName.startsWith("aput") ->
                registers.getOrNull(2)?.let(referenceReceivers::add)
            opcodeName.startsWith("invoke-") && opcode !in STATIC_INVOKE_OPCODES ->
                registers.firstOrNull()?.let(referenceReceivers::add)
            opcode == Opcode.MONITOR_ENTER || opcode == Opcode.MONITOR_EXIT || opcode == Opcode.THROW ->
                registers.firstOrNull()?.let(referenceReceivers::add)
            opcode == Opcode.CHECK_CAST ->
                registers.firstOrNull()?.let(referenceReceivers::add)
            opcode == Opcode.INSTANCE_OF ->
                registers.getOrNull(1)?.let(referenceReceivers::add)
            opcode == Opcode.FILL_ARRAY_DATA ->
                registers.firstOrNull()?.let(referenceReceivers::add)
        }
        return InstructionRegisterUse(
            allRegisters = registers,
            definedRegisters = defined,
            usedRegisters = used,
            referenceReceiverRegisters = referenceReceivers,
        )
    }

    private fun verifyInstructionWidth(
        instruction: Instruction,
        opcode: Opcode,
        method: Method,
        request: Request,
        instructionIndex: Int,
    ) {
        val width = try {
            instruction.codeUnits
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not read ${opcode.name} width at instruction $instructionIndex: ${safeMessage(error)}",
                error,
            )
        }
        if (width <= 0) {
            throw registerAmbiguity(
                request,
                method,
                "${opcode.name} at instruction $instructionIndex has unverifiable width $width.",
            )
        }

        try {
            when (opcode.format) {
                Format.ArrayPayload -> {
                    val payload = instruction as? ArrayPayload
                        ?: throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has no array payload interface.",
                        )
                    val elementWidth = payload.elementWidth
                    if (elementWidth !in setOf(1, 2, 4, 8)) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has invalid array element width $elementWidth.",
                        )
                    }
                    val dataUnits = ceilDivide(
                        Math.multiplyExact(elementWidth, payload.arrayElements.size),
                        2,
                    )
                    val expected = Math.addExact(4, dataUnits)
                    if (width != expected) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has width $width, expected $expected.",
                        )
                    }
                }

                Format.PackedSwitchPayload -> {
                    val payload = instruction as? PackedSwitchPayload
                        ?: throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has no packed-switch payload interface.",
                        )
                    val expected = Math.addExact(4, Math.multiplyExact(payload.switchElements.size, 2))
                    if (width != expected) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has width $width, expected $expected.",
                        )
                    }
                }

                Format.SparseSwitchPayload -> {
                    val payload = instruction as? SparseSwitchPayload
                        ?: throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has no sparse-switch payload interface.",
                        )
                    val expected = Math.addExact(2, Math.multiplyExact(payload.switchElements.size, 4))
                    if (width != expected) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has width $width, expected $expected.",
                        )
                    }
                }

                else -> {
                    val formatSize = opcode.format.size
                    val widthInBytes = Math.multiplyExact(width, 2)
                    if (opcode.format.isPayloadFormat || formatSize <= 0 || widthInBytes != formatSize) {
                        throw registerAmbiguity(
                            request,
                            method,
                            "${opcode.name} at instruction $instructionIndex has width $width incompatible with format ${opcode.format.name}.",
                        )
                    }
                }
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(
                request,
                method,
                "${opcode.name} width calculation overflowed at instruction $instructionIndex.",
                error,
            )
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not verify ${opcode.name} width at instruction $instructionIndex: ${safeMessage(error)}",
                error,
            )
        }
    }

    private fun instructionRegisters(
        instruction: Instruction,
        registerCount: Int,
        method: Method,
        request: Request,
        instructionIndex: Int,
    ): List<Int> {
        fun check(register: Int) {
            if (register < 0 || register >= registerCount) {
                throw registerAmbiguity(
                    request,
                    method,
                    "${instruction.opcode.name} at instruction $instructionIndex references v$register outside register count $registerCount.",
                )
            }
        }

        try {
            if (instruction is RegisterRangeInstruction) {
                val count = instruction.getRegisterCount()
                val start = instruction.startRegister
                if (count < 0 || start < 0) {
                    throw registerAmbiguity(
                        request,
                        method,
                        "${instruction.opcode.name} at instruction $instructionIndex has a negative register range.",
                    )
                }
                val end = Math.addExact(start, count)
                if (end > registerCount) {
                    throw registerAmbiguity(
                        request,
                        method,
                        "${instruction.opcode.name} at instruction $instructionIndex references v$start..v${end - 1} outside register count $registerCount.",
                    )
                }
                return (start until end).toList()
            }
            if (instruction is FiveRegisterInstruction) {
                val count = instruction.getRegisterCount()
                if (count !in 0..5) {
                    throw registerAmbiguity(
                        request,
                        method,
                        "${instruction.opcode.name} at instruction $instructionIndex has invalid register count $count.",
                    )
                }
                return listOf(
                    instruction.registerC,
                    instruction.registerD,
                    instruction.registerE,
                    instruction.registerF,
                    instruction.registerG,
                ).take(count).onEach(::check)
            }
            if (instruction is ThreeRegisterInstruction) {
                return listOf(instruction.registerA, instruction.registerB, instruction.registerC).onEach(::check)
            }
            if (instruction is TwoRegisterInstruction) {
                return listOf(instruction.registerA, instruction.registerB).onEach(::check)
            }
            if (instruction is OneRegisterInstruction) {
                return listOf(instruction.registerA).onEach(::check)
            }
            if (instruction is VariableRegisterInstruction) {
                throw registerAmbiguity(
                    request,
                    method,
                    "${instruction.opcode.name} at instruction $instructionIndex has an unsupported register shape.",
                )
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(
                request,
                method,
                "${instruction.opcode.name} at instruction $instructionIndex register range overflowed.",
                error,
            )
        } catch (error: RuntimeException) {
            throw registerAmbiguity(
                request,
                method,
                "Could not read ${instruction.opcode.name} registers at instruction $instructionIndex: ${safeMessage(error)}",
                error,
            )
        }
        return emptyList()
    }

    private fun findRegistersLiveAcrossBranches(
        definitions: List<Set<Int>>,
        uses: List<Set<Int>>,
        branchIndices: List<Int>,
    ): Set<Int> {
        if (definitions.isEmpty() || branchIndices.isEmpty()) return emptySet()
        // The previous implementation copied a full register set for every
        // instruction in both directions. On large generated methods that
        // made this linear scan quadratic in the number of instructions. A
        // conservative union is sufficient for scratch safety: every value
        // that may be live across any branch is excluded. Excluding an
        // additional candidate is safe; reusing a live register is not.
        val definitionsBeforeAnyBranch = BitSet()
        val definitionsSoFar = BitSet()
        val usesAfterFirstBranch = BitSet()
        val branchSet = branchIndices.toHashSet()
        var sawFirstBranch = false

        definitions.indices.forEach { index ->
            if (index in branchSet) {
                definitionsBeforeAnyBranch.or(definitionsSoFar)
                sawFirstBranch = true
            }
            if (sawFirstBranch) {
                uses[index].forEach(usesAfterFirstBranch::set)
            }
            definitions[index].forEach(definitionsSoFar::set)
        }

        definitionsBeforeAnyBranch.and(usesAfterFirstBranch)
        return buildSet {
            var register = definitionsBeforeAnyBranch.nextSetBit(0)
            while (register >= 0) {
                add(register)
                register = definitionsBeforeAnyBranch.nextSetBit(register + 1)
            }
        }
    }

    private fun buildSafetyWarnings(
        candidates: List<Int>,
        aliased: Set<Int>,
        parameterRegisters: Set<Int>,
        receiverRegisters: Set<Int>,
        branchLive: Set<Int>,
        safeScratchRegisters: List<Int>,
    ): List<String> {
        val warnings = ArrayList<String>(5)
        val aliasedCandidates = candidates.filter(aliased::contains)
        val parameterCandidates = candidates.filter(parameterRegisters::contains)
        val receiverCandidates = candidates.filter(receiverRegisters::contains)
        val branchLiveCandidates = candidates.filter(branchLive::contains)
        if (aliasedCandidates.isNotEmpty()) {
            warnings += "[PARAMETER_ALIAS] Excluded local register(s) ${formatRegisterList(aliasedCandidates)} because they copy a receiver or parameter register."
        }
        if (parameterCandidates.isNotEmpty()) {
            warnings += "[PARAMETER_REGISTER] Excluded local candidate register(s) ${formatRegisterList(parameterCandidates)} because they overlap a parameter register."
        }
        if (receiverCandidates.isNotEmpty()) {
            warnings += "[REFERENCE_RECEIVER] Excluded local register(s) ${formatRegisterList(receiverCandidates)} because they are used as reference receivers."
        }
        if (branchLiveCandidates.isNotEmpty()) {
            warnings += "[BRANCH_LIVE] Excluded local register(s) ${formatRegisterList(branchLiveCandidates)} because they are defined before a branch and used after it."
        }
        if (safeScratchRegisters.isEmpty()) {
            warnings += if (candidates.isEmpty()) {
                "[NO_SAFE_SCRATCH] No local register is available for scratch use; expand the method register count before injecting instructions."
            } else {
                "[NO_SAFE_SCRATCH] Every local scratch candidate carries parameter-alias, receiver, or branch-liveness risk; do not reuse one without register expansion."
            }
        }
        return warnings
    }

    private fun addRegisterSpan(
        destination: Int,
        width: Int,
        registerCount: Int,
        target: MutableSet<Int>,
        method: Method,
        request: Request,
        detail: String,
    ) {
        if (destination < 0 || width <= 0) {
            throw registerAmbiguity(request, method, "$detail has an invalid register span.")
        }
        val end = try {
            Math.addExact(destination, width)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(request, method, "$detail register span overflowed.", error)
        }
        if (end > registerCount) {
            throw registerAmbiguity(
                request,
                method,
                "$detail references v$destination..v${end - 1} outside register count $registerCount.",
            )
        }
        for (register in destination until end) target += register
    }

    private fun checkedInstructionAdvance(
        instructionIndex: Int,
        method: Method,
        request: Request,
    ): Int = try {
        Math.addExact(instructionIndex, 1)
    } catch (error: ArithmeticException) {
        throw registerAmbiguity(request, method, "Instruction ordinal overflowed.", error)
    }

    private fun detectKotlinDefaults(
        method: Method,
        parameters: List<ParameterInfo>,
        request: Request,
        deadline: RegisterAnalysisDeadline,
    ): KotlinDefaults {
        val descriptors = parameters.mapIndexed { index, parameter ->
            deadline.checkEvery(request, index, "detecting Kotlin parameter layout")
            parameter.descriptor
        }
        val composerIndices = descriptors.mapIndexedNotNull { index, descriptor ->
            index.takeIf { descriptor == COMPOSER_DESCRIPTOR }
        }
        if (composerIndices.size > 1) {
            throw composeAmbiguity(request, method, "The method contains more than one Composer parameter.")
        }

        val composerIndex = composerIndices.singleOrNull()
        if (composerIndex != null) {
            return detectComposeDefaults(method, parameters, composerIndex, request)
        }
        return detectStandardDefaults(method, parameters, request)
    }

    private fun detectComposeDefaults(
        method: Method,
        parameters: List<ParameterInfo>,
        composerIndex: Int,
        request: Request,
    ): KotlinDefaults {
        val sourceParameterCount = composerIndex
        val changedCount = maxOf(1, ceilDivide(sourceParameterCount, COMPOSE_CHANGED_PARAMETERS_PER_MASK))
        val defaultMaskCount = ceilDivide(sourceParameterCount, COMPOSE_DEFAULT_PARAMETERS_PER_MASK)
        val firstTrailingIndex = composerIndex + 1
        val trailing = parameters.subList(firstTrailingIndex, parameters.size)
        if (trailing.any { it.descriptor != "I" }) {
            throw composeAmbiguity(request, method, "Parameters following Composer must be integer changed/default masks.")
        }
        if (trailing.size < changedCount) {
            throw composeAmbiguity(
                request,
                method,
                "Expected at least $changedCount changed-mask parameter(s) after Composer, found ${trailing.size}.",
            )
        }

        val actualDefaultMaskCount = trailing.size - changedCount
        if (actualDefaultMaskCount != 0 && actualDefaultMaskCount != defaultMaskCount) {
            throw composeAmbiguity(
                request,
                method,
                "Expected either no default masks or $defaultMaskCount default mask(s), found $actualDefaultMaskCount.",
            )
        }

        val changedIndices = (firstTrailingIndex until firstTrailingIndex + changedCount).toList()
        val maskIndices = (firstTrailingIndex + changedCount until parameters.size).toList()
        val defaultMasks = buildDefaultMasks(
            parameters = parameters,
            maskIndices = maskIndices,
            sourceParameterCount = sourceParameterCount,
            bitWidth = COMPOSE_DEFAULT_PARAMETERS_PER_MASK,
        )
        val synthetic = (composerIndex until parameters.size).toSet()
        val composerRegister = parameters[composerIndex].register
        return KotlinDefaults(
            isComposeMethod = true,
            composerParameterIndex = composerIndex,
            composerRegister = composerRegister,
            changedParameterIndices = changedIndices,
            defaultMaskParameters = defaultMasks,
            syntheticParameterIndices = synthetic,
            maskBitWidth = COMPOSE_DEFAULT_PARAMETERS_PER_MASK,
            sourceParameterCount = sourceParameterCount,
        )
    }

    private fun detectStandardDefaults(
        method: Method,
        parameters: List<ParameterInfo>,
        request: Request,
    ): KotlinDefaults {
        val descriptors = parameters.map { it.descriptor }
        val markerIndices = descriptors.mapIndexedNotNull { index, descriptor ->
            index.takeIf { descriptor == DEFAULT_CONSTRUCTOR_MARKER_DESCRIPTOR }
        }
        if (markerIndices.size > 1) {
            throw registerAmbiguity(request, method, "The method contains more than one DefaultConstructorMarker parameter.")
        }

        val defaultName = method.name.endsWith(DEFAULT_METHOD_SUFFIX)
        val markerIndex = markerIndices.singleOrNull()
        val objectMarkerIndex = if (defaultName && descriptors.lastOrNull() == OBJECT_MARKER_DESCRIPTOR) {
            descriptors.lastIndex
        } else {
            null
        }
        val effectiveMarkerIndex = markerIndex ?: objectMarkerIndex
        if (effectiveMarkerIndex != null && effectiveMarkerIndex != descriptors.lastIndex) {
            throw registerAmbiguity(request, method, "The Kotlin default marker must be the final parameter.")
        }
        if (!defaultName && markerIndex == null) {
            return KotlinDefaults(
                isComposeMethod = false,
                composerParameterIndex = null,
                composerRegister = null,
                changedParameterIndices = emptyList(),
                defaultMaskParameters = emptyList(),
                syntheticParameterIndices = emptySet(),
                maskBitWidth = STANDARD_DEFAULT_PARAMETERS_PER_MASK,
                sourceParameterCount = parameters.size,
            )
        }

        val maskEnd = effectiveMarkerIndex ?: parameters.size
        val possibleSourceCounts = (0..maskEnd).filter { sourceCount ->
            val maskCount = maskEnd - sourceCount
            maskCount > 0 && maskCount == maxOf(1, ceilDivide(sourceCount, STANDARD_DEFAULT_PARAMETERS_PER_MASK))
        }
        val maskStart = possibleSourceCounts.singleOrNull()
        if (maskStart == null) {
            throw registerAmbiguity(request, method, "Kotlin default method has no trailing integer default mask.")
        }
        if (descriptors.subList(maskStart, maskEnd).any { it != "I" }) {
            throw registerAmbiguity(
                request,
                method,
                "Kotlin default mask parameters must all have descriptor I.",
            )
        }
        val maskIndices = (maskStart until maskEnd).toList()
        val defaultMasks = buildDefaultMasks(
            parameters = parameters,
            maskIndices = maskIndices,
            sourceParameterCount = maskStart,
            bitWidth = STANDARD_DEFAULT_PARAMETERS_PER_MASK,
        )
        val synthetic = (maskStart until parameters.size).toSet()
        return KotlinDefaults(
            isComposeMethod = false,
            composerParameterIndex = null,
            composerRegister = null,
            changedParameterIndices = emptyList(),
            defaultMaskParameters = defaultMasks,
            syntheticParameterIndices = synthetic,
            maskBitWidth = STANDARD_DEFAULT_PARAMETERS_PER_MASK,
            sourceParameterCount = maskStart,
        )
    }

    private fun buildDefaultMasks(
        parameters: List<ParameterInfo>,
        maskIndices: List<Int>,
        sourceParameterCount: Int,
        bitWidth: Int,
    ): List<DefaultMaskParameter> = maskIndices.mapIndexed { maskIndex, parameterIndex ->
        val rangeStart = maskIndex * bitWidth
        val rangeEnd = minOf(sourceParameterCount - 1, rangeStart + bitWidth - 1)
        if (rangeStart > rangeEnd) {
            throw IllegalStateException("Default mask covers no source parameters")
        }
        val parameter = parameters[parameterIndex]
        DefaultMaskParameter(
            paramIndex = parameter.index,
            paramName = parameter.name,
            register = parameter.register,
            maskIndex = maskIndex,
            coversParamRange = rangeStart..rangeEnd,
        )
    }

    private fun analyzeTarget(
        targetIndex: Int,
        overrideValue: String,
        layout: RegisterLayout,
        kotlinDefaults: KotlinDefaults,
        request: Request,
        safeScratchRegisters: List<Int>,
    ): TargetParamAnalysis {
        if (targetIndex >= layout.parameters.size) {
            val lastIndex = layout.parameters.size - 1
            throw failure(
                code = "PARAM_INDEX_OUT_OF_BOUNDS",
                message = "target_param_index $targetIndex is out of bounds for method '${request.methodSignature}' which has ${layout.parameters.size} parameters (indices 0..$lastIndex).",
                recovery = if (lastIndex >= 0) {
                    "Provide a target_param_index between 0 and $lastIndex, or omit it to analyze all parameters."
                } else {
                    "Omit target_param_index because this method has no parameters."
                },
            )
        }
        if (targetIndex in kotlinDefaults.syntheticParameterIndices) {
            throw failure(
                code = "TARGET_PARAM_IS_SYNTHETIC",
                message = "target_param_index $targetIndex points to a compiler-generated synthetic parameter in method '${request.methodSignature}'.",
                recovery = "Choose an application parameter before the Composer/default-mask parameters.",
            )
        }

        val target = layout.parameters[targetIndex]
        val parsedOverride = parseOverride(overrideValue, target.descriptor, request, targetIndex)
        val maskIndex = targetIndex / kotlinDefaults.maskBitWidth
        val mask = kotlinDefaults.defaultMaskParameters.getOrNull(maskIndex)
        val defaultMaskAnalysis = mask?.let {
            val bitIndex = targetIndex % kotlinDefaults.maskBitWidth
            val bitValue = 1 shl bitIndex
            DefaultMaskAnalysis(
                maskParamIndex = it.paramIndex,
                maskRegister = it.register,
                bitIndex = bitIndex,
                bitValue = bitValue,
                clearMask = bitValue.inv(),
            )
        }
        val injection = buildInjectionRecipe(
            target = target,
            parsedOverride = parsedOverride,
            defaultMask = defaultMaskAnalysis,
            availableLocals = safeScratchRegisters,
        )
        return TargetParamAnalysis(
            index = target.index,
            name = target.name,
            register = target.register,
            descriptor = target.descriptor,
            isFourBit = target.register <= FOUR_BIT_MAX,
            defaultMask = defaultMaskAnalysis,
            injectionRecipe = injection,
        )
    }

    private fun buildInjectionRecipe(
        target: ParameterInfo,
        parsedOverride: ParsedOverride,
        defaultMask: DefaultMaskAnalysis?,
        availableLocals: List<Int>,
    ): InjectionRecipe {
        val targetNeedsScratch = target.register > EIGHT_BIT_MAX
        val maskNeedsScratch = defaultMask != null &&
            (defaultMask.maskRegister > FOUR_BIT_MAX || defaultMask.clearMask !in SIGNED_16BIT_RANGE)
        val maskNeedsDestinationMove = defaultMask?.maskRegister ?: 0 > EIGHT_BIT_MAX
        val requiresScratch = targetNeedsScratch || maskNeedsScratch
        val requiredScratchCount = when {
            maskNeedsDestinationMove -> 2
            requiresScratch -> 1
            else -> 0
        }
        val primaryScratchCandidates = if (targetNeedsScratch && target.width == 2) {
            availableLocals.filter { register -> register + 1 in availableLocals }
        } else {
            availableLocals
        }
        val scratchRegister = if (requiresScratch) primaryScratchCandidates.firstOrNull() else null
        val feasible = if (targetNeedsScratch && target.width == 2) {
            primaryScratchCandidates.isNotEmpty() &&
                (if (maskNeedsDestinationMove) availableLocals.size >= requiredScratchCount else true)
        } else {
            availableLocals.size >= requiredScratchCount
        }
        val lines = ArrayList<String>(4)

        if (feasible) {
            val actualScratch = scratchRegister
            val secondScratch = availableLocals.firstOrNull { it != actualScratch }
            if (targetNeedsScratch) {
                checkNotNull(actualScratch) { "A feasible scratch recipe must have a primary scratch register." }
                lines += formatConstant(actualScratch, parsedOverride.value, target.width == 2)
                lines += if (target.width == 2) {
                    "move-wide/16 v${target.register}, v$actualScratch"
                } else {
                    "move/16 v${target.register}, v$actualScratch"
                }
            } else {
                lines += formatConstant(target.register, parsedOverride.value, target.width == 2)
            }

            defaultMask?.let { mask ->
                if (maskNeedsDestinationMove) {
                    checkNotNull(actualScratch) { "A feasible scratch recipe must have a primary scratch register." }
                    checkNotNull(secondScratch) { "A two-scratch recipe must have a secondary scratch register." }
                    lines += "move/from16 v$actualScratch, v${mask.maskRegister}"
                    val maskLiteral = formatSignedHex(mask.clearMask.toLong())
                    lines += if (mask.clearMask in SIGNED_16BIT_RANGE) {
                        "const/16 v$secondScratch, $maskLiteral"
                    } else {
                        "const v$secondScratch, $maskLiteral"
                    }
                    lines += "and-int v$actualScratch, v$actualScratch, v$secondScratch"
                    lines += "move/16 v${mask.maskRegister}, v$actualScratch"
                } else if (maskNeedsScratch) {
                    checkNotNull(actualScratch) { "A feasible scratch recipe must have a primary scratch register." }
                    val maskLiteral = formatSignedHex(mask.clearMask.toLong())
                    lines += if (mask.clearMask in SIGNED_16BIT_RANGE) {
                        "const/16 v$actualScratch, $maskLiteral"
                    } else {
                        "const v$actualScratch, $maskLiteral"
                    }
                    lines += "and-int v${mask.maskRegister}, v${mask.maskRegister}, v$actualScratch"
                } else {
                    lines += "and-int/lit16 v${mask.maskRegister}, v${mask.maskRegister}, ${formatSignedHex(mask.clearMask.toLong())}"
                }
            }
        } else {
            lines += "# no safe scratch register is available; expand the method register count before applying this recipe"
        }

        val scratchDescription = scratchRegister?.let { "v$it" } ?: "a safe scratch register"
        val reason = when {
            defaultMask == null && !targetNeedsScratch ->
                "Target register v${target.register} is directly encodable; no default mask clearing is required."
            defaultMask == null ->
                "Target register v${target.register} exceeds the 8-bit limit; a scratch register and move/16 are required."
            maskNeedsDestinationMove ->
                "Default mask register v${defaultMask.maskRegister} exceeds the 8-bit limit; it must be moved through two low scratch registers before applying the mask clear."
            maskNeedsScratch && defaultMask.maskRegister > FOUR_BIT_MAX ->
                "Default mask register v${defaultMask.maskRegister} exceeds 4-bit limit; and-int/lit16 cannot encode v${defaultMask.maskRegister}, so and-int with $scratchDescription is required."
            maskNeedsScratch ->
                "The default-mask clear value does not fit signed 16-bit; a scratch register is required for a full-width and-int operation."
            else ->
                "Default mask register v${defaultMask.maskRegister} and clear value fit the direct and-int/lit16 encoding."
        }

        val warning = if (!feasible) {
            "At least $requiredScratchCount safe local scratch register(s) are required at method entry; expand the method register count before applying this recipe."
        } else {
            null
        }
        return InjectionRecipe(
            safeInjectionIndex = 0,
            requiresScratchRegister = requiresScratch,
            scratchRegister = scratchRegister,
            feasibleWithoutRegisterExpansion = feasible,
            recommendedRegisterExpansion = if (!feasible) {
                maxOf(1, requiredScratchCount - availableLocals.size)
            } else {
                null
            },
            warning = warning,
            reason = reason,
            suggestedSmali = lines.joinToString("\n"),
        )
    }

    private fun parseOverride(
        value: String,
        descriptor: String,
        request: Request,
        targetIndex: Int,
    ): ParsedOverride {
        if (value == "null") {
            if (!isReferenceDescriptor(descriptor)) {
                throw invalidOverride(request, targetIndex, "null is only valid for reference parameters.")
            }
            return ParsedOverride(0)
        }
        val parsed = parseIntegerLiteral(value)
            ?: throw invalidOverride(request, targetIndex, "override_value must be null or a signed decimal/hex integer literal.")
        if (isReferenceDescriptor(descriptor) && parsed.value != 0L) {
            throw invalidOverride(request, targetIndex, "reference overrides must be null or zero.")
        }
        when (descriptor) {
            "Z" -> if (parsed.value !in 0L..1L) {
                throw invalidOverride(request, targetIndex, "boolean override_value must be 0 or 1.")
            }
            "B" -> if (parsed.value !in -128L..127L) {
                throw invalidOverride(request, targetIndex, "byte override_value is outside -128..127.")
            }
            "S" -> if (parsed.value !in Short.MIN_VALUE.toLong()..Short.MAX_VALUE.toLong()) {
                throw invalidOverride(request, targetIndex, "short override_value is outside the signed 16-bit range.")
            }
            "C" -> if (parsed.value !in 0L..65535L) {
                throw invalidOverride(request, targetIndex, "char override_value is outside 0..65535.")
            }
            "I", "F" -> if (parsed.value !in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) {
                throw invalidOverride(request, targetIndex, "override_value is outside the 32-bit range.")
            }
            "J", "D" -> Unit
            else -> Unit
        }
        return ParsedOverride(parsed.value)
    }

    private fun parseIntegerLiteral(value: String): ParsedOverride? {
        if (value.isEmpty() || value.length > MAX_OVERRIDE_LENGTH) return null
        var start = 0
        var negative = false
        if (value[0] == '-' || value[0] == '+') {
            negative = value[0] == '-'
            start = 1
        }
        if (start == value.length) return null
        val radix = if (
            value.length - start > 2 &&
            value[start] == '0' &&
            (value[start + 1] == 'x' || value[start + 1] == 'X')
        ) {
            start += 2
            16
        } else {
            10
        }
        if (start == value.length) return null
        val digits = value.substring(start)
        if (digits.any { !isDigitForRadix(it, radix) }) return null
        val magnitude = try {
            BigInteger(digits, radix)
        } catch (_: NumberFormatException) {
            return null
        }
        val signed = if (negative) magnitude.negate() else magnitude
        if (signed < LONG_MIN || signed > LONG_MAX) return null
        return ParsedOverride(signed.toLong())
    }

    private fun formatConstant(register: Int, value: Long, wide: Boolean): String {
        if (wide) {
            return when {
                register <= EIGHT_BIT_MAX && value in SIGNED_16BIT_LONG_RANGE ->
                    "const-wide/16 v$register, ${formatSignedHex(value)}"
                register <= EIGHT_BIT_MAX && value in SIGNED_32BIT_LONG_RANGE ->
                    "const-wide/32 v$register, ${formatSignedHex(value)}"
                register <= EIGHT_BIT_MAX ->
                    "const-wide v$register, ${formatSignedHex(value)}"
                else ->
                    "const-wide v$register, ${formatSignedHex(value)}"
            }
        }
        return when {
            register <= FOUR_BIT_MAX && value in SIGNED_4BIT_LONG_RANGE ->
                "const/4 v$register, ${formatSignedHex(value)}"
            register <= EIGHT_BIT_MAX && value in SIGNED_16BIT_LONG_RANGE ->
                "const/16 v$register, ${formatSignedHex(value)}"
            register <= EIGHT_BIT_MAX && value in SIGNED_32BIT_LONG_RANGE ->
                "const v$register, ${formatSignedHex(value)}"
            else ->
                "const v$register, ${formatSignedHex(value)}"
        }
    }

    private fun validateRequest(request: Request) {
        if (request.apk.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "apk must be a non-empty APK path.",
                recovery = "Provide an absolute or relative path to an existing APK/container file.",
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
                message = "method_signature must use name(parameter-descriptors)return-descriptor format.",
                recovery = "Use an exact signature such as render(Landroid/content/Context;)V.",
            )
        }
        if (request.targetParamIndex != null && request.targetParamIndex < 0) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "target_param_index must be non-negative.",
                recovery = "Provide a zero-based parameter index or omit target_param_index.",
            )
        }
        if (request.timeoutMillis !in 1..MAX_TIMEOUT_MILLIS) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "timeout_millis must be between 1 and $MAX_TIMEOUT_MILLIS.",
                recovery = "Use a positive bounded timeout or omit timeout_millis for the default.",
            )
        }
        if (request.overrideValue.isEmpty() || request.overrideValue.length > MAX_OVERRIDE_LENGTH) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "override_value must be a non-empty string no longer than $MAX_OVERRIDE_LENGTH characters.",
                recovery = "Use a value such as 0x0, 0x1, or null.",
            )
        }
        if (request.overrideValue != "null" && parseIntegerLiteral(request.overrideValue) == null) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "override_value must be null or a signed decimal/hex integer literal.",
                recovery = "Use a value such as 0x0, 0x1, or null.",
            )
        }
    }

    private fun isStatic(method: Method, request: Request): Boolean = try {
        MethodUtil.isStatic(method)
    } catch (error: RuntimeException) {
        throw registerAmbiguity(
            request,
            method,
            "Could not determine whether the method is static: ${safeMessage(error)}",
            error,
        )
    }

    private fun checkedRegisterAdvance(
        register: Int,
        width: Int,
        registerCount: Int,
        request: Request,
        method: Method,
    ): Int {
        val end = try {
            Math.addExact(register, width)
        } catch (error: ArithmeticException) {
            throw registerAmbiguity(request, method, "Parameter register layout overflowed.", error)
        }
        if (register < 0 || width <= 0 || end > registerCount) {
            throw registerAmbiguity(
                request,
                method,
                "Parameter register v$register..v${end - 1} exceeds register count $registerCount.",
            )
        }
        return end
    }

    private fun checkedAliasAdvance(
        alias: Int,
        width: Int,
        request: Request,
        method: Method,
    ): Int = try {
        Math.addExact(alias, width)
    } catch (error: ArithmeticException) {
        throw registerAmbiguity(request, method, "Parameter alias layout overflowed.", error)
    }

    private fun canonicalMethodSignature(method: Method, request: Request): String = try {
        ReferenceUtil.getMethodDescriptor(method, true)
    } catch (error: RuntimeException) {
        throw registerAmbiguity(
            request,
            method,
            "Could not format the canonical method signature: ${safeMessage(error)}",
            error,
        )
    }

    private fun registerAmbiguity(
        request: Request,
        method: Method,
        detail: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = failure(
        code = "REGISTER_LAYOUT_AMBIGUOUS",
        message = "Could not verify registers for '${request.classDescriptor}->${safeMethodSignature(method)}': $detail",
        recovery = "Use a readable APK with a valid DEX register layout, then retry analysis.",
        cause = cause,
    )

    private fun composeAmbiguity(
        request: Request,
        method: Method,
        detail: String,
    ): DexAnalysisFailure = failure(
        code = "COMPOSE_LAYOUT_AMBIGUOUS",
        message = "Could not verify Compose parameters for '${request.classDescriptor}->${safeMethodSignature(method)}': $detail",
        recovery = "Use a method with a complete Composer, changed-mask, and default-mask layout.",
    )

    private fun invalidOverride(
        request: Request,
        targetIndex: Int,
        detail: String,
    ): DexAnalysisFailure = failure(
        code = "INVALID_ARGUMENT",
        message = "Invalid override_value for target_param_index $targetIndex: $detail",
        recovery = "Use a type-compatible value such as 0x0, 0x1, or null.",
    )

    private fun safeMethodSignature(method: Method): String = try {
        ReferenceUtil.getMethodDescriptor(method, true)
    } catch (_: RuntimeException) {
        method.name
    }

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        retryable: Boolean = false,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(code, message, recovery, retryable, cause)

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun isReferenceDescriptor(descriptor: String): Boolean =
        descriptor.startsWith("L") || descriptor.startsWith("[")

    private fun isValidClassDescriptor(descriptor: String): Boolean =
        descriptor.startsWith("L") && isValidTypeDescriptor(descriptor, allowVoid = false) && descriptor.endsWith(";")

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

    private fun isDigitForRadix(value: Char, radix: Int): Boolean {
        val digit = when (value) {
            in '0'..'9' -> value - '0'
            in 'a'..'f' -> value - 'a' + 10
            in 'A'..'F' -> value - 'A' + 10
            else -> -1
        }
        return digit in 0 until radix
    }

    private fun ceilDivide(value: Int, divisor: Int): Int =
        if (value == 0) 0 else (value - 1) / divisor + 1

    companion object {
        const val DEFAULT_OVERRIDE_VALUE = "0x0"
        private const val FOUR_BIT_MAX = 15
        private const val EIGHT_BIT_MAX = 255
        private const val MAX_DEX_REGISTERS = 65536
    private const val MAX_OVERRIDE_LENGTH = 64
    private val LONG_MIN = BigInteger.valueOf(Long.MIN_VALUE)
    private val LONG_MAX = BigInteger.valueOf(Long.MAX_VALUE)
        const val DEFAULT_TIMEOUT_MILLIS = 30_000L
        private const val MAX_TIMEOUT_MILLIS = 120_000L
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val COMPOSE_CHANGED_PARAMETERS_PER_MASK = 10
        private const val COMPOSE_DEFAULT_PARAMETERS_PER_MASK = 31
        private const val STANDARD_DEFAULT_PARAMETERS_PER_MASK = 32
        private const val COMPOSER_DESCRIPTOR = "Landroidx/compose/runtime/Composer;"
        private const val DEFAULT_CONSTRUCTOR_MARKER_DESCRIPTOR = "Lkotlin/jvm/internal/DefaultConstructorMarker;"
        private const val OBJECT_MARKER_DESCRIPTOR = "Ljava/lang/Object;"
        private const val DEFAULT_METHOD_SUFFIX = "\$default"
        private val MOVE_OPCODES = setOf(
            Opcode.MOVE,
            Opcode.MOVE_FROM16,
            Opcode.MOVE_16,
            Opcode.MOVE_WIDE,
            Opcode.MOVE_WIDE_FROM16,
            Opcode.MOVE_WIDE_16,
            Opcode.MOVE_OBJECT,
            Opcode.MOVE_OBJECT_FROM16,
            Opcode.MOVE_OBJECT_16,
        )
        private val WIDE_MOVE_OPCODES = setOf(
            Opcode.MOVE_WIDE,
            Opcode.MOVE_WIDE_FROM16,
            Opcode.MOVE_WIDE_16,
        )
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
        private val STATIC_INVOKE_OPCODES = setOf(
            Opcode.INVOKE_STATIC,
            Opcode.INVOKE_STATIC_RANGE,
            Opcode.INVOKE_CUSTOM,
            Opcode.INVOKE_CUSTOM_RANGE,
        )
        private val TWO_ADDRESS_OPCODES = setOf(
            Opcode.ADD_INT_2ADDR,
            Opcode.SUB_INT_2ADDR,
            Opcode.MUL_INT_2ADDR,
            Opcode.DIV_INT_2ADDR,
            Opcode.REM_INT_2ADDR,
            Opcode.AND_INT_2ADDR,
            Opcode.OR_INT_2ADDR,
            Opcode.XOR_INT_2ADDR,
            Opcode.SHL_INT_2ADDR,
            Opcode.SHR_INT_2ADDR,
            Opcode.USHR_INT_2ADDR,
            Opcode.ADD_LONG_2ADDR,
            Opcode.SUB_LONG_2ADDR,
            Opcode.MUL_LONG_2ADDR,
            Opcode.DIV_LONG_2ADDR,
            Opcode.REM_LONG_2ADDR,
            Opcode.AND_LONG_2ADDR,
            Opcode.OR_LONG_2ADDR,
            Opcode.XOR_LONG_2ADDR,
            Opcode.SHL_LONG_2ADDR,
            Opcode.SHR_LONG_2ADDR,
            Opcode.USHR_LONG_2ADDR,
            Opcode.ADD_FLOAT_2ADDR,
            Opcode.SUB_FLOAT_2ADDR,
            Opcode.MUL_FLOAT_2ADDR,
            Opcode.DIV_FLOAT_2ADDR,
            Opcode.REM_FLOAT_2ADDR,
            Opcode.ADD_DOUBLE_2ADDR,
            Opcode.SUB_DOUBLE_2ADDR,
            Opcode.MUL_DOUBLE_2ADDR,
            Opcode.DIV_DOUBLE_2ADDR,
            Opcode.REM_DOUBLE_2ADDR,
        )
        private val SIGNED_4BIT_LONG_RANGE = -8L..7L
        private val SIGNED_16BIT_LONG_RANGE = Short.MIN_VALUE.toLong()..Short.MAX_VALUE.toLong()
        private val SIGNED_16BIT_RANGE = Short.MIN_VALUE..Short.MAX_VALUE
        private val SIGNED_32BIT_LONG_RANGE = Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()
    }
}

private fun configuredRegisterAnalysisTimeoutMillis(): Long = try {
    System.getenv("DEXSCOPE_REGISTERS_TIMEOUT_MS")
        ?.toLongOrNull()
        ?.takeIf { it in 1..120_000L }
        ?: AnalyzeRegisters.DEFAULT_TIMEOUT_MILLIS
} catch (_: SecurityException) {
    AnalyzeRegisters.DEFAULT_TIMEOUT_MILLIS
}

private class RegisterAnalysisDeadline(timeoutMillis: Long) {
    val deadlineNanos = System.nanoTime() + timeoutMillis.coerceIn(1L, 120_000L) * 1_000_000L

    fun check(request: AnalyzeRegisters.Request, stage: String) {
        if (System.nanoTime() >= deadlineNanos) {
            throw DexAnalysisFailure(
                code = "REGISTER_ANALYSIS_TIMEOUT",
                message = "Register analysis exceeded its bounded timeout while $stage for '${request.classDescriptor}->${request.methodSignature}'.",
                recovery = "Narrow the method request, raise DEXSCOPE_REGISTERS_TIMEOUT_MS up to 120000, or inspect the method directly.",
                retryable = true,
            )
        }
    }

    fun checkEvery(request: AnalyzeRegisters.Request, index: Int, stage: String) {
        if ((index and 0x3ff) == 0) check(request, stage)
    }
}

private fun formatUnsignedHex(value: Int, padded: Boolean = false): String {
    val digits = Integer.toUnsignedString(value, 16)
    val rendered = if (padded) digits.uppercase(Locale.ROOT).padStart(8, '0') else digits
    return "0x$rendered"
}

private fun formatRegisterList(registers: List<Int>): String {
    val shown = registers.take(32).joinToString(", ") { "v$it" }
    return if (registers.size > 32) {
        "$shown, ... (${registers.size - 32} more)"
    } else {
        shown
    }
}

private fun formatSignedHex(value: Long): String = when {
    value == Long.MIN_VALUE -> "-0x8000000000000000"
    value < 0 -> "-0x${(-value).toString(16)}"
    else -> "0x${value.toString(16)}"
}
