@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.PayloadInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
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
import io.modelcontextprotocol.server.McpServer
import io.modelcontextprotocol.spec.McpSchema
import org.slf4j.Logger
import java.util.Locale

/**
 * Cross-version bytecode comparison for two concrete methods.
 *
 * The class deliberately consumes dexlib2 models from [DexRepository]. It
 * never parses smali text, and its method resolver uses the same canonical
 * method signature convention as [InspectMethod] and [DryRunFingerprint].
 */
class DiffMethods(
    private val dexRepository: DexRepository,
    private val dryRunFingerprint: DryRunFingerprint,
) {
    data class Options(
        val normalizeRegisters: Boolean = true,
        val normalizeTypes: Boolean = false,
        val ignoreDebugInfo: Boolean = true,
        val diffMode: DiffMode = DiffMode.UNIFIED,
        val maxHunks: Int = DEFAULT_MAX_HUNKS,
        val contextLines: Int = DEFAULT_CONTEXT_LINES,
        val limit: Int = DEFAULT_INSTRUCTION_LIMIT,
    )

    enum class DiffMode(val wireName: String) {
        SUMMARY("summary"),
        UNIFIED("unified"),
        SIDE_BY_SIDE("side_by_side"),
    }

    data class Request(
        val sourceApk: String,
        val sourceMethod: String,
        val targetApk: String,
        val targetMethod: String? = null,
        val targetFingerprint: DryRunFingerprint.Request? = null,
        val options: Options = Options(),
    )

    data class NormalizedInstructionToken(
        val index: Int,
        val codeOffset: Int,
        val opcode: String,
        val normalizedText: String,
        val rawInstruction: Instruction,
    )

    data class DiffResult(
        val source: MethodSummary,
        val target: MethodSummary,
        val similarityScore: Double,
        val signatureDiff: SignatureDiff,
        val metricDiff: MetricDiff,
        val diff: RenderedDiff,
        val diagnostics: List<Diagnostic>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "source" to source.toMap(),
            "target" to target.toMap(),
            "similarity_score" to similarityScore,
            "signature_diff" to signatureDiff.toMap(),
            "metric_diff" to metricDiff.toMap(),
            "diff" to diff.toMap(),
            "diagnostics" to diagnostics.map(Diagnostic::toMap),
        )
    }

    data class MethodSummary(
        val apk: String,
        val method: String,
        val registerCount: Int,
        val instructionCount: Int,
        val codeUnits: Int,
        val resolutionMode: String? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "apk" to apk,
            "method" to method,
            "register_count" to registerCount,
            "instruction_count" to instructionCount,
            "code_units" to codeUnits,
        ).also { map ->
            resolutionMode?.let { map["resolution_mode"] = it }
        }
    }

    data class SignatureDiff(
        val returnTypeMatch: Boolean,
        val sourceReturnType: String,
        val targetReturnType: String,
        val parameterDiff: ParameterDiff,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "return_type_match" to returnTypeMatch,
            "source_return_type" to sourceReturnType,
            "target_return_type" to targetReturnType,
            "parameter_diff" to parameterDiff.toMap(),
        )
    }

    data class ParameterDiff(
        val sourceCount: Int,
        val targetCount: Int,
        val additions: List<ParameterAddition>,
        val removals: List<ParameterRemoval>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "source_count" to sourceCount,
            "target_count" to targetCount,
            "additions" to additions.map(ParameterAddition::toMap),
            "removals" to removals.map(ParameterRemoval::toMap),
        )
    }

    data class ParameterAddition(
        val index: Int,
        val descriptor: String,
        val syntheticKind: String? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "index" to index,
            "descriptor" to descriptor,
        ).also { map ->
            syntheticKind?.let { map["synthetic_kind"] = it }
        }
    }

    data class ParameterRemoval(
        val index: Int,
        val descriptor: String,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "index" to index,
            "descriptor" to descriptor,
        )
    }

    data class MetricDiff(
        val registerCountDelta: Int,
        val instructionCountDelta: Int,
        val codeUnitsDelta: Int,
    ) {
        fun toMap(): Map<String, Int> = linkedMapOf(
            "register_count_delta" to registerCountDelta,
            "instruction_count_delta" to instructionCountDelta,
            "code_units_delta" to codeUnitsDelta,
        )
    }

    data class RenderedDiff(
        val mode: DiffMode,
        val truncated: Boolean,
        val hunksOmitted: Int,
        val unifiedHunks: List<UnifiedHunk> = emptyList(),
        val sideBySideRows: List<SideBySideRow> = emptyList(),
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "mode" to mode.wireName,
            "truncated" to truncated,
            "hunks_omitted" to hunksOmitted,
        ).also { map ->
            if (mode == DiffMode.UNIFIED) {
                map["unified_hunks"] = unifiedHunks.map(UnifiedHunk::toMap)
            }
            if (mode == DiffMode.SIDE_BY_SIDE) {
                map["side_by_side_rows"] = sideBySideRows.map(SideBySideRow::toMap)
            }
        }
    }

    data class UnifiedHunk(
        val sourceStart: Int,
        val sourceLength: Int,
        val targetStart: Int,
        val targetLength: Int,
        val lines: List<String>,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "source_start" to sourceStart,
            "source_length" to sourceLength,
            "target_start" to targetStart,
            "target_length" to targetLength,
            "lines" to lines,
        )
    }

    data class SideBySideRow(
        val type: String,
        val sourceLine: String? = null,
        val targetLine: String? = null,
        val sourceIndex: Int? = null,
        val targetIndex: Int? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "type" to type,
            "source_line" to sourceLine,
            "target_line" to targetLine,
            "source_index" to sourceIndex,
            "target_index" to targetIndex,
        )
    }

    data class Diagnostic(
        val type: String,
        val severity: String,
        val sourceIndex: Int? = null,
        val targetIndex: Int? = null,
        val summary: String,
        val detail: String,
        val remediation: String? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "type" to type,
            "severity" to severity,
        ).also { map ->
            sourceIndex?.let { map["source_index"] = it }
            targetIndex?.let { map["target_index"] = it }
            map["summary"] = summary
            map["detail"] = detail
            remediation?.let { map["remediation"] = it }
        }
    }

    /**
     * A tool-local failure is used for fingerprint cardinality errors because
     * the forwarded fingerprint diagnostics must survive into the MCP error
     * object. Ordinary repository failures are still propagated unchanged.
     */
    class ToolFailure(
        val code: String,
        override val message: String,
        val recovery: String,
        val retryable: Boolean = false,
        val diagnostics: Map<String, Any?>? = null,
        override val cause: Throwable? = null,
    ) : RuntimeException(message, cause)

    private data class ResolvedMethod(
        val apk: String,
        val classDef: ClassDef,
        val method: Method,
        val fullDescriptor: String,
        val resolutionMode: String,
    )

    private data class RegisterLayout(
        val registerCount: Int,
        val parameterRegisterCount: Int,
        val parameterDescriptors: List<String>,
        val parameterRegisters: Map<Int, String>,
    )

    private data class RegisterOperands(
        val registers: List<Int> = emptyList(),
        val rangeStart: Int? = null,
        val rangeCount: Int? = null,
    )

    private data class LocatedInstruction(
        val index: Int,
        val codeOffset: Int,
        val codeUnits: Int,
        val instruction: Instruction,
        val registers: RegisterOperands,
    )

    private data class MethodBytecode(
        val resolved: ResolvedMethod,
        val implementation: MethodImplementation,
        val layout: RegisterLayout,
        val instructions: List<LocatedInstruction>,
        val tokens: List<NormalizedInstructionToken>,
        val fullCodeUnits: Int,
    )

    private data class RenderContext(
        val layout: RegisterLayout,
        val registerNames: Map<Int, String>,
        val offsets: Map<Int, Int>,
        val payloadBases: Map<Int, Int>,
        val normalizeTypes: Boolean,
    )

    private sealed class Edit {
        data class Equal(val sourceIndex: Int, val targetIndex: Int) : Edit()
        data class Delete(val sourceIndex: Int) : Edit()
        data class Insert(val targetIndex: Int) : Edit()
    }

    private data class EditEntry(
        val edit: Edit,
        val sourceBefore: Int,
        val targetBefore: Int,
    )

    private data class HunkRange(
        val start: Int,
        val endExclusive: Int,
    )

    private data class RawPair(
        val source: LocatedInstruction,
        val target: LocatedInstruction,
    )

    fun diff(request: Request): DiffResult {
        validateRequest(request)
        val source = resolveExplicit(request.sourceApk, request.sourceMethod, "source")
        val target = resolveTarget(request)
        val sourceBytecode = readBytecode(source, request.options)
        val targetBytecode = readBytecode(target, request.options)

        val sourceTokens = sourceBytecode.tokens
        val targetTokens = targetBytecode.tokens
        val edits = myers(sourceTokens, targetTokens) { left, right ->
            left.opcode == right.opcode && left.normalizedText == right.normalizedText
        }
        val lcs = edits.count { it is Edit.Equal }
        val denominator = sourceTokens.size + targetTokens.size
        val similarity = if (denominator == 0) {
            1.0
        } else {
            (2.0 * lcs.toDouble() / denominator.toDouble()).coerceIn(0.0, 1.0)
        }

        val signatureDiff = buildSignatureDiff(source.method, target.method)
        val diagnostics = buildDiagnostics(
            source = sourceBytecode,
            target = targetBytecode,
            signatureDiff = signatureDiff,
            edits = edits,
            limit = request.options.limit,
            truncated = sourceBytecode.instructions.size > request.options.limit ||
                targetBytecode.instructions.size > request.options.limit,
        )
        val rendered = renderDiff(
            edits = edits,
            sourceTokens = sourceTokens,
            targetTokens = targetTokens,
            options = request.options,
            inputTruncated = sourceBytecode.instructions.size > request.options.limit ||
                targetBytecode.instructions.size > request.options.limit,
        )

        return DiffResult(
            source = MethodSummary(
                apk = source.apk,
                method = source.fullDescriptor,
                registerCount = sourceBytecode.layout.registerCount,
                instructionCount = sourceBytecode.instructions.size,
                codeUnits = sourceBytecode.fullCodeUnits,
            ),
            target = MethodSummary(
                apk = target.apk,
                method = target.fullDescriptor,
                registerCount = targetBytecode.layout.registerCount,
                instructionCount = targetBytecode.instructions.size,
                codeUnits = targetBytecode.fullCodeUnits,
                resolutionMode = target.resolutionMode,
            ),
            similarityScore = similarity,
            signatureDiff = signatureDiff,
            metricDiff = MetricDiff(
                registerCountDelta = targetBytecode.layout.registerCount - sourceBytecode.layout.registerCount,
                instructionCountDelta = targetBytecode.instructions.size - sourceBytecode.instructions.size,
                codeUnitsDelta = targetBytecode.fullCodeUnits - sourceBytecode.fullCodeUnits,
            ),
            diff = rendered,
            diagnostics = diagnostics,
        )
    }

    private fun validateRequest(request: Request) {
        if (request.sourceApk.isEmpty() || request.targetApk.isEmpty()) {
            invalid("source_apk and target_apk must be non-empty APK/container paths.")
        }
        if (request.targetMethod == null && request.targetFingerprint == null) {
            invalid("Either target_method or target_fingerprint must be provided.")
        }
        if (request.targetMethod != null && request.targetFingerprint != null) {
            invalid("Provide either target_method or target_fingerprint, not both.")
        }
        validateFullMethodDescriptor(request.sourceMethod, "source_method")
        request.targetMethod?.let { validateFullMethodDescriptor(it, "target_method") }

        val options = request.options
        if (options.maxHunks !in 1..MAX_MAX_HUNKS) {
            invalid("max_hunks must be between 1 and " + MAX_MAX_HUNKS + ".")
        }
        if (options.contextLines !in 0..MAX_CONTEXT_LINES) {
            invalid("context_lines must be between 0 and " + MAX_CONTEXT_LINES + ".")
        }
        if (options.limit !in MIN_INSTRUCTION_LIMIT..MAX_INSTRUCTION_LIMIT) {
            invalid(
                "limit must be between " + MIN_INSTRUCTION_LIMIT + " and " +
                    MAX_INSTRUCTION_LIMIT + ".",
            )
        }
    }

    private fun resolveTarget(request: Request): ResolvedMethod {
        request.targetMethod?.let {
            return resolveExplicit(request.targetApk, it, "target")
        }

        val fingerprint = request.targetFingerprint
            ?: invalid("Either target_method or target_fingerprint must be provided.")
        val result = try {
            dryRunFingerprint.evaluate(fingerprint.copy(apks = listOf(request.targetApk))).single()
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw ToolFailure(
                code = "TARGET_FINGERPRINT_EVALUATION_FAILED",
                message = "Could not evaluate target_fingerprint against '" + request.targetApk + "': " +
                    safeMessage(error),
                recovery = "Use dry_run_fingerprint to validate the fingerprint independently, then retry.",
                cause = error,
            )
        }

        return when (result.cardinality) {
            "MATCH_UNIQUE" -> {
                val match = result.matches.singleOrNull()
                    ?: throw ToolFailure(
                        code = "TARGET_FINGERPRINT_NO_MATCH",
                        message = "target_fingerprint reported a unique match without a resolvable method.",
                        recovery = "Retry with dry_run_fingerprint and verify its match payload.",
                    )
                resolveExplicit(
                    request.targetApk,
                    match.classDescriptor + "->" + match.methodSignature,
                    "target",
                    resolutionMode = "fingerprint",
                )
            }
            "NO_MATCH" -> throw ToolFailure(
                code = "TARGET_FINGERPRINT_NO_MATCH",
                message = "target_fingerprint matched no methods in '" + request.targetApk + "'.",
                recovery = "Review the forwarded fingerprint diagnostics and relax or update the failing filters.",
                diagnostics = fingerprintDiagnostics(result),
            )
            else -> throw ToolFailure(
                code = "TARGET_FINGERPRINT_AMBIGUOUS",
                message = "target_fingerprint matched " + result.matchCount + " methods in '" +
                    request.targetApk + "'.",
                recovery = "Add discriminative filters or provide an explicit target_method.",
                diagnostics = fingerprintDiagnostics(result),
            )
        }
    }

    private fun fingerprintDiagnostics(result: DryRunFingerprint.Result): Map<String, Any?> =
        linkedMapOf(
            "apk" to result.apk,
            "cardinality" to result.cardinality,
            "match_count" to result.matchCount,
            "matches" to result.matches.map(DryRunFingerprint.Match::toMap),
            "diagnostics" to result.diagnostics?.toMap(),
        )

    private fun resolveExplicit(
        apk: String,
        fullDescriptor: String,
        role: String,
        resolutionMode: String = "explicit",
    ): ResolvedMethod {
        val parsed = parseFullDescriptor(fullDescriptor)
        val loaded = dexRepository.load(apk)
        val classes = loaded.classes.filter { it.type == parsed.classDescriptor }
        val classDef = when {
            classes.isEmpty() -> throw ToolFailure(
                code = role.uppercase(Locale.ROOT) + "_CLASS_NOT_FOUND",
                message = "Class '" + parsed.classDescriptor + "' was not found in APK '" + apk + "'.",
                recovery = "Use search_anchors or inspect_method to verify the class descriptor.",
            )
            classes.size > 1 -> throw ToolFailure(
                code = role.uppercase(Locale.ROOT) + "_CLASS_AMBIGUOUS",
                message = "Class '" + parsed.classDescriptor + "' appears in multiple DEX entries in APK '" +
                    apk + "'.",
                recovery = "Use an APK with a unique definition for the requested class.",
            )
            else -> classes.single()
        }
        val methods = try {
            classDef.methods.filter { canonicalMethodSignature(it) == parsed.signature }
        } catch (error: RuntimeException) {
            throw ToolFailure(
                code = "DEX_PARSE_FAILED",
                message = "Could not resolve '" + fullDescriptor + "': " + safeMessage(error),
                recovery = "Replace or re-obtain the APK, then retry.",
                cause = error,
            )
        }
        val method = when {
            methods.isEmpty() -> throw ToolFailure(
                code = role.uppercase(Locale.ROOT) + "_METHOD_NOT_FOUND",
                message = "Method '" + fullDescriptor + "' was not found in APK '" + apk + "'.",
                recovery = "Verify the descriptor with search_anchors or use target_fingerprint.",
            )
            methods.size > 1 -> throw ToolFailure(
                code = role.uppercase(Locale.ROOT) + "_METHOD_AMBIGUOUS",
                message = "Multiple methods with signature '" + parsed.signature + "' were found on class '" +
                    parsed.classDescriptor + "'.",
                recovery = "Use a readable APK with unique method signatures.",
            )
            else -> methods.single()
        }
        if (
            method.implementation == null ||
            AccessFlags.ABSTRACT.isSet(method.accessFlags) ||
            AccessFlags.NATIVE.isSet(method.accessFlags)
        ) {
            throw ToolFailure(
                code = "METHOD_NO_IMPLEMENTATION",
                message = "Method '" + fullDescriptor + "' has no concrete DEX implementation.",
                recovery = "Choose a non-abstract, non-native method containing executable bytecode.",
            )
        }
        return ResolvedMethod(
            apk = apk,
            classDef = classDef,
            method = method,
            fullDescriptor = parsed.classDescriptor + "->" + canonicalMethodSignature(method),
            resolutionMode = resolutionMode,
        )
    }

    private fun readBytecode(
        resolved: ResolvedMethod,
        options: Options,
    ): MethodBytecode {
        val implementation = resolved.method.implementation
            ?: throw ToolFailure(
                code = "METHOD_NO_IMPLEMENTATION",
                message = "Method '" + resolved.fullDescriptor + "' has no concrete implementation.",
                recovery = "Choose a method with executable DEX bytecode.",
            )
        val layout = buildRegisterLayout(resolved)
        val located = collectInstructions(resolved, implementation)
        val offsets = located.associate { it.codeOffset to it.index }
        val payloadBases = payloadBases(resolved, located)
        validatePayloadTargets(resolved, located, offsets, payloadBases)
        val context = RenderContext(
            layout = layout,
            registerNames = buildRegisterNames(located, layout, options.normalizeRegisters),
            offsets = offsets,
            payloadBases = payloadBases,
            normalizeTypes = options.normalizeTypes,
        )
        val tokens = located
            .take(options.limit)
            .map { tokenFor(it, context) }
        val fullCodeUnits = located.fold(0) { total, item ->
            try {
                Math.addExact(total, item.codeUnits)
            } catch (error: ArithmeticException) {
                throw ambiguity(resolved, item, "Method code-unit total overflowed.", error)
            }
        }
        return MethodBytecode(
            resolved = resolved,
            implementation = implementation,
            layout = layout,
            instructions = located,
            tokens = tokens,
            fullCodeUnits = fullCodeUnits,
        )
    }

    private fun buildRegisterLayout(resolved: ResolvedMethod): RegisterLayout {
        val method = resolved.method
        val implementation = method.implementation
            ?: throw ToolFailure(
                code = "METHOD_NO_IMPLEMENTATION",
                message = "Method '" + resolved.fullDescriptor + "' has no implementation.",
                recovery = "Choose a concrete method with DEX bytecode.",
            )
        val registerCount = implementation.registerCount
        if (registerCount < 0) {
            throw registerAmbiguity(resolved, "DEX reported a negative register count.")
        }
        val descriptors = try {
            method.parameterTypes.map(CharSequence::toString)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(resolved, "Could not read parameter descriptors.", error)
        }
        val widths = descriptors.map { descriptor ->
            if (!isValidTypeDescriptor(descriptor, false)) {
                throw registerAmbiguity(resolved, "Invalid parameter descriptor '" + descriptor + "'.")
            }
            try {
                if (TypeUtils.isWideType(descriptor)) 2 else 1
            } catch (error: RuntimeException) {
                throw registerAmbiguity(resolved, "Could not determine parameter width.", error)
            }
        }
        val isStatic = try {
            MethodUtil.isStatic(method)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(resolved, "Could not determine static/instance calling convention.", error)
        }
        val parameterRegisterCount = try {
            MethodUtil.getParameterRegisterCount(method)
        } catch (error: RuntimeException) {
            throw registerAmbiguity(resolved, "dexlib2 could not calculate parameter registers.", error)
        }
        val expected = widths.sum() + if (isStatic) 0 else 1
        if (parameterRegisterCount != expected || parameterRegisterCount > registerCount) {
            throw registerAmbiguity(
                resolved,
                "dexlib2 reported " + parameterRegisterCount + " parameter words; expected " + expected +
                    " for " + registerCount + " registers.",
            )
        }

        val first = registerCount - parameterRegisterCount
        val registerAliases = LinkedHashMap<Int, String>()
        var register = first
        var alias = 0
        if (!isStatic) {
            registerAliases[register] = "p0"
            register++
            alias = 1
        }
        descriptors.forEachIndexed { index, descriptor ->
            val width = widths[index]
            val name = "p" + alias
            repeat(width) { slot ->
                registerAliases[register + slot] = name
            }
            register += width
            alias += width
        }
        if (register != registerCount) {
            throw registerAmbiguity(
                resolved,
                "Parameter layout ended at v" + register + " instead of v" + registerCount + ".",
            )
        }
        return RegisterLayout(
            registerCount = registerCount,
            parameterRegisterCount = parameterRegisterCount,
            parameterDescriptors = descriptors,
            parameterRegisters = registerAliases,
        )
    }

    private fun collectInstructions(
        resolved: ResolvedMethod,
        implementation: MethodImplementation,
    ): List<LocatedInstruction> {
        val registerCount = implementation.registerCount
        val located = ArrayList<LocatedInstruction>()
        var offset = 0
        var index = 0
        try {
            for (instruction in implementation.instructions) {
                val width = verifiedCodeUnits(resolved, instruction, offset)
                val registers = registerOperands(resolved, instruction, registerCount, offset)
                located += LocatedInstruction(index, offset, width, instruction, registers)
                offset = Math.addExact(offset, width)
                index = Math.addExact(index, 1)
            }
        } catch (failure: ToolFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw ambiguity(resolved, null, "Instruction offset or ordinal overflowed.", error)
        } catch (error: RuntimeException) {
            throw ambiguity(resolved, null, "Could not walk the instruction stream: " + safeMessage(error), error)
        }
        val boundaries = located.mapTo(HashSet(located.size)) { it.codeOffset }
        located.forEach { item ->
            val offsetInstruction = item.instruction as? OffsetInstruction ?: return@forEach
            val branchOffset = try {
                offsetInstruction.codeOffset
            } catch (error: RuntimeException) {
                throw ambiguity(resolved, item, "Could not read branch offset.", error)
            }
            val target = try {
                Math.addExact(item.codeOffset, branchOffset)
            } catch (error: ArithmeticException) {
                throw ambiguity(resolved, item, "Branch target overflowed.", error)
            }
            if (target !in boundaries) {
                throw ambiguity(
                    resolved,
                    item,
                    "Branch target " + target + " is not an instruction boundary.",
                )
            }
        }
        return located
    }

    private fun verifiedCodeUnits(
        resolved: ResolvedMethod,
        instruction: Instruction,
        offset: Int,
    ): Int {
        if (instruction is UnknownInstruction) {
            throw ambiguity(resolved, null, "dexlib2 reported an unknown opcode at code offset " + offset + ".")
        }
        val width = try {
            instruction.codeUnits
        } catch (error: RuntimeException) {
            throw ambiguity(resolved, null, "Could not read instruction width.", error)
        }
        if (width <= 0) {
            throw ambiguity(resolved, null, "Instruction width " + width + " is not verifiable.")
        }
        try {
            when (val format = instruction.opcode.format) {
                Format.ArrayPayload -> {
                    val payload = instruction as? ArrayPayload
                        ?: throw ambiguity(resolved, null, "ARRAY_PAYLOAD lacks an array payload interface.")
                    if (payload.elementWidth !in setOf(1, 2, 4, 8)) {
                        throw ambiguity(resolved, null, "Array payload element width is invalid.")
                    }
                    val dataUnits = ceilDivide(
                        Math.multiplyExact(payload.elementWidth, payload.arrayElements.size),
                        2,
                    )
                    val expected = Math.addExact(4, dataUnits)
                    if (width != expected) {
                        throw ambiguity(resolved, null, "Array payload width is inconsistent with its elements.")
                    }
                }
                Format.PackedSwitchPayload -> {
                    val payload = instruction as? PackedSwitchPayload
                        ?: throw ambiguity(resolved, null, "PACKED_SWITCH_PAYLOAD lacks its payload interface.")
                    val expected = Math.addExact(4, Math.multiplyExact(payload.switchElements.size, 2))
                    if (width != expected) {
                        throw ambiguity(resolved, null, "Packed-switch payload width is inconsistent.")
                    }
                }
                Format.SparseSwitchPayload -> {
                    val payload = instruction as? SparseSwitchPayload
                        ?: throw ambiguity(resolved, null, "SPARSE_SWITCH_PAYLOAD lacks its payload interface.")
                    val expected = Math.addExact(2, Math.multiplyExact(payload.switchElements.size, 4))
                    if (width != expected) {
                        throw ambiguity(resolved, null, "Sparse-switch payload width is inconsistent.")
                    }
                }
                else -> {
                    val formatSize = format.size
                    if (
                        format.isPayloadFormat ||
                        formatSize <= 0 ||
                        Math.multiplyExact(width, 2) != formatSize
                    ) {
                        throw ambiguity(
                            resolved,
                            null,
                            "Instruction width " + width + " does not match dexlib2 format " + format.name + ".",
                        )
                    }
                }
            }
        } catch (failure: ToolFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw ambiguity(resolved, null, "Instruction width calculation overflowed.", error)
        } catch (error: RuntimeException) {
            throw ambiguity(resolved, null, "Could not verify instruction width.", error)
        }
        return width
    }

    private fun registerOperands(
        resolved: ResolvedMethod,
        instruction: Instruction,
        registerCount: Int,
        offset: Int,
    ): RegisterOperands {
        fun check(register: Int) {
            if (register < 0 || register >= registerCount) {
                throw ambiguity(
                    resolved,
                    null,
                    "Instruction at code offset " + offset + " references v" + register +
                        " outside register count " + registerCount + ".",
                )
            }
        }
        try {
            if (instruction is RegisterRangeInstruction) {
                val count = instruction.getRegisterCount()
                val start = instruction.startRegister
                if (count < 0 || start < 0) {
                    throw ambiguity(resolved, null, "Register range has a negative start or count.")
                }
                val end = Math.addExact(start, count)
                if (end > registerCount) {
                    throw ambiguity(resolved, null, "Register range exceeds the method register frame.")
                }
                return RegisterOperands(rangeStart = start, rangeCount = count)
            }
            if (instruction is FiveRegisterInstruction) {
                val count = instruction.getRegisterCount()
                if (count !in 0..5) {
                    throw ambiguity(resolved, null, "Five-register instruction reported an invalid count.")
                }
                val values = listOf(
                    instruction.registerC,
                    instruction.registerD,
                    instruction.registerE,
                    instruction.registerF,
                    instruction.registerG,
                ).take(count)
                values.forEach(::check)
                return RegisterOperands(registers = values)
            }
            if (instruction is ThreeRegisterInstruction) {
                val values = listOf(instruction.registerA, instruction.registerB, instruction.registerC)
                values.forEach(::check)
                return RegisterOperands(registers = values)
            }
            if (instruction is TwoRegisterInstruction) {
                val values = listOf(instruction.registerA, instruction.registerB)
                values.forEach(::check)
                return RegisterOperands(registers = values)
            }
            if (instruction is OneRegisterInstruction) {
                check(instruction.registerA)
                return RegisterOperands(registers = listOf(instruction.registerA))
            }
            if (instruction is VariableRegisterInstruction) {
                throw ambiguity(resolved, null, "Register-bearing instruction has an unsupported register shape.")
            }
        } catch (failure: ToolFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw ambiguity(resolved, null, "Register range overflowed.", error)
        } catch (error: RuntimeException) {
            throw ambiguity(resolved, null, "Could not validate instruction registers.", error)
        }
        return RegisterOperands()
    }

    private fun buildRegisterNames(
        instructions: List<LocatedInstruction>,
        layout: RegisterLayout,
        normalize: Boolean,
    ): Map<Int, String> {
        if (!normalize) {
            return (0 until layout.registerCount).associateWith { "v" + it }
        }
        val names = LinkedHashMap<Int, String>()
        names.putAll(layout.parameterRegisters)
        var nextLocal = 0
        instructions.forEach { item ->
            val registers = if (item.registers.rangeStart != null && item.registers.rangeCount != null) {
                (0 until item.registers.rangeCount).map { item.registers.rangeStart + it }
            } else {
                item.registers.registers
            }
            registers.forEach { register ->
                if (register !in names) {
                    names[register] = "v" + nextLocal
                    nextLocal++
                }
            }
        }
        return names
    }

    private fun payloadBases(
        resolved: ResolvedMethod,
        instructions: List<LocatedInstruction>,
    ): Map<Int, Int> {
        val result = LinkedHashMap<Int, Int>()
        instructions.forEach { payload ->
            if (payload.instruction !is PackedSwitchPayload && payload.instruction !is SparseSwitchPayload) return@forEach
            val switch = instructions.firstOrNull { candidate ->
                val offsetInstruction = candidate.instruction as? OffsetInstruction
                val opcode = opcode(candidate.instruction)
                offsetInstruction != null &&
                    (opcode == "PACKED_SWITCH" || opcode == "SPARSE_SWITCH") &&
                    Math.addExact(candidate.codeOffset, offsetInstruction.codeOffset) == payload.codeOffset
            }
            if (switch != null) result[payload.codeOffset] = switch.codeOffset
            else {
                val hasElements = when (val instruction = payload.instruction) {
                    is PackedSwitchPayload -> instruction.switchElements.isNotEmpty()
                    is SparseSwitchPayload -> instruction.switchElements.isNotEmpty()
                    else -> false
                }
                if (hasElements) {
                    throw ambiguity(
                        resolved,
                        payload,
                        "Could not associate a switch payload with its switch instruction.",
                    )
                }
            }
        }
        return result
    }

    private fun validatePayloadTargets(
        resolved: ResolvedMethod,
        instructions: List<LocatedInstruction>,
        offsets: Map<Int, Int>,
        bases: Map<Int, Int>,
    ) {
        instructions.forEach { item ->
            val base = bases[item.codeOffset] ?: return@forEach
            val elements = when (val instruction = item.instruction) {
                is PackedSwitchPayload -> instruction.switchElements
                is SparseSwitchPayload -> instruction.switchElements
                else -> return@forEach
            }
            elements.forEach { element ->
                val target = try {
                    Math.addExact(base, element.offset)
                } catch (error: ArithmeticException) {
                    throw ambiguity(resolved, item, "Switch target overflowed.", error)
                }
                if (target !in offsets.keys) {
                    throw ambiguity(
                        resolved,
                        item,
                        "Switch target " + target + " is not an instruction boundary.",
                    )
                }
            }
        }
    }

    private fun tokenFor(item: LocatedInstruction, context: RenderContext): NormalizedInstructionToken {
        val text = try {
            renderInstruction(item, context)
        } catch (error: ToolFailure) {
            throw error
        } catch (error: RuntimeException) {
            throw ambiguity(
                context,
                item,
                "Could not render " + opcode(item.instruction) + ".",
                error,
            )
        }
        return NormalizedInstructionToken(
            index = item.index,
            codeOffset = item.codeOffset,
            opcode = opcode(item.instruction),
            normalizedText = text,
            rawInstruction = item.instruction,
        )
    }

    private fun renderInstruction(item: LocatedInstruction, context: RenderContext): String {
        val operands = ArrayList<String>()
        val registerOperands = item.registers
        if (registerOperands.rangeStart != null && registerOperands.rangeCount != null) {
            val range = (0 until registerOperands.rangeCount).map { index ->
                registerName(registerOperands.rangeStart + index, context)
            }
            operands += "{" + range.joinToString(", ") + "}"
        } else {
            registerOperands.registers.forEach { operands += registerName(it, context) }
        }

        val literal = literalValue(item.instruction)
        if (literal != null) operands += literalText(literal, item.instruction)

        (item.instruction as? ReferenceInstruction)?.let { referenceInstruction ->
            referenceInstruction.reference.validateReference()
            operands += renderReference(referenceInstruction.reference, context.normalizeTypes)
            (item.instruction as? DualReferenceInstruction)?.let { dual ->
                dual.reference2.validateReference()
                operands += renderReference(dual.reference2, context.normalizeTypes)
            }
        }

        (item.instruction as? OffsetInstruction)?.let { offsetInstruction ->
            val target = Math.addExact(item.codeOffset, offsetInstruction.codeOffset)
            val targetIndex = context.offsets[target]
                ?: throw IllegalStateException("branch target is not an instruction boundary")
            operands += ":L_target_" + targetIndex
        }

        (item.instruction as? PackedSwitchPayload)?.let { payload ->
            val base = context.payloadBases[item.codeOffset]
                ?: throw IllegalStateException("packed-switch payload has no verified base")
            operands += payload.switchElements.joinToString(prefix = "[", postfix = "]") { element ->
                val target = Math.addExact(base, element.offset)
                val targetIndex = context.offsets[target]
                    ?: throw IllegalStateException("packed-switch target is not an instruction boundary")
                element.key.toString() + "->:L_target_" + targetIndex
            }
        }
        (item.instruction as? SparseSwitchPayload)?.let { payload ->
            val base = context.payloadBases[item.codeOffset]
                ?: throw IllegalStateException("sparse-switch payload has no verified base")
            operands += payload.switchElements.joinToString(prefix = "[", postfix = "]") { element ->
                val target = Math.addExact(base, element.offset)
                val targetIndex = context.offsets[target]
                    ?: throw IllegalStateException("sparse-switch target is not an instruction boundary")
                element.key.toString() + "->:L_target_" + targetIndex
            }
        }

        (item.instruction as? FieldOffsetInstruction)?.let { operands += "field@" + it.fieldOffset }
        (item.instruction as? InlineIndexInstruction)?.let { operands += "inline@" + it.inlineIndex }
        (item.instruction as? VtableIndexInstruction)?.let { operands += "vtable@" + it.vtableIndex }
        (item.instruction as? VerificationErrorInstruction)?.let { operands += "verification@" + it.verificationError }
        (item.instruction as? ArrayPayload)?.let { payload ->
            operands += "array(" + payload.elementWidth + ":" + payload.arrayElements.joinToString(",") + ")"
        }

        val name = opcode(item.instruction).lowercase(Locale.ROOT)
        return if (operands.isEmpty()) name else name + " " + operands.joinToString(", ")
    }

    private fun registerName(register: Int, context: RenderContext): String =
        context.registerNames[register] ?: throw IllegalStateException("register has no verified canonical name")

    private fun renderReference(reference: Reference, normalizeTypes: Boolean): String = when (reference) {
        is StringReference -> quote(reference.string)
        is TypeReference -> normalizeDescriptor(reference.type, normalizeTypes)
        is FieldReference -> {
            val owner = normalizeOwner(reference.definingClass, normalizeTypes)
            val name = if (normalizeTypes && !isPlatformDescriptor(reference.definingClass)) "*" else reference.name
            owner + "->" + name + ":" + normalizeDescriptor(reference.type, normalizeTypes)
        }
        is MethodReference -> {
            val obfuscatedOwner = normalizeTypes && !isPlatformDescriptor(reference.definingClass)
            val owner = normalizeOwner(reference.definingClass, normalizeTypes)
            val name = if (obfuscatedOwner) "*" else reference.name
            val parameters = reference.parameterTypes.joinToString("") {
                normalizeDescriptor(it.toString(), normalizeTypes)
            }
            owner + "->" + name + "(" + parameters + ")" +
                normalizeDescriptor(reference.returnType, normalizeTypes)
        }
        is MethodProtoReference -> normalizeMethodProto(reference, normalizeTypes)
        is MethodHandleReference -> ReferenceUtil.getMethodHandleString(reference)
        is CallSiteReference -> ReferenceUtil.getCallSiteString(reference)
        else -> throw IllegalStateException("unsupported dexlib2 reference type " + reference.javaClass.name)
    }

    private fun normalizeMethodProto(
        reference: MethodProtoReference,
        normalizeTypes: Boolean,
    ): String {
        val parameters = reference.parameterTypes.joinToString("") {
            normalizeDescriptor(it.toString(), normalizeTypes)
        }
        return "(" + parameters + ")" + normalizeDescriptor(reference.returnType, normalizeTypes)
    }

    private fun normalizeOwner(descriptor: String, normalizeTypes: Boolean): String =
        normalizeDescriptor(descriptor, normalizeTypes)

    private fun normalizeDescriptor(descriptor: String, normalizeTypes: Boolean): String {
        if (!normalizeTypes) return descriptor
        val result = StringBuilder()
        var position = 0
        while (position < descriptor.length) {
            when (descriptor[position]) {
                '[' -> {
                    result.append('[')
                    position++
                }
                'L' -> {
                    val end = descriptor.indexOf(';', position + 1)
                    if (end < 0) throw IllegalArgumentException("invalid type descriptor")
                    val type = descriptor.substring(position, end + 1)
                    result.append(if (isPlatformDescriptor(type)) type else "L<obfuscated>;")
                    position = end + 1
                }
                else -> {
                    result.append(descriptor[position])
                    position++
                }
            }
        }
        return result.toString()
    }

    private fun isPlatformDescriptor(descriptor: String): Boolean =
        descriptor.startsWith("Ljava/") ||
            descriptor.startsWith("Ljavax/") ||
            descriptor.startsWith("Lkotlin/") ||
            descriptor.startsWith("Lkotlinx/") ||
            descriptor.startsWith("Landroid/") ||
            descriptor.startsWith("Landroidx/") ||
            descriptor.startsWith("Lcom/google/android/")

    private fun literalValue(instruction: Instruction): Long? = when (instruction) {
        is NarrowLiteralInstruction -> instruction.narrowLiteral.toLong()
        is WideLiteralInstruction -> instruction.wideLiteral
        else -> null
    }

    private fun literalText(value: Long, instruction: Instruction): String {
        val isNarrow = instruction is NarrowLiteralInstruction
        val unsigned = value and if (isNarrow) 0xffff_ffffL else -1L
        return if (isNarrow) {
            "0x" + "%08x".format(Locale.ROOT, unsigned)
        } else {
            "0x" + "%016x".format(Locale.ROOT, unsigned)
        }
    }

    private fun buildSignatureDiff(source: Method, target: Method): SignatureDiff {
        val sourceParameters = source.parameterTypes.map(CharSequence::toString)
        val targetParameters = target.parameterTypes.map(CharSequence::toString)
        val edits = myers(sourceParameters, targetParameters) { left, right -> left == right }
        val additions = ArrayList<ParameterAddition>()
        val removals = ArrayList<ParameterRemoval>()
        var sourceIndex = 0
        var targetIndex = 0
        edits.forEach { edit ->
            when (edit) {
                is Edit.Equal -> {
                    sourceIndex++
                    targetIndex++
                }
                is Edit.Delete -> {
                    removals += ParameterRemoval(sourceIndex, sourceParameters[sourceIndex])
                    sourceIndex++
                }
                is Edit.Insert -> {
                    val descriptor = targetParameters[targetIndex]
                    additions += ParameterAddition(
                        index = targetIndex,
                        descriptor = descriptor,
                        syntheticKind = syntheticParameterKind(descriptor, targetIndex, targetParameters),
                    )
                    targetIndex++
                }
            }
        }
        return SignatureDiff(
            returnTypeMatch = source.returnType == target.returnType,
            sourceReturnType = source.returnType,
            targetReturnType = target.returnType,
            parameterDiff = ParameterDiff(
                sourceCount = sourceParameters.size,
                targetCount = targetParameters.size,
                additions = additions,
                removals = removals,
            ),
        )
    }

    private fun syntheticParameterKind(
        descriptor: String,
        index: Int,
        targetParameters: List<String>,
    ): String? {
        if (descriptor == COMPOSER_DESCRIPTOR) return "COMPOSE_COMPOSER"
        val composerIndex = targetParameters.indexOf(COMPOSER_DESCRIPTOR)
        if (descriptor == "I" && composerIndex >= 0 && index > composerIndex) {
            return "COMPOSE_BITMASK"
        }
        return null
    }

    private fun buildDiagnostics(
        source: MethodBytecode,
        target: MethodBytecode,
        signatureDiff: SignatureDiff,
        edits: List<Edit>,
        limit: Int,
        truncated: Boolean,
    ): List<Diagnostic> {
        val diagnostics = ArrayList<Diagnostic>()
        val sourceParameters = source.layout.parameterDescriptors
        val targetParameters = target.layout.parameterDescriptors
        val additions = signatureDiff.parameterDiff.additions
        val removals = signatureDiff.parameterDiff.removals

        if (targetParameters.indexOf(COMPOSER_DESCRIPTOR) >= 0 &&
            sourceParameters.indexOf(COMPOSER_DESCRIPTOR) < 0
        ) {
            val index = targetParameters.indexOf(COMPOSER_DESCRIPTOR)
            diagnostics += Diagnostic(
                type = "COMPOSE_COMPOSER_ADDED",
                severity = "WARNING",
                sourceIndex = 0,
                targetIndex = index,
                summary = "Compose Composer parameter added at index " + index,
                detail = "The target signature introduces " + COMPOSER_DESCRIPTOR +
                    " at parameter index " + index + ".",
                remediation = "Update the fingerprint parameter list and shift injected Compose arguments.",
            )
        }

        additions.filter { it.syntheticKind == "COMPOSE_BITMASK" }.forEach { addition ->
            diagnostics += Diagnostic(
                type = "COMPOSE_BITMASK_ADDED",
                severity = "WARNING",
                sourceIndex = 0,
                targetIndex = addition.index,
                summary = "New trailing bitmask parameter added at index " + addition.index,
                detail = "Parameter p" + parameterAliasForIndex(target.resolved.method, addition.index) +
                    " (type 'I') was added after the Composer parameter. Compose compiler introduced an additional default or changed bitmask.",
                remediation = "Update the fingerprint signature and account for the new bitmask in analyze_registers.",
            )
        }

        additions.filter { it.syntheticKind == null }.forEach { addition ->
            diagnostics += Diagnostic(
                type = "METHOD_PARAM_INSERTED",
                severity = "WARNING",
                sourceIndex = null,
                targetIndex = addition.index,
                summary = "Method parameter inserted at index " + addition.index,
                detail = "Target parameter " + addition.descriptor + " has no matching source parameter at this position.",
                remediation = "Update the fingerprint signature and shift later parameter indices.",
            )
        }
        removals.forEach { removal ->
            diagnostics += Diagnostic(
                type = "METHOD_PARAM_REMOVED",
                severity = "WARNING",
                sourceIndex = removal.index,
                targetIndex = null,
                summary = "Method parameter removed at index " + removal.index,
                detail = "Source parameter " + removal.descriptor + " is absent from the target signature.",
                remediation = "Confirm the target method contract before injecting a parameter override.",
            )
        }

        if (target.layout.registerCount > source.layout.registerCount) {
            val delta = target.layout.registerCount - source.layout.registerCount
            diagnostics += Diagnostic(
                type = "REGISTER_FRAME_EXPANDED",
                severity = "INFO",
                sourceIndex = 0,
                targetIndex = 0,
                summary = "Total registers expanded from " + source.layout.registerCount + " to " +
                    target.layout.registerCount,
                detail = "Method allocated " + delta + " additional register" +
                    if (delta == 1) "" else "s" + " in the target frame.",
                remediation = "No action is needed when using p-registers; verify local scratch register bounds.",
            )
        }

        changedPairs(edits, source.instructions, target.instructions).forEach { pair ->
            val sourceLiteral = literalValue(pair.source.instruction)
            val targetLiteral = literalValue(pair.target.instruction)
            if (
                isConstOpcode(pair.source.instruction) &&
                isConstOpcode(pair.target.instruction) &&
                sourceLiteral != null &&
                targetLiteral != null &&
                sourceLiteral != targetLiteral
            ) {
                val resource = isResourceId(sourceLiteral) && isResourceId(targetLiteral)
                diagnostics += Diagnostic(
                    type = "LITERAL_CHANGED",
                    severity = if (resource) "CRITICAL" else "WARNING",
                    sourceIndex = pair.source.index,
                    targetIndex = pair.target.index,
                    summary = if (resource) {
                        "Resource ID literal rotated from " + literalHex(sourceLiteral, pair.source.instruction) +
                            " to " + literalHex(targetLiteral, pair.target.instruction)
                    } else {
                        "Constant literal changed from " + literalHex(sourceLiteral, pair.source.instruction) +
                            " to " + literalHex(targetLiteral, pair.target.instruction)
                    },
                    detail = "Instruction index " + pair.source.index + " changed const literal from " +
                        literalHex(sourceLiteral, pair.source.instruction) + " (" + sourceLiteral + ") to " +
                        literalHex(targetLiteral, pair.target.instruction) + " (" + targetLiteral + ").",
                    remediation = if (resource) {
                        "Update the fingerprint literal or use resolve_resource to confirm the target resource ID."
                    } else {
                        "Review the changed constant and update any literal-based fingerprint filter if intentional."
                    },
                )
            }
            val sourceOpcode = opcode(pair.source.instruction)
            val targetOpcode = opcode(pair.target.instruction)
            if (
                sourceOpcode.startsWith("INVOKE_") &&
                targetOpcode.startsWith("INVOKE_") &&
                sourceOpcode != targetOpcode
            ) {
                diagnostics += Diagnostic(
                    type = "INVOKE_TYPE_CHANGED",
                    severity = "WARNING",
                    sourceIndex = pair.source.index,
                    targetIndex = pair.target.index,
                    summary = "Invocation opcode changed from " + sourceOpcode + " to " + targetOpcode,
                    detail = "The target uses a different Dalvik invoke dispatch family at the aligned instruction.",
                    remediation = "Update the smali invoke opcode in the patch and re-check the referenced method contract.",
                )
            }
        }

        val sourceReturns = source.instructions.filter { isValueReturn(it.instruction) }
        val targetReturns = target.instructions.filter { isValueReturn(it.instruction) }
        sourceReturns.zip(targetReturns).forEach { (sourceReturn, targetReturn) ->
            val sourceRegister = sourceReturn.registers.registers.firstOrNull()
            val targetRegister = targetReturn.registers.registers.firstOrNull()
            if (sourceRegister != null && targetRegister != null && sourceRegister != targetRegister) {
                diagnostics += Diagnostic(
                    type = "RETURN_REGISTER_SHIFTED",
                    severity = "WARNING",
                    sourceIndex = sourceReturn.index,
                    targetIndex = targetReturn.index,
                    summary = "Return register shifted from v" + sourceRegister + " to v" + targetRegister,
                    detail = "The corresponding return instruction now reads a different raw register because the target frame or value flow changed.",
                    remediation = "Capture or override the target return register after verifying it with analyze_registers.",
                )
            }
        }

        if (truncated) {
            diagnostics += Diagnostic(
                type = "INSTRUCTION_LIMIT_EXCEEDED",
                severity = "INFO",
                sourceIndex = null,
                targetIndex = null,
                summary = "Instruction comparison was truncated at the configured limit",
                detail = "Only the first " + limit + " instructions per method were compared.",
                remediation = "Increase limit up to " + MAX_INSTRUCTION_LIMIT + " if the changed region is outside the compared prefix.",
            )
        }
        return diagnostics.distinctBy {
            listOf(it.type, it.sourceIndex, it.targetIndex, it.summary)
        }
    }

    private fun parameterAliasForIndex(method: Method, index: Int): Int {
        val isStatic = MethodUtil.isStatic(method)
        var alias = if (isStatic) 0 else 1
        method.parameterTypes.take(index).forEach { descriptor ->
            alias += if (TypeUtils.isWideType(descriptor.toString())) 2 else 1
        }
        return alias
    }

    private fun changedPairs(
        edits: List<Edit>,
        source: List<LocatedInstruction>,
        target: List<LocatedInstruction>,
    ): List<RawPair> {
        val pairs = ArrayList<RawPair>()
        var cursor = 0
        while (cursor < edits.size) {
            if (edits[cursor] is Edit.Equal) {
                cursor++
                continue
            }
            val deletes = ArrayList<Int>()
            val inserts = ArrayList<Int>()
            while (cursor < edits.size && edits[cursor] !is Edit.Equal) {
                when (val edit = edits[cursor]) {
                    is Edit.Delete -> deletes += edit.sourceIndex
                    is Edit.Insert -> inserts += edit.targetIndex
                    is Edit.Equal -> Unit
                }
                cursor++
            }
            val pairCount = minOf(deletes.size, inserts.size)
            repeat(pairCount) { index ->
                val sourceItem = source.getOrNull(deletes[index])
                val targetItem = target.getOrNull(inserts[index])
                if (sourceItem != null && targetItem != null) pairs += RawPair(sourceItem, targetItem)
            }
        }
        return pairs
    }

    private fun isConstOpcode(instruction: Instruction): Boolean =
        opcode(instruction).startsWith("CONST") && literalValue(instruction) != null

    private fun isValueReturn(instruction: Instruction): Boolean {
        val name = opcode(instruction)
        return name.startsWith("RETURN") && name != "RETURN_VOID" && name != "RETURN_VOID_BARRIER"
    }

    private fun isResourceId(value: Long): Boolean {
        val unsigned = value and 0xffff_ffffL
        return unsigned in 0x7f00_0000L..0x7fff_ffffL
    }

    private fun literalHex(value: Long, instruction: Instruction): String = literalText(value, instruction)

    private fun renderDiff(
        edits: List<Edit>,
        sourceTokens: List<NormalizedInstructionToken>,
        targetTokens: List<NormalizedInstructionToken>,
        options: Options,
        inputTruncated: Boolean,
    ): RenderedDiff {
        val entries = editEntries(edits)
        val allRanges = hunkRanges(entries, options.contextLines)
        val omitted = if (options.diffMode == DiffMode.SUMMARY) {
            allRanges.size
        } else {
            (allRanges.size - options.maxHunks).coerceAtLeast(0)
        }
        if (options.diffMode == DiffMode.SUMMARY) {
            return RenderedDiff(
                mode = options.diffMode,
                truncated = inputTruncated,
                hunksOmitted = omitted,
            )
        }
        val ranges = allRanges.take(options.maxHunks)
        val hunkData = ranges.map { range ->
            buildHunk(range, entries, sourceTokens, targetTokens)
        }
        val outputTruncated = ranges.any { entriesForRange(it, entries).size > MAX_HUNK_LINES }
        val rows = if (options.diffMode == DiffMode.SIDE_BY_SIDE) {
            buildSideBySide(ranges, entries, sourceTokens, targetTokens)
        } else {
            emptyList()
        }
        return RenderedDiff(
            mode = options.diffMode,
            truncated = inputTruncated || outputTruncated,
            hunksOmitted = omitted,
            unifiedHunks = if (options.diffMode == DiffMode.UNIFIED) hunkData else emptyList(),
            sideBySideRows = rows,
        )
    }

    private fun editEntries(edits: List<Edit>): List<EditEntry> {
        val result = ArrayList<EditEntry>(edits.size)
        var source = 0
        var target = 0
        edits.forEach { edit ->
            result += EditEntry(edit, source, target)
            when (edit) {
                is Edit.Equal -> {
                    source++
                    target++
                }
                is Edit.Delete -> source++
                is Edit.Insert -> target++
            }
        }
        return result
    }

    private fun hunkRanges(entries: List<EditEntry>, context: Int): List<HunkRange> {
        val changed = entries.indices.filter { entries[it].edit !is Edit.Equal }
        if (changed.isEmpty()) return emptyList()
        val ranges = ArrayList<HunkRange>()
        var currentStart = (changed.first() - context).coerceAtLeast(0)
        var currentEnd = (changed.first() + context + 1).coerceAtMost(entries.size)
        changed.drop(1).forEach { index ->
            val start = (index - context).coerceAtLeast(0)
            val end = (index + context + 1).coerceAtMost(entries.size)
            if (start <= currentEnd) {
                currentEnd = maxOf(currentEnd, end)
            } else {
                ranges += HunkRange(currentStart, currentEnd)
                currentStart = start
                currentEnd = end
            }
        }
        ranges += HunkRange(currentStart, currentEnd)
        return ranges
    }

    private fun buildHunk(
        range: HunkRange,
        entries: List<EditEntry>,
        sourceTokens: List<NormalizedInstructionToken>,
        targetTokens: List<NormalizedInstructionToken>,
    ): UnifiedHunk {
        val selected = entriesForRange(range, entries).take(MAX_HUNK_LINES)
        val lines = selected.map { entry ->
            when (val edit = entry.edit) {
                is Edit.Equal -> "  " + display(sourceTokens[edit.sourceIndex])
                is Edit.Delete -> "- " + display(sourceTokens[edit.sourceIndex])
                is Edit.Insert -> "+ " + display(targetTokens[edit.targetIndex])
            }
        }.toMutableList()
        if (selected.size < entriesForRange(range, entries).size) {
            lines += "… (hunk lines truncated)"
        }
        val first = selected.firstOrNull() ?: entries[range.start]
        val sourceLength = selected.count { it.edit !is Edit.Insert }
        val targetLength = selected.count { it.edit !is Edit.Delete }
        return UnifiedHunk(
            sourceStart = first.sourceBefore + 1,
            sourceLength = sourceLength,
            targetStart = first.targetBefore + 1,
            targetLength = targetLength,
            lines = lines,
        )
    }

    private fun entriesForRange(range: HunkRange, entries: List<EditEntry>): List<EditEntry> =
        entries.subList(range.start, range.endExclusive)

    private fun buildSideBySide(
        ranges: List<HunkRange>,
        entries: List<EditEntry>,
        sourceTokens: List<NormalizedInstructionToken>,
        targetTokens: List<NormalizedInstructionToken>,
    ): List<SideBySideRow> {
        val rows = ArrayList<SideBySideRow>()
        ranges.forEach { range ->
            val selected = entriesForRange(range, entries).take(MAX_HUNK_LINES)
            var cursor = 0
            while (cursor < selected.size) {
                when (val edit = selected[cursor].edit) {
                    is Edit.Equal -> {
                        rows += SideBySideRow(
                            type = "EQUAL",
                            sourceLine = display(sourceTokens[edit.sourceIndex]),
                            targetLine = display(targetTokens[edit.targetIndex]),
                            sourceIndex = edit.sourceIndex,
                            targetIndex = edit.targetIndex,
                        )
                        cursor++
                    }
                    is Edit.Delete -> {
                        val next = selected.getOrNull(cursor + 1)?.edit
                        if (next is Edit.Insert) {
                            rows += SideBySideRow(
                                type = "MODIFY",
                                sourceLine = display(sourceTokens[edit.sourceIndex]),
                                targetLine = display(targetTokens[next.targetIndex]),
                                sourceIndex = edit.sourceIndex,
                                targetIndex = next.targetIndex,
                            )
                            cursor += 2
                        } else {
                            rows += SideBySideRow(
                                type = "DELETE",
                                sourceLine = display(sourceTokens[edit.sourceIndex]),
                                sourceIndex = edit.sourceIndex,
                            )
                            cursor++
                        }
                    }
                    is Edit.Insert -> {
                        rows += SideBySideRow(
                            type = "INSERT",
                            targetLine = display(targetTokens[edit.targetIndex]),
                            targetIndex = edit.targetIndex,
                        )
                        cursor++
                    }
                }
            }
        }
        return rows.take(MAX_SIDE_BY_SIDE_ROWS)
    }

    private fun display(token: NormalizedInstructionToken): String =
        token.normalizedText.take(MAX_DISPLAY_LINE_LENGTH)

    private fun <T> myers(
        source: List<T>,
        target: List<T>,
        equal: (T, T) -> Boolean,
    ): List<Edit> {
        val n = source.size
        val m = target.size
        val max = n + m
        if (max == 0) return emptyList()
        val offset = max
        val vector = IntArray(max * 2 + 1)
        val trace = ArrayList<IntArray>()
        for (distance in 0..max) {
            trace += vector.copyOf()
            var diagonal = -distance
            while (diagonal <= distance) {
                val vectorIndex = offset + diagonal
                val x = when {
                    diagonal == -distance -> vector[vectorIndex + 1]
                    diagonal == distance -> vector[vectorIndex - 1] + 1
                    vector[vectorIndex - 1] < vector[vectorIndex + 1] -> vector[vectorIndex + 1]
                    else -> vector[vectorIndex - 1] + 1
                }
                var currentX = x
                var currentY = currentX - diagonal
                while (
                    currentX < n &&
                    currentY < m &&
                    equal(source[currentX], target[currentY])
                ) {
                    currentX++
                    currentY++
                }
                vector[vectorIndex] = currentX
                if (currentX >= n && currentY >= m) {
                    return backtrack(trace, distance, n, m, offset)
                }
                diagonal += 2
            }
        }
        throw IllegalStateException("Myers diff did not reach the end of both sequences.")
    }

    private fun backtrack(
        trace: List<IntArray>,
        finalDistance: Int,
        sourceSize: Int,
        targetSize: Int,
        offset: Int,
    ): List<Edit> {
        var sourceIndex = sourceSize
        var targetIndex = targetSize
        val reversed = ArrayList<Edit>()
        for (distance in finalDistance downTo 1) {
            val vector = trace[distance]
            val diagonal = sourceIndex - targetIndex
            val previousDiagonal = when {
                diagonal == -distance -> diagonal + 1
                diagonal == distance -> diagonal - 1
                vector[offset + diagonal - 1] < vector[offset + diagonal + 1] -> diagonal + 1
                else -> diagonal - 1
            }
            val previousX = vector[offset + previousDiagonal]
            val previousY = previousX - previousDiagonal
            while (sourceIndex > previousX && targetIndex > previousY) {
                reversed += Edit.Equal(sourceIndex - 1, targetIndex - 1)
                sourceIndex--
                targetIndex--
            }
            if (sourceIndex == previousX) {
                reversed += Edit.Insert(targetIndex - 1)
                targetIndex--
            } else {
                reversed += Edit.Delete(sourceIndex - 1)
                sourceIndex--
            }
        }
        while (sourceIndex > 0 && targetIndex > 0) {
            reversed += Edit.Equal(sourceIndex - 1, targetIndex - 1)
            sourceIndex--
            targetIndex--
        }
        while (sourceIndex > 0) {
            reversed += Edit.Delete(sourceIndex - 1)
            sourceIndex--
        }
        while (targetIndex > 0) {
            reversed += Edit.Insert(targetIndex - 1)
            targetIndex--
        }
        return reversed.asReversed()
    }

    private fun validateFullMethodDescriptor(value: String, field: String) {
        try {
            parseFullDescriptor(value)
        } catch (error: IllegalArgumentException) {
            invalid(field + " must use Lclass;->method(parameter-descriptors)return-descriptor format.")
        }
    }

    private data class ParsedDescriptor(val classDescriptor: String, val signature: String)

    private fun parseFullDescriptor(value: String): ParsedDescriptor {
        val separator = value.indexOf(";->")
        if (separator <= 1 || !value.startsWith("L") || separator + 3 >= value.length) {
            throw IllegalArgumentException("invalid method descriptor")
        }
        val classDescriptor = value.substring(0, separator + 1)
        val signature = value.substring(separator + 3)
        if (!isValidClassDescriptor(classDescriptor) || !isValidMethodSignature(signature)) {
            throw IllegalArgumentException("invalid method descriptor")
        }
        return ParsedDescriptor(classDescriptor, signature)
    }

    private fun isValidClassDescriptor(value: String): Boolean =
        value.startsWith("L") &&
            value.endsWith(";") &&
            value.length > 2 &&
            value.substring(1, value.length - 1).none { it == ';' || it == '[' || it.isWhitespace() }

    private fun isValidMethodSignature(value: String): Boolean {
        val open = value.indexOf('(')
        val close = value.indexOf(')', open + 1)
        if (open <= 0 || close < open || close == value.length - 1 || value.indexOf('(', open + 1) >= 0) {
            return false
        }
        val name = value.substring(0, open)
        if (name.any { it.isWhitespace() || it == ';' || it == '[' }) return false
        var position = open + 1
        while (position < close) {
            position = descriptorEnd(value, position, close, false) ?: return false
        }
        return descriptorEnd(value, close + 1, value.length, true) == value.length
    }

    private fun isValidTypeDescriptor(value: String, allowVoid: Boolean): Boolean =
        descriptorEnd(value, 0, value.length, allowVoid) == value.length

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

    private fun quote(value: String): String =
        "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\""

    private fun ceilDivide(value: Int, divisor: Int): Int =
        Math.addExact(value, divisor - 1) / divisor

    private fun opcode(instruction: Instruction): String = instruction.opcode.name
        .trim()
        .uppercase(Locale.ROOT)
        .replace('/', '_')
        .replace('-', '_')

    private fun canonicalMethodSignature(method: Method): String =
        method.name + "(" + method.parameterTypes.joinToString("") + ")" + method.returnType

    private fun ambiguity(
        resolved: ResolvedMethod,
        item: LocatedInstruction?,
        detail: String,
        cause: Throwable? = null,
    ): ToolFailure {
        val offset = item?.codeOffset?.toString() ?: "unknown"
        return ToolFailure(
            code = "BYTECODE_AMBIGUOUS",
            message = "Could not verify '" + resolved.fullDescriptor + "' at code offset " + offset + ": " + detail,
            recovery = "Replace or re-obtain the APK; diff_methods will not guess over ambiguous bytecode.",
            cause = cause,
        )
    }

    private fun ambiguity(
        context: RenderContext,
        item: LocatedInstruction,
        detail: String,
        cause: Throwable? = null,
    ): ToolFailure = ToolFailure(
        code = "BYTECODE_AMBIGUOUS",
        message = "Could not normalize instruction " + item.index + " at code offset " + item.codeOffset + ": " +
            detail,
        recovery = "Use inspect_method to verify the instruction and retry with a readable APK.",
        cause = cause,
    )

    private fun registerAmbiguity(resolved: ResolvedMethod, detail: String, cause: Throwable? = null): ToolFailure =
        ToolFailure(
            code = "REGISTER_LAYOUT_AMBIGUOUS",
            message = "Could not verify registers for '" + resolved.fullDescriptor + "': " + detail,
            recovery = "Use a readable APK with a valid Dalvik register layout, then retry.",
            cause = cause,
        )

    private fun invalid(message: String): Nothing = throw ToolFailure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = "Correct the diff_methods arguments using the documented schema, then retry.",
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    companion object {
        const val DEFAULT_MAX_HUNKS = 10
        const val MAX_MAX_HUNKS = 50
        const val DEFAULT_CONTEXT_LINES = 3
        const val MAX_CONTEXT_LINES = 10
        const val MIN_INSTRUCTION_LIMIT = 50
        const val DEFAULT_INSTRUCTION_LIMIT = 500
        const val MAX_INSTRUCTION_LIMIT = 2000
        const val MAX_HUNK_LINES = 256
        const val MAX_SIDE_BY_SIDE_ROWS = 512
        private const val MAX_DISPLAY_LINE_LENGTH = 4096
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val COMPOSER_DESCRIPTOR = "Landroidx/compose/runtime/Composer;"
    }
}

private fun diffArgumentFailure(message: String): Nothing = throw DiffMethods.ToolFailure(
    code = "INVALID_ARGUMENT",
    message = message,
    recovery = "Correct the diff_methods arguments using the documented schema, then retry.",
)

private fun diffRequiredString(arguments: Map<String, Any?>, name: String): String {
    val value = arguments[name]
    if (value !is String || value.isEmpty()) {
        diffArgumentFailure(name + " must be a non-empty string.")
    }
    return value
}

private fun diffOptionalString(arguments: Map<*, *>, name: String): String? {
    if (!arguments.containsKey(name)) return null
    val value = arguments[name]
    if (value !is String || value.isEmpty()) {
        diffArgumentFailure(name + " must be a non-empty string when provided.")
    }
    return value
}

private fun diffStringList(
    arguments: Map<*, *>,
    name: String,
    maximum: Int = 128,
): List<String>? {
    if (!arguments.containsKey(name)) return null
    val value = arguments[name]
    if (value !is List<*> || value.size > maximum) {
        diffArgumentFailure(name + " must be an array containing at most " + maximum + " strings.")
    }
    return value.mapIndexed { index, item ->
        if (item !is String || item.isEmpty()) {
            diffArgumentFailure(name + "[" + index + "] must be a non-empty string.")
        }
        item
    }
}

private fun diffInteger(arguments: Map<*, *>, name: String, default: Int): Int {
    if (!arguments.containsKey(name)) return default
    val value = arguments[name]
    if (value !is Number || value.toString().toLongOrNull() == null) {
        diffArgumentFailure(name + " must be an integer.")
    }
    return value.toString().toIntOrNull()
        ?: diffArgumentFailure(name + " is outside the supported integer range.")
}

private fun diffBoolean(arguments: Map<*, *>, name: String, default: Boolean): Boolean {
    if (!arguments.containsKey(name)) return default
    val value = arguments[name]
    if (value !is Boolean) diffArgumentFailure(name + " must be a boolean.")
    return value
}

private fun parseDiffFingerprint(raw: Any?, targetApk: String): DryRunFingerprint.Request {
    val fields = raw as? Map<*, *>
        ?: diffArgumentFailure("target_fingerprint must be an object.")
    val allowed = setOf(
        "defining_class",
        "name",
        "access_flags",
        "return_type",
        "parameters",
        "strings",
        "filters",
    )
    val unknown = fields.keys.filterIsInstance<String>().toSet() - allowed
    if (unknown.isNotEmpty()) {
        diffArgumentFailure("Unknown target_fingerprint property '" + unknown.sorted().first() + "'.")
    }
    val filters = if (!fields.containsKey("filters")) {
        null
    } else {
        val rawFilters = fields["filters"]
        if (rawFilters !is List<*> || rawFilters.isEmpty() || rawFilters.size > 64) {
            diffArgumentFailure("target_fingerprint.filters must contain between 1 and 64 objects.")
        }
        rawFilters.mapIndexed { index, rawFilter ->
            val filter = rawFilter as? Map<*, *>
                ?: diffArgumentFailure("target_fingerprint.filters[" + index + "] must be an object.")
            val filterAllowed = setOf("opcode", "string", "literal", "method_call", "field_access", "location")
            val filterUnknown = filter.keys.filterIsInstance<String>().toSet() - filterAllowed
            if (filterUnknown.isNotEmpty()) {
                diffArgumentFailure(
                    "Unknown target_fingerprint.filters[" + index + "] property '" +
                        filterUnknown.sorted().first() + "'.",
                )
            }
            fun field(name: String): String? = diffOptionalString(filter, name)
            val literal = if (!filter.containsKey("literal")) {
                null
            } else {
                val value = filter["literal"]
                if (value !is String && value !is Number) {
                    diffArgumentFailure(
                        "target_fingerprint.filters[" + index + "].literal must be an integer or hexadecimal string.",
                    )
                }
                value
            }
            DryRunFingerprint.Filter(
                opcode = field("opcode"),
                string = field("string"),
                literal = literal,
                methodCall = field("method_call"),
                fieldAccess = field("field_access"),
                location = field("location"),
            )
        }
    }
    return DryRunFingerprint.Request(
        apks = listOf(targetApk),
        definingClass = diffOptionalString(fields, "defining_class"),
        name = diffOptionalString(fields, "name"),
        accessFlags = diffStringList(fields, "access_flags"),
        returnType = diffOptionalString(fields, "return_type"),
        parameters = diffStringList(fields, "parameters"),
        strings = diffStringList(fields, "strings"),
        filters = filters,
        limit = DryRunFingerprint.DEFAULT_LIMIT,
    )
}

internal fun parseDiffMethodsRequest(arguments: Map<String, Any?>): DiffMethods.Request {
    val allowed = setOf(
        "source_apk",
        "source_method",
        "target_apk",
        "target_method",
        "target_fingerprint",
        "options",
    )
    val unknown = arguments.keys - allowed
    if (unknown.isNotEmpty()) {
        diffArgumentFailure("Unknown diff_methods argument '" + unknown.sorted().first() + "'.")
    }
    val sourceApk = diffRequiredString(arguments, "source_apk")
    val sourceMethod = diffRequiredString(arguments, "source_method")
    val targetApk = diffRequiredString(arguments, "target_apk")
    val targetMethod = if (arguments.containsKey("target_method")) {
        val value = arguments["target_method"]
        if (value !is String || value.isEmpty()) {
            diffArgumentFailure("target_method must be a non-empty string when provided.")
        }
        value
    } else {
        null
    }
    val targetFingerprint = if (arguments.containsKey("target_fingerprint")) {
        parseDiffFingerprint(arguments["target_fingerprint"], targetApk)
    } else {
        null
    }
    if ((targetMethod == null) == (targetFingerprint == null)) {
        diffArgumentFailure("Provide exactly one of target_method or target_fingerprint.")
    }

    val optionsMap = if (!arguments.containsKey("options")) {
        emptyMap<String, Any?>()
    } else {
        arguments["options"] as? Map<*, *>
            ?: diffArgumentFailure("options must be an object.")
    }
    val optionAllowed = setOf(
        "normalize_registers",
        "normalize_types",
        "ignore_debug_info",
        "diff_mode",
        "max_hunks",
        "context_lines",
        "limit",
    )
    val optionUnknown = optionsMap.keys.filterIsInstance<String>().toSet() - optionAllowed
    if (optionUnknown.isNotEmpty()) {
        diffArgumentFailure("Unknown diff_methods.options property '" + optionUnknown.sorted().first() + "'.")
    }
    val diffMode = when (val value = optionsMap["diff_mode"]) {
        null -> DiffMethods.DiffMode.UNIFIED
        "summary" -> DiffMethods.DiffMode.SUMMARY
        "unified" -> DiffMethods.DiffMode.UNIFIED
        "side_by_side" -> DiffMethods.DiffMode.SIDE_BY_SIDE
        else -> diffArgumentFailure("options.diff_mode must be summary, unified, or side_by_side.")
    }
    val options = DiffMethods.Options(
        normalizeRegisters = diffBoolean(optionsMap, "normalize_registers", true),
        normalizeTypes = diffBoolean(optionsMap, "normalize_types", false),
        ignoreDebugInfo = diffBoolean(optionsMap, "ignore_debug_info", true),
        diffMode = diffMode,
        maxHunks = diffInteger(optionsMap, "max_hunks", DiffMethods.DEFAULT_MAX_HUNKS),
        contextLines = diffInteger(optionsMap, "context_lines", DiffMethods.DEFAULT_CONTEXT_LINES),
        limit = diffInteger(optionsMap, "limit", DiffMethods.DEFAULT_INSTRUCTION_LIMIT),
    )
    return DiffMethods.Request(
        sourceApk = sourceApk,
        sourceMethod = sourceMethod,
        targetApk = targetApk,
        targetMethod = targetMethod,
        targetFingerprint = targetFingerprint,
        options = options,
    )
}

/**
 * Tool definition is kept beside the implementation so schema bounds and
 * execution bounds cannot drift.
 */
val diffMethodsTool: McpSchema.Tool = McpSchema.Tool.builder()
    .name("diff_methods")
    .title("Diff Methods")
    .description(
        "Compare two concrete Dalvik methods across explicit APK paths using dexlib2 normalization, " +
            "bounded Myers diffs, and actionable bytecode patch diagnostics. Pass patched APKs in /tmp directly " +
            "to avoid running apktool and creating multi-GB disk clutter.",
    )
    .inputSchema(
        mapOf(
            "type" to "object",
            "properties" to mapOf(
                "source_apk" to mapOf(
                    "type" to "string",
                    "minLength" to 1,
                    "description" to "Absolute or relative path to an APK/container file on disk (e.g. /tmp/patched.apk).",
                ),
                "source_method" to mapOf("type" to "string", "minLength" to 1),
                "target_apk" to mapOf(
                    "type" to "string",
                    "minLength" to 1,
                    "description" to "Absolute or relative path to an APK/container file on disk (e.g. /tmp/patched.apk).",
                ),
                "target_method" to mapOf(
                    "type" to "string",
                    "minLength" to 1,
                    "description" to "Full Lclass;->method(params)return descriptor.",
                ),
                "target_fingerprint" to mapOf(
                    "type" to "object",
                    "properties" to mapOf(
                        "defining_class" to mapOf("type" to "string", "minLength" to 1),
                        "name" to mapOf("type" to "string", "minLength" to 1),
                        "access_flags" to mapOf(
                            "type" to "array",
                            "items" to mapOf("type" to "string", "minLength" to 1),
                        ),
                        "return_type" to mapOf("type" to "string", "minLength" to 1),
                        "parameters" to mapOf(
                            "type" to "array",
                            "items" to mapOf("type" to "string", "minLength" to 1),
                        ),
                        "strings" to mapOf(
                            "type" to "array",
                            "items" to mapOf("type" to "string", "minLength" to 1),
                        ),
                        "filters" to mapOf(
                            "type" to "array",
                            "items" to mapOf(
                                "type" to "object",
                                "properties" to mapOf(
                                    "opcode" to mapOf("type" to "string", "minLength" to 1),
                                    "string" to mapOf("type" to "string", "minLength" to 1),
                                    "literal" to mapOf("type" to listOf("string", "number")),
                                    "method_call" to mapOf("type" to "string", "minLength" to 1),
                                    "field_access" to mapOf("type" to "string", "minLength" to 1),
                                    "location" to mapOf("type" to "string", "minLength" to 1),
                                ),
                                "additionalProperties" to false,
                            ),
                        ),
                    ),
                    "additionalProperties" to false,
                ),
                "options" to mapOf(
                    "type" to "object",
                    "properties" to mapOf(
                        "normalize_registers" to mapOf("type" to "boolean", "default" to true),
                        "normalize_types" to mapOf("type" to "boolean", "default" to false),
                        "ignore_debug_info" to mapOf("type" to "boolean", "default" to true),
                        "diff_mode" to mapOf(
                            "type" to "string",
                            "enum" to listOf("summary", "unified", "side_by_side"),
                            "default" to "unified",
                        ),
                        "max_hunks" to mapOf(
                            "type" to "integer",
                            "minimum" to 1,
                            "maximum" to DiffMethods.MAX_MAX_HUNKS,
                            "default" to DiffMethods.DEFAULT_MAX_HUNKS,
                        ),
                        "context_lines" to mapOf(
                            "type" to "integer",
                            "minimum" to 0,
                            "maximum" to DiffMethods.MAX_CONTEXT_LINES,
                            "default" to DiffMethods.DEFAULT_CONTEXT_LINES,
                        ),
                        "limit" to mapOf(
                            "type" to "integer",
                            "minimum" to DiffMethods.MIN_INSTRUCTION_LIMIT,
                            "maximum" to DiffMethods.MAX_INSTRUCTION_LIMIT,
                            "default" to DiffMethods.DEFAULT_INSTRUCTION_LIMIT,
                            "description" to "Maximum number of instructions to diff before truncating (1..2000). Defaults to 500.",
                        ),
                    ),
                    "additionalProperties" to false,
                ),
            ),
            "required" to listOf("source_apk", "source_method", "target_apk"),
            "oneOf" to listOf(
                mapOf("required" to listOf("target_method")),
                mapOf("required" to listOf("target_fingerprint")),
            ),
            "additionalProperties" to false,
        ),
    )
    .outputSchema(
        mapOf(
            "type" to "object",
            "properties" to mapOf(
                "source" to diffMethodSummarySchema(false),
                "target" to diffMethodSummarySchema(true),
                "similarity_score" to mapOf("type" to "number", "minimum" to 0.0, "maximum" to 1.0),
                "signature_diff" to mapOf("type" to "object"),
                "metric_diff" to mapOf("type" to "object"),
                "diff" to mapOf("type" to "object"),
                "diagnostics" to mapOf("type" to "array"),
            ),
            "required" to listOf(
                "source",
                "target",
                "similarity_score",
                "signature_diff",
                "metric_diff",
                "diff",
                "diagnostics",
            ),
            "additionalProperties" to false,
        ),
    )
    .build()

private fun diffMethodSummarySchema(target: Boolean): Map<String, Any> = linkedMapOf(
    "type" to "object",
    "properties" to linkedMapOf<String, Any>(
        "apk" to mapOf("type" to "string"),
        "method" to mapOf("type" to "string"),
        "register_count" to mapOf("type" to "integer"),
        "instruction_count" to mapOf("type" to "integer"),
        "code_units" to mapOf("type" to "integer"),
    ).also {
        if (target) it["resolution_mode"] = mapOf(
            "type" to "string",
            "enum" to listOf("explicit", "fingerprint"),
        )
    },
    "required" to buildList {
        add("apk")
        add("method")
        add("register_count")
        add("instruction_count")
        add("code_units")
        if (target) add("resolution_mode")
    },
    "additionalProperties" to false,
)

fun <S : McpServer.SyncSpecification<S>> McpServer.SyncSpecification<S>.registerDiffMethods(
    dexRepository: DexRepository,
    dryRunFingerprint: DryRunFingerprint,
    logger: Logger,
): McpServer.SyncSpecification<S> {
    val implementation = DiffMethods(dexRepository, dryRunFingerprint)
    return toolCall(diffMethodsTool) { _, request ->
        try {
            val parsed = parseDiffMethodsRequest(request.arguments())
            logger.info(
                "Executing diff_methods: targetMode={}, diffMode={}, maxHunks={}",
                if (parsed.targetMethod != null) "explicit" else "fingerprint",
                parsed.options.diffMode.wireName,
                parsed.options.maxHunks,
            )
            val result = implementation.diff(parsed)
            McpSchema.CallToolResult.builder()
                .structuredContent(result.toStructuredContent())
                .isError(false)
                .build()
        } catch (failure: DiffMethods.ToolFailure) {
            logger.warn("diff_methods failed [{}]: {}", failure.code, failure.message)
            diffErrorResult(failure)
        } catch (failure: DexAnalysisFailure) {
            logger.warn("diff_methods failed [{}]: {}", failure.code, failure.message)
            diffErrorResult(
                DiffMethods.ToolFailure(
                    code = failure.code,
                    message = failure.message,
                    recovery = failure.recovery,
                    retryable = failure.retryable,
                    cause = failure,
                ),
            )
        } catch (error: RuntimeException) {
            logger.error("diff_methods failed unexpectedly [{}]", error.javaClass.simpleName)
            diffErrorResult(
                DiffMethods.ToolFailure(
                    code = "DIFF_FAILED",
                    message = "Method diff failed: " + (error.message ?: error.javaClass.simpleName),
                    recovery = "Retry once; if it persists, use inspect_method to verify both method descriptors.",
                    cause = error,
                ),
            )
        }
    }
}

private fun diffErrorResult(failure: DiffMethods.ToolFailure): McpSchema.CallToolResult {
    val error = linkedMapOf<String, Any?>(
        "code" to failure.code,
        "message" to failure.message,
        "recovery" to failure.recovery,
        "retryable" to failure.retryable,
    )
    failure.diagnostics?.let { error["diagnostics"] = it }
    return McpSchema.CallToolResult.builder()
        .structuredContent(mapOf("error" to error))
        .isError(true)
        .build()
}
