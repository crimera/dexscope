@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.UnknownInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import java.util.PriorityQueue
import java.util.Locale

/**
 * Evaluates the method-level fingerprint API against the
 * immutable dexlib2 model exposed by [DexRepository].
 *
 * The evaluator intentionally does not parse smali text. Instruction identity,
 * literals, references, and code-unit widths all come from dexlib2 interfaces,
 * which keeps the result valid across multidex and obfuscated APKs.
 */
class DryRunFingerprint(private val dexRepository: DexRepository) {
    data class Request(
        val apks: List<String>,
        val definingClass: String? = null,
        val name: String? = null,
        val accessFlags: List<String>? = null,
        val returnType: String? = null,
        val parameters: List<String>? = null,
        val strings: List<String>? = null,
        val filters: List<Filter>? = null,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class Filter(
        val opcode: String? = null,
        val string: String? = null,
        val literal: Any? = null,
        val methodCall: String? = null,
        val fieldAccess: String? = null,
        val location: String? = null,
    )

    data class Result(
        val apk: String,
        val cardinality: String,
        val matchCount: Int,
        val matches: List<Match>,
        val diagnostics: Diagnostics?,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "cardinality" to cardinality,
            "match_count" to matchCount,
            "matches" to matches.map(Match::toMap),
            "diagnostics" to diagnostics?.toMap(),
        )
    }

    data class Match(
        val classDescriptor: String,
        val methodSignature: String,
        val accessFlags: List<String>,
        val codeUnits: Int,
        val matchedFilters: List<MatchedFilter>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "method" to methodSignature,
            "access_flags" to accessFlags,
            "code_units" to codeUnits,
            "matched_filters" to matchedFilters.map(MatchedFilter::toMap),
        )
    }

    data class MatchedFilter(
        val filterIndex: Int,
        val instructionIndex: Int,
        val codeOffset: Int,
        val opcode: String,
        val instruction: String,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "filter_index" to filterIndex,
            "instruction_index" to instructionIndex,
            "code_offset" to codeOffset,
            "opcode" to opcode,
            "instruction" to instruction,
        )
    }

    data class Diagnostics(
        val summary: String,
        val candidateCount: Int,
        val candidatePruned: Boolean,
        val rejectionSummary: List<Rejection>,
        val topCandidates: List<CandidateDiagnostic>,
        val recovery: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "summary" to summary,
            "candidate_count" to candidateCount,
            "candidate_pruned" to candidatePruned,
            "rejection_summary" to rejectionSummary.map(Rejection::toMap),
            "top_candidates" to topCandidates.map(CandidateDiagnostic::toMap),
            "recovery" to recovery,
        )
    }

    data class Rejection(
        val reason: String,
        val count: Int,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "reason" to reason,
            "count" to count,
        )
    }

    data class CandidateDiagnostic(
        val classDescriptor: String,
        val methodSignature: String,
        val checksPassed: Int,
        val failedCheck: String?,
        val reason: String,
        val detail: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "method" to methodSignature,
            "checks_passed" to checksPassed,
            "failed_check" to failedCheck,
            "reason" to reason,
            "detail" to detail,
        )
    }

    private enum class LocationKind {
        ANYWHERE,
        IMMEDIATELY,
        FIRST,
        WITHIN,
    }

    private data class Location(
        val kind: LocationKind,
        val distance: Int = 0,
    )

    private data class NormalizedFilter(
        val opcode: String?,
        val string: String?,
        val literal: Long?,
        val methodCall: String?,
        val fieldAccess: String?,
        val location: Location,
    )

    private data class NormalizedRequest(
        val accessMask: Int?,
        val filters: List<NormalizedFilter>,
    )

    private data class LocatedInstruction(
        val index: Int,
        val codeOffset: Int,
        val instruction: Instruction,
        val codeUnits: Int,
    )

    private data class Candidate(
        val classDef: ClassDef,
        val method: Method,
        val methodSignature: String,
    ) {
        val key: String = "${classDef.type}\u0000$methodSignature"
    }

    private data class CandidatePool(
        val candidates: List<Candidate>,
        val pruned: Boolean,
    )

    private data class Failure(
        val failedCheck: String,
        val reason: String,
        val detail: String,
        val checksPassed: Int,
    )

    private data class Evaluation(
        val match: Match?,
        val failure: Failure?,
    )

    private data class FilterSequenceResult(
        val matches: List<MatchedFilter>?,
        val failedFilterIndex: Int?,
        val detail: String?,
    )

    private class BytecodeAmbiguity(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

    fun evaluate(request: Request): List<Result> {
        val normalized = normalizeRequest(request)
        return request.apks.map { apk ->
            try {
                evaluateApk(apk, request, normalized)
            } finally {
                if (request.apks.size > 1) dexRepository.clearCache()
            }
        }
    }

    private fun evaluateApk(
        apk: String,
        request: Request,
        normalized: NormalizedRequest,
    ): Result {
        val loadedApk = dexRepository.load(apk)
        val pool = candidatePool(loadedApk, request, normalized)
        val failures = PriorityQueue<CandidateDiagnostic>(MAX_DIAGNOSTIC_CANDIDATES, failureComparator().reversed())
        val rejectionCounts = LinkedHashMap<String, Int>()
        val matches = ArrayList<Match>(minOf(request.limit, DEFAULT_LIMIT))
        var matchCount = 0

        for (candidate in pool.candidates) {
            val evaluation = try {
                evaluateCandidate(candidate, request, normalized)
            } catch (ambiguity: BytecodeAmbiguity) {
                Evaluation(
                    match = null,
                    failure = Failure(
                        failedCheck = "bytecode",
                        reason = "BYTECODE_AMBIGUOUS",
                        detail = ambiguity.message ?: "Instruction width or representation could not be verified.",
                        checksPassed = 0,
                    ),
                )
            }

            val match = evaluation.match
            if (match != null) {
                matchCount = Math.addExact(matchCount, 1)
                if (matches.size < request.limit) matches += match
            } else {
                val failure = evaluation.failure
                    ?: Failure(
                        failedCheck = "fingerprint",
                        reason = "NO_MATCH",
                        detail = "Candidate did not satisfy the fingerprint.",
                        checksPassed = 0,
                    )
                rejectionCounts[failure.reason] = (rejectionCounts[failure.reason] ?: 0) + 1
                val diagnostic = CandidateDiagnostic(
                    classDescriptor = candidate.classDef.type,
                    methodSignature = candidate.methodSignature,
                    checksPassed = failure.checksPassed,
                    failedCheck = failure.failedCheck,
                    reason = failure.reason,
                    detail = failure.detail,
                )
                if (failures.size < MAX_DIAGNOSTIC_CANDIDATES) {
                    failures += diagnostic
                } else if (failureComparator().compare(diagnostic, failures.peek()) < 0) {
                    failures.poll()
                    failures += diagnostic
                }
            }
        }

        val cardinality = when {
            matchCount == 0 -> NO_MATCH
            matchCount == 1 -> MATCH_UNIQUE
            else -> MATCH_AMBIGUOUS
        }
        val diagnostics = if (cardinality == MATCH_UNIQUE) {
            null
        } else {
            buildDiagnostics(
                apk = apk,
                cardinality = cardinality,
                matchCount = matchCount,
                candidateCount = pool.candidates.size,
                candidatePruned = pool.pruned,
                failures = failures.toList(),
                rejectionCounts = rejectionCounts,
                matches = matches,
                request = request,
            )
        }

        return Result(
            apk = apk,
            cardinality = cardinality,
            matchCount = matchCount,
            matches = matches,
            diagnostics = diagnostics,
        )
    }

    private fun evaluateCandidate(
        candidate: Candidate,
        request: Request,
        normalized: NormalizedRequest,
    ): Evaluation {
        val method = candidate.method
        var checksPassed = 0

        request.name?.let { expected ->
            if (method.name != expected) {
                return rejected("name", "NAME_MISMATCH", "Expected method name '$expected', found '${method.name}'.", checksPassed)
            }
            checksPassed++
        }

        request.definingClass?.let { expected ->
            if (!matchesTypeDeclaration(candidate.classDef.type, expected)) {
                return rejected("defining_class", "DEFINING_CLASS_MISMATCH", "Class '${candidate.classDef.type}' does not match '$expected'.", checksPassed)
            }
            checksPassed++
        }

        request.returnType?.let { expected ->
            if (!matchesReturnType(method.returnType, expected)) {
                return rejected("return_type", "RETURN_TYPE_MISMATCH", "Expected return type '$expected', found '${method.returnType}'.", checksPassed)
            }
            checksPassed++
        }

        normalized.accessMask?.let { requiredMask ->
            if (method.accessFlags and requiredMask != requiredMask) {
                return rejected(
                    "access_flags",
                    "ACCESS_FLAGS_MISMATCH",
                    "Required flags ${request.accessFlags.orEmpty()} are not all present on ${accessFlagNames(method)}.",
                    checksPassed,
                )
            }
            checksPassed++
        }

        request.parameters?.let { expected ->
            val actual = method.parameterTypes.map(CharSequence::toString)
            if (!parametersMatch(actual, expected)) {
                return rejected(
                    "parameters",
                    "PARAMETERS_MISMATCH",
                    "Expected ${expected.size} parameters ${expected.joinToString()}, found ${actual.size} ${actual.joinToString()}.",
                    checksPassed,
                )
            }
            checksPassed++
        }

        val requiresInstructions = request.strings?.isNotEmpty() == true || normalized.filters.isNotEmpty()
        val implementation = method.implementation
        if (requiresInstructions && implementation == null) {
            return rejected(
                "implementation",
                "NO_IMPLEMENTATION",
                "The method is abstract, native, or has no DEX code item required by the instruction constraints.",
                checksPassed,
            )
        }

        val instructions = if (implementation == null) {
            emptyList()
        } else {
            readInstructions(candidate.classDef, method, implementation.instructions)
        }

        request.strings?.let { expectedStrings ->
            val constStrings = instructions.mapNotNull(::constString)
            val missing = missingLegacyString(expectedStrings, constStrings)
            if (missing != null) {
                return rejected(
                    "strings",
                    "MISSING_STRING",
                    "No const-string literal contains '$missing'.",
                    checksPassed,
                )
            }
            checksPassed++
        }

        val filterResult = if (normalized.filters.isEmpty()) {
            null
        } else {
            matchFilters(method, instructions, normalized.filters)
        }
        if (normalized.filters.isNotEmpty() && filterResult?.matches == null) {
            val failedIndex = filterResult?.failedFilterIndex ?: 0
            return rejected(
                "filters[$failedIndex]",
                "FILTER_SEQUENCE_MISMATCH",
                filterResult?.detail ?: "The ordered instruction filter sequence was not found.",
                checksPassed + failedIndex,
            )
        }
        if (normalized.filters.isNotEmpty()) checksPassed++

        val codeUnits = instructions.sumCodeUnits()
        return Evaluation(
            match = Match(
                classDescriptor = candidate.classDef.type,
                methodSignature = candidate.methodSignature,
                accessFlags = accessFlagNames(method),
                codeUnits = codeUnits,
                matchedFilters = filterResult?.matches.orEmpty(),
            ),
            failure = null,
        )
    }

    private fun rejected(
        failedCheck: String,
        reason: String,
        detail: String,
        checksPassed: Int,
    ): Evaluation = Evaluation(
        match = null,
        failure = Failure(failedCheck, reason, detail, checksPassed),
    )

    private fun candidatePool(
        loadedApk: DexRepository.LoadedApk,
        request: Request,
        normalized: NormalizedRequest,
    ): CandidatePool {
        val classes = selectClasses(loadedApk.classes, request.definingClass)
        val anchors = anchorQueries(request, normalized)

        if (anchors.isEmpty()) {
            return CandidatePool(allCandidates(classes), pruned = false)
        }

        var indexedKeys: Set<String>? = null
        for (anchor in anchors) {
            val anchorMatches = if (anchor.contains && anchor.kind == AnchorKind.STRING) {
                loadedApk.anchorIndex.matchesContaining(anchor.value)
            } else {
                loadedApk.anchorIndex.matches(anchor.kind, anchor.value)
            }
            val keys = anchorMatches
                .asSequence()
                .map { "${it.classDescriptor}\u0000${it.method}" }
                .toSet()
            indexedKeys = if (indexedKeys == null) keys else indexedKeys!!.intersect(keys)
            if (indexedKeys!!.isEmpty()) break
        }

        val keys = indexedKeys.orEmpty()
        val candidates = classes
            .asSequence()
            .sortedBy { it.type }
            .flatMap { classDef ->
                classDef.methods
                    .asSequence()
                    .sortedBy { canonicalMethodSignature(it) }
                    .map { method -> Candidate(classDef, method, canonicalMethodSignature(method)) }
            }
            .filter { it.key in keys }
            .toList()

        return CandidatePool(candidates, pruned = true)
    }

    private data class AnchorQuery(
        val kind: AnchorKind,
        val value: String,
        val contains: Boolean = false,
    )

    private fun anchorQueries(request: Request, normalized: NormalizedRequest): List<AnchorQuery> {
        val queries = ArrayList<AnchorQuery>()

        request.strings.orEmpty().forEach { string ->
            queries += AnchorQuery(AnchorKind.STRING, string, contains = true)
        }

        normalized.filters.forEach { filter ->
            filter.literal?.let { literal ->
                if (literal in Int.MIN_VALUE.toLong()..UINT32_MAX) {
                    queries += AnchorQuery(AnchorKind.INTEGER, literal.toString())
                }
            }
            filter.string?.let { string ->
                queries += AnchorQuery(AnchorKind.STRING, string)
            }
        }
        return queries.distinct()
    }

    private fun selectClasses(classes: List<ClassDef>, definingClass: String?): List<ClassDef> {
        if (definingClass == null) return classes

        // An exact descriptor is the common stable-owner case. Restricting the
        // class set before method traversal avoids scanning unrelated classes.
        if (isExactClassDescriptor(definingClass)) {
            return classes.filter { it.type == definingClass }
        }

        return classes.filter { matchesTypeDeclaration(it.type, definingClass) }
    }

    private fun allCandidates(classes: List<ClassDef>): List<Candidate> = classes
        .asSequence()
        .sortedBy { it.type }
        .flatMap { classDef ->
            classDef.methods
                .asSequence()
                .sortedBy { canonicalMethodSignature(it) }
                .map { method -> Candidate(classDef, method, canonicalMethodSignature(method)) }
        }
        .toList()

    private fun matchFilters(
        method: Method,
        instructions: List<LocatedInstruction>,
        filters: List<NormalizedFilter>,
    ): FilterSequenceResult {
        if (filters.isEmpty()) return FilterSequenceResult(emptyList(), null, null)

        val lastMethodIndex = instructions.lastIndex
        var firstInstructionIndex = 0
        var lastMatchIndex = -1
        var lastFailedFilterIndex: Int? = null
        var lastFailureDetail: String? = null

        firstFilterLoop@ while (true) {
            var firstFilterIndex = -1
            var subIndex = firstInstructionIndex
            val matched = ArrayList<MatchedFilter>(filters.size)

            for (filterIndex in filters.indices) {
                val filter = filters[filterIndex]
                var instructionMatched = false

                while (subIndex <= lastMethodIndex && isLocationValid(filter.location, lastMatchIndex, subIndex)) {
                    val located = instructions[subIndex]
                    if (matchesFilter(method, located.instruction, filter)) {
                        lastMatchIndex = subIndex
                        if (filterIndex == 0) firstFilterIndex = subIndex
                        matched += located.toMatchedFilter(filterIndex)
                        instructionMatched = true
                        subIndex++
                        break
                    }
                    subIndex++
                }

                if (!instructionMatched) {
                    lastFailedFilterIndex = filterIndex
                    lastFailureDetail = "Filter $filterIndex did not match after the preceding filter within its '${locationName(filter.location)}' constraint."
                    if (filterIndex == 0) {
                        return FilterSequenceResult(null, lastFailedFilterIndex, lastFailureDetail)
                    }
                    if (filter.location.kind == LocationKind.ANYWHERE) {
                        return FilterSequenceResult(null, lastFailedFilterIndex, lastFailureDetail)
                    }

                    // This mirrors Fingerprint.matchFilters: bounded locations
                    // can cause the matcher to retry from the next occurrence
                    // of the first filter, while an unconstrained later filter
                    // ends the search immediately.
                    firstInstructionIndex = firstFilterIndex + 1
                    lastMatchIndex = -1
                    continue@firstFilterLoop
                }
            }

            return FilterSequenceResult(matched, null, null)
        }
    }

    private fun isLocationValid(location: Location, previousIndex: Int, currentIndex: Int): Boolean = when (location.kind) {
        LocationKind.ANYWHERE -> true
        LocationKind.FIRST -> previousIndex < 0 && currentIndex == 0
        LocationKind.IMMEDIATELY -> previousIndex >= 0 && currentIndex - previousIndex - 1 == 0
        LocationKind.WITHIN -> currentIndex - previousIndex - 1 <= location.distance
    }

    private fun locationName(location: Location): String = when (location.kind) {
        LocationKind.ANYWHERE -> ANYWHERE_NAME
        LocationKind.IMMEDIATELY -> IMMEDIATELY_NAME
        LocationKind.FIRST -> FIRST_NAME
        LocationKind.WITHIN -> "$WITHIN_PREFIX${location.distance}"
    }

    private fun matchesFilter(
        enclosingMethod: Method,
        instruction: Instruction,
        filter: NormalizedFilter,
    ): Boolean {
        if (filter.opcode != null && normalizedOpcode(instruction) != filter.opcode) return false

        if (filter.string != null) {
            if (normalizedOpcode(instruction) !in setOf(CONST_STRING, CONST_STRING_JUMBO)) return false
            val string = (instruction as? ReferenceInstruction)?.reference as? StringReference ?: return false
            if (string.string != filter.string) return false
        }

        if (filter.literal != null && !matchesLiteral(instruction, filter.literal)) return false

        if (filter.methodCall != null) {
            val reference = (instruction as? ReferenceInstruction)?.reference as? MethodReference ?: return false
            if (!methodReferenceSignature(reference).contains(filter.methodCall)) return false
        }

        if (filter.fieldAccess != null) {
            val reference = (instruction as? ReferenceInstruction)?.reference as? FieldReference ?: return false
            if (!fieldReferenceSignature(reference).contains(filter.fieldAccess)) return false
        }

        // Keep the enclosing method parameter in the signature to mirror the
        // Method-based fingerprint filters and future reference checks
        // explicit, even though the current request fields are reference text.
        @Suppress("UNUSED_VARIABLE")
        val ignoredEnclosingMethod = enclosingMethod
        return true
    }

    private fun normalizeRequest(request: Request): NormalizedRequest {
        if (request.apks.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "Provide apk or apks with at least one APK path.",
                recovery = "Provide one explicit path in apk, or up to $MAX_APKS paths in apks.",
            )
        }
        if (request.apks.size > MAX_APKS) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "At most $MAX_APKS APKs may be evaluated in one dry_run_fingerprint call.",
                recovery = "Split the request into calls containing no more than $MAX_APKS APK paths.",
            )
        }
        if (request.apks.any { it.isEmpty() }) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "APK paths must be non-empty.",
                recovery = "Provide explicit absolute or relative APK paths.",
            )
        }
        if (request.limit !in 1..MAX_LIMIT) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a bounded limit in the documented range.",
            )
        }
        request.definingClass?.let { if (it.isEmpty()) invalid("defining_class must be non-empty when provided.") }
        request.name?.let { if (it.isEmpty()) invalid("name must be non-empty when provided.") }
        if (
            request.definingClass == null &&
            request.name == null &&
            request.accessFlags == null &&
            request.returnType == null &&
            request.parameters == null &&
            request.strings.isNullOrEmpty() &&
            request.filters.isNullOrEmpty()
        ) {
            invalid("At least one fingerprint field must be provided.")
        }
        request.returnType?.let { expected ->
            if (expected.isEmpty() || (expected != ANY_OBJECT && !isTypeDescriptor(expected, allowVoid = true))) {
                invalid("return_type must be a valid descriptor or 'L' for any object.")
            }
        }

        request.accessFlags?.let { flags ->
            if (flags.isEmpty()) invalid("access_flags must contain at least one flag when provided.")
            if (flags.any(String::isEmpty)) invalid("access_flags entries must be non-empty strings.")
        }
        val accessMask = request.accessFlags?.fold(0) { mask, value ->
            val flag = accessFlag(value)
            mask or flag.value
        }

        request.parameters?.forEachIndexed { index, parameter ->
            if (parameter.isEmpty()) invalid("parameters[$index] must be a non-empty descriptor or wildcard.")
            if (parameter !in PARAMETER_WILDCARDS && parameter != ANY_OBJECT && !isTypeDescriptor(parameter, allowVoid = false)) {
                invalid("parameters[$index] must be a valid descriptor, 'L', '*', or '?'.")
            }
        }
        request.strings?.forEachIndexed { index, string ->
            if (string.isEmpty()) invalid("strings[$index] must be non-empty.")
            if (string.length > MAX_STRING_LENGTH) invalid("strings[$index] exceeds the $MAX_STRING_LENGTH character limit.")
        }

        val filters = request.filters?.mapIndexed { index, filter -> normalizeFilter(index, filter) }.orEmpty()
        if (request.filters != null && filters.isEmpty()) invalid("filters must contain at least one instruction filter when provided.")

        return NormalizedRequest(accessMask = accessMask, filters = filters)
    }

    private fun normalizeFilter(index: Int, filter: Filter): NormalizedFilter {
        val hasMatchProperty = filter.opcode != null ||
            filter.string != null ||
            filter.literal != null ||
            filter.methodCall != null ||
            filter.fieldAccess != null
        if (!hasMatchProperty) invalid("filters[$index] must define opcode, string, literal, method_call, or field_access.")

        val opcode = filter.opcode?.let { raw ->
            if (raw.isEmpty()) invalid("filters[$index].opcode must be non-empty.")
            val normalized = normalizeOpcode(raw)
            if (com.android.tools.smali.dexlib2.Opcode.values().none { normalizeOpcode(it.name) == normalized }) {
                invalid("Unknown opcode '${filter.opcode}' in filters[$index].")
            }
            normalized
        }
        filter.string?.let { if (it.isEmpty()) invalid("filters[$index].string must be non-empty.") }
        filter.methodCall?.let { if (it.isEmpty()) invalid("filters[$index].method_call must be non-empty.") }
        filter.fieldAccess?.let { if (it.isEmpty()) invalid("filters[$index].field_access must be non-empty.") }

        val location = parseLocation(index, filter.location)
        if (location.kind == LocationKind.FIRST && index != 0) {
            invalid("filters[$index] uses location 'first', which is valid only for the first filter.")
        }
        if (location.kind == LocationKind.IMMEDIATELY && index == 0) {
            invalid("filters[0] cannot use location 'immediately' without a preceding filter.")
        }

        return NormalizedFilter(
            opcode = opcode,
            string = filter.string,
            literal = filter.literal?.let { parseLiteral(index, it) },
            methodCall = filter.methodCall,
            fieldAccess = filter.fieldAccess,
            location = location,
        )
    }

    private fun parseLocation(index: Int, raw: String?): Location {
        val location = raw ?: ANYWHERE_NAME
        return when {
            location == ANYWHERE_NAME -> Location(LocationKind.ANYWHERE)
            location == IMMEDIATELY_NAME -> Location(LocationKind.IMMEDIATELY)
            location == FIRST_NAME -> Location(LocationKind.FIRST)
            location.startsWith(WITHIN_PREFIX) -> {
                val value = location.removePrefix(WITHIN_PREFIX)
                val distance = value.toIntOrNull()
                if (value.isEmpty() || distance == null || distance < 0) {
                    invalid("filters[$index].location must be anywhere, immediately, first, or within:N with a non-negative N.")
                }
                Location(LocationKind.WITHIN, distance ?: 0)
            }
            else -> invalid("filters[$index].location must be anywhere, immediately, first, or within:N with a non-negative N.")
        }
    }

    private fun parseLiteral(index: Int, value: Any): Long {
        val parsed = when (value) {
            is Byte, is Short, is Int, is Long -> (value as Number).toLong()
            is Float -> if (value.isFinite() && value.toLong().toFloat() == value) value.toLong() else null
            is Double -> if (value.isFinite() && value.toLong().toDouble() == value) value.toLong() else null
            is Number -> value.toString().toLongOrNull()
            is String -> parseLiteralString(value)
            else -> null
        }
        return parsed ?: invalid(
            "filters[$index].literal must be an integer or hexadecimal literal such as 1337 or 0x7f1402dc.",
        )
    }

    private fun parseLiteralString(value: String): Long? {
        val text = value.trim()
        if (text.isEmpty()) return null
        val negativeHex = text.startsWith("-0x", ignoreCase = true)
        val positiveHex = text.startsWith("0x", ignoreCase = true)
        val bareHex = text.length == 8 && text.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }
        return when {
            negativeHex -> text.substring(3).toLongOrNull(16)?.let { -it }
            positiveHex -> text.substring(2).toLongOrNull(16)
            bareHex -> text.toLongOrNull(16)
            else -> text.toLongOrNull()
        }
    }

    private fun matchesLiteral(instruction: Instruction, query: Long): Boolean {
        val actual = literalValue(instruction) ?: return false
        return actual in V3PoolCodec.integerAliases(query)
    }

    private fun accessFlag(value: String): AccessFlags {
        val normalized = value.trim().uppercase(Locale.ROOT).replace('-', '_').replace(' ', '_')
        return AccessFlags.values().firstOrNull { it.name == normalized }
            ?: invalid("Unknown access flag '$value'.")
    }

    private fun buildDiagnostics(
        apk: String,
        cardinality: String,
        matchCount: Int,
        candidateCount: Int,
        candidatePruned: Boolean,
        failures: List<CandidateDiagnostic>,
        rejectionCounts: Map<String, Int>,
        matches: List<Match>,
        request: Request,
    ): Diagnostics {
        val summary = when (cardinality) {
            NO_MATCH -> "No methods in '$apk' matched the fingerprint."
            else -> "${matchCount} methods in '$apk' matched the fingerprint; cardinality is ambiguous."
        }
        val top = if (cardinality == MATCH_AMBIGUOUS) {
            (
                matches.take(MAX_DIAGNOSTIC_CANDIDATES).map { match ->
                    CandidateDiagnostic(
                        classDescriptor = match.classDescriptor,
                        methodSignature = match.methodSignature,
                        checksPassed = fingerprintCheckCount(request),
                        failedCheck = null,
                        reason = "MATCHED",
                        detail = "Matched every fingerprint constraint; add a stable class, signature, or ordered filter anchor.",
                    )
                } + failures.sortedWith(failureComparator()).take(MAX_DIAGNOSTIC_CANDIDATES)
            ).take(MAX_DIAGNOSTIC_CANDIDATES)
        } else {
            failures.sortedWith(failureComparator()).take(MAX_DIAGNOSTIC_CANDIDATES)
        }

        val recovery = when {
            candidateCount == 0 -> "Relax or correct the fingerprint anchors, then use search_anchors to confirm the exact literal, class, or reference in '$apk'."
            cardinality == MATCH_AMBIGUOUS -> "Add the smallest stable constraint that separates the listed matches, then rerun dry_run_fingerprint across all target APKs."
            failures.any { it.reason == "BYTECODE_AMBIGUOUS" } -> "Use a readable APK with verifiable dexlib2 instruction widths; do not rely on guessed opcode offsets."
            else -> "Review the top candidate rejection reasons and adjust only the failed fingerprint constraint before retrying."
        }
        val boundedRejectionCounts = LinkedHashMap(rejectionCounts)

        return Diagnostics(
            summary = summary,
            candidateCount = candidateCount,
            candidatePruned = candidatePruned,
            rejectionSummary = boundedRejectionCounts.entries
                .sortedBy { it.key }
                .map { Rejection(it.key, it.value) },
            topCandidates = top.distinctBy { "${it.classDescriptor}\u0000${it.methodSignature}\u0000${it.reason}" },
            recovery = recovery,
        )
    }

    private fun failureComparator(): Comparator<CandidateDiagnostic> = compareByDescending<CandidateDiagnostic> { it.checksPassed }
        .thenBy { it.classDescriptor }
        .thenBy { it.methodSignature }

    private fun fingerprintCheckCount(request: Request): Int = listOfNotNull(
        request.name,
        request.definingClass,
        request.returnType,
        request.accessFlags,
        request.parameters,
        request.strings,
        request.filters,
    ).size

    private fun readInstructions(
        classDef: ClassDef,
        method: Method,
        source: Iterable<Instruction>,
    ): List<LocatedInstruction> {
        val result = ArrayList<LocatedInstruction>()
        var codeOffset = 0
        var index = 0
        try {
            for (instruction in source) {
                if (instruction is UnknownInstruction) {
                    throw BytecodeAmbiguity("Unknown opcode in ${classDef.type}->${canonicalMethodSignature(method)} at instruction $index.")
                }
                val width = instruction.codeUnits
                if (width <= 0) {
                    throw BytecodeAmbiguity("Could not verify opcode width $width in ${classDef.type}->${canonicalMethodSignature(method)} at instruction $index.")
                }
                result += LocatedInstruction(index, codeOffset, instruction, width)
                codeOffset = Math.addExact(codeOffset, width)
                index = Math.addExact(index, 1)
            }
        } catch (ambiguity: BytecodeAmbiguity) {
            throw ambiguity
        } catch (error: ArithmeticException) {
            throw BytecodeAmbiguity("Instruction offset overflowed in ${classDef.type}->${canonicalMethodSignature(method)}.", error)
        } catch (error: RuntimeException) {
            throw BytecodeAmbiguity("Could not walk ${classDef.type}->${canonicalMethodSignature(method)}: ${safeMessage(error)}", error)
        }
        return result
    }

    private fun List<LocatedInstruction>.sumCodeUnits(): Int {
        var total = 0
        for (instruction in this) total = Math.addExact(total, instruction.codeUnits)
        return total
    }

    private fun LocatedInstruction.toMatchedFilter(filterIndex: Int): MatchedFilter = MatchedFilter(
        filterIndex = filterIndex,
        instructionIndex = index,
        codeOffset = codeOffset,
        opcode = normalizedOpcode(instruction),
        instruction = safeInstructionText(this),
    )

    private fun constString(located: LocatedInstruction): String? {
        if (normalizedOpcode(located.instruction) !in setOf(CONST_STRING, CONST_STRING_JUMBO)) return null
        return ((located.instruction as? ReferenceInstruction)?.reference as? StringReference)?.string
    }

    private fun missingLegacyString(expected: List<String>, actual: List<String>): String? {
        val remaining = expected.toMutableList()
        actual.forEach { value ->
            val index = remaining.indexOfFirst { expectedValue -> value.contains(expectedValue) }
            if (index >= 0) remaining.removeAt(index)
        }
        return remaining.firstOrNull()
    }

    private fun literalValue(instruction: Instruction): Long? {
        val opcode = instruction.opcode.name.uppercase(Locale.ROOT).replace('-', '_')
        if (instruction is WideLiteralInstruction && opcode.startsWith("CONST_WIDE")) return instruction.wideLiteral
        if (instruction is NarrowLiteralInstruction) return instruction.narrowLiteral.toLong()
        return (instruction as? WideLiteralInstruction)?.wideLiteral
    }

    private fun matchesTypeDeclaration(target: String, declaration: String): Boolean = when {
        declaration.length == 1 && declaration in PRIMITIVE_DESCRIPTORS -> target == declaration
        declaration.startsWith('L') && declaration.endsWith(';') -> target == declaration
        declaration.startsWith('L') -> target.startsWith(declaration)
        declaration.endsWith(';') -> target.endsWith(declaration)
        declaration.startsWith('[') -> if (declaration.endsWith(';')) target == declaration else target.startsWith(declaration)
        else -> target.contains(declaration)
    }

    private fun matchesReturnType(actual: String, expected: String): Boolean = when {
        expected == ANY_OBJECT -> actual.startsWith('L') && actual.endsWith(';')
        else -> matchesTypeDeclaration(actual, expected)
    }

    private fun parametersMatch(actual: List<String>, expected: List<String>): Boolean {
        if (actual.size != expected.size) return false
        return actual.indices.all { index ->
            val requested = expected[index]
            when {
                requested in PARAMETER_WILDCARDS -> true
                requested == ANY_OBJECT -> actual[index].startsWith('L') && actual[index].endsWith(';')
                else -> matchesTypeDeclaration(actual[index], requested)
            }
        }
    }

    private fun isTypeDescriptor(value: String, allowVoid: Boolean): Boolean {
        if (value.length == 1) {
            val primitiveDescriptors = if (allowVoid) PRIMITIVE_DESCRIPTORS else PRIMITIVE_DESCRIPTORS.filter { it != 'V' }
            return value[0] in primitiveDescriptors
        }
        if (value.startsWith('[')) return value.length > 1 && isTypeDescriptor(value.substring(1), allowVoid = false)
        return value.startsWith('L') && value.endsWith(';') && value.length > 2 && !value.substring(1, value.length - 1).contains(';')
    }

    private fun isExactClassDescriptor(value: String): Boolean = value.startsWith('L') && value.endsWith(';')

    private fun normalizedOpcode(instruction: Instruction): String = normalizeOpcode(instruction.opcode.name)

    private fun normalizeOpcode(value: String): String = value
        .trim()
        .uppercase(Locale.ROOT)
        .replace('/', '_')
        .replace('-', '_')

    private fun methodReferenceSignature(reference: MethodReference): String =
        "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "")})${reference.returnType}"

    private fun fieldReferenceSignature(reference: FieldReference): String =
        "${reference.definingClass}->${reference.name}:${reference.type}"

    private fun canonicalMethodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "")})${method.returnType}"

    private fun accessFlagNames(method: Method): List<String> = AccessFlags
        .getAccessFlagsForMethod(method.accessFlags)
        .map { it.name.lowercase(Locale.ROOT) }

    private fun safeInstructionText(located: LocatedInstruction): String = try {
        val instruction = located.instruction
        val operands = ArrayList<String>()
        when (instruction) {
            is RegisterRangeInstruction -> {
                val count = instruction.getRegisterCount()
                operands += "{v${instruction.startRegister} .. v${instruction.startRegister + count - 1}}"
            }
            is FiveRegisterInstruction -> {
                val count = instruction.getRegisterCount()
                listOf(
                    instruction.registerC,
                    instruction.registerD,
                    instruction.registerE,
                    instruction.registerF,
                    instruction.registerG,
                ).take(count).forEach { register -> operands += "v$register" }
            }
            is ThreeRegisterInstruction -> {
                operands += "v${instruction.registerA}"
                operands += "v${instruction.registerB}"
                operands += "v${instruction.registerC}"
            }
            is TwoRegisterInstruction -> {
                operands += "v${instruction.registerA}"
                operands += "v${instruction.registerB}"
            }
            is OneRegisterInstruction -> operands += "v${instruction.registerA}"
        }

        literalValue(instruction)?.let { literal ->
            operands += if (literal in Int.MIN_VALUE.toLong()..UINT32_MAX) {
                "0x%08x".format(Locale.ROOT, literal and UINT32_MAX)
            } else {
                "0x%016x".format(Locale.ROOT, literal)
            }
        }
        (instruction as? ReferenceInstruction)?.reference?.let { reference ->
            operands += when (reference) {
                is StringReference -> "\"${reference.string}\""
                is TypeReference -> reference.type
                is FieldReference -> ReferenceUtil.getFieldDescriptor(reference)
                is MethodReference -> ReferenceUtil.getMethodDescriptor(reference)
                else -> reference.toString()
            }
        }

        val opcode = instruction.opcode.name.lowercase(Locale.ROOT)
        (if (operands.isEmpty()) opcode else "$opcode ${operands.joinToString(", ")}")
            .take(MAX_INSTRUCTION_LENGTH)
    } catch (error: RuntimeException) {
        throw BytecodeAmbiguity("Could not render ${normalizedOpcode(located.instruction)} at code offset ${located.codeOffset}.", error)
    }

    private fun invalid(message: String): Nothing = throw failure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = "Correct the dry_run_fingerprint arguments using the documented schema, then retry.",
    )

    private fun failure(code: String, message: String, recovery: String): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = recovery,
        retryable = false,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    companion object {
        const val DEFAULT_LIMIT = 10
        const val MAX_LIMIT = 100
        const val MAX_APKS = 5
        const val MAX_DIAGNOSTIC_CANDIDATES = 10
        const val MAX_STRING_LENGTH = 512
        const val MAX_INSTRUCTION_LENGTH = 500
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val UINT32_MAX = 0xffff_ffffL
        private const val ANY_OBJECT = "L"
        private const val ANYWHERE_NAME = "anywhere"
        private const val IMMEDIATELY_NAME = "immediately"
        private const val FIRST_NAME = "first"
        private const val WITHIN_PREFIX = "within:"
        private const val CONST_STRING = "CONST_STRING"
        private const val CONST_STRING_JUMBO = "CONST_STRING_JUMBO"
        private val PRIMITIVE_DESCRIPTORS = "BCDFIJSVZ"
        private val PARAMETER_WILDCARDS = setOf("*", "?")
        private const val NO_MATCH = "NO_MATCH"
        private const val MATCH_UNIQUE = "MATCH_UNIQUE"
        private const val MATCH_AMBIGUOUS = "MATCH_AMBIGUOUS"
    }
}
