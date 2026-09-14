package app.dexscope.analysis

import java.util.Locale
import java.util.LinkedHashMap

/**
 * Checks whether a bytecode anchor, including a method prefix, resolves to one
 * method in each explicitly requested APK and reports how the resolved
 * coordinates change.
 *
 * The APK list is deliberately part of the request contract. Each entry is an
 * explicit path and is resolved independently; no implicit request set is
 * consulted.
 */
class CheckAnchorStability(
    private val dexRepository: DexRepository,
) {
    companion object {
        const val MAX_APKS = 10
        const val MAX_AMBIGUOUS_TARGETS = 3
        private const val MAX_DIAGNOSTIC_VALUE_LENGTH = 256
    }

    enum class Kind {
        STRING,
        TYPE,
        METHOD,
        INTEGER,
        ;

        companion object {
            fun parse(raw: String): Kind = when (raw.uppercase(Locale.ROOT)) {
                "STRING" -> STRING
                "TYPE" -> TYPE
                "METHOD" -> METHOD
                "INTEGER", "RESOURCE_ID" -> INTEGER
                else -> throw DexAnalysisFailure(
                    code = "INVALID_ARGUMENT",
                    message = "kind '$raw' is invalid.",
                    recovery = "Use STRING, TYPE, METHOD, INTEGER, or resource_id.",
                    retryable = false,
                )
            }
        }
    }

    enum class OverallStatus {
        ALL_STABLE,
        PARTIAL_MATCH,
        AMBIGUOUS,
        NOT_FOUND,
    }

    enum class ApkStatus {
        STABLE,
        NOT_FOUND,
        AMBIGUOUS,
    }

    enum class Stability {
        IDENTICAL,
        SHIFTED,
        DIVERGENT,
        N_A,
    }

    data class Request(
        val apks: List<String>,
        val kind: Kind,
        val anchor: String,
        val packageFilter: String? = null,
    )

    data class StabilityResult(
        val summary: Map<String, Any?>,
        val results: List<Map<String, Any?>>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf<String, Any?>().apply {
            putAll(summary)
            put("results", results)
        }
    }

    private data class TargetCoordinate(
        val classDescriptor: String,
        val methodSignature: String,
        val codeOffset: Int,
        val opcode: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "class_descriptor" to classDescriptor,
            "method_signature" to methodSignature,
            "code_offset" to codeOffset,
            "opcode" to opcode,
        )
    }

    private data class Diagnostics(
        val reason: String,
        val recovery: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "reason" to reason,
            "recovery" to recovery,
        )
    }

    /**
     * Resolves [request] sequentially so only the requested APKs are loaded.
     */
    fun check(request: Request): StabilityResult {
        validateRequest(request)

        val packagePrefix = normalizePackageFilter(request.packageFilter)
        val diagnosticAnchor = diagnosticValue(request.anchor)
        val resultMaps = ArrayList<Map<String, Any?>>(request.apks.size)
        val statuses = ArrayList<ApkStatus>(request.apks.size)
        val stableTargets = ArrayList<TargetCoordinate>(request.apks.size)

        for (apk in request.apks) {
            val anchorKind = request.kind.toAnchorKind()
            val scope = SqliteIndexStore.Scope.forAnchor(anchorKind)
            val uniqueMatches = try {
                dexRepository.persistentIndex.withCompletedScopeOrElse(
                    apk = apk,
                    scope = scope,
                    indexed = { index ->
                        val byMethod = LinkedHashMap<String, TargetCoordinate>()
                        index.forEachAnchor(
                            kind = anchorKind,
                            anchor = request.anchor,
                            packagePrefix = packagePrefix,
                        ) { match ->
                            byMethod.putIfAbsent("${match.classDescriptor}\u0000${match.method}", match.toTargetCoordinate())
                        }
                        byMethod.values.toList()
                    },
                    fallback = {
                        val loadedApk = dexRepository.load(apk)
                        val byMethod = LinkedHashMap<String, TargetCoordinate>()
                        loadedApk.anchorIndex.matches(anchorKind, request.anchor, packagePrefix).forEach { match ->
                            byMethod.putIfAbsent("${match.classDescriptor}\u0000${match.method}", match.toTargetCoordinate())
                        }
                        byMethod.values.toList()
                    },
                )
            } finally {
                if (request.apks.size > 1) dexRepository.clearCache()
            }

            when {
                uniqueMatches.isEmpty() -> {
                    val diagnostics = Diagnostics(
                        reason = "Anchor '$diagnosticAnchor' was not found in APK '$apk'.",
                        recovery = notFoundRecovery(request),
                    )
                    statuses += ApkStatus.NOT_FOUND
                    resultMaps += apkResultMap(
                        apk = apk,
                        status = ApkStatus.NOT_FOUND,
                        matchCount = 0,
                        target = null,
                        ambiguousTargets = null,
                        diagnostics = diagnostics,
                    )
                }

                uniqueMatches.size == 1 -> {
                    val target = uniqueMatches.first()
                    statuses += ApkStatus.STABLE
                    stableTargets += target
                    resultMaps += apkResultMap(
                        apk = apk,
                        status = ApkStatus.STABLE,
                        matchCount = 1,
                        target = target,
                        ambiguousTargets = null,
                        diagnostics = null,
                    )
                }

                else -> {
                    val diagnostics = Diagnostics(
                        reason = "Anchor '$diagnosticAnchor' matches ${uniqueMatches.size} distinct methods in APK '$apk', violating 1:1 cardinality.",
                        recovery = "Narrow the search with package_filter or use a more specific anchor and fingerprint filters.",
                    )
                    statuses += ApkStatus.AMBIGUOUS
                    resultMaps += apkResultMap(
                        apk = apk,
                        status = ApkStatus.AMBIGUOUS,
                        matchCount = uniqueMatches.size,
                        target = null,
                        ambiguousTargets = uniqueMatches
                            .take(MAX_AMBIGUOUS_TARGETS)
                            .map { it },
                        diagnostics = diagnostics,
                    )
                }
            }
        }

        val stableCount = statuses.count { it == ApkStatus.STABLE }
        val matchedCount = statuses.count { it != ApkStatus.NOT_FOUND }
        val overallStatus = when {
            statuses.all { it == ApkStatus.STABLE } -> OverallStatus.ALL_STABLE
            statuses.all { it == ApkStatus.NOT_FOUND } -> OverallStatus.NOT_FOUND
            statuses.any { it == ApkStatus.AMBIGUOUS } -> OverallStatus.AMBIGUOUS
            else -> OverallStatus.PARTIAL_MATCH
        }

        val classStability = determineStability(
            targets = stableTargets,
            coordinate = TargetCoordinate::classDescriptor,
            companionCoordinate = TargetCoordinate::methodSignature,
        )
        val methodStability = determineStability(
            targets = stableTargets,
            coordinate = TargetCoordinate::methodSignature,
            companionCoordinate = TargetCoordinate::classDescriptor,
        )

        val summary = linkedMapOf<String, Any?>(
            "overall_status" to overallStatus.name,
            "total_apks" to request.apks.size,
            "stable_apks" to stableCount,
            "matched_apks" to matchedCount,
            "class_stability" to classStability.name,
            "method_stability" to methodStability.name,
        )

        return StabilityResult(summary = summary, results = resultMaps)
    }

    private fun validateRequest(request: Request) {
        if (request.apks.isEmpty()) {
            throw invalidArgument(
                message = "apks must contain at least one APK path.",
                recovery = "Provide an explicit list containing 1 to $MAX_APKS readable APK paths.",
            )
        }
        if (request.apks.size > MAX_APKS) {
            throw invalidArgument(
                message = "apks contains ${request.apks.size} APKs, exceeding the maximum of $MAX_APKS.",
                recovery = "Provide at most $MAX_APKS APK paths in one request.",
            )
        }
        if (request.apks.any { it.isBlank() }) {
            throw invalidArgument(
                message = "Every apks entry must be a non-empty APK path.",
                recovery = "Provide exact, non-empty absolute or relative APK paths.",
            )
        }

        val normalizedPaths = request.apks.map(dexRepository::normalizeApkPath)
        val duplicatePath = normalizedPaths
            .groupingBy { it }
            .eachCount()
            .entries
            .firstOrNull { it.value > 1 }
            ?.key
        if (duplicatePath != null) {
            val duplicate = request.apks[normalizedPaths.indexOf(duplicatePath)]
            throw invalidArgument(
                message = "apks contains duplicate path '${diagnosticValue(duplicate)}'.",
                recovery = "Provide each APK path only once after normalization.",
            )
        }
        if (request.anchor.isBlank()) {
            throw invalidArgument(
                message = "anchor must be a non-empty string.",
                recovery = "Provide a non-empty string, descriptor, method reference, or integer anchor.",
            )
        }

    }

    private fun normalizePackageFilter(packageFilter: String?): String? {
        if (packageFilter == null) return null
        val normalized = packageFilter.removePrefix("L").trimEnd('/')
        if (normalized.isBlank()) {
            throw invalidArgument(
                message = "package_filter must identify a non-empty package prefix.",
                recovery = "Omit package_filter or provide a package such as com/example/.",
            )
        }
        return normalized
    }

    private fun notFoundRecovery(request: Request): String = if (request.packageFilter != null) {
        "Anchor was not found within package_filter '${diagnosticValue(request.packageFilter)}'. Try omitting package_filter to search all packages."
    } else {
        "Verify the anchor for this APK version, or resolve the current resource ID with resolve_resource if this is an integer/resource anchor."
    }

    private fun determineStability(
        targets: List<TargetCoordinate>,
        coordinate: (TargetCoordinate) -> String,
        companionCoordinate: (TargetCoordinate) -> String,
    ): Stability {
        if (targets.size < 2) return Stability.N_A

        val distinctCoordinates = targets.mapTo(HashSet(), coordinate)
        if (distinctCoordinates.size == 1) return Stability.IDENTICAL

        val distinctCompanionCoordinates = targets.mapTo(HashSet(), companionCoordinate)
        return if (distinctCompanionCoordinates.size == 1) {
            Stability.SHIFTED
        } else {
            Stability.DIVERGENT
        }
    }

    private fun apkResultMap(
        apk: String,
        status: ApkStatus,
        matchCount: Int,
        target: TargetCoordinate?,
        ambiguousTargets: List<TargetCoordinate>?,
        diagnostics: Diagnostics?,
    ): Map<String, Any?> = linkedMapOf(
        "apk" to apk,
        "status" to status.name,
        "match_count" to matchCount,
        "target" to target?.toMap(),
        "ambiguous_targets" to ambiguousTargets?.map(TargetCoordinate::toMap),
        "diagnostics" to diagnostics?.toMap(),
    )

    private fun SqliteIndexStore.AnchorRecord.toTargetCoordinate(): TargetCoordinate = TargetCoordinate(
        classDescriptor = classDescriptor,
        methodSignature = method,
        codeOffset = codeOffset,
        opcode = opcode,
    )

    private fun IndexedAnchorMatch.toTargetCoordinate(): TargetCoordinate = TargetCoordinate(
        classDescriptor = classDescriptor,
        methodSignature = method,
        codeOffset = codeOffset,
        opcode = opcode,
    )

    private fun Kind.toAnchorKind(): AnchorKind = when (this) {
        Kind.STRING -> AnchorKind.STRING
        Kind.TYPE -> AnchorKind.TYPE
        Kind.METHOD -> AnchorKind.METHOD
        Kind.INTEGER -> AnchorKind.INTEGER
    }

    private fun invalidArgument(
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = recovery,
        retryable = false,
        cause = cause,
    )

    private fun diagnosticValue(value: String): String =
        if (value.length <= MAX_DIAGNOSTIC_VALUE_LENGTH) value
        else value.take(MAX_DIAGNOSTIC_VALUE_LENGTH) + "…"
}
