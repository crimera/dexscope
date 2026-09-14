package app.dexscope.analysis

import com.reandroid.apk.ApkModule
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.model.ResourceEntry
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.Path
import java.util.LinkedHashMap
import java.util.Locale
import java.util.regex.PatternSyntaxException

/**
 * Resolves Android resources from the binary resources.arsc table in an APK.
 *
 * ARSCLib keeps resource values and configurations behind [ResourceEntry], so
 * this class can resolve names, IDs, and visible text without extracting the
 * APK or consulting decompiled resource files.
 */
class ResolveResource(
    private val apkPathResolver: ApkPathResolver = ApkPathResolver(),
    private val maxCachedApks: Int = configuredMaxCachedApks(),
) {
    /** Compatibility for callers that already share a [DexRepository] resolver. */
    constructor(
        dexRepository: DexRepository,
        maxCachedApks: Int = configuredMaxCachedApks(),
    ) : this(dexRepository.apkPathResolver, maxCachedApks)

    companion object {
        const val DEFAULT_LIMIT = 25
        const val MAX_LIMIT = 100
        const val DEFAULT_BY = "auto"
        const val DEFAULT_MATCH_MODE = "contains"
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val UINT32_MAX = 0xffff_ffffL
        private val AUTO_ID_PATTERN = Regex("(?i)^(?:0x[0-9a-f]{1,8}|[0-9a-f]{8})$")
        private val AUTO_NAME_PATTERN = Regex("^[a-zA-Z0-9_.]+$")
    }

    enum class By(val wireName: String) {
        AUTO("auto"),
        VALUE("value"),
        NAME("name"),
        ID("id"),
    }

    enum class MatchMode(val wireName: String) {
        CONTAINS("contains"),
        EXACT("exact"),
        PREFIX("prefix"),
        REGEX("regex"),
    }

    data class Request(
        val apk: String,
        val query: String,
        val by: By = By.AUTO,
        val matchMode: MatchMode = MatchMode.CONTAINS,
        val type: String? = null,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class BatchRequest(
        val apk: String,
        val queries: List<String>,
        val by: By = By.AUTO,
        val matchMode: MatchMode = MatchMode.EXACT,
        val type: String? = null,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class Resource(
        val hexId: String,
        val id: Int,
        val type: String,
        val name: String,
        val packageName: String,
        val values: List<String>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hex_id" to hexId,
            "id" to id,
            "type" to type,
            "name" to name,
            "package" to packageName,
            "values" to values,
        )
    }

    data class Result(
        val query: String,
        val by: By,
        val matchMode: MatchMode,
        val resources: List<Resource>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "query" to query,
            "by" to by.wireName,
            "match_mode" to matchMode.wireName,
            "resources" to resources.map { it.toMap() },
        )
    }

    data class BatchResult(
        val apk: String,
        val results: List<Resource>,
        val unmapped: List<String>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "results" to results.map { it.toMap() },
            "unmapped" to unmapped,
        )
    }

    private data class CachedTable(
        val module: ApkModule,
        val tableBlock: TableBlock,
    )

    private val logger = LoggerFactory.getLogger(ResolveResource::class.java)

    private val cache = object : LinkedHashMap<Path, CachedTable>(maxCachedApks, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Path, CachedTable>?): Boolean {
            if (size <= maxCachedApks) return false
            eldest?.value?.module?.let(::closeQuietly)
            return true
        }
    }

    init {
        require(maxCachedApks > 0) { "maxCachedApks must be positive" }
    }

    fun resolve(request: Request): Result {
        validateRequest(request)
        val tableBlock = loadTableBlock(request.apk)
        val resources = resolveQuery(
            tableBlock = tableBlock,
            apk = request.apk,
            query = request.query,
            by = request.by,
            matchMode = request.matchMode,
            type = request.type,
            limit = request.limit,
        )

        return Result(
            query = request.query,
            by = request.by,
            matchMode = request.matchMode,
            resources = resources,
        )
    }

    fun resolve(request: BatchRequest): BatchResult = resolveBatch(request)

    /**
     * Resolves every query against one loaded resources.arsc table. In
     * particular, this method deliberately loads the table before iterating
     * so a batch never reparses the APK for each query.
     */
    fun resolveBatch(request: BatchRequest): BatchResult {
        validateBatchRequest(request)
        val tableBlock = loadTableBlock(request.apk)
        val results = ArrayList<Resource>()
        val unmapped = ArrayList<String>()

        request.queries.forEach { query ->
            val resources = try {
                resolveQuery(
                    tableBlock = tableBlock,
                    apk = request.apk,
                    query = query,
                    by = request.by,
                    matchMode = request.matchMode,
                    type = request.type,
                    limit = request.limit,
                )
            } catch (error: DexAnalysisFailure) {
                if (error.code == "INVALID_RESOURCE_ID") {
                    emptyList()
                } else {
                    throw error
                }
            }

            if (resources.isEmpty()) {
                unmapped += query
            } else {
                results += resources
            }
        }

        return BatchResult(
            apk = request.apk,
            results = results,
            unmapped = unmapped,
        )
    }

    private fun resolveQuery(
        tableBlock: TableBlock,
        apk: String,
        query: String,
        by: By,
        matchMode: MatchMode,
        type: String?,
        limit: Int,
    ): List<Resource> {
        val effectiveBy = when (by) {
            By.AUTO -> detectBy(query)
            else -> by
        }
        val matcher = buildMatcher(query, matchMode)
        val request = Request(
            apk = apk,
            query = query,
            by = by,
            matchMode = matchMode,
            type = type,
            limit = limit,
        )

        return when (effectiveBy) {
            By.ID -> resolveById(tableBlock, request)
            By.NAME -> resolveByName(tableBlock, request, matcher)
            By.VALUE -> resolveByValue(tableBlock, request, matcher)
            By.AUTO -> error("AUTO must be resolved before searching")
        }
    }

    private fun resolveById(tableBlock: TableBlock, request: Request): List<Resource> {
        val resourceId = parseResourceId(request.query, request.apk)
        val entry = tableBlock.getResource(resourceId)
            ?: throw failure(
                code = "INVALID_RESOURCE_ID",
                message = "Resource ID '${request.query}' is not a valid 32-bit resource identifier in APK '${request.apk}'.",
                recovery = "Verify the hex ID or search by resource name instead.",
            )

        if (!matchesType(entry, request.type)) return emptyList()
        return listOf(toResource(entry, request.apk))
    }

    private fun resolveByName(
        tableBlock: TableBlock,
        request: Request,
        matcher: (String) -> Boolean,
    ): List<Resource> {
        val results = ArrayList<Resource>(request.limit)
        val entries = tableBlock.getResources()
        while (entries.hasNext() && results.size < request.limit) {
            val entry = entries.next()
            if (!matchesType(entry, request.type)) continue
            val name = entry.getName() ?: continue
            if (matcher(name)) {
                results += toResource(entry, request.apk)
            }
        }
        return results
    }

    private fun resolveByValue(
        tableBlock: TableBlock,
        request: Request,
        matcher: (String) -> Boolean,
    ): List<Resource> {
        val results = ArrayList<Resource>(request.limit)
        val entries = tableBlock.getResources()
        while (entries.hasNext() && results.size < request.limit) {
            val entry = entries.next()
            if (!matchesType(entry, request.type)) continue

            val matchedValues = LinkedHashSet<String>()
            val values = entry.getStringValues()
            while (values.hasNext()) {
                val value = values.next()
                if (value != null && matcher(value)) {
                    matchedValues += value
                }
            }

            if (matchedValues.isNotEmpty() && entry.getName() != null) {
                results += toResource(entry, request.apk, matchedValues.toList())
            }
        }
        return results
    }

    private fun toResource(entry: ResourceEntry, apk: String, values: List<String>? = null): Resource {
        val name = entry.getName()
            ?: throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Resource entry in APK '$apk' does not have a defined name.",
                recovery = "Replace or re-obtain the APK with a complete resources.arsc table.",
            )
        val type = entry.getType()
            ?: throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Resource '$name' in APK '$apk' does not have a defined type.",
                recovery = "Replace or re-obtain the APK with a complete resources.arsc table.",
            )

        return Resource(
            hexId = formatHexId(entry.getResourceId()),
            id = entry.getResourceId(),
            type = type,
            name = name,
            packageName = entry.getPackageName() ?: "",
            values = values ?: allStringValues(entry),
        )
    }

    private fun allStringValues(entry: ResourceEntry): List<String> {
        val values = LinkedHashSet<String>()
        val iterator = entry.getStringValues()
        while (iterator.hasNext()) {
            val value = iterator.next()
            if (value != null) values += value
        }
        return values.toList()
    }

    private fun matchesType(entry: ResourceEntry, requestedType: String?): Boolean =
        requestedType == null || requestedType.equals(entry.getType(), ignoreCase = true)

    private fun buildMatcher(query: String, matchMode: MatchMode): (String) -> Boolean {
        return when (matchMode) {
            MatchMode.CONTAINS -> { candidate: String ->
                candidate.lowercase(Locale.ROOT).contains(query.lowercase(Locale.ROOT))
            }
            MatchMode.EXACT -> { candidate: String ->
                candidate.lowercase(Locale.ROOT) == query.lowercase(Locale.ROOT)
            }
            MatchMode.PREFIX -> { candidate: String ->
                candidate.lowercase(Locale.ROOT).startsWith(query.lowercase(Locale.ROOT))
            }
            MatchMode.REGEX -> {
                val regex = try {
                    Regex(query, setOf(RegexOption.IGNORE_CASE))
                } catch (error: PatternSyntaxException) {
                    throw failure(
                        code = "INVALID_ARGUMENT",
                        message = "query is not a valid regular expression: ${safeMessage(error)}",
                        recovery = "Correct the regular expression or use contains, exact, or prefix matching.",
                        cause = error,
                    )
                }
                { candidate: String -> regex.containsMatchIn(candidate) }
            }
        }
    }

    private fun detectBy(query: String): By = when {
        query.startsWith("0x", ignoreCase = true) ||
            AUTO_ID_PATTERN.matches(query) ||
            query.toLongOrNull()?.let { it in Int.MIN_VALUE.toLong()..UINT32_MAX } == true -> By.ID
        AUTO_NAME_PATTERN.matches(query) -> By.NAME
        else -> By.VALUE
    }

    private fun parseResourceId(query: String, apk: String): Int {
        val isHex = query.startsWith("0x", ignoreCase = true) || query.matches(Regex("(?i)^[0-9a-f]{8}$"))
        val parsed = if (isHex) {
            val digits = query.removePrefix("0x").removePrefix("0X")
            if (digits.isEmpty() || !digits.matches(Regex("(?i)^[0-9a-f]+$"))) {
                null
            } else {
                digits.toLongOrNull(16)
            }
        } else {
            query.toLongOrNull()
        }

        if (parsed == null || parsed < Int.MIN_VALUE.toLong() || parsed > UINT32_MAX) {
            throw failure(
                code = "INVALID_RESOURCE_ID",
                message = "Resource ID '$query' is not a valid 32-bit resource identifier in APK '$apk'.",
                recovery = "Verify the hex ID or search by resource name instead.",
            )
        }
        return parsed.toInt()
    }

    @Synchronized
    private fun loadTableBlock(apk: String): TableBlock {
        val apkPath = apkPathResolver.resolve(apk)

        cache[apkPath]?.let { return it.tableBlock }

        val module = try {
            ApkModule.loadApkFile(apkPath.toFile())
        } catch (error: IOException) {
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not load resources.arsc from APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        } catch (error: RuntimeException) {
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not load resources.arsc from APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        }

        try {
            val tableBlock = module.getTableBlock()
                ?: throw failure(
                    code = "NO_RESOURCES",
                    message = "APK '$apk' does not contain a resources.arsc table.",
                    recovery = "Use an APK with compiled Android resources.arsc.",
                )
            cache[apkPath] = CachedTable(module, tableBlock)
            return tableBlock
        } catch (failure: DexAnalysisFailure) {
            closeQuietly(module)
            throw failure
        } catch (error: IOException) {
            closeQuietly(module)
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not decode resources.arsc in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        } catch (error: RuntimeException) {
            closeQuietly(module)
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not decode resources.arsc in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        }
    }

    /** Closes retained resource tables so a long-lived daemon can trim memory. */
    @Synchronized
    fun clearCache() {
        cache.values.forEach { cached -> closeQuietly(cached.module) }
        cache.clear()
    }

    private fun validateRequest(request: Request) {
        apkPathResolver.normalize(request.apk)
        validateQuery(request.query)
        validateCommonOptions(request.type, request.limit)
    }

    private fun validateBatchRequest(request: BatchRequest) {
        apkPathResolver.normalize(request.apk)
        if (request.queries.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "queries must contain at least one resource query.",
                recovery = "Provide one or more visible texts, resource names, or resource IDs.",
            )
        }
        request.queries.forEachIndexed { index, query ->
            if (query.isBlank()) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "queries[$index] must be a non-empty string.",
                    recovery = "Provide visible text, a resource name, or a resource ID.",
                )
            }
        }
        validateCommonOptions(request.type, request.limit)
    }

    private fun validateQuery(query: String) {
        if (query.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "query must be a non-empty string.",
                recovery = "Provide visible text, a resource name, or a resource ID.",
            )
        }
    }

    private fun validateCommonOptions(type: String?, limit: Int) {
        if (type != null && type.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "type must be a non-empty string when provided.",
                recovery = "Omit type or provide an Android resource type such as string or drawable.",
            )
        }
        if (limit !in 1..MAX_LIMIT) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a limit within the documented range.",
            )
        }
    }

    private fun formatHexId(id: Int): String =
        "0x%08x".format(Locale.ROOT, id.toLong() and UINT32_MAX)

    private fun closeQuietly(module: ApkModule) {
        try {
            module.close()
        } catch (error: IOException) {
            logger.debug("Could not close evicted APK resource module", error)
        }
    }

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = recovery,
        retryable = false,
        cause = cause,
    )

}
