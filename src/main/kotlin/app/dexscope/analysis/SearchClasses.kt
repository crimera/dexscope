package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef
import java.util.regex.PatternSyntaxException

/**
 * Searches class declarations in the unified DEX namespace exposed by
 * [DexRepository]. This tool deliberately inspects class headers only; deep
 * member and bytecode inspection belongs to [InspectClass] and
 * [InspectMethod].
 */
class SearchClasses(private val dexRepository: DexRepository) {
    companion object {
        const val DEFAULT_LIMIT = 25
        const val MAX_LIMIT = 100
    }

    data class Request(
        val apk: String,
        val query: String? = null,
        val matchMode: MatchMode = MatchMode.CONTAINS,
        val packageFilter: String? = null,
        val superclass: String? = null,
        val implementsInterface: String? = null,
        val includeInnerClasses: Boolean = true,
        val offset: Int = 0,
        val limit: Int = DEFAULT_LIMIT,
        val format: OutputFormat = OutputFormat.COMPACT,
    )

    enum class MatchMode {
        CONTAINS,
        PREFIX,
        EXACT,
        REGEX,
    }

    data class Pagination(
        val totalMatches: Int,
        val offset: Int,
        val limit: Int,
        val hasMore: Boolean,
        val nextOffset: Int?,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "total_matches" to totalMatches,
            "offset" to offset,
            "limit" to limit,
            "has_more" to hasMore,
            "next_offset" to nextOffset,
        )
    }

    /** The class values are wire-ready compact class summary lines. */
    data class Response(
        val format: OutputFormat,
        val classes: List<String>,
        val pagination: Pagination,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "format" to format.wireName,
            "classes" to classes,
            "pagination" to pagination.toMap(),
        )
    }

    internal data class ClassFilter(
        val descriptor: String,
        val simpleName: String?,
    )

    fun search(request: Request): Response {
        validateRequest(request)
        val matcher = buildDescriptorMatcher(request.query, request.matchMode)
        val superclassFilter = request.superclass?.let { normalizeClassFilter(it, "superclass") }
        val interfaceFilter = request.implementsInterface?.let {
            normalizeClassFilter(it, "implements_interface")
        }
        val normalizedPackage = request.packageFilter
            ?.trim('/')
            ?.replace('.', '/')
            ?.also { normalized ->
                if (normalized.isEmpty()) {
                    throw failure(
                        code = "INVALID_ARGUMENT",
                        message = "package_filter must contain a non-empty package prefix.",
                        recovery = "Provide an internal package prefix such as com/example or omit package_filter.",
                    )
                }
            }

        return try {
            val classIndex = dexRepository.classIndex(request.apk)
            classIndex.search(
                request = request,
                matcher = matcher,
                superclassFilter = superclassFilter,
                interfaceFilter = interfaceFilter,
                normalizedPackage = normalizedPackage,
            )
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not search class declarations in APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the class search.",
                cause = error,
            )
        }
    }

    private fun validateRequest(request: Request) {
        if (request.apk.isBlank()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "apk must be a non-empty APK path.",
                recovery = "Provide an absolute or relative path to an existing APK/container file.",
            )
        }

        val hasFilter = listOf(
            request.query,
            request.packageFilter,
            request.superclass,
            request.implementsInterface,
        ).any { !it.isNullOrBlank() }
        if (!hasFilter) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "At least one of query, package_filter, superclass, or implements_interface is required.",
                recovery = "Provide at least one non-empty class search criterion.",
            )
        }

        request.query?.let { query ->
            if (query.isBlank()) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "query must be a non-empty string when provided.",
                    recovery = "Provide a class descriptor pattern or omit query.",
                )
            }
        }
        request.packageFilter?.let { packageFilter ->
            if (packageFilter.isBlank()) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "package_filter must be a non-empty string when provided.",
                    recovery = "Provide an internal package prefix or omit package_filter.",
                )
            }
        }

        request.superclass?.let { filter ->
            normalizeClassFilter(filter, "superclass")
        }
        request.implementsInterface?.let { filter ->
            normalizeClassFilter(filter, "implements_interface")
        }

        if (request.offset < 0) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "offset must be non-negative.",
                recovery = "Use a 0-based offset greater than or equal to zero.",
            )
        }
        if (request.limit !in 1..MAX_LIMIT) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a limit in the documented range 1..$MAX_LIMIT.",
            )
        }
    }

    private fun buildDescriptorMatcher(
        query: String?,
        matchMode: MatchMode,
    ): ((String) -> Boolean)? {
        val normalizedQuery = query?.takeUnless { it.isBlank() } ?: return null
        val internalQuery = normalizedQuery.removePrefix("L").removeSuffix(";")
        val slashQuery = internalQuery.replace('.', '/')
        val dotQuery = internalQuery.replace('/', '.')

        return when (matchMode) {
            MatchMode.CONTAINS -> { descriptor ->
                val internalName = descriptor.removePrefix("L").removeSuffix(";")
                val slashInternalName = internalName.replace('.', '/')
                val dotInternalName = internalName.replace('/', '.')

                descriptor.contains(normalizedQuery) ||
                    internalName.contains(internalQuery) ||
                    slashInternalName.contains(slashQuery) ||
                    dotInternalName.contains(dotQuery)
            }
            MatchMode.PREFIX -> { descriptor ->
                val internalName = descriptor.removePrefix("L").removeSuffix(";")
                val slashInternalName = internalName.replace('.', '/')
                val dotInternalName = internalName.replace('/', '.')

                descriptor.startsWith(normalizedQuery) ||
                    internalName.startsWith(internalQuery) ||
                    slashInternalName.startsWith(slashQuery) ||
                    dotInternalName.startsWith(dotQuery)
            }
            MatchMode.EXACT -> { descriptor ->
                val internalName = descriptor.removePrefix("L").removeSuffix(";")
                val slashInternalName = internalName.replace('.', '/')
                val dotInternalName = internalName.replace('/', '.')

                descriptor == normalizedQuery ||
                    internalName == internalQuery ||
                    slashInternalName == slashQuery ||
                    dotInternalName == dotQuery
            }
            MatchMode.REGEX -> {
                val regex = try {
                    Regex(normalizedQuery)
                } catch (error: PatternSyntaxException) {
                    throw failure(
                        code = "INVALID_REGEX",
                        message = "query is not a valid regular expression: ${safeMessage(error)}",
                        recovery = "Correct the regex syntax or use contains, prefix, or exact matching.",
                        cause = error,
                    )
                }
                { descriptor -> regex.containsMatchIn(descriptor) }
            }
        }
    }


    private fun normalizeClassFilter(value: String, name: String): ClassFilter {
        val trimmed = value.trim()
        var body = trimmed
        if (body.startsWith('L') && (body.endsWith(';') || body.contains('/') || body.contains('.'))) {
            body = body.substring(1)
        }
        if (body.endsWith(';')) body = body.dropLast(1)
        body = body.replace('.', '/')

        val isValid = body.isNotEmpty() &&
            !body.startsWith('/') &&
            !body.endsWith('/') &&
            !body.contains("//") &&
            body.split('/').all { segment ->
                segment.isNotEmpty() && segment.all { character ->
                    character.isLetterOrDigit() || character == '_' || character == '$'
                }
            }
        if (!isValid) {
            throw failure(
                code = "INVALID_DESCRIPTOR",
                message = "$name must be a class name or descriptor such as android.app.Activity or Landroid/app/Activity;.",
                recovery = "Provide a Java name, a smali descriptor, or a simple class name.",
            )
        }

        val simpleName = body.takeUnless { it.contains('/') }
        return ClassFilter(
            descriptor = "L$body;",
            simpleName = simpleName,
        )
    }

    private fun matchesClassFilter(candidate: String?, filter: ClassFilter): Boolean {
        if (candidate == null) return false
        var body = candidate.trim()
        if (body.startsWith('L') && (body.endsWith(';') || body.contains('/') || body.contains('.'))) {
            body = body.substring(1)
        }
        body = body.removeSuffix(";").replace('.', '/')
        if (filter.simpleName != null) {
            return body == filter.simpleName || body.endsWith("/${filter.simpleName}")
        }
        return "L$body;" == filter.descriptor
    }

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

    private fun safeMessage(error: Throwable): String =
        error.message?.take(500)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName
}
