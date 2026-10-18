package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.util.ReferenceUtil

/** Scoped regex search over the exact compact instruction text rendered by inspect-method. */
class GrepInstructions(
    private val dexRepository: DexRepository,
    private val inspectMethod: InspectMethod,
) {
    data class Request(
        val apk: String,
        val packagePrefix: String,
        val classFilter: String? = null,
        val methodName: String? = null,
        val pattern: String,
        val limit: Int = DEFAULT_LIMIT,
        val allowBroad: Boolean = false,
    )

    data class Match(
        val classDescriptor: String,
        val methodSignature: String,
        val codeOffset: Int,
        val instruction: String,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "class" to classDescriptor,
            "method" to methodSignature,
            "offset" to codeOffset,
            "instruction" to instruction,
        )

        fun toCompact(): String =
            "$classDescriptor->$methodSignature @ 0x${codeOffset.toString(16).padStart(4, '0')} $instruction"
    }

    data class Result(val packagePrefix: String, val matches: List<Match>, val limit: Int, val truncated: Boolean) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "package" to packagePrefix,
            "matches" to matches.map(Match::toMap),
            "limit" to limit,
            "truncated" to truncated,
        )
    }

    fun search(request: Request): Result {
        val packagePrefix = normalizePrefix(request.packagePrefix)
        if (request.apk.isBlank()) throw invalid("apk must be a non-empty path.")
        if (packagePrefix.isEmpty()) throw invalid("--package must provide a non-empty class or package prefix.")
        if (!request.allowBroad && isBroadPrefix(packagePrefix)) {
            throw DexAnalysisFailure(
                code = "BROAD_PACKAGE_PREFIX",
                message = "Package/class prefix '${request.packagePrefix}' is too broad for grep-insns.",
                recovery = "Use a more specific prefix (for example Lcom/example/) or pass --allow-broad explicitly.",
                retryable = false,
            )
        }
        if (request.pattern.isEmpty()) throw invalid("--pattern must be non-empty.")
        if (request.limit !in 1..MAX_LIMIT) throw invalid("--limit must be between 1 and $MAX_LIMIT.")
        val pattern = try {
            Regex(request.pattern, RegexOption.IGNORE_CASE)
        } catch (error: IllegalArgumentException) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "--pattern is not a valid regular expression: ${safeMessage(error)}",
                recovery = "Correct the regular expression and retry.",
                retryable = false,
                cause = error,
            )
        }

        val loadedApk = dexRepository.load(request.apk)
        val classes = loadedApk.classes.asSequence()
            .filter { it.type.startsWith("L$packagePrefix") }
            .filter { request.classFilter == null || it.type.contains(request.classFilter, ignoreCase = true) }
            .sortedBy(ClassDef::getType)
        val matches = ArrayList<Match>(minOf(request.limit, 128))
        var truncated = false
        classLoop@ for (classDef in classes) {
            val methods = classDef.methods.asSequence()
                .filter { request.methodName == null || it.name == request.methodName }
                .sortedBy(::canonicalSignature)
            for (method in methods) {
                for (rendered in inspectMethod.renderAllInstructions(classDef, method)) {
                    if (!pattern.containsMatchIn(rendered.text)) continue
                    if (matches.size == request.limit) {
                        truncated = true
                        break@classLoop
                    }
                    matches += Match(
                        classDescriptor = classDef.type,
                        methodSignature = canonicalSignature(method),
                        codeOffset = rendered.codeOffset,
                        instruction = rendered.text,
                    )
                }
            }
        }
        return Result(packagePrefix, matches, request.limit, truncated)
    }

    private fun normalizePrefix(raw: String): String = raw.trim()
        .removePrefix("L")
        .removeSuffix(";")
        .trim('/')
        .replace('.', '/')

    private fun isBroadPrefix(prefix: String): Boolean {
        if (prefix.length < 3) return true
        val segments = prefix.split('/').filter(String::isNotEmpty)
        return segments.size < 2 || (segments.singleOrNull()?.length == 1)
    }

    private fun canonicalSignature(method: Method): String = ReferenceUtil.getMethodDescriptor(method, true)

    private fun invalid(message: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = "Correct the grep-insns arguments and retry.",
        retryable = false,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName

    companion object {
        const val DEFAULT_LIMIT = 100
        const val MAX_LIMIT = 10_000
        private const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}
