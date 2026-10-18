package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import java.io.File
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * Decompiles one class from an explicit APK path with the in-process Jadx
 * reader and returns a bounded source slice. No source artifacts are read from
 * a project directory or inferred from the APK basename.
 */
class InspectSourceJadx(
    private val apkPathResolver: ApkPathResolver,
    private val dexRepository: DexRepository? = null,
) {
    /** Compatibility for callers that already share a [DexRepository] resolver. */
    constructor(dexRepository: DexRepository) : this(dexRepository.apkPathResolver, dexRepository)

    companion object {
        const val DEFAULT_LIMIT = 60
        const val MIN_LIMIT = 10
        const val MAX_LIMIT = 10_000

        private const val MAX_DESCRIPTOR_LENGTH = 4096
        private const val MAX_METHOD_NAME_LENGTH = 256

        private val DECLARATION_MODIFIERS = setOf(
            "abstract",
            "default",
            "final",
            "fun",
            "inline",
            "infix",
            "internal",
            "native",
            "open",
            "operator",
            "override",
            "private",
            "protected",
            "public",
            "static",
            "strictfp",
            "synchronized",
            "tailrec",
        )
        private val NON_DECLARATION_PREFIXES = setOf(
            "break",
            "case",
            "catch",
            "continue",
            "do",
            "else",
            "for",
            "if",
            "new",
            "return",
            "switch",
            "throw",
            "try",
            "while",
        )
    }

    data class Request(
        val apk: String,
        val classDescriptor: String,
        val aroundMethod: String? = null,
        val aroundLine: Int? = null,
        val limit: Int = DEFAULT_LIMIT,
        val lineStart: Int = 1,
    )

    data class Response(
        val apk: String,
        val classDescriptor: String,
        /** Null because source is generated in memory and is not a filesystem artifact. */
        val filePath: String?,
        val startLine: Int,
        val endLine: Int,
        val totalLines: Int,
        val source: String,
        val hasMore: Boolean,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "class_descriptor" to classDescriptor,
            "file_path" to filePath,
            "start_line" to startLine,
            "end_line" to endLine,
            "total_lines" to totalLines,
            "source" to source,
            "has_more" to hasMore,
        )
    }

    private data class SourceScan(
        val totalLines: Int,
        val methodLine: Int?,
    )

    fun inspect(request: Request): Response {
        validateRequest(request)
        val descriptor = normalizeClassDescriptor(request.classDescriptor)
        val source = decompileSingleClass(request.apk, descriptor)
        val lines = source.split('\n').map { it.removeSuffix("\r") }
        val methodPattern = request.aroundMethod?.let(::methodPattern)
        val scan = scanSource(lines, methodPattern)
        val centerLine = when {
            request.aroundMethod != null -> scan.methodLine
                ?: throw failure(
                    code = "METHOD_NOT_FOUND",
                    message = "Method '${request.aroundMethod}' was not found in decompiled source for class '${request.classDescriptor}'.",
                    recovery = "Use the Java method name as around_method, omit around_method to inspect the class, or provide a 1-based around_line.",
                )
            request.aroundLine != null -> request.aroundLine.coerceIn(1, scan.totalLines.coerceAtLeast(1))
            else -> null
        }
        val (startLine, endLine) = selectRange(
            totalLines = scan.totalLines,
            lineStart = request.lineStart,
            centerLine = centerLine,
            limit = request.limit,
        )
        val selectedLines = if (startLine > endLine || endLine <= 0) {
            emptyList()
        } else {
            lines.subList(startLine - 1, endLine)
        }

        return Response(
            apk = request.apk,
            classDescriptor = request.classDescriptor,
            filePath = null,
            startLine = startLine,
            endLine = endLine,
            totalLines = scan.totalLines,
            source = selectedLines.joinToString("\n"),
            hasMore = endLine < scan.totalLines,
        )
    }

    private fun decompileSingleClass(apk: String, descriptor: String): String {
        val apkPath = apkPathResolver.resolve(apk)
        val className = descriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
        val dottedClassName = className.replace('$', '.')
        val classBody = descriptor.removePrefix("L").removeSuffix(";")

        var temporaryDexFile: File? = null
        val inputFile: File = try {
            val loadedApk = dexRepository?.load(apk)
            if (loadedApk != null) {
                val targetClass = loadedApk.classes.firstOrNull { it.type == descriptor }
                    ?: throw DexAnalysisFailure(
                        code = "CLASS_NOT_FOUND",
                        message = "Class '$descriptor' was not found in APK '$apk'.",
                        recovery = "Use search_classes or search_anchors to find the exact class descriptor.",
                        retryable = false,
                    )
                val innerPrefix = descriptor.removeSuffix(";") + "$"
                val relatedClasses = loadedApk.classes.filter { it.type == descriptor || it.type.startsWith(innerPrefix) }
                val pool = DexPool(Opcodes.getDefault())
                relatedClasses.forEach { pool.internClass(it) }
                val tempDex = File.createTempFile("dexscope_jadx_", ".dex")
                pool.writeTo(FileDataStore(tempDex))
                temporaryDexFile = tempDex
                tempDex
            } else {
                apkPath.toFile()
            }
        } catch (error: DexAnalysisFailure) {
            throw error
        } catch (_: Throwable) {
            apkPath.toFile()
        }

        val jadxArgs = JadxArgs().apply {
            setInputFile(inputFile)
            setThreadsCount(1)
            setSkipResources(true)
            setSkipSources(false)
            setIncludeDependencies(false)
            setDeobfuscationOn(false)
            setSkipFilesSave(true)
        }

        try {
            JadxDecompiler(jadxArgs).use { decompiler ->
                decompiler.load()
                val javaClass = sequenceOf(className, dottedClassName, descriptor)
                    .distinct()
                    .mapNotNull { candidate ->
                        decompiler.searchJavaClassByOrigFullName(candidate)
                    }
                    .firstOrNull()
                    ?: decompiler.getClasses().firstOrNull { candidate ->
                        candidate.fullName == className ||
                            candidate.fullName == dottedClassName ||
                            candidate.fullName.replace('.', '/') == classBody ||
                            candidate.classNode.classInfo.rawName == descriptor
                    }
                    ?: throw DexAnalysisFailure(
                        code = "CLASS_NOT_FOUND",
                        message = "Class '$descriptor' was not found in APK '$apk'.",
                        recovery = "Use search_classes or search_anchors to find the exact class descriptor.",
                        retryable = false,
                    )
                return javaClass.code
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw DexAnalysisFailure(
                code = "JADX_FAILED",
                message = "Could not decompile class '$descriptor' from APK '$apk': ${safeMessage(error)}",
                recovery = "Retry with a readable APK and a concrete class descriptor.",
                retryable = true,
                cause = error,
            )
        } finally {
            temporaryDexFile?.delete()
        }
    }

    private fun validateRequest(request: Request) {
        apkPathResolver.normalize(request.apk)
        if (request.classDescriptor.isBlank()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "class_descriptor must be a non-empty class descriptor or fully qualified Java class name.",
                recovery = "Provide a value such as Lcom/example/Tag; or com.example.Tag.",
            )
        }
        if (request.limit !in MIN_LIMIT..MAX_LIMIT) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between $MIN_LIMIT and $MAX_LIMIT.",
                recovery = "Use a bounded source limit in the documented range $MIN_LIMIT..$MAX_LIMIT.",
            )
        }
        if (request.lineStart < 1) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "line_start must be a positive 1-based source line number.",
                recovery = "Use a line number greater than or equal to 1.",
            )
        }
        request.aroundMethod?.let { method ->
            if (method.isBlank() || method.length > MAX_METHOD_NAME_LENGTH) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "around_method must be a non-empty method name no longer than $MAX_METHOD_NAME_LENGTH characters.",
                    recovery = "Provide only the Java method name, such as b, or omit around_method.",
                )
            }
        }
        request.aroundLine?.let { line ->
            if (line < 1) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "around_line must be a positive 1-based source line number.",
                    recovery = "Use a line number greater than or equal to 1, or omit around_line.",
                )
            }
        }
    }

    private fun normalizeClassDescriptor(classDescriptor: String): String {
        val value = classDescriptor.trim()
        if (value.length > MAX_DESCRIPTOR_LENGTH) {
            throw failure(
                code = "INVALID_DESCRIPTOR",
                message = "class_descriptor is longer than $MAX_DESCRIPTOR_LENGTH characters.",
                recovery = "Provide a class descriptor such as Lcom/example/Tag; or a fully qualified Java class name.",
            )
        }

        val body = when {
            value.startsWith('L') || value.endsWith(';') -> {
                if (!value.startsWith('L') || !value.endsWith(';') || value.length <= 2) {
                    throw invalidDescriptor(value)
                }
                value.substring(1, value.length - 1)
            }
            else -> value
        }.replace('.', '/')

        if (
            body.isEmpty() ||
            body.startsWith('/') ||
            body.endsWith('/') ||
            body.contains("//") ||
            body.split('/').any { segment ->
                segment.isEmpty() || segment.any { character ->
                    !character.isLetterOrDigit() && character != '_' && character != '$'
                }
            }
        ) {
            throw invalidDescriptor(value)
        }

        return "L$body;"
    }

    private fun scanSource(lines: List<String>, methodPattern: Pattern?): SourceScan {
        var methodLine: Int? = null
        lines.forEachIndexed { index, line ->
            if (methodLine == null && methodPattern != null && isMethodDeclaration(line, methodPattern)) {
                methodLine = index + 1
            }
        }
        return SourceScan(totalLines = lines.size, methodLine = methodLine)
    }

    private fun selectRange(totalLines: Int, lineStart: Int, centerLine: Int?, limit: Int): Pair<Int, Int> {
        if (totalLines <= 0) return 0 to 0

        if (centerLine == null) {
            val startLine = lineStart.coerceIn(1, totalLines)
            return startLine to minOf(totalLines, startLine + limit - 1)
        }

        val boundedCenter = centerLine.coerceIn(1, totalLines)
        var startLine = (boundedCenter - limit / 2).coerceAtLeast(1)
        var endLine = minOf(totalLines, startLine + limit - 1)
        if (endLine - startLine + 1 < limit) {
            startLine = maxOf(1, endLine - limit + 1)
        }
        return startLine to endLine
    }

    private fun methodPattern(methodName: String): Pattern =
        Pattern.compile("(?<![A-Za-z0-9_$])${Pattern.quote(methodName)}\\s*\\(")

    private fun isMethodDeclaration(line: String, methodPattern: Pattern): Boolean {
        val trimmedLine = line.trimStart()
        if (trimmedLine.startsWith("//") || trimmedLine.startsWith("/*") || trimmedLine.startsWith("*") || trimmedLine.startsWith("*/")) {
            return false
        }

        val matcher: Matcher = methodPattern.matcher(line)
        if (!matcher.find()) return false

        val prefix = line.substring(0, matcher.start()).trim()
        if (
            prefix.isEmpty() ||
            prefix.any { character -> character in "=;{}()" } ||
            prefix.endsWith('.') ||
            prefix.endsWith("?.") ||
            prefix.endsWith("->") ||
            prefix.endsWith("::")
        ) {
            return false
        }

        val tokens = prefix
            .split(Regex("\\s+"))
            .map { it.trim().trim('(', ')', '{', '}', '[', ']', ',', ';') }
            .filter(String::isNotEmpty)
        if (tokens.isEmpty()) return false

        if (tokens.any { token ->
                token.removePrefix("@").substringAfterLast('.') in DECLARATION_MODIFIERS
            }) {
            return true
        }

        return tokens.last() !in NON_DECLARATION_PREFIXES
    }

    private fun invalidDescriptor(value: String): DexAnalysisFailure = failure(
        code = "INVALID_DESCRIPTOR",
        message = "class_descriptor '$value' is not a valid Dalvik class descriptor or fully qualified Java class name.",
        recovery = "Use a descriptor such as Lcom/example/Tag; or a dotted name such as com.example.Tag.",
    )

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
