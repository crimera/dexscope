package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Field
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue
import com.android.tools.smali.dexlib2.iface.value.DoubleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.FloatEncodedValue
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue
import com.android.tools.smali.dexlib2.iface.value.NullEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue
import java.util.Comparator
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import java.util.Locale
import java.util.regex.PatternSyntaxException

/**
 * Inspects one class declaration from the unified DEX namespace.
 *
 * This primitive intentionally returns declarations only. Method bodies are
 * represented by their register and instruction counts and remain the
 * responsibility of [InspectMethod].
 */
class InspectClass(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val includeFields: Boolean = true,
        val includeMethods: Boolean = true,
        val memberFilter: String? = null,
        val offset: Int = 0,
        val limit: Int = DEFAULT_LIMIT,
        val format: OutputFormat = OutputFormat.COMPACT,
    )

    data class PaginationMetadata(
        val totalMethods: Int,
        val offset: Int,
        val limit: Int,
        val hasMore: Boolean,
        val nextOffset: Int?,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "total_methods" to totalMethods,
            "offset" to offset,
            "limit" to limit,
            "has_more" to hasMore,
            "next_offset" to nextOffset,
        )
    }

    /** The list values are wire-ready compact member lines. */
    data class Inspection(
        val classDescriptor: String,
        val accessFlags: List<String>,
        val superclass: String?,
        val interfaces: List<String>,
        val sourceFile: String?,
        val dexEntry: String,
        val totalFields: Int,
        val fields: List<String>?,
        val methods: List<String>?,
        val pagination: PaginationMetadata?,
    ) : InspectionResult {
        override fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "access_flags" to accessFlags,
            "superclass" to superclass,
            "interfaces" to interfaces,
            "source_file" to sourceFile,
            "dex_entry" to dexEntry,
            "total_fields" to totalFields,
        ).also { result ->
            fields?.let { result["fields"] = it }
            methods?.let { result["methods"] = it }
            pagination?.let { result["pagination"] = it.toMap() }
        }
    }

    private data class FieldView(
        val name: String,
        val type: String,
        val accessFlags: List<String>,
        val isStatic: Boolean,
        val initialValueEncoded: EncodedValue?,
        val compactInitialValue: String?,
    ) {
        fun toCompactString(): String {
            val declaration = "$name:$type"
            val prefix = accessFlags.joinToString(" ")
            val field = if (prefix.isEmpty()) declaration else "$prefix $declaration"
            if (initialValueEncoded == null) return field

            val renderedValue = compactInitialValue ?: return field
            return "$field = $renderedValue"
        }
    }

    private data class MethodView(
        val name: String,
        val signature: String,
        val accessFlags: List<String>,
        val isDirect: Boolean,
        val isAbstract: Boolean,
        val isNative: Boolean,
        val registerCount: Int?,
        val instructionCount: Int?,
    ) {
        fun toCompactString(): String {
            val prefix = accessFlags.joinToString(" ")
            val declaration = if (prefix.isEmpty()) signature else "$prefix $signature"
            val status = when {
                isAbstract && isNative -> "[abstract, native]"
                isAbstract -> "[abstract]"
                isNative -> "[native]"
                registerCount != null && instructionCount != null ->
                    "[registers: $registerCount, instructions: $instructionCount]"
                else -> "[no implementation]"
            }
            return "$declaration $status"
        }
    }

    fun inspect(request: Request): InspectionResult {
        validateRequest(request)
        return try {
            val memberMatcher = compileMemberFilter(request.memberFilter)
            dexRepository.persistentIndex.withCompletedScopeOrElse(
                apk = request.apk,
                scope = SqliteIndexStore.Scope.CLASS_MEMBERS,
                indexed = { index -> inspectIndexed(request, memberMatcher, index) },
                fallback = { inspectInMemory(request, memberMatcher) },
            )
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not inspect class '${request.classDescriptor}' in APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
                cause = error,
            )
        }
    }

    private fun inspectInMemory(request: Request, memberMatcher: Regex?): Inspection {
        val loadedApk = dexRepository.load(request.apk)
        val classDef = resolveClass(loadedApk, request.classDescriptor, request.apk)
        return try {
            val classAccessFlags = accessFlagsForClass(classDef)
            val allFields = classDef.fields
                .filter { field -> memberMatcher?.containsMatchIn(field.name) != false }
                .toList()
            val allMethods = if (request.includeMethods) {
                classDef.methods.filter { method -> memberMatcher?.containsMatchIn(method.name) != false }.toList()
            } else {
                emptyList()
            }
            val dexEntry = loadedApk.dexEntryByClass[classDef]
                ?: throw failure(
                    code = "DEX_PARSE_FAILED",
                    message = "Could not determine the DEX entry containing class '${request.classDescriptor}' in APK '${request.apk}'.",
                    recovery = "Replace or re-obtain the APK and retry inspection.",
                )
            val fields = if (request.includeFields) {
                allFields
                    .sortedWith(
                        Comparator { left, right ->
                            val static = AccessFlags.STATIC.isSet(right.accessFlags).compareTo(AccessFlags.STATIC.isSet(left.accessFlags))
                            if (static != 0) static else {
                                val name = V3Collation.compareText(left.name, right.name)
                                if (name != 0) name else V3Collation.compareText(left.type, right.type)
                            }
                        },
                    )
                    .map(::fieldView)
                    .map(FieldView::toCompactString)
            } else null
            val sortedMethods = if (request.includeMethods) {
                allMethods
                    .map { method -> method to canonicalMethodSignature(method) }
                    .sortedWith(Comparator { left, right ->
                        val direct = (!MethodUtil.isDirect(left.first)).compareTo(!MethodUtil.isDirect(right.first))
                        if (direct != 0) direct else V3Collation.compareText(left.second, right.second)
                    })
            } else emptyList()
            val pagination = if (request.includeMethods) {
                val totalMethods = sortedMethods.size
                val pageStart = request.offset.coerceAtMost(totalMethods)
                val pageEnd = if (pageStart == totalMethods) totalMethods else checkedAdd(request.offset, request.limit, request, "method pagination").coerceAtMost(totalMethods)
                val hasMore = pageEnd < totalMethods
                PaginationMetadata(
                    totalMethods = totalMethods,
                    offset = request.offset,
                    limit = request.limit,
                    hasMore = hasMore,
                    nextOffset = if (hasMore) checkedAdd(request.offset, request.limit, request, "method pagination") else null,
                )
            } else null
            val pagedMethods = if (request.includeMethods) {
                val totalMethods = sortedMethods.size
                val start = request.offset.coerceAtMost(totalMethods)
                val end = if (start == totalMethods) totalMethods else checkedAdd(request.offset, request.limit, request, "method pagination").coerceAtMost(totalMethods)
                sortedMethods.subList(start, end)
                    .map { (method, signature) -> methodView(classDef, method, signature) }
                    .map(MethodView::toCompactString)
            } else null
            Inspection(
                classDescriptor = classDef.type,
                accessFlags = classAccessFlags,
                superclass = classDef.superclass.takeUnless { AccessFlags.INTERFACE.isSet(classDef.accessFlags) },
                interfaces = classDef.interfaces.map(String::toString).sortedWith(Comparator { left, right -> V3Collation.compareText(left, right) }),
                sourceFile = classDef.sourceFile,
                dexEntry = dexEntry,
                totalFields = allFields.size,
                fields = fields,
                methods = pagedMethods,
                pagination = pagination,
            )
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not inspect class '${request.classDescriptor}' in APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
                cause = error,
            )
        }
    }

    private fun inspectIndexed(
        request: Request,
        memberMatcher: Regex?,
        index: SqliteIndexStore.IndexReader,
    ): Inspection {
        val classMatches = index.classesByDescriptor(request.classDescriptor)
        val classRecord = when {
            classMatches.isEmpty() -> throw failure(
                code = "CLASS_NOT_FOUND",
                message = "Class '${request.classDescriptor}' was not found in APK '${request.apk}'.",
                recovery = "Check the package prefix and spelling, then use search_anchors with a known string, type, method, or resource ID to discover the exact class descriptor.",
            )
            classMatches.size > 1 -> throw failure(
                code = "CLASS_AMBIGUOUS",
                message = "Class '${request.classDescriptor}' appears in multiple DEX entries in APK '${request.apk}'.",
                recovery = "Inspect APK packaging and use an APK with one unique definition for the requested class.",
            )
            else -> classMatches.single()
        }

        val allFields = index.fieldsForClass(classRecord.classId)
            .filter { field -> memberMatcher?.containsMatchIn(field.name) != false }
        val allMethods = if (request.includeMethods) {
            index.methodsForClass(classRecord.classId)
                .filter { method -> memberMatcher?.containsMatchIn(method.name) != false }
        } else {
            emptyList()
        }

        val fields = if (request.includeFields) {
            allFields.map(::formatFieldRecord)
        } else {
            null
        }

        val pagination = if (request.includeMethods) {
            val totalMethods = allMethods.size
            val pageStart = request.offset.coerceAtMost(totalMethods)
            val pageEnd = if (pageStart == totalMethods) {
                totalMethods
            } else {
                checkedAdd(request.offset, request.limit, request, "method pagination")
                    .coerceAtMost(totalMethods)
            }
            val hasMore = pageEnd < totalMethods
            PaginationMetadata(
                totalMethods = totalMethods,
                offset = request.offset,
                limit = request.limit,
                hasMore = hasMore,
                nextOffset = if (hasMore) checkedAdd(request.offset, request.limit, request, "method pagination") else null,
            )
        } else {
            null
        }

        val pagedMethods = if (request.includeMethods) {
            val totalMethods = allMethods.size
            val start = request.offset.coerceAtMost(totalMethods)
            val end = if (start == totalMethods) {
                totalMethods
            } else {
                checkedAdd(request.offset, request.limit, request, "method pagination")
                    .coerceAtMost(totalMethods)
            }
            allMethods.subList(start, end).map(::methodView).map(MethodView::toCompactString)
        } else {
            null
        }

        return Inspection(
            classDescriptor = classRecord.descriptor,
            accessFlags = accessFlagsForClass(classRecord.accessFlags),
            superclass = classRecord.superclass.takeUnless { AccessFlags.INTERFACE.isSet(classRecord.accessFlags) },
            interfaces = classRecord.interfaces.sortedWith(Comparator { left, right -> V3Collation.compareText(left, right) }),
            sourceFile = classRecord.sourceFile,
            dexEntry = classRecord.dexEntry,
            totalFields = allFields.size,
            fields = fields,
            methods = pagedMethods,
            pagination = pagination,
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
        validateClassDescriptor(request.classDescriptor)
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
        if (request.memberFilter?.isBlank() == true) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "member_filter must be non-empty when provided.",
                recovery = "Provide a member name substring or regular expression, or omit member_filter.",
            )
        }
        request.memberFilter?.let { filter ->
            try {
                Regex(filter)
            } catch (error: PatternSyntaxException) {
                throw failure(
                    code = "INVALID_REGEX",
                    message = "member_filter is not a valid regular expression: ${safeMessage(error)}",
                    recovery = "Correct the regular expression or use a plain member name substring.",
                    cause = error,
                )
            }
        }
    }

    private fun compileMemberFilter(filter: String?): Regex? = filter?.let(::Regex)

    private fun resolveClass(
        loadedApk: DexRepository.LoadedApk,
        descriptor: String,
        apk: String,
    ): ClassDef {
        val classMatches = try {
            loadedApk.findClasses(descriptor)
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not resolve class '$descriptor' in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
                cause = error,
            )
        }

        return when {
            classMatches.isEmpty() -> throw failure(
                code = "CLASS_NOT_FOUND",
                message = "Class '$descriptor' was not found in APK '$apk'.",
                recovery = "Check the package prefix and spelling, then use search_anchors with a known string, type, method, or resource ID to discover the exact class descriptor.",
            )
            classMatches.size > 1 -> throw failure(
                code = "CLASS_AMBIGUOUS",
                message = "Class '$descriptor' appears in multiple DEX entries in APK '$apk'.",
                recovery = "Inspect APK packaging and use an APK with one unique definition for the requested class.",
            )
            else -> classMatches.single()
        }
    }

    private fun accessFlagsForClass(classDef: ClassDef): List<String> = AccessFlags
        .getAccessFlagsForClass(classDef.accessFlags)
        .map { it.toString().lowercase(Locale.ROOT) }

    private fun accessFlagsForClass(accessFlags: Int): List<String> = AccessFlags
        .getAccessFlagsForClass(accessFlags)
        .map { it.toString().lowercase(Locale.ROOT) }

    private fun formatFieldRecord(field: SqliteIndexStore.FieldRecord): String {
        val accessFlags = AccessFlags
            .getAccessFlagsForField(field.accessFlags)
            .map { it.toString().lowercase(Locale.ROOT) }
        val declaration = "${field.name}:${field.type}"
        val prefix = accessFlags.joinToString(" ")
        val rendered = if (prefix.isEmpty()) declaration else "$prefix $declaration"
        return field.compactInitialValue?.let { "$rendered = $it" } ?: rendered
    }

    private fun fieldView(field: Field): FieldView {
        val accessFlags = AccessFlags
            .getAccessFlagsForField(field.accessFlags)
            .map { it.toString().lowercase(Locale.ROOT) }
        val isStatic = AccessFlags.STATIC.isSet(field.accessFlags)
        val initialValueEncoded = if (isStatic) field.initialValue else null
        return FieldView(
            name = field.name,
            type = field.type,
            accessFlags = accessFlags,
            isStatic = isStatic,
            initialValueEncoded = initialValueEncoded,
            compactInitialValue = initialValueEncoded?.let(::compactEncodedValue),
        )
    }

    private fun methodView(classDef: ClassDef, method: Method, signature: String): MethodView {
        val accessFlags = AccessFlags
            .getAccessFlagsForMethod(method.accessFlags)
            .map { it.toString().lowercase(Locale.ROOT) }
        val isDirect = MethodUtil.isDirect(method)
        val isAbstract = AccessFlags.ABSTRACT.isSet(method.accessFlags)
        val isNative = AccessFlags.NATIVE.isSet(method.accessFlags)
        val implementation = if (isAbstract || isNative) null else method.implementation
        val registerCount = implementation?.registerCount
        if (registerCount != null && registerCount < 0) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "DEX reported a negative register count for '${classDef.type}->$signature'.",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
            )
        }
        val instructionCount = implementation?.let { countInstructions(classDef, signature, it.instructions) }
        return MethodView(
            name = method.name,
            signature = signature,
            accessFlags = accessFlags,
            isDirect = isDirect,
            isAbstract = isAbstract,
            isNative = isNative,
            registerCount = registerCount,
            instructionCount = instructionCount,
        )
    }

    private fun methodView(method: SqliteIndexStore.MethodRecord): MethodView {
        val accessFlags = AccessFlags
            .getAccessFlagsForMethod(method.accessFlags)
            .map { it.toString().lowercase(Locale.ROOT) }
        return MethodView(
            name = method.name,
            signature = method.signature,
            accessFlags = accessFlags,
            isDirect = method.isDirect,
            isAbstract = AccessFlags.ABSTRACT.isSet(method.accessFlags),
            isNative = AccessFlags.NATIVE.isSet(method.accessFlags),
            registerCount = method.registerCount,
            instructionCount = method.instructionCount,
        )
    }

    private fun countInstructions(
        classDef: ClassDef,
        signature: String,
        instructions: Iterable<*>,
    ): Int {
        var count = 0
        try {
            for (@Suppress("UNUSED_VARIABLE") instruction in instructions) {
                if (count == Int.MAX_VALUE) {
                    throw failure(
                        code = "DEX_PARSE_FAILED",
                        message = "Instruction count overflowed for '${classDef.type}->$signature'.",
                        recovery = "Replace or re-obtain the APK, then retry inspection.",
                    )
                }
                count++
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not count instructions for '${classDef.type}->$signature': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry inspection.",
                cause = error,
            )
        }
        return count
    }

    private fun canonicalMethodSignature(method: Method): String = try {
        ReferenceUtil.getMethodDescriptor(method, true)
    } catch (error: RuntimeException) {
        throw failure(
            code = "DEX_PARSE_FAILED",
            message = "Could not format a canonical method signature for '${method.name}'.",
            recovery = "Replace or re-obtain the APK, then retry inspection.",
            cause = error,
        )
    }

    private fun checkedAdd(offset: Int, limit: Int, request: Request, subject: String): Int = try {
        Math.addExact(offset, limit)
    } catch (error: ArithmeticException) {
        throw failure(
            code = "INVALID_ARGUMENT",
            message = "$subject offset overflowed the supported integer range.",
            recovery = "Use a smaller offset.",
            cause = error,
        )
    }

    private fun validateClassDescriptor(descriptor: String) {
        if (isValidClassDescriptor(descriptor)) return

        val suggestion = suggestDescriptor(descriptor)
        val message = if (suggestion != null) {
            "Invalid class descriptor '$descriptor'. Did you mean '$suggestion'?"
        } else {
            "Invalid class descriptor '$descriptor'. Expected canonical Dalvik form 'Lpackage/Class;'."
        }
        val recovery = if (suggestion != null) {
            "Use '$suggestion', or use search_anchors to discover the exact canonical descriptor."
        } else {
            "Use a descriptor such as Lcom/example/Renderer;, and use search_anchors to discover the exact class when the package is unknown."
        }
        throw failure(
            code = "INVALID_DESCRIPTOR",
            message = message,
            recovery = recovery,
        )
    }

    private fun isValidClassDescriptor(descriptor: String): Boolean {
        if (!descriptor.startsWith('L') || !descriptor.endsWith(';') || descriptor.length <= 2) return false
        return isValidClassBody(descriptor.substring(1, descriptor.length - 1))
    }

    private fun suggestDescriptor(value: String): String? {
        if (value.isEmpty() || value.any(Char::isWhitespace)) return null
        val withoutPrefix = if (value.startsWith('L')) value.substring(1) else value
        val body = withoutPrefix.removeSuffix(";")
        if (body.isEmpty()) return null
        val normalizedBody = body.replace('.', '/')
        if (!isValidClassBody(normalizedBody)) return null
        return "L$normalizedBody;"
    }

    private fun isValidClassBody(body: String): Boolean {
        if (body.isEmpty() || body.startsWith('/') || body.endsWith('/') || body.contains("//")) return false
        return body.split('/').all { segment ->
            segment.isNotEmpty() && segment.none { character ->
                !(character.isLetterOrDigit() || character == '_' || character == '$')
            }
        }
    }

    private fun formatEncodedValue(encodedValue: EncodedValue?): Any? = when (encodedValue) {
        null -> null
        is StringEncodedValue -> bounded(encodedValue.value)
        is IntEncodedValue -> encodedValue.value
        is BooleanEncodedValue -> encodedValue.value
        is LongEncodedValue -> "${encodedValue.value}L"
        is ByteEncodedValue -> encodedValue.value.toInt()
        is ShortEncodedValue -> encodedValue.value.toInt()
        is CharEncodedValue -> encodedValue.value.toString()
        is FloatEncodedValue -> encodedValue.value.takeIf { it.isFinite() } ?: encodedValue.value.toString()
        is DoubleEncodedValue -> encodedValue.value.takeIf { it.isFinite() } ?: encodedValue.value.toString()
        is TypeEncodedValue -> bounded(encodedValue.value)
        is NullEncodedValue -> null
        else -> bounded(encodedValue.toString())
    }

    private fun compactEncodedValue(encodedValue: EncodedValue): String? = when (encodedValue) {
        is StringEncodedValue -> quoteSmali(bounded(encodedValue.value))
        is LongEncodedValue -> "${encodedValue.value}L"
        is CharEncodedValue -> "'${escapeSmali(encodedValue.value.toString())}'"
        else -> formatEncodedValue(encodedValue)?.toString()
    }

    private fun quoteSmali(value: String): String = "\"${escapeSmali(value)}\""

    private fun escapeSmali(value: String): String = buildString(value.length + 8) {
        value.forEach { character ->
            when (character) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> append(character)
            }
        }
    }

    private fun bounded(value: String): String = if (value.length <= MAX_VALUE_LENGTH) {
        value
    } else {
        value.take(MAX_VALUE_LENGTH - TRUNCATION_SUFFIX.length) + TRUNCATION_SUFFIX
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

    companion object {
        const val DEFAULT_LIMIT = 50
        const val MAX_LIMIT = 100
        private const val MAX_VALUE_LENGTH = 4096
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val TRUNCATION_SUFFIX = "…"
    }
}
