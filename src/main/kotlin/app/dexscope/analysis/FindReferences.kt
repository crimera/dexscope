package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Field
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.debug.LineNumber
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import io.modelcontextprotocol.server.McpServer
import io.modelcontextprotocol.spec.McpSchema
import org.slf4j.Logger
import java.util.Locale
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future

private val PACKED_OPCODE_TABLE = Opcodes.forApi(35)
private val PACKED_OPCODE_NAMES: Map<Int, String> by lazy {
    Opcode.values()
        .mapNotNull { opcode ->
            PACKED_OPCODE_TABLE.getOpcodeValue(opcode)?.toInt()?.let { value -> value to opcode.name }
        }
        .toMap()
}

private fun packedOpcodeValue(opcode: Opcode): Int =
    PACKED_OPCODE_TABLE.getOpcodeValue(opcode)?.toInt()
        ?: throw IllegalArgumentException("Opcode ${opcode.name} has no value in the supported DEX opcode table")

/** The kind of symbol carried by a DEX reference instruction. */
enum class ReferenceKind {
    METHOD,
    FIELD,
    TYPE,
}

data class ResolvedTarget(
    val kind: ReferenceKind,
    val definingClass: String,
    val name: String?,
    val descriptor: String,
    val isDefinedInApk: Boolean,
)

/**
 * Parses canonical Dalvik descriptors before any reference scan is started.
 *
 * This parser intentionally accepts the descriptor grammar used by dexlib2,
 * rather than trying to infer symbols from smali text or Java names. A
 * syntactically valid external symbol is a useful incoming-reference target,
 * so absence from the APK is represented by [ResolvedTarget.isDefinedInApk].
 */
object TargetDescriptorParser {
    private const val MAX_DESCRIPTOR_LENGTH = 4096

    fun parse(
        target: String,
        requestedKind: FindReferences.Kind,
        classes: Collection<ClassDef>,
    ): ResolvedTarget {
        if (target.isEmpty() || target.length > MAX_DESCRIPTOR_LENGTH) {
            throw invalidDescriptor(target, "Target descriptor must be non-empty and no longer than $MAX_DESCRIPTOR_LENGTH characters.")
        }

        val parsed = parseSyntax(target)
        if (
            requestedKind != FindReferences.Kind.AUTO &&
            requestedKind != FindReferences.Kind.ALL &&
            requestedKind.toReferenceKind() != parsed.kind
        ) {
            throw invalidDescriptor(
                target,
                "Target descriptor is ${parsed.kind.wireName}, but kind '${requestedKind.wireName}' was requested.",
            )
        }

        return parsed.copy(isDefinedInApk = classes.any { it.type == parsed.definingClass })
    }

    fun parse(
        target: String,
        requestedKind: String,
        classes: Collection<ClassDef>,
    ): ResolvedTarget {
        val kind = when (requestedKind.lowercase(Locale.ROOT)) {
            "auto" -> FindReferences.Kind.AUTO
            "method" -> FindReferences.Kind.METHOD
            "field" -> FindReferences.Kind.FIELD
            "type" -> FindReferences.Kind.TYPE
            "all" -> FindReferences.Kind.ALL
            else -> throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "kind must be one of auto, method, field, type, or all.",
                recovery = "Use a documented kind value or omit kind for automatic descriptor detection.",
                retryable = false,
            )
        }
        return parse(target, kind, classes)
    }

    private fun parseSyntax(target: String): ResolvedTarget {
        if (target.startsWith("[")) {
            if (!isValidTypeDescriptor(target)) {
                throw invalidDescriptor(target, "Malformed array type descriptor.")
            }
            return ResolvedTarget(
                kind = ReferenceKind.TYPE,
                definingClass = target,
                name = null,
                descriptor = target,
                isDefinedInApk = false,
            )
        }

        if (isValidClassDescriptor(target)) {
            return ResolvedTarget(
                kind = ReferenceKind.TYPE,
                definingClass = target,
                name = null,
                descriptor = target,
                isDefinedInApk = false,
            )
        }

        val delimiter = target.indexOf("->")
        if (delimiter <= 0 || target.indexOf("->", delimiter + 2) >= 0) {
            throw invalidDescriptor(target, "Missing or repeated '->' member delimiter.")
        }

        val definingClass = target.substring(0, delimiter)
        if (!isValidClassDescriptor(definingClass)) {
            throw invalidDescriptor(target, "The defining class is not a valid class descriptor.")
        }

        val member = target.substring(delimiter + 2)
        val openParenthesis = member.indexOf('(')
        return when {
            openParenthesis >= 0 -> parseMethod(target, definingClass, member, openParenthesis)
            member.contains(':') -> parseField(target, definingClass, member)
            else -> {
                if (!isValidMemberName(member)) {
                    throw invalidDescriptor(target, "Method prefix must be a valid member name.")
                }
                ResolvedTarget(
                    kind = ReferenceKind.METHOD,
                    definingClass = definingClass,
                    name = member,
                    descriptor = "$definingClass->$member",
                    isDefinedInApk = false,
                )
            }
        }
    }

    private fun parseMethod(
        target: String,
        definingClass: String,
        member: String,
        openParenthesis: Int,
    ): ResolvedTarget {
        val closeParenthesis = member.indexOf(')', openParenthesis + 1)
        val name = member.substring(0, openParenthesis)
        if (
            openParenthesis <= 0 ||
            closeParenthesis < openParenthesis ||
            closeParenthesis != member.lastIndexOf(')') ||
            closeParenthesis == member.lastIndex ||
            member.indexOf('(', openParenthesis + 1) >= 0 ||
            !isValidMemberName(name)
        ) {
            throw invalidDescriptor(target, "Malformed method descriptor; expected name(parameter-descriptors)return-descriptor.")
        }

        val parameters = member.substring(openParenthesis + 1, closeParenthesis)
        if (!isValidParameterDescriptors(parameters)) {
            throw invalidDescriptor(target, "Method parameter descriptors are not valid Dalvik types.")
        }

        val returnType = member.substring(closeParenthesis + 1)
        if (!isValidTypeDescriptor(returnType, allowVoid = true)) {
            throw invalidDescriptor(target, "Method return descriptor is not a valid Dalvik type.")
        }

        val descriptor = "$definingClass->$name($parameters)$returnType"
        return ResolvedTarget(
            kind = ReferenceKind.METHOD,
            definingClass = definingClass,
            name = name,
            descriptor = descriptor,
            isDefinedInApk = false,
        )
    }

    private fun parseField(target: String, definingClass: String, member: String): ResolvedTarget {
        val colon = member.indexOf(':')
        if (colon <= 0 || colon != member.lastIndexOf(':') || !isValidMemberName(member.substring(0, colon))) {
            throw invalidDescriptor(target, "Malformed field descriptor; expected name:field-type.")
        }
        val name = member.substring(0, colon)
        val type = member.substring(colon + 1)
        if (!isValidTypeDescriptor(type)) {
            throw invalidDescriptor(target, "Field type is not a valid Dalvik type descriptor.")
        }

        val descriptor = "$definingClass->$name:$type"
        return ResolvedTarget(
            kind = ReferenceKind.FIELD,
            definingClass = definingClass,
            name = name,
            descriptor = descriptor,
            isDefinedInApk = false,
        )
    }

    private fun isValidMemberName(name: String): Boolean =
        name.isNotEmpty() && name.all { it.isLetterOrDigit() || it == '_' || it == '$' || it == '<' || it == '>' || it == '-' }

    private fun isValidClassDescriptor(value: String): Boolean =
        value.startsWith('L') && value.endsWith(';') && value.length > 2 &&
            isValidClassBody(value.substring(1, value.length - 1))

    private fun isValidClassBody(body: String): Boolean =
        body.isNotEmpty() && body.split('/').all { segment ->
            segment.isNotEmpty() && segment.all { character ->
                character.isLetterOrDigit() || character == '_' || character == '$'
            }
        }

    private fun isValidParameterDescriptors(value: String): Boolean {
        var position = 0
        while (position < value.length) {
            position = descriptorEnd(value, position, allowVoid = false) ?: return false
        }
        return true
    }

    private fun isValidTypeDescriptor(value: String, allowVoid: Boolean = false): Boolean =
        descriptorEnd(value, 0, allowVoid)?.takeIf { it == value.length } != null

    private fun descriptorEnd(value: String, start: Int, allowVoid: Boolean): Int? {
        if (start >= value.length) return null
        var position = start
        while (position < value.length && value[position] == '[') position++
        if (position >= value.length) return null

        return when (value[position]) {
            'V' -> if (allowVoid && position == start) position + 1 else null
            'Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D' -> position + 1
            'L' -> {
                val semicolon = value.indexOf(';', position + 1)
                if (semicolon < 0 || semicolon == position + 1) return null
                val body = value.substring(position + 1, semicolon)
                if (!isValidClassBody(body)) return null
                semicolon + 1
            }
            else -> null
        }?.takeIf { it <= value.length }
    }

    private fun FindReferences.Kind.toReferenceKind(): ReferenceKind = when (this) {
        FindReferences.Kind.METHOD -> ReferenceKind.METHOD
        FindReferences.Kind.FIELD -> ReferenceKind.FIELD
        FindReferences.Kind.TYPE -> ReferenceKind.TYPE
        FindReferences.Kind.AUTO, FindReferences.Kind.ALL ->
            error("A concrete reference kind is required for this conversion.")
    }

    private fun invalidDescriptor(target: String, detail: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "INVALID_DESCRIPTOR",
        message = "Malformed target descriptor '$target': $detail",
        recovery = "Use a canonical method (Lpkg/Class;->name(params)return), field (Lpkg/Class;->name:type), or type descriptor.",
        retryable = false,
    )
}

/**
 * The compact value stored by [ReferenceIndex]. The four fields occupy 60
 * bits; bits 8..11 remain zero as padding so every field can be decoded
 * without allocating a reference object.
 */
object PackedReference {
    private const val CLASS_SHIFT = 44
    private const val METHOD_SHIFT = 28
    private const val OFFSET_SHIFT = 12
    private const val CLASS_BITS = 20
    private const val METHOD_BITS = 16
    private const val OFFSET_BITS = 16
    private const val OPCODE_BITS = 8
    private const val CLASS_MASK = (1L shl CLASS_BITS) - 1
    private const val METHOD_MASK = (1L shl METHOD_BITS) - 1
    private const val OFFSET_MASK = (1L shl OFFSET_BITS) - 1
    private const val OPCODE_MASK = (1L shl OPCODE_BITS) - 1
    const val MAX_CLASSES = 1 shl CLASS_BITS
    const val MAX_METHODS_PER_CLASS = 1 shl METHOD_BITS
    const val MAX_CODE_OFFSET = (1 shl OFFSET_BITS) - 1

    data class Fields(
        val classIndex: Int,
        val methodIndex: Int,
        val codeOffset: Int,
        val opcodeValue: Int,
    )

    fun pack(classIndex: Int, methodIndex: Int, codeOffset: Int, opcodeValue: Int): Long {
        if (classIndex !in 0 until MAX_CLASSES) {
            throw IllegalArgumentException("class index $classIndex does not fit in $CLASS_BITS bits")
        }
        if (methodIndex !in 0 until MAX_METHODS_PER_CLASS) {
            throw IllegalArgumentException("method index $methodIndex does not fit in $METHOD_BITS bits")
        }
        if (codeOffset !in 0..MAX_CODE_OFFSET) {
            throw IllegalArgumentException("code offset $codeOffset does not fit in $OFFSET_BITS bits")
        }
        if (opcodeValue !in 0..OPCODE_MASK.toInt()) {
            throw IllegalArgumentException("opcode value $opcodeValue does not fit in $OPCODE_BITS bits")
        }

        return ((classIndex.toLong() and CLASS_MASK) shl CLASS_SHIFT) or
            ((methodIndex.toLong() and METHOD_MASK) shl METHOD_SHIFT) or
            ((codeOffset.toLong() and OFFSET_MASK) shl OFFSET_SHIFT) or
            (opcodeValue.toLong() and OPCODE_MASK)
    }

    fun unpack(value: Long): Fields = Fields(
        classIndex = ((value ushr CLASS_SHIFT) and CLASS_MASK).toInt(),
        methodIndex = ((value ushr METHOD_SHIFT) and METHOD_MASK).toInt(),
        codeOffset = ((value ushr OFFSET_SHIFT) and OFFSET_MASK).toInt(),
        opcodeValue = (value and OPCODE_MASK).toInt(),
    )
}

/**
 * A lazy, per-APK inverted reference index. Only the final postings lists
 * are retained as primitive LongArrays; no per-callsite object graph is kept.
 */
class ReferenceIndex(private val classes: List<ClassDef>) {
    data class Batch(
        val kind: ReferenceKind,
        val symbol: String,
        val postings: LongArray,
    )

    data class LocatedInstruction(
        val classDef: ClassDef,
        val method: Method,
        val instruction: Instruction,
        val implementation: MethodImplementation,
        val instructionIndex: Int,
        val codeOffset: Int,
    )

    private val initializedKinds = HashSet<ReferenceKind>()
    private val indexes = EnumMapLike<ReferenceKind, Map<String, LongArray>>()
    private val methodTables = arrayOfNulls<List<Method>>(classes.size)

    @Synchronized
    fun ensureInitialized(kind: ReferenceKind) {
        if (initializedKinds.contains(kind)) return
        if (classes.size >= PackedReference.MAX_CLASSES) {
            throw indexFailure("APK contains ${classes.size} classes; the packed class index supports fewer than ${PackedReference.MAX_CLASSES}.")
        }

        val builders = HashMap<String, LongArrayBuilder>()
        try {
            for (classIndex in classes.indices) {
                val methods = methodsFor(classIndex)
                if (methods.size >= PackedReference.MAX_METHODS_PER_CLASS) {
                    throw indexFailure(
                        "Class '${classes[classIndex].type}' contains ${methods.size} methods; the packed method index supports fewer than ${PackedReference.MAX_METHODS_PER_CLASS}.",
                    )
                }
            }

            if (classes.isNotEmpty()) {
                val parallelism = Runtime.getRuntime().availableProcessors().coerceIn(2, 16)
                val executor = Executors.newFixedThreadPool(parallelism)
                try {
                    val futures = classRanges(parallelism).map { (start, end) ->
                        executor.submit<HashMap<String, LongArrayBuilder>> {
                            scanClassRange(kind, start, end)
                        }
                    }
                    futures.forEach { future ->
                        val chunkBuilders = awaitChunk(future, kind)
                        chunkBuilders.forEach { (symbol, chunkBuilder) ->
                            val mergedBuilder = builders.getOrPut(symbol) { LongArrayBuilder() }
                            mergedBuilder.addAll(chunkBuilder.toArray())
                        }
                    }
                } finally {
                    executor.shutdownNow()
                }
            }

            indexes[kind] = builders.mapValues { (_, builder) -> builder.toArray() }
            initializedKinds += kind
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw indexFailure("Could not build the ${kind.wireName} reference index: ${safeMessage(error)}", error)
        }
    }

    private fun classRanges(parallelism: Int): List<Pair<Int, Int>> {
        if (classes.isEmpty()) return emptyList()
        val chunkSize = (classes.size + parallelism - 1) / parallelism
        return (0 until classes.size step chunkSize).map { start ->
            start to minOf(start + chunkSize, classes.size)
        }
    }

    private fun scanClassRange(
        kind: ReferenceKind,
        startClassIndex: Int,
        endClassIndex: Int,
    ): HashMap<String, LongArrayBuilder> {
        val builders = HashMap<String, LongArrayBuilder>()
        for (classIndex in startClassIndex until endClassIndex) {
            val methods = methodsFor(classIndex)
            for (methodIndex in methods.indices) {
                val method = methods[methodIndex]
                val implementation = method.implementation ?: continue
                var codeOffset = 0
                for (instruction in implementation.instructions) {
                    val width = instruction.codeUnits
                    if (width <= 0) {
                        throw indexFailure(
                            "Could not verify the Dalvik width of opcode ${instruction.opcode.name} in ${classes[classIndex].type}->${methodSignature(method)}.",
                        )
                    }
                    val currentOffset = codeOffset
                    codeOffset = try {
                        Math.addExact(codeOffset, width)
                    } catch (error: ArithmeticException) {
                        throw indexFailure(
                            "Instruction offset overflowed in ${classes[classIndex].type}->${methodSignature(method)}.",
                            error,
                        )
                    }
                    if (currentOffset > PackedReference.MAX_CODE_OFFSET) {
                        throw indexFailure(
                            "Instruction offset $currentOffset in ${classes[classIndex].type}->${methodSignature(method)} exceeds the packed 16-bit offset range.",
                        )
                    }

                    val referenceInstruction = instruction as? ReferenceInstruction ?: continue
                    val reference = validateReference(referenceInstruction.reference, classes[classIndex], method, currentOffset)
                    val referenceKind = referenceKind(reference) ?: continue
                    if (referenceKind != kind) continue

                    val symbol = referenceSymbol(reference)
                    val packed = try {
                        PackedReference.pack(classIndex, methodIndex, currentOffset, packedOpcodeValue(instruction.opcode))
                    } catch (error: IllegalArgumentException) {
                        throw indexFailure(
                            "Could not pack ${classes[classIndex].type}->${methodSignature(method)} at code offset $currentOffset: ${error.message ?: "field out of range"}.",
                            error,
                        )
                    }
                    builders.getOrPut(symbol) { LongArrayBuilder() }.add(packed)
                }
            }
        }
        return builders
    }

    private fun awaitChunk(
        future: Future<HashMap<String, LongArrayBuilder>>,
        kind: ReferenceKind,
    ): HashMap<String, LongArrayBuilder> = try {
        future.get()
    } catch (error: InterruptedException) {
        Thread.currentThread().interrupt()
        throw indexFailure("The ${kind.wireName} reference index scan was interrupted.", error)
    } catch (error: ExecutionException) {
        when (val cause = error.cause) {
            is DexAnalysisFailure -> throw cause
            is RuntimeException -> throw cause
            else -> throw indexFailure(
                "Could not build the ${kind.wireName} reference index: ${safeMessage(cause ?: error)}",
                cause ?: error,
            )
        }
    }

    @Synchronized
    fun batchesFor(target: ResolvedTarget, requestedKind: FindReferences.Kind): List<Batch> {
        val kinds = when {
            requestedKind == FindReferences.Kind.ALL && target.kind == ReferenceKind.TYPE ->
                listOf(ReferenceKind.TYPE, ReferenceKind.METHOD, ReferenceKind.FIELD)
            else -> listOf(target.kind)
        }

        val result = ArrayList<Batch>()
        for (kind in kinds) {
            ensureInitialized(kind)
            val index = indexes[kind].orEmpty()
            if (requestedKind == FindReferences.Kind.ALL && target.kind == ReferenceKind.TYPE && kind != ReferenceKind.TYPE) {
                index.keys.asSequence()
                    .filter { symbolDefiningClass(kind, it) == target.definingClass }
                    .sortedWith(Comparator { left, right -> V3Collation.compareText(left, right) })
                    .forEach { symbol ->
                        result += Batch(kind, symbol, index.getValue(symbol))
                    }
            } else if (target.kind == ReferenceKind.METHOD && !target.descriptor.contains('(')) {
                val prefix = "${target.definingClass}->${target.name}("
                index.keys.asSequence()
                    .filter { it.startsWith(prefix) }
                    .sortedWith(Comparator { left, right -> V3Collation.compareText(left, right) })
                    .forEach { symbol ->
                        result += Batch(ReferenceKind.METHOD, symbol, index.getValue(symbol))
                    }
            } else {
                index[target.descriptor]?.let { postings ->
                    result += Batch(kind, target.descriptor, postings)
                }
            }
        }
        return result
    }

    fun locate(packed: Long): LocatedInstruction {
        val fields = PackedReference.unpack(packed)
        if (fields.classIndex !in classes.indices) {
            throw decodeFailure("Packed reference contains class index ${fields.classIndex}, but the APK has ${classes.size} classes.")
        }
        val classDef = classes[fields.classIndex]
        val methods = methodsFor(fields.classIndex)
        if (fields.methodIndex !in methods.indices) {
            throw decodeFailure("Packed reference contains method index ${fields.methodIndex} outside class '${classDef.type}'.")
        }
        val method = methods[fields.methodIndex]
        val implementation = method.implementation
            ?: throw decodeFailure("Packed reference points to method '${classDef.type}->${methodSignature(method)}' without an implementation.")

        var codeOffset = 0
        for ((instructionIndex, instruction) in implementation.instructions.withIndex()) {
            val width = instruction.codeUnits
            if (width <= 0) {
                throw decodeFailure("Could not verify the Dalvik width of opcode ${instruction.opcode.name} in '${classDef.type}->${methodSignature(method)}'.")
            }
            val currentOffset = codeOffset
            codeOffset = try {
                Math.addExact(codeOffset, width)
            } catch (error: ArithmeticException) {
                throw decodeFailure("Instruction offset overflowed in '${classDef.type}->${methodSignature(method)}'.", error)
            }
            if (currentOffset == fields.codeOffset) {
                val actualOpcodeValue = try {
                    packedOpcodeValue(instruction.opcode)
                } catch (error: IllegalArgumentException) {
                    throw decodeFailure("Could not resolve the DEX value of opcode ${instruction.opcode.name}.", error)
                }
                if (actualOpcodeValue != fields.opcodeValue) {
                    throw decodeFailure("Packed opcode ${fields.opcodeValue} does not match $actualOpcodeValue at '${classDef.type}->${methodSignature(method)}'.")
                }
                if (instruction !is ReferenceInstruction) {
                    throw decodeFailure("Packed reference points to non-reference instruction ${instruction.opcode.name}.")
                }
                return LocatedInstruction(
                    classDef = classDef,
                    method = method,
                    instruction = instruction,
                    implementation = implementation,
                    instructionIndex = instructionIndex,
                    codeOffset = currentOffset,
                )
            }
        }

        throw decodeFailure("Packed reference offset ${fields.codeOffset} is not an instruction boundary in '${classDef.type}->${methodSignature(method)}'.")
    }

    private fun methodsFor(classIndex: Int): List<Method> {
        methodTables[classIndex]?.let { return it }
        return synchronized(methodTables) {
            methodTables[classIndex] ?: classes[classIndex].methods.toList().also { methodTables[classIndex] = it }
        }
    }

    private fun validateReference(reference: Reference, classDef: ClassDef, method: Method, offset: Int): Reference {
        try {
            reference.validateReference()
        } catch (error: RuntimeException) {
            throw indexFailure(
                "Reference validation failed in '${classDef.type}->${methodSignature(method)}' at code offset $offset: ${safeMessage(error)}",
                error,
            )
        }
        return reference
    }

    private fun referenceKind(reference: Reference): ReferenceKind? = when (reference) {
        is MethodReference -> ReferenceKind.METHOD
        is FieldReference -> ReferenceKind.FIELD
        is TypeReference -> ReferenceKind.TYPE
        else -> null
    }

    private fun referenceSymbol(reference: Reference): String = when (reference) {
        is MethodReference -> methodReferenceSignature(reference)
        is FieldReference -> fieldReferenceSignature(reference)
        is TypeReference -> reference.type
        else -> error("Unsupported reference type ${reference.javaClass.name}")
    }

    private fun symbolDefiningClass(kind: ReferenceKind, symbol: String): String = when (kind) {
        ReferenceKind.TYPE -> symbol
        ReferenceKind.METHOD, ReferenceKind.FIELD -> symbol.substringBefore("->")
    }

    private fun methodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "") { it.toString() }})${method.returnType}"

    private fun methodReferenceSignature(reference: MethodReference): String =
        "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"

    private fun fieldReferenceSignature(reference: FieldReference): String =
        "${reference.definingClass}->${reference.name}:${reference.type}"

    private fun indexFailure(message: String, cause: Throwable? = null): DexAnalysisFailure = DexAnalysisFailure(
        code = "INDEX_BUILD_FAILED",
        message = message,
        recovery = "Replace or re-obtain the APK, then retry the reference query.",
        retryable = false,
        cause = cause,
    )

    private fun decodeFailure(message: String, cause: Throwable? = null): DexAnalysisFailure = DexAnalysisFailure(
        code = "REFERENCE_DECODE_FAILED",
        message = message,
        recovery = "Retry the query; if it persists, replace or re-obtain the APK.",
        retryable = false,
        cause = cause,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(500)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName

    private class LongArrayBuilder(initialCapacity: Int = 4) {
        private var values = LongArray(initialCapacity)
        private var size = 0

        fun add(value: Long) {
            if (size == values.size) {
                val nextSize = values.size.checkedDouble()
                values = values.copyOf(nextSize)
            }
            values[size++] = value
        }

        fun addAll(other: LongArray) {
            other.forEach(::add)
        }

        fun toArray(): LongArray = values.copyOf(size)

        private fun Int.checkedDouble(): Int {
            if (this > Int.MAX_VALUE / 2) throw IllegalStateException("reference posting list is too large")
            return this * 2
        }
    }

    /** Small enum-keyed map without depending on a mutable boxed-key API. */
    private class EnumMapLike<K : Enum<K>, V> {
        private val values = HashMap<K, V>()
        operator fun get(key: K): V? = values[key]
        operator fun set(key: K, value: V) {
            values[key] = value
        }
    }
}

data class ReferenceResult(
    val enclosingClass: String,
    val enclosingMethod: String,
    val enclosingMethodAccessFlags: List<String>,
    val opcode: String,
    val codeOffset: Int,
    val instructionIndex: Int,
    val sourceLine: Int?,
    val referencedSymbol: String,
    val referenceKind: ReferenceKind,
) {
    fun toCompact(): String = buildString {
        append(enclosingClass)
        append("->")
        append(enclosingMethod)
        append(" [")
        append(opcode)
        append(" @ offset ")
        append(codeOffset)
        append(" (#")
        append(instructionIndex)
        append(")")
        if (sourceLine != null) {
            append(" line ")
            append(sourceLine)
        }
        append("] -> ")
        append(referencedSymbol)
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "enclosing_class" to enclosingClass,
        "enclosing_method" to enclosingMethod,
        "enclosing_method_access_flags" to enclosingMethodAccessFlags,
        "opcode" to opcode,
        "code_offset" to codeOffset,
        "instruction_index" to instructionIndex,
        "source_line" to sourceLine,
        "referenced_symbol" to referencedSymbol,
        "reference_kind" to referenceKind.wireName,
    )
}

class OutgoingReferenceScanner {
    fun scanMethod(
        classDef: ClassDef,
        method: Method,
        opcodeFilter: OpcodeFilter,
        packageFilter: String?,
        referenceKind: ReferenceKind? = null,
    ): List<ReferenceResult> {
        val implementation = method.implementation ?: return emptyList()
        val results = ArrayList<ReferenceResult>()
        var codeOffset = 0
        try {
            for ((instructionIndex, instruction) in implementation.instructions.withIndex()) {
                val width = instruction.codeUnits
                if (width <= 0) {
                    throw scanFailure(classDef, method, codeOffset, "Could not verify the Dalvik width of opcode ${instruction.opcode.name}.")
                }
                val currentOffset = codeOffset
                codeOffset = Math.addExact(codeOffset, width)

                val opcodeName = normalizeOpcode(instruction.opcode.name)
                if (!opcodeFilter.matches(opcodeName)) continue
                val referenceInstruction = instruction as? ReferenceInstruction ?: continue
                val reference = try {
                    referenceInstruction.reference.also { it.validateReference() }
                } catch (error: RuntimeException) {
                    throw scanFailure(classDef, method, currentOffset, "Reference validation failed: ${safeMessage(error)}", error)
                }
                val kind = referenceKind(reference) ?: continue
                if (referenceKind != null && kind != referenceKind) continue
                val symbol = referenceSymbol(reference)
                if (packageFilter != null && !matchesPackage(referenceDefiningClass(reference), packageFilter)) continue

                results += ReferenceResult(
                    enclosingClass = classDef.type,
                    enclosingMethod = methodSignature(method),
                    enclosingMethodAccessFlags = AccessFlags.getAccessFlagsForMethod(method.accessFlags).map { it.name },
                    opcode = opcodeName,
                    codeOffset = currentOffset,
                    instructionIndex = instructionIndex,
                    sourceLine = sourceLine(implementation, currentOffset),
                    referencedSymbol = symbol,
                    referenceKind = kind,
                )
            }
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: ArithmeticException) {
            throw scanFailure(classDef, method, codeOffset, "Instruction offset overflowed.", error)
        } catch (error: RuntimeException) {
            throw scanFailure(classDef, method, codeOffset, "Could not scan bytecode: ${safeMessage(error)}", error)
        }
        return results
    }

    fun scanClass(
        classDef: ClassDef,
        opcodeFilter: OpcodeFilter,
        packageFilter: String?,
        referenceKind: ReferenceKind? = null,
    ): List<ReferenceResult> = classDef.methods
        .toList()
        .flatMap { method -> scanMethod(classDef, method, opcodeFilter, packageFilter, referenceKind) }

    private fun referenceKind(reference: Reference): ReferenceKind? = when (reference) {
        is MethodReference -> ReferenceKind.METHOD
        is FieldReference -> ReferenceKind.FIELD
        is TypeReference -> ReferenceKind.TYPE
        else -> null
    }

    private fun referenceSymbol(reference: Reference): String = when (reference) {
        is MethodReference -> "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"
        is FieldReference -> "${reference.definingClass}->${reference.name}:${reference.type}"
        is TypeReference -> reference.type
        else -> error("Unsupported reference type ${reference.javaClass.name}")
    }

    private fun referenceDefiningClass(reference: Reference): String = when (reference) {
        is MethodReference -> reference.definingClass
        is FieldReference -> reference.definingClass
        is TypeReference -> reference.type
        else -> ""
    }

    private fun methodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "") { it.toString() }})${method.returnType}"

    private fun sourceLine(implementation: MethodImplementation, codeOffset: Int): Int? {
        var line: Int? = null
        for (debugItem in implementation.debugItems) {
            if (debugItem.codeAddress > codeOffset) break
            if (debugItem is LineNumber) line = debugItem.lineNumber
        }
        return line
    }

    private fun matchesPackage(descriptor: String, packageFilter: String): Boolean {
        val normalized = descriptor.removePrefix("[").removePrefix("L")
        return normalized.startsWith(packageFilter.removePrefix("L"))
    }

    private fun normalizeOpcode(name: String): String = name.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')

    private fun scanFailure(
        classDef: ClassDef,
        method: Method,
        offset: Int,
        detail: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = "REFERENCE_SCAN_FAILED",
        message = "Could not scan '${classDef.type}->${methodSignature(method)}' at code offset $offset: $detail",
        recovery = "Replace or re-obtain the APK, then retry the reference query.",
        retryable = false,
        cause = cause,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(500)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName
}

class OpcodeFilter private constructor(private val values: Set<String>) {
    fun matches(opcode: String): Boolean {
        if (values.isEmpty()) return true
        return values.any { filter ->
            when (filter) {
                "INVOKE", "IGET", "IPUT", "SGET", "SPUT" -> opcode == filter || opcode.startsWith("${filter}_")
                "FIELD_READ" -> opcode == "IGET" || opcode.startsWith("IGET_") || opcode == "SGET" || opcode.startsWith("SGET_")
                "FIELD_WRITE" -> opcode == "IPUT" || opcode.startsWith("IPUT_") || opcode == "SPUT" || opcode.startsWith("SPUT_")
                else -> opcode == filter
            }
        }
    }

    /** Returns a SQLite predicate equivalent to [matches] for indexed rows. */
    internal fun sqlPredicate(column: String): Pair<String, List<String>>? {
        if (values.isEmpty()) return null

        val predicates = ArrayList<String>(values.size)
        val parameters = ArrayList<String>()
        values.forEach { filter ->
            when (filter) {
                "FIELD_READ" -> predicates += "($column = 'IGET' OR substr($column, 1, 5) = 'IGET_' OR $column = 'SGET' OR substr($column, 1, 5) = 'SGET_')"
                "FIELD_WRITE" -> predicates += "($column = 'IPUT' OR substr($column, 1, 5) = 'IPUT_' OR $column = 'SPUT' OR substr($column, 1, 5) = 'SPUT_')"
                "INVOKE", "IGET", "IPUT", "SGET", "SPUT" -> {
                    val prefix = "${filter}_"
                    predicates += "($column = ? OR substr($column, 1, length(?)) = ?)"
                    parameters += filter
                    parameters += prefix
                    parameters += prefix
                }
                else -> {
                    predicates += "$column = ?"
                    parameters += filter
                }
            }
        }
        return predicates.joinToString(" OR ", prefix = "(", postfix = ")") to parameters
    }

    companion object {
        private val familyNames = setOf("INVOKE", "IGET", "IPUT", "SGET", "SPUT", "FIELD_READ", "FIELD_WRITE")
        private val opcodeNames = Opcode.values().map { normalize(it.name) }.toSet()

        fun parse(values: List<String>): OpcodeFilter {
            val normalized = values.mapIndexed { index, value ->
                if (value.isEmpty() || value.length > 64) {
                    throw DexAnalysisFailure(
                        code = "UNKNOWN_OPCODE_FILTER",
                        message = "opcode_filter[$index] must be a non-empty opcode or opcode family.",
                        recovery = "Use a Dalvik opcode such as INVOKE_STATIC, IGET_OBJECT, or a documented family such as INVOKE.",
                        retryable = false,
                    )
                }
                normalize(value)
            }.toSet()
            normalized.firstOrNull { it !in familyNames && it !in opcodeNames }?.let { unknown ->
                throw DexAnalysisFailure(
                    code = "UNKNOWN_OPCODE_FILTER",
                    message = "Unknown opcode filter '$unknown'.",
                    recovery = "Use a valid dexlib2 opcode name or one of INVOKE, IGET, IPUT, SGET, SPUT, FIELD_READ, FIELD_WRITE.",
                    retryable = false,
                )
            }
            return OpcodeFilter(normalized)
        }

        fun none(): OpcodeFilter = OpcodeFilter(emptySet())

        private fun normalize(value: String): String = value.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')
    }
}

class FindReferences(private val dexRepository: DexRepository) {
    enum class Direction(val wireName: String) {
        INCOMING("incoming"),
        OUTGOING("outgoing"),
    }

    enum class Kind(val wireName: String) {
        AUTO("auto"),
        METHOD("method"),
        FIELD("field"),
        TYPE("type"),
        ALL("all"),
    }

    data class Request(
        val apk: String,
        val target: String,
        val direction: Direction = Direction.INCOMING,
        val kind: Kind = Kind.AUTO,
        val opcodeFilter: List<String> = emptyList(),
        val packageFilter: String? = null,
        val offset: Int = DEFAULT_OFFSET,
        val limit: Int = DEFAULT_LIMIT,
        val format: OutputFormat = OutputFormat.COMPACT,
    )

    data class Pagination(
        val totalCount: Int,
        val offset: Int,
        val limit: Int,
        val hasMore: Boolean,
        val nextOffset: Int?,
    )

    data class Diagnostics(
        val notes: List<String>,
        val targetStatus: String,
    ) {
        fun toMap(): Map<String, Any?> = mapOf(
            "notes" to notes,
            "target_status" to targetStatus,
        )
    }

    data class Response(
        val apk: String,
        val target: String,
        val resolvedTarget: ResolvedTarget,
        val direction: Direction,
        val kind: Kind,
        val format: OutputFormat = OutputFormat.COMPACT,
        val references: List<ReferenceResult>,
        val pagination: Pagination,
        val diagnostics: Diagnostics?,
    ) {
        fun toStructuredContent(): Map<String, Any?> {
            val resolved = linkedMapOf<String, Any?>(
                "kind" to resolvedTarget.kind.wireName,
                "defining_class" to resolvedTarget.definingClass,
                "descriptor" to resolvedTarget.descriptor,
                "is_defined_in_apk" to resolvedTarget.isDefinedInApk,
            )
            resolvedTarget.name?.let { resolved["name"] = it }
            return linkedMapOf(
                "apk" to apk,
                "target" to target,
                "resolved_target" to resolved,
                "direction" to direction.wireName,
                "kind" to kind.wireName,
                "format" to format.wireName,
                "references" to references.map(ReferenceResult::toCompact),
                "pagination" to linkedMapOf(
                    "total_count" to pagination.totalCount,
                    "offset" to pagination.offset,
                    "limit" to pagination.limit,
                    "has_more" to pagination.hasMore,
                    "next_offset" to pagination.nextOffset,
                ),
                "diagnostics" to diagnostics?.toMap(),
            )
        }
    }

    private data class TargetResolution(
        val target: ResolvedTarget,
        val classDef: ClassDef?,
        val method: Method?,
    )

    private val outgoingScanner = OutgoingReferenceScanner()

    fun find(request: Request): Response {
        val validatedRequest = validateRequest(request)
        val scope = if (validatedRequest.direction == Direction.OUTGOING) {
            SqliteIndexStore.Scope.REFERENCES_ALL
        } else {
            incomingScope(validatedRequest)
        }
        return dexRepository.persistentIndex.withCompletedScopeOrElse(
            apk = validatedRequest.apk,
            scope = scope,
            indexed = { index -> findIndexed(index, validatedRequest) },
            fallback = { findInMemory(validatedRequest) },
        )
    }

    private fun incomingScope(request: Request): SqliteIndexStore.Scope {
        if (request.kind == Kind.ALL) return SqliteIndexStore.Scope.REFERENCES_ALL
        val parsed = TargetDescriptorParser.parse(request.target, request.kind, emptyList())
        return SqliteIndexStore.Scope.forReference(parsed.kind)
    }

    private fun findInMemory(request: Request): Response {
        val loadedApk = dexRepository.load(request.apk)
        val parsedTarget = TargetDescriptorParser.parse(request.target, request.kind, loadedApk.classes)
        val targetResolution = resolveTarget(parsedTarget, request, loadedApk.classes)
        val opcodeFilter = OpcodeFilter.parse(request.opcodeFilter)
        val page = when (request.direction) {
            Direction.INCOMING -> incomingPage(loadedApk, targetResolution.target, request, opcodeFilter)
            Direction.OUTGOING -> outgoingPage(loadedApk, targetResolution, request, opcodeFilter)
        }
        val diagnostics = diagnosticsFor(targetResolution.target, request, page.pagination.totalCount, page.notes)
        return Response(
            apk = request.apk,
            target = request.target,
            resolvedTarget = targetResolution.target,
            direction = request.direction,
            kind = request.kind,
            format = OutputFormat.COMPACT,
            references = page.references,
            pagination = page.pagination,
            diagnostics = diagnostics,
        )
    }

    private data class IndexedTargetResolution(
        val target: ResolvedTarget,
        val classId: Long?,
        val methodId: Long?,
        val methodName: String?,
    )

    private fun findIndexed(
        index: SqliteIndexStore.IndexReader,
        request: Request,
    ): Response {
        val parsedTarget = TargetDescriptorParser.parse(request.target, request.kind, emptyList())
        val targetResolution = resolveIndexedTarget(parsedTarget, request, index)
        val opcodeFilter = OpcodeFilter.parse(request.opcodeFilter)
        val page = when (request.direction) {
            Direction.INCOMING -> incomingIndexedPage(index, targetResolution.target, request, opcodeFilter)
            Direction.OUTGOING -> outgoingIndexedPage(index, targetResolution, request, opcodeFilter)
        }
        val diagnostics = diagnosticsFor(targetResolution.target, request, page.pagination.totalCount, page.notes)
        return Response(
            apk = request.apk,
            target = request.target,
            resolvedTarget = targetResolution.target,
            direction = request.direction,
            kind = request.kind,
            format = OutputFormat.COMPACT,
            references = page.references,
            pagination = page.pagination,
            diagnostics = diagnostics,
        )
    }

    private fun resolveIndexedTarget(
        parsed: ResolvedTarget,
        request: Request,
        index: SqliteIndexStore.IndexReader,
    ): IndexedTargetResolution {
        val classMatches = index.classesByDescriptor(parsed.definingClass)
        if (parsed.kind == ReferenceKind.TYPE) {
            if (request.direction == Direction.OUTGOING && classMatches.size > 1) {
                throw DexAnalysisFailure(
                    code = "TARGET_AMBIGUOUS",
                    message = "Type '${parsed.definingClass}' appears in multiple DEX class definitions.",
                    recovery = "Use an APK with one definition for the requested outgoing class target.",
                    retryable = false,
                )
            }
            return IndexedTargetResolution(
                target = parsed.copy(isDefinedInApk = classMatches.isNotEmpty()),
                classId = classMatches.singleOrNull()?.classId,
                methodId = null,
                methodName = null,
            )
        }

        if (classMatches.isEmpty()) {
            return IndexedTargetResolution(parsed.copy(isDefinedInApk = false), null, null, null)
        }
        if (classMatches.size > 1) {
            throw DexAnalysisFailure(
                code = "TARGET_AMBIGUOUS",
                message = "Class '${parsed.definingClass}' appears in multiple DEX class definitions.",
                recovery = "Use an APK with one definition for the requested target.",
                retryable = false,
            )
        }

        val classId = classMatches.single().classId
        return when (parsed.kind) {
            ReferenceKind.METHOD -> {
                if (!parsed.descriptor.contains('(')) {
                    IndexedTargetResolution(parsed.copy(isDefinedInApk = true), classId, null, parsed.name)
                } else {
                    val signature = parsed.descriptor.substringAfter("->")
                    val matches = index.methodsForClass(classId).filter { it.signature == signature }
                    when {
                        matches.isEmpty() -> throw targetNotFound(parsed, request.apk)
                        matches.size > 1 -> throw targetAmbiguous(parsed, request.apk)
                        else -> IndexedTargetResolution(parsed.copy(isDefinedInApk = true), classId, matches.single().methodId, null)
                    }
                }
            }

            ReferenceKind.FIELD -> {
                val fieldSignature = parsed.descriptor.substringAfter("->")
                val matches = index.fieldsForClass(classId).filter { "${it.name}:${it.type}" == fieldSignature }
                when {
                    matches.isEmpty() -> throw targetNotFound(parsed, request.apk)
                    matches.size > 1 -> throw targetAmbiguous(parsed, request.apk)
                    else -> IndexedTargetResolution(parsed.copy(isDefinedInApk = true), classId, null, null)
                }
            }

            ReferenceKind.TYPE -> error("Handled above")
        }
    }

    private fun incomingIndexedPage(
        index: SqliteIndexStore.IndexReader,
        target: ResolvedTarget,
        request: Request,
        opcodeFilter: OpcodeFilter,
    ): Page {
        val indexedPage = index.incomingReferencePage(
            target = target,
            requestedKind = request.kind,
            packageFilter = request.packageFilter,
            opcodeFilter = opcodeFilter,
            offset = request.offset,
            limit = request.limit,
        )
        return page(
            references = indexedPage.matches.map { it.toReferenceResult() },
            total = indexedPage.totalCount,
            request = request,
        )
    }

    private fun outgoingIndexedPage(
        index: SqliteIndexStore.IndexReader,
        resolution: IndexedTargetResolution,
        request: Request,
        opcodeFilter: OpcodeFilter,
    ): Page {
        if (resolution.target.kind == ReferenceKind.FIELD) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "Outgoing references require a concrete method or class target; fields do not contain executable bytecode.",
                recovery = "Use direction incoming for field readers/writers, or target the method that accesses the field.",
                retryable = false,
            )
        }
        val classId = resolution.classId
            ?: return page(emptyList(), 0L, request, listOf("Target is not defined in the APK, so no outgoing bytecode can be scanned."))

        val references = ArrayList<ReferenceResult>(request.limit)
        var total = 0L
        index.forEachOutgoingReference(classId, resolution.methodId, resolution.methodName) { row ->
            if (!opcodeFilter.matches(row.opcode)) return@forEachOutgoingReference
            val referencedClass = if (row.kind == ReferenceKind.TYPE) {
                row.symbol
            } else {
                row.symbol.substringBefore("->")
            }
            if (request.packageFilter != null && !matchesPackage(referencedClass, request.packageFilter)) {
                return@forEachOutgoingReference
            }
            val resultIndex = total
            total = checkedCount(total, request.apk)
            if (resultIndex >= request.offset.toLong() && references.size < request.limit) {
                references += row.toReferenceResult()
            }
        }
        if (resolution.target.kind == ReferenceKind.METHOD && resolution.methodId == null && total == 0L) {
            val methodName = resolution.target.name ?: ""
            if (resolution.methodName == methodName) {
                // A class-qualified method prefix is required to resolve at
                // least one declared overload, matching the dexlib2 path.
                val methods = index.methodsForClass(classId).count { it.name == methodName }
                if (methods == 0) throw targetNotFound(resolution.target, request.apk)
            }
        }
        return page(references, total, request)
    }

    private fun SqliteIndexStore.ReferenceRecord.toReferenceResult(): ReferenceResult = ReferenceResult(
        enclosingClass = enclosingClass,
        enclosingMethod = enclosingMethod,
        enclosingMethodAccessFlags = AccessFlags.getAccessFlagsForMethod(enclosingMethodAccessFlags).map { it.name },
        opcode = opcode,
        codeOffset = codeOffset,
        instructionIndex = instructionIndex,
        sourceLine = sourceLine,
        referencedSymbol = symbol,
        referenceKind = kind,
    )

    private data class Page(
        val references: List<ReferenceResult>,
        val pagination: Pagination,
        val notes: List<String> = emptyList(),
    )

    private fun incomingPage(
        loadedApk: DexRepository.LoadedApk,
        target: ResolvedTarget,
        request: Request,
        opcodeFilter: OpcodeFilter,
    ): Page {
        val batches = loadedApk.referenceIndex.batchesFor(target, request.kind)
        val references = ArrayList<ReferenceResult>(request.limit)
        var total = 0L
        for (batch in batches) {
            for (packed in batch.postings) {
                val fields = PackedReference.unpack(packed)
                val opcode = opcodeName(fields.opcodeValue)
                if (!opcodeFilter.matches(opcode)) continue
                if (fields.classIndex !in loadedApk.classes.indices) {
                    throw DexAnalysisFailure(
                        code = "REFERENCE_DECODE_FAILED",
                        message = "Packed reference contains class index ${fields.classIndex}, but the APK has ${loadedApk.classes.size} classes.",
                        recovery = "Retry the query; if it persists, replace or re-obtain the APK.",
                        retryable = false,
                    )
                }
                val enclosingClass = loadedApk.classes[fields.classIndex].type
                if (request.packageFilter != null && !matchesPackage(enclosingClass, request.packageFilter)) continue

                val resultIndex = total
                total = checkedCount(total, request.apk)
                if (resultIndex >= request.offset.toLong() && references.size < request.limit) {
                    val located = loadedApk.referenceIndex.locate(packed)
                    references += located.toResult(batch)
                }
            }
        }
        return page(references, total, request)
    }

    private fun outgoingPage(
        loadedApk: DexRepository.LoadedApk,
        resolution: TargetResolution,
        request: Request,
        opcodeFilter: OpcodeFilter,
    ): Page {
        if (resolution.target.kind == ReferenceKind.FIELD) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "Outgoing references require a concrete method or class target; fields do not contain executable bytecode.",
                recovery = "Use direction incoming for field readers/writers, or target the method that accesses the field.",
                retryable = false,
            )
        }
        val classDef = resolution.classDef
        if (classDef == null) {
            return page(emptyList(), 0L, request, listOf("Target is not defined in the APK, so no outgoing bytecode can be scanned."))
        }

        // The target kind validates the descriptor; outgoing semantics for an
        // executable target include methods, fields, and type references. Use
        // opcode_filter when a caller wants only INVOKE/IGET/etc.
        val selectedKind: ReferenceKind? = null
        val references = ArrayList<ReferenceResult>(request.limit)
        var total = 0L
        val methods = when {
            resolution.target.kind != ReferenceKind.METHOD -> classDef.methods.toList()
            !resolution.target.descriptor.contains('(') -> {
                val matches = classDef.methods.filter { it.name == resolution.target.name }
                if (matches.isEmpty()) throw targetNotFound(resolution.target, request.apk)
                matches
            }
            else -> listOfNotNull(resolution.method)
        }
        for (candidate in methods) {
            val scanned = outgoingScanner.scanMethod(
                classDef = classDef,
                method = candidate,
                opcodeFilter = opcodeFilter,
                packageFilter = request.packageFilter,
                referenceKind = selectedKind,
            )
            for (reference in scanned) {
                val resultIndex = total
                total = checkedCount(total, request.apk)
                if (resultIndex >= request.offset.toLong() && references.size < request.limit) {
                    references += reference
                }
            }
        }
        return page(references, total, request)
    }

    private fun resolveTarget(
        parsed: ResolvedTarget,
        request: Request,
        classes: List<ClassDef>,
    ): TargetResolution {
        val classMatches = classes.filter { it.type == parsed.definingClass }
        if (parsed.kind == ReferenceKind.TYPE) {
            if (request.direction == Direction.OUTGOING && classMatches.size > 1) {
                throw DexAnalysisFailure(
                    code = "TARGET_AMBIGUOUS",
                    message = "Type '${parsed.definingClass}' appears in multiple DEX class definitions.",
                    recovery = "Use an APK with one definition for the requested outgoing class target.",
                    retryable = false,
                )
            }
            return TargetResolution(parsed.copy(isDefinedInApk = classMatches.isNotEmpty()), classMatches.singleOrNull(), null)
        }

        if (classMatches.isEmpty()) {
            return TargetResolution(parsed.copy(isDefinedInApk = false), null, null)
        }
        if (classMatches.size > 1) {
            throw DexAnalysisFailure(
                code = "TARGET_AMBIGUOUS",
                message = "Class '${parsed.definingClass}' appears in multiple DEX class definitions.",
                recovery = "Use an APK with one definition for the requested target.",
                retryable = false,
            )
        }

        val classDef = classMatches.single()
        return when (parsed.kind) {
            ReferenceKind.METHOD -> {
                if (!parsed.descriptor.contains('(')) {
                    return TargetResolution(parsed.copy(isDefinedInApk = true), classDef, null)
                }
                val matches = classDef.methods.filter { methodSignature(it) == parsed.descriptor.substringAfter("->") }
                when {
                    matches.isEmpty() -> throw targetNotFound(parsed, request.apk)
                    matches.size > 1 -> throw targetAmbiguous(parsed, request.apk)
                    else -> TargetResolution(parsed.copy(isDefinedInApk = true), classDef, matches.single())
                }
            }
            ReferenceKind.FIELD -> {
                val matches = classDef.fields.filter { fieldSignature(it) == parsed.descriptor.substringAfter("->") }
                when {
                    matches.isEmpty() -> throw targetNotFound(parsed, request.apk)
                    matches.size > 1 -> throw targetAmbiguous(parsed, request.apk)
                    else -> TargetResolution(parsed.copy(isDefinedInApk = true), classDef, null)
                }
            }
            ReferenceKind.TYPE -> error("Handled above")
        }
    }

    private fun diagnosticsFor(target: ResolvedTarget, request: Request, totalCount: Int, extraNotes: List<String>): Diagnostics? {
        val status = if (target.isDefinedInApk) "FOUND_IN_APK" else "FRAMEWORK_OR_EXTERNAL"
        val notes = ArrayList<String>(extraNotes)
        if (!target.isDefinedInApk) {
            notes += "Target '${target.descriptor}' is not defined in the APK; incoming references may still originate from APK code."
        }
        if (totalCount == 0) {
            val relation = if (request.direction == Direction.INCOMING) "incoming references" else "outgoing references"
            notes += "Target '${target.descriptor}' has 0 $relation after the requested filters."
        }
        return if (notes.isEmpty()) null else Diagnostics(notes.take(MAX_DIAGNOSTIC_NOTES), status)
    }

    private fun ReferenceIndex.LocatedInstruction.toResult(batch: ReferenceIndex.Batch): ReferenceResult {
        val reference = (instruction as? ReferenceInstruction)?.reference
            ?: throw DexAnalysisFailure(
                code = "REFERENCE_DECODE_FAILED",
                message = "Indexed instruction at ${classDef.type}->${methodSignature(method)} is no longer a reference instruction.",
                recovery = "Retry the query; if it persists, replace or re-obtain the APK.",
                retryable = false,
            )
        val actualKind = referenceKind(reference)
        val actualSymbol = referenceSymbol(reference)
        if (actualKind != batch.kind || actualSymbol != batch.symbol) {
            throw DexAnalysisFailure(
                code = "REFERENCE_DECODE_FAILED",
                message = "Indexed reference at ${classDef.type}->${methodSignature(method)} did not match '${batch.symbol}'.",
                recovery = "Retry the query; if it persists, replace or re-obtain the APK.",
                retryable = false,
            )
        }
        val opcode = normalizeOpcode(instruction.opcode.name)
        return ReferenceResult(
            enclosingClass = classDef.type,
            enclosingMethod = methodSignature(method),
            enclosingMethodAccessFlags = AccessFlags.getAccessFlagsForMethod(method.accessFlags).map { it.name },
            opcode = opcode,
            codeOffset = codeOffset,
            instructionIndex = instructionIndex,
            sourceLine = sourceLine(implementation, codeOffset),
            referencedSymbol = batch.symbol,
            referenceKind = batch.kind,
        )
    }

    private fun page(references: List<ReferenceResult>, total: Long, request: Request, notes: List<String> = emptyList()): Page {
        if (total > Int.MAX_VALUE) {
            throw DexAnalysisFailure(
                code = "REFERENCE_QUERY_FAILED",
                message = "Reference count exceeded the supported JSON integer range.",
                recovery = "Narrow the query with package_filter or opcode_filter, then retry.",
                retryable = false,
            )
        }
        val totalCount = total.toInt()
        val hasMore = request.offset.toLong() + references.size.toLong() < total
        val nextOffset = if (hasMore) {
            val next = request.offset.toLong() + references.size.toLong()
            if (next > Int.MAX_VALUE) {
                throw DexAnalysisFailure(
                    code = "REFERENCE_QUERY_FAILED",
                    message = "Next pagination offset exceeded the supported integer range.",
                    recovery = "Narrow the query with package_filter or opcode_filter, then retry.",
                    retryable = false,
                )
            }
            next.toInt()
        } else {
            null
        }
        return Page(
            references = references,
            pagination = Pagination(totalCount, request.offset, request.limit, hasMore, nextOffset),
            notes = notes,
        )
    }

    private fun validateRequest(request: Request): Request {
        if (request.apk.isEmpty()) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "apk must be a non-empty APK path.",
                recovery = "Provide an absolute or relative path to an existing APK/container file.",
                retryable = false,
            )
        }
        if (request.target.isEmpty()) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "target must be a non-empty Dalvik descriptor.",
                recovery = "Provide a canonical method, field, or type descriptor.",
                retryable = false,
            )
        }
        if (request.offset < 0) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "offset must be non-negative.",
                recovery = "Use a zero-based non-negative pagination offset.",
                retryable = false,
            )
        }
        if (request.limit < 1) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a bounded page size between 1 and $MAX_LIMIT.",
                retryable = false,
            )
        }
        request.packageFilter?.let { packageFilter ->
            if (packageFilter.isEmpty() || packageFilter.length > MAX_PACKAGE_FILTER_LENGTH || packageFilter.any(Char::isWhitespace)) {
                throw DexAnalysisFailure(
                    code = "INVALID_ARGUMENT",
                    message = "package_filter must be a non-empty internal package prefix without whitespace.",
                    recovery = "Use a prefix such as com/x/composer/ or omit package_filter.",
                    retryable = false,
                )
            }
        }
        if (request.opcodeFilter.size > MAX_OPCODE_FILTERS) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "opcode_filter may contain at most $MAX_OPCODE_FILTERS values.",
                recovery = "Use a smaller bounded set of opcode names or families.",
                retryable = false,
            )
        }
        return request.copy(
            limit = request.limit.coerceAtMost(MAX_LIMIT),
            format = OutputFormat.COMPACT,
        )
    }

    private fun targetNotFound(target: ResolvedTarget, apk: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "TARGET_NOT_FOUND",
        message = "${target.kind.wireName.replaceFirstChar { it.uppercase(Locale.ROOT) }} '${target.descriptor}' was not found in APK '$apk'.",
        recovery = "Verify the exact target signature with search_anchors or inspect_method.",
        retryable = false,
    )

    private fun targetAmbiguous(target: ResolvedTarget, apk: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "TARGET_AMBIGUOUS",
        message = "Multiple ${target.kind.wireName} definitions matched '${target.descriptor}' in APK '$apk'.",
        recovery = "Use an APK with unique class/member definitions.",
        retryable = false,
    )

    private fun checkedCount(value: Long, apk: String): Long {
        if (value == Int.MAX_VALUE.toLong()) {
            throw DexAnalysisFailure(
                code = "REFERENCE_QUERY_FAILED",
                message = "Reference count exceeded the supported JSON integer range while scanning APK '$apk'.",
                recovery = "Narrow the query with package_filter or opcode_filter, then retry.",
                retryable = false,
            )
        }
        return value + 1
    }

    private fun opcodeName(value: Int): String =
        PACKED_OPCODE_NAMES[value]?.let(::normalizeOpcode)
            ?: throw DexAnalysisFailure(
                code = "REFERENCE_DECODE_FAILED",
                message = "Packed reference contains unknown opcode value $value.",
                recovery = "Retry the query; if it persists, replace or re-obtain the APK.",
                retryable = false,
            )

    private fun matchesPackage(descriptor: String, packageFilter: String): Boolean =
        descriptor.removePrefix("[").removePrefix("L").startsWith(packageFilter.removePrefix("L"))

    private fun referenceKind(reference: Reference): ReferenceKind? = when (reference) {
        is MethodReference -> ReferenceKind.METHOD
        is FieldReference -> ReferenceKind.FIELD
        is TypeReference -> ReferenceKind.TYPE
        else -> null
    }

    private fun referenceSymbol(reference: Reference): String = when (reference) {
        is MethodReference -> "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"
        is FieldReference -> "${reference.definingClass}->${reference.name}:${reference.type}"
        is TypeReference -> reference.type
        else -> error("Unsupported reference type ${reference.javaClass.name}")
    }

    private fun methodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "") { it.toString() }})${method.returnType}"

    private fun fieldSignature(field: Field): String = "${field.name}:${field.type}"

    private fun sourceLine(implementation: MethodImplementation, codeOffset: Int): Int? {
        var line: Int? = null
        for (debugItem in implementation.debugItems) {
            if (debugItem.codeAddress > codeOffset) break
            if (debugItem is LineNumber) line = debugItem.lineNumber
        }
        return line
    }

    private fun normalizeOpcode(name: String): String = name.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')

    companion object {
        const val DEFAULT_OFFSET = 0
        const val DEFAULT_LIMIT = 25
        const val MAX_LIMIT = 500
        private const val MAX_OPCODE_FILTERS = 32
        private const val MAX_PACKAGE_FILTER_LENGTH = 512
        private const val MAX_DIAGNOSTIC_NOTES = 8
    }
}

private fun FindReferences.Kind.toReferenceKind(): ReferenceKind = when (this) {
    FindReferences.Kind.METHOD -> ReferenceKind.METHOD
    FindReferences.Kind.FIELD -> ReferenceKind.FIELD
    FindReferences.Kind.TYPE -> ReferenceKind.TYPE
    FindReferences.Kind.AUTO, FindReferences.Kind.ALL -> error("A concrete reference kind is required")
}

private val ReferenceKind.wireName: String
    get() = name.lowercase(Locale.ROOT)

private fun parseFindReferencesRequest(arguments: Map<String, Any?>): FindReferences.Request {
    val allowedArguments = setOf("apk", "target", "direction", "kind", "opcode_filter", "package_filter", "offset", "limit", "format")
    val unknown = arguments.keys - allowedArguments
    if (unknown.isNotEmpty()) {
        throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "Unknown find_references argument '${unknown.sorted().first()}'.",
            recovery = "Use only the properties documented by find_references.",
            retryable = false,
        )
    }

    fun requiredString(name: String): String {
        val value = arguments[name]
        if (value !is String || value.isEmpty()) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "$name must be a non-empty string.",
                recovery = "Provide the required find_references arguments with their documented types.",
                retryable = false,
            )
        }
        return value
    }

    val direction = when (val value = if (arguments.containsKey("direction")) arguments["direction"] else "incoming") {
        "incoming" -> FindReferences.Direction.INCOMING
        "outgoing" -> FindReferences.Direction.OUTGOING
        else -> throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "direction must be incoming or outgoing.",
            recovery = "Use direction incoming or outgoing.",
            retryable = false,
        )
    }
    val kind = when (val value = if (arguments.containsKey("kind")) arguments["kind"] else "auto") {
        "auto" -> FindReferences.Kind.AUTO
        "method" -> FindReferences.Kind.METHOD
        "field" -> FindReferences.Kind.FIELD
        "type" -> FindReferences.Kind.TYPE
        "all" -> FindReferences.Kind.ALL
        else -> throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "kind must be auto, method, field, type, or all.",
            recovery = "Use a documented kind value or omit kind for automatic detection.",
            retryable = false,
        )
    }

    val opcodeFilter = when {
        !arguments.containsKey("opcode_filter") -> emptyList()
        arguments["opcode_filter"] !is List<*> -> throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "opcode_filter must be an array of strings.",
            recovery = "Provide values such as [\"INVOKE_STATIC\"] or omit opcode_filter.",
            retryable = false,
        )
        else -> (arguments["opcode_filter"] as List<*>).mapIndexed { index, value ->
            if (value !is String || value.isEmpty()) {
                throw DexAnalysisFailure(
                    code = "INVALID_ARGUMENT",
                    message = "opcode_filter[$index] must be a non-empty string.",
                    recovery = "Use a Dalvik opcode name or recognized opcode family.",
                    retryable = false,
                )
            }
            value
        }
    }

    val packageFilter = if (!arguments.containsKey("package_filter")) {
        null
    } else {
        val value = arguments["package_filter"]
        if (value !is String || value.isEmpty()) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "package_filter must be a non-empty string when provided.",
                recovery = "Omit package_filter or provide an internal package prefix.",
                retryable = false,
            )
        }
        value
    }

    val offset = if (arguments.containsKey("offset")) {
        parseFindReferencesInteger(arguments["offset"], "offset", FindReferences.DEFAULT_OFFSET)
    } else {
        FindReferences.DEFAULT_OFFSET
    }
    val limit = (if (arguments.containsKey("limit")) {
        parseFindReferencesInteger(arguments["limit"], "limit", FindReferences.DEFAULT_LIMIT)
    } else {
        FindReferences.DEFAULT_LIMIT
    }).coerceAtMost(FindReferences.MAX_LIMIT)
    if (offset < 0) {
        throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "offset must be non-negative.",
            recovery = "Use a zero-based non-negative pagination offset.",
            retryable = false,
        )
    }
    if (limit < 1) {
        throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "limit must be between 1 and ${FindReferences.MAX_LIMIT}.",
            recovery = "Use a bounded page size between 1 and ${FindReferences.MAX_LIMIT}.",
            retryable = false,
        )
    }

    val format = if (!arguments.containsKey("format")) {
        OutputFormat.COMPACT
    } else {
        if (arguments["format"] !is String) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "format must be a string when provided; output is always compact.",
                recovery = "Provide any string format value, or omit format to use compact output.",
                retryable = false,
            )
        }
        OutputFormat.COMPACT
    }

    return FindReferences.Request(
        apk = requiredString("apk"),
        target = requiredString("target"),
        direction = direction,
        kind = kind,
        opcodeFilter = opcodeFilter,
        packageFilter = packageFilter,
        offset = offset,
        limit = limit,
        format = format,
    )
}

private fun parseFindReferencesInteger(value: Any?, name: String, default: Int): Int {
    if (value == null) return default
    if (value !is Number || value.toString().toLongOrNull() == null) {
        throw DexAnalysisFailure(
            code = "INVALID_ARGUMENT",
            message = "$name must be an integer.",
            recovery = "Provide a whole-number $name value.",
            retryable = false,
        )
    }
    return value.toString().toIntOrNull() ?: throw DexAnalysisFailure(
        code = "INVALID_ARGUMENT",
        message = "$name is outside the supported integer range.",
        recovery = "Provide a smaller whole-number $name value.",
        retryable = false,
    )
}

/** Complete MCP input/output schemas for the bounded find_references primitive. */
fun findReferencesTool(): McpSchema.Tool = McpSchema.Tool.builder()
    .name("find_references")
    .title("Find References")
    .description("Locate incoming callers/readers/writers or outgoing callees/member accesses/type references for a method, field, or class across all DEX files in an explicit APK path.")
    .inputSchema(
        mapOf(
            "type" to "object",
            "properties" to mapOf(
                "apk" to mapOf("type" to "string", "minLength" to 1, "description" to "Absolute or relative path to an APK/container file on disk (e.g. /tmp/patched.apk)."),
                "target" to mapOf("type" to "string", "minLength" to 1, "description" to "Method, field, or type descriptor. Method targets also accept prefixes such as 'Lclass;->name' (e.g. 'Lcom/example/Foo;-><init>') to match all overloads."),
                "direction" to mapOf("type" to "string", "enum" to listOf("incoming", "outgoing"), "default" to "incoming"),
                "kind" to mapOf("type" to "string", "enum" to listOf("auto", "method", "field", "type", "all"), "default" to "auto"),
                "opcode_filter" to mapOf("type" to "array", "items" to mapOf("type" to "string")),
                "package_filter" to mapOf("type" to "string", "minLength" to 1),
                "offset" to mapOf("type" to "integer", "minimum" to 0, "default" to FindReferences.DEFAULT_OFFSET),
                "limit" to mapOf(
                    "type" to "integer",
                    "minimum" to 1,
                    "maximum" to FindReferences.MAX_LIMIT,
                    "default" to FindReferences.DEFAULT_LIMIT,
                    "description" to "Number of references to return (1..${FindReferences.MAX_LIMIT}, default ${FindReferences.DEFAULT_LIMIT}; values above ${FindReferences.MAX_LIMIT} will be clamped).",
                ),
                "format" to mapOf(
                    "type" to "string",
                    "default" to OutputFormat.COMPACT.wireName,
                    "description" to "Output is always compact, token-efficient linearized smali reference lines; legacy format values are accepted and ignored.",
                ),
            ),
            "required" to listOf("apk", "target"),
            "additionalProperties" to false,
        ),
    )
    .outputSchema(
        mapOf(
            "type" to "object",
            "properties" to mapOf(
                "apk" to mapOf("type" to "string"),
                "target" to mapOf("type" to "string"),
                "resolved_target" to mapOf(
                    "type" to "object",
                    "properties" to mapOf(
                        "kind" to mapOf("type" to "string", "enum" to listOf("method", "field", "type")),
                        "defining_class" to mapOf("type" to "string"),
                        "name" to mapOf("type" to "string"),
                        "descriptor" to mapOf("type" to "string"),
                        "is_defined_in_apk" to mapOf("type" to "boolean"),
                    ),
                    "required" to listOf("kind", "defining_class", "descriptor", "is_defined_in_apk"),
                    "additionalProperties" to false,
                ),
                "direction" to mapOf("type" to "string", "enum" to listOf("incoming", "outgoing")),
                "kind" to mapOf("type" to "string", "enum" to listOf("auto", "method", "field", "type", "all")),
                "format" to mapOf(
                    "type" to "string",
                    "enum" to listOf(OutputFormat.COMPACT.wireName),
                ),
                "references" to mapOf(
                    "type" to "array",
                    "maxItems" to FindReferences.MAX_LIMIT,
                    "items" to mapOf(
                        "type" to "string",
                        "description" to "Compact linearized smali reference line.",
                    ),
                ),
                "pagination" to mapOf(
                    "type" to "object",
                    "properties" to mapOf(
                        "total_count" to mapOf("type" to "integer", "minimum" to 0),
                        "offset" to mapOf("type" to "integer", "minimum" to 0),
                        "limit" to mapOf("type" to "integer", "minimum" to 1, "maximum" to FindReferences.MAX_LIMIT),
                        "has_more" to mapOf("type" to "boolean"),
                        "next_offset" to mapOf("type" to listOf("integer", "null")),
                    ),
                    "required" to listOf("total_count", "offset", "limit", "has_more", "next_offset"),
                    "additionalProperties" to false,
                ),
                "diagnostics" to mapOf(
                    "type" to listOf("object", "null"),
                    "properties" to mapOf(
                        "notes" to mapOf("type" to "array", "items" to mapOf("type" to "string")),
                        "target_status" to mapOf("type" to "string", "enum" to listOf("FOUND_IN_APK", "FRAMEWORK_OR_EXTERNAL", "NOT_FOUND")),
                    ),
                    "required" to listOf("notes", "target_status"),
                    "additionalProperties" to false,
                ),
            ),
            "required" to listOf("apk", "target", "resolved_target", "direction", "kind", "format", "references", "pagination", "diagnostics"),
            "additionalProperties" to false,
        ),
    )
    .build()

fun McpServer.SyncSpecification<*>.registerFindReferences(
    dexRepository: DexRepository,
    logger: Logger,
): McpServer.SyncSpecification<*> {
    val findReferences = FindReferences(dexRepository)
    toolCall(findReferencesTool()) { _, request ->
        try {
            val parsed = parseFindReferencesRequest(request.arguments())
            logger.info(
                "Executing find_references: direction={}, kind={}, format={}, targetLength={}, offset={}, limit={}",
                parsed.direction.wireName,
                parsed.kind.wireName,
                parsed.format.wireName,
                parsed.target.length,
                parsed.offset,
                parsed.limit,
            )
            val response = findReferences.find(parsed)
            McpSchema.CallToolResult.builder()
                .structuredContent(response.toStructuredContent())
                .isError(false)
                .build()
        } catch (failure: DexAnalysisFailure) {
            logger.warn("find_references failed [{}]: {}", failure.code, failure.message)
            findReferencesErrorResult(failure)
        } catch (error: RuntimeException) {
            logger.error("find_references failed unexpectedly [{}]", error.javaClass.simpleName)
            findReferencesErrorResult(
                DexAnalysisFailure(
                    code = "REFERENCE_QUERY_FAILED",
                    message = "Reference query failed: ${safeFindReferencesMessage(error)}",
                    recovery = "Retry once; if it persists, replace or re-obtain the APK.",
                    retryable = false,
                    cause = error,
                ),
            )
        }
    }
    return this
}

private fun findReferencesErrorResult(failure: DexAnalysisFailure): McpSchema.CallToolResult =
    McpSchema.CallToolResult.builder()
        .structuredContent(
            mapOf(
                "error" to mapOf(
                    "code" to failure.code,
                    "message" to failure.message,
                    "recovery" to failure.recovery,
                    "retryable" to failure.retryable,
                ),
            ),
        )
        .isError(true)
        .build()

private fun safeFindReferencesMessage(error: Throwable): String =
    error.message?.take(500)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName
