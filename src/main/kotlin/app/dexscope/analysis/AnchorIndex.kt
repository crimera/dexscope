package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import java.util.LinkedHashMap

enum class AnchorKind {
    STRING,
    TYPE,
    METHOD,
    INTEGER,
}

data class IndexedAnchorMatch(
    val classDescriptor: String,
    val method: String,
    val codeOffset: Int,
    val opcode: String,
    val literal: String? = null,
    val literalWidthBits: Int? = null,
)

/**
 * Lazily builds exact-reference indexes for one loaded APK.
 *
 * Each kind is indexed independently so the first string search does not pay
 * for method/type indexes that may never be requested. The resulting lists
 * retain the canonical class, method, and instruction order used by the
 * search contract. Method queries can use either an exact reference or a
 * structured prefix; prefix results are sorted after collecting matching keys.
 */
class AnchorIndex(private val classes: List<ClassDef>) {
    private data class IndexKey(
        val kind: AnchorKind,
        val packagePrefix: String?,
    )

    private val indexes = object : LinkedHashMap<IndexKey, Map<String, List<IndexedAnchorMatch>>>(MAX_INDEXES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<IndexKey, Map<String, List<IndexedAnchorMatch>>>?): Boolean =
            size > MAX_INDEXES
    }

    @Synchronized
    fun matches(kind: AnchorKind, anchor: String, packagePrefix: String? = null): List<IndexedAnchorMatch> {
        val key = IndexKey(kind, packagePrefix)
        val index = indexes[key] ?: build(kind, packagePrefix).also { indexes[key] = it }
        if (kind == AnchorKind.INTEGER) {
            return V3PoolCodec.integerQueryValues(anchor)
                .flatMap { value -> index[formatCanonicalHex(value)].orEmpty() }
                .sortedWith(ANCHOR_MATCH_ORDER)
        }
        val normalizedAnchor = anchor
        if (kind == AnchorKind.METHOD) {
            val aliases = V3PoolCodec.methodAliases(normalizedAnchor)
            val exact = aliases.flatMap { index[it].orEmpty() }
            if (exact.isNotEmpty()) return exact
            val canonical = aliases.firstOrNull { it.startsWith('L') } ?: normalizedAnchor
            return methodMatches(index, canonical)
        }
        if (kind == AnchorKind.TYPE) {
            val aliases = V3PoolCodec.descriptorAliases(normalizedAnchor)
            return aliases.flatMap { index[it].orEmpty() }
        }
        return index[normalizedAnchor].orEmpty()
    }

    /**
     * Returns string-anchor hits whose const-string value contains [anchor].
     * The legacy fingerprint strings field uses substring matching, so an
     * exact-key lookup would be an unsound candidate prefilter for that field.
     * The same lazily-built string index is reused; the caller still performs
     * the final dexlib2 instruction check.
     */
    @Synchronized
    fun matchesContaining(anchor: String, packagePrefix: String? = null): List<IndexedAnchorMatch> {
        val key = IndexKey(AnchorKind.STRING, packagePrefix)
        val index = indexes[key] ?: build(AnchorKind.STRING, packagePrefix).also { indexes[key] = it }
        return index.asSequence()
            .filter { (literal, _) -> literal.contains(anchor) }
            .flatMap { (_, matches) -> matches.asSequence() }
            .sortedWith(Comparator { left, right ->
                val descriptor = V3Collation.compareText(left.classDescriptor, right.classDescriptor)
                if (descriptor != 0) descriptor else {
                    val method = V3Collation.compareText(left.method, right.method)
                    if (method != 0) method else left.codeOffset.compareTo(right.codeOffset)
                }
            })
            .toList()
    }

    private fun methodMatches(
        index: Map<String, List<IndexedAnchorMatch>>,
        anchor: String,
    ): List<IndexedAnchorMatch> {
        // Method references are keyed by their canonical full descriptor, so
        // preserve the common exact lookup as the allocation-free fast path.
        index[anchor]?.let { return it }

        val matchesKey: (String) -> Boolean = when {
            anchor.startsWith("->") -> {
                // A call-target-only anchor has no defining class. Include the
                // opening parenthesis so "->name" cannot match "->nameExtra".
                val targetPrefix = if (anchor.contains('(')) anchor else "$anchor("
                { signature -> signature.contains(targetPrefix) }
            }

            !anchor.contains('(') -> {
                // A class-qualified method prefix must end at the method name;
                // otherwise overloads are included without matching similarly
                // named methods such as "nameExtra". A prefix without "->"
                // is treated as a class/reference prefix as-is.
                val prefix = if (anchor.contains("->")) "$anchor(" else anchor
                { signature -> signature.startsWith(prefix) }
            }

            !anchor.endsWith(')') -> {
                { signature -> signature.startsWith(anchor) }
            }

            else -> return emptyList()
        }

        return index.asSequence()
            .filter { (signature, _) -> matchesKey(signature) }
            .flatMap { (_, matches) -> matches.asSequence() }
            .sortedWith(Comparator { left, right ->
                val descriptor = V3Collation.compareText(left.classDescriptor, right.classDescriptor)
                if (descriptor != 0) descriptor else {
                    val method = V3Collation.compareText(left.method, right.method)
                    if (method != 0) method else left.codeOffset.compareTo(right.codeOffset)
                }
            })
            .toList()
    }

    private fun build(kind: AnchorKind, packagePrefix: String?): Map<String, List<IndexedAnchorMatch>> {
        val filteredClasses = if (packagePrefix == null) {
            classes
        } else {
            classes.filter { it.type.removePrefix("L").startsWith(packagePrefix) }
        }.sortedWith(Comparator { left, right -> V3Collation.compareText(left.type, right.type) })

        if (filteredClasses.isEmpty()) return emptyMap()

        val parallelism = Runtime.getRuntime().availableProcessors().coerceIn(1, 16)
        val chunkResults: List<Map<String, List<IndexedAnchorMatch>>> = if (parallelism <= 1 || filteredClasses.size < 200) {
            listOf(scanClassRange(filteredClasses, 0, filteredClasses.size, kind))
        } else {
            val executor = java.util.concurrent.Executors.newFixedThreadPool(parallelism)
            try {
                val chunkSize = (filteredClasses.size + parallelism - 1) / parallelism
                val futures = (0 until filteredClasses.size step chunkSize).map { start ->
                    val end = minOf(start + chunkSize, filteredClasses.size)
                    executor.submit<Map<String, List<IndexedAnchorMatch>>> {
                        scanClassRange(filteredClasses, start, end, kind)
                    }
                }
                futures.map { it.get() }
            } finally {
                executor.shutdownNow()
            }
        }

        val merged = HashMap<String, MutableList<IndexedAnchorMatch>>()
        for (chunk in chunkResults) {
            for ((key, matches) in chunk) {
                merged.getOrPut(key) { ArrayList(matches.size) }.addAll(matches)
            }
        }
        return merged
    }

    private fun scanClassRange(
        classes: List<ClassDef>,
        start: Int,
        end: Int,
        kind: AnchorKind,
    ): Map<String, List<IndexedAnchorMatch>> {
        val localIndex = HashMap<String, MutableList<IndexedAnchorMatch>>()
        for (i in start until end) {
            val classDef = classes[i]
            val sortedMethods = classDef.methods
                .map { method -> method to methodSignature(method) }
                .sortedWith(Comparator { (leftMethod, leftSig), (rightMethod, rightSig) ->
                    val sig = V3Collation.compareText(leftSig, rightSig)
                    if (sig != 0) sig else leftMethod.accessFlags.compareTo(rightMethod.accessFlags)
                })
            for ((method, signature) in sortedMethods) {
                val implementation = method.implementation ?: continue
                var codeOffset = 0
                for (instruction in implementation.instructions) {
                    val width = instruction.codeUnits
                    if (width <= 0) {
                        throw DexAnalysisFailure(
                            code = "SEARCH_FAILED",
                            message = "Could not verify the Dalvik width of opcode ${instruction.opcode.name} in ${classDef.type}->$signature.",
                            recovery = "Replace or re-obtain the APK, then retry the search.",
                            retryable = false,
                        )
                    }

                    val currentOffset = codeOffset
                    codeOffset = try {
                        Math.addExact(codeOffset, width)
                    } catch (error: ArithmeticException) {
                        throw DexAnalysisFailure(
                            code = "SEARCH_FAILED",
                            message = "Instruction offset overflow while scanning ${classDef.type}->$signature.",
                            recovery = "Replace or re-obtain the APK, then retry the search.",
                            retryable = false,
                            cause = error,
                        )
                    }

                    val opcode = OPCODE_NAMES.getOrNull(instruction.opcode.ordinal) ?: instruction.opcode.name.uppercase().replace('-', '_')
                    forEachAnchorValue(instruction, kind) { anchor, widthBits ->
                        localIndex.getOrPut(anchor) { ArrayList() } += IndexedAnchorMatch(
                            classDescriptor = classDef.type,
                            method = signature,
                            codeOffset = currentOffset,
                            opcode = opcode,
                            literal = anchor.takeIf { kind == AnchorKind.INTEGER },
                            literalWidthBits = widthBits,
                        )
                    }
                }
            }
        }
        return localIndex
    }

    private inline fun forEachAnchorValue(instruction: Instruction, kind: AnchorKind, action: (String, Int?) -> Unit) {
        if (kind != AnchorKind.INTEGER) {
            referenceAnchor(instruction, kind)?.let { action(it, null) }
            return
        }

        val opcode = OPCODE_NAMES.getOrNull(instruction.opcode.ordinal).orEmpty()
        when {
            instruction is WideLiteralInstruction && opcode.startsWith("CONST_WIDE") ->
                action(formatCanonicalHex(instruction.wideLiteral), Long.SIZE_BITS)
            instruction is NarrowLiteralInstruction ->
                action(formatCanonicalHex(instruction.narrowLiteral.toLong()), Int.SIZE_BITS)
            instruction is WideLiteralInstruction -> action(formatCanonicalHex(instruction.wideLiteral), Long.SIZE_BITS)
            instruction is ArrayPayload -> {
                for (element in instruction.arrayElements) {
                    if (element is Number) action(formatCanonicalHex(element.toLong()), instruction.elementWidth * Byte.SIZE_BITS)
                }
            }
        }
    }

    private fun referenceAnchor(instruction: Instruction, kind: AnchorKind): String? {
        val referenceInstruction = instruction as? ReferenceInstruction ?: return null
        return when (kind) {
            AnchorKind.STRING -> (referenceInstruction.reference as? StringReference)?.string
            AnchorKind.TYPE -> (referenceInstruction.reference as? TypeReference)?.type
            AnchorKind.METHOD -> (referenceInstruction.reference as? MethodReference)?.let(::methodReferenceSignature)
            AnchorKind.INTEGER -> null
        }
    }

    private fun methodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "")})${method.returnType}"

    private fun methodReferenceSignature(method: MethodReference): String =
        "${method.definingClass}->${method.name}(${method.parameterTypes.joinToString(separator = "")})${method.returnType}"

    companion object {
        private const val MAX_INDEXES = 8

        private val ANCHOR_MATCH_ORDER = Comparator<IndexedAnchorMatch> { left, right ->
            val descriptor = V3Collation.compareText(left.classDescriptor, right.classDescriptor)
            if (descriptor != 0) descriptor else {
                val method = V3Collation.compareText(left.method, right.method)
                if (method != 0) method else left.codeOffset.compareTo(right.codeOffset)
            }
        }

        private val OPCODE_NAMES: Array<String> = run {
            val opcodes = com.android.tools.smali.dexlib2.Opcode.values()
            val maxOrdinal = opcodes.maxOf { it.ordinal }
            Array(maxOrdinal + 1) { ordinal ->
                opcodes.firstOrNull { it.ordinal == ordinal }?.name?.uppercase()?.replace('-', '_') ?: ""
            }
        }

        private fun formatCanonicalHex(value: Long): String {
            val width = if (value in Int.MIN_VALUE.toLong()..0xffff_ffffL) 8 else 16
            return value.toULong().toString(16).padStart(width, '0').let { "0x$it" }
        }
    }
}
