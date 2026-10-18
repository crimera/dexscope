package app.dexscope.analysis

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ArrayNode
import com.fasterxml.jackson.databind.node.ObjectNode
import org.sqlite.SQLiteConfig
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.UncheckedIOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.LinkOption
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.sql.Connection
import java.sql.SQLException
import java.time.Instant
import java.util.PriorityQueue
import java.util.concurrent.atomic.AtomicLong

/** The value namespaces used by the V3 shared pool. */
internal enum class V3ValueKind {
    CLASS_DESCRIPTOR,
    SUPERCLASS_DESCRIPTOR,
    INTERFACE_DESCRIPTOR,
    SOURCE_FILE,
    MEMBER_NAME,
    METHOD_SIGNATURE,
    FIELD_TYPE,
    STRING_ANCHOR,
    TYPE_ANCHOR,
    METHOD_ANCHOR,
    FIELD_REFERENCE,
    METHOD_REFERENCE,
    TYPE_REFERENCE,
    INTEGER_ANCHOR,
    DEX_ENTRY_NAME,
    COMPACT_INITIAL_VALUE,
}

/** Byte-array value keys have value semantics, unlike Kotlin's ByteArray. */
internal class V3PoolKey(
    val kind: V3ValueKind,
    val bytes: ByteArray,
) {
    private val hash = 31 * kind.hashCode() + bytes.contentHashCode()

    override fun equals(other: Any?): Boolean = other is V3PoolKey &&
        kind == other.kind && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = hash
}

internal object V3Collation {
    private val utf8 = Charsets.UTF_8

    fun compareBytes(left: ByteArray, right: ByteArray): Int {
        val common = minOf(left.size, right.size)
        for (index in 0 until common) {
            val a = left[index].toInt() and 0xff
            val b = right[index].toInt() and 0xff
            if (a != b) return a - b
        }
        return left.size - right.size
    }

    fun compareText(left: String, right: String): Int {
        if (left === right) return 0
        val len1 = left.length
        val len2 = right.length
        val common = minOf(len1, len2)
        var i = 0
        while (i < common) {
            val c1 = left[i]
            val c2 = right[i]
            if (c1 != c2) {
                val cp1 = if (Character.isSurrogate(c1)) left.codePointAt(i) else c1.code
                val cp2 = if (Character.isSurrogate(c2)) right.codePointAt(i) else c2.code
                if (cp1 != cp2) return cp1.compareTo(cp2)
            }
            i += if (Character.isHighSurrogate(c1)) 2 else 1
        }
        return len1 - len2
    }

    val poolComparator: Comparator<V3PoolKey> = Comparator { left, right ->
        val kind = left.kind.ordinal - right.kind.ordinal
        if (kind != 0) kind else compareBytes(left.bytes, right.bytes)
    }
}

internal object V3PoolCodec {
    const val SCHEMA = 300
    const val HEADER_BYTES = 8 + 4 + 8 + 32 + 8
    const val INDEX_ENTRY_BYTES = 8 + 1 + 8 + 8
    const val NGRAM_HEADER_BYTES = 8 + 4 + 4 + 8
    const val MAX_VALUE_BYTES = 16 * 1024 * 1024
    const val MAX_POOL_VALUES = 10_000_000L
    const val MAX_POOL_CANDIDATES = 1_000_000
    val MAGIC = byteArrayOf('D'.code.toByte(), 'X'.code.toByte(), 'P'.code.toByte(), 'O'.code.toByte(), 'O'.code.toByte(), 'L'.code.toByte(), '3'.code.toByte(), 0)
    val NGRAM_MAGIC = byteArrayOf('D'.code.toByte(), 'X'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 'R'.code.toByte(), 'A'.code.toByte(), 'M'.code.toByte(), '3'.code.toByte())

    fun text(kind: V3ValueKind, value: String): V3PoolKey {
        val bytes = value.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_VALUE_BYTES) {
            "${kind.name} value exceeds the V3 pool value limit of $MAX_VALUE_BYTES bytes"
        }
        return V3PoolKey(kind, bytes)
    }

    fun integer(value: Long): V3PoolKey {
        val bytes = ByteBuffer.allocate(Long.SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
            .putLong(value)
            .array()
        return V3PoolKey(V3ValueKind.INTEGER_ANCHOR, bytes)
    }

    fun integerValue(bytes: ByteArray): Long {
        require(bytes.size == Long.SIZE_BYTES) { "integer pool value is not a signed 64-bit value" }
        return ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN).long
    }

    fun canonicalInteger(value: String): Long {
        val raw = value.trim()
        val parsed = try {
            when {
                raw.startsWith("-0x", ignoreCase = true) -> {
                    BigInteger(raw.substring(3), 16).negate().also { require(it >= LONG_MIN) }
                }
                raw.startsWith("0x", ignoreCase = true) -> {
                    BigInteger(raw.substring(2), 16).also { require(it <= UINT64_MAX) }
                        .let { if (it <= UINT32_MAX) BigInteger.valueOf(it.toInt().toLong()) else it }
                }
                raw.matches(Regex("(?i)^[0-9a-f]{8}$")) -> {
                    // Preserve the existing 32-bit bare-hex sign extension
                    // while allowing explicit/long forms to use all 64 bits.
                    BigInteger(raw, 16).toInt().toLong()
                }
                else -> BigInteger(raw, 10).also { require(it in LONG_MIN..LONG_MAX) }
                    .let { if (it in BigInteger.ZERO..UINT32_MAX) BigInteger.valueOf(it.toInt().toLong()) else it }
            }.toLong()
        } catch (_: RuntimeException) {
            null
        }
        if (parsed == null) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "anchor '$value' is not a valid signed 64-bit integer or hexadecimal literal.",
                recovery = "Provide a valid hex (e.g. '0x7f1402dc') or decimal integer.",
                retryable = false,
            )
        }
        return parsed
    }

    /**
     * Returns the indexed integer keys represented by a 32-bit query. DEX
     * narrow literals are sign-extended, while equivalent `const-wide`
     * literals may be zero-extended.
     */
    fun integerQueryValues(value: String): List<Long> {
        val raw = value.trim()
        val fits32Bits = try {
            when {
                raw.startsWith("-0x", ignoreCase = true) ->
                    BigInteger(raw.substring(3), 16).negate() in INT32_MIN..INT32_MAX
                raw.startsWith("0x", ignoreCase = true) ->
                    BigInteger(raw.substring(2), 16) <= UINT32_MAX
                raw.matches(Regex("(?i)^[0-9a-f]{8}$")) -> true
                else -> BigInteger(raw, 10) in INT32_MIN..UINT32_MAX
            }
        } catch (_: RuntimeException) {
            false
        }
        if (!fits32Bits) return listOf(canonicalInteger(value))

        val signExtended = canonicalInteger(value).toInt().toLong()
        val zeroExtended = signExtended and UINT32_MASK
        return listOf(signExtended, zeroExtended).distinct()
    }

    /** Returns the sign- and zero-extended forms of an already parsed 32-bit literal. */
    fun integerAliases(value: Long): List<Long> {
        if (value !in Int.MIN_VALUE.toLong()..UINT32_MASK) return listOf(value)
        val signExtended = value.toInt().toLong()
        return listOf(signExtended, signExtended and UINT32_MASK).distinct()
    }

    fun canonicalIntegerText(value: Long): String {
        val width = if (value in Int.MIN_VALUE.toLong()..0xffff_ffffL) 8 else 16
        return value.toULong().toString(16).padStart(width, '0').let { "0x$it" }
    }

    private val LONG_MIN = BigInteger.valueOf(Long.MIN_VALUE)
    private val LONG_MAX = BigInteger.valueOf(Long.MAX_VALUE)
    private val INT32_MIN = BigInteger.valueOf(Int.MIN_VALUE.toLong())
    private val INT32_MAX = BigInteger.valueOf(Int.MAX_VALUE.toLong())
    private val UINT32_MAX = BigInteger.valueOf(0xffff_ffffL)
    private val UINT64_MAX = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)
    private const val UINT32_MASK = 0xffff_ffffL

    fun descriptorAliases(raw: String): Set<String> {
        val value = raw.trim()
        if (value.startsWith("[")) {
            val aliases = descriptorAliases(value.substring(1))
            return aliases.flatMapTo(LinkedHashSet()) { alias -> setOf("[$alias", alias) }
        }
        val body = value.removePrefix("L").removeSuffix(";").replace('.', '/')
        if (body.isEmpty()) return setOf(value)
        return linkedSetOf(value, "L$body;", body, body.replace('/', '.'), "L${body.replace('/', '.')};")
    }

    fun methodAliases(raw: String): Set<String> {
        val value = raw.trim()
        val delimiter = value.indexOf("->")
        if (delimiter <= 0) return setOf(value)
        val defining = descriptorAliases(value.substring(0, delimiter)).filter { it.startsWith("L") && it.endsWith(";") }
        val member = value.substring(delimiter + 2)
        return defining.mapTo(LinkedHashSet()) { "$it->$member" } + value
    }

    fun fieldAliases(raw: String): Set<String> {
        val value = raw.trim()
        val delimiter = value.indexOf("->")
        if (delimiter <= 0) return setOf(value)
        val defining = descriptorAliases(value.substring(0, delimiter)).filter { it.startsWith("L") && it.endsWith(";") }
        val member = value.substring(delimiter + 2)
        return defining.mapTo(LinkedHashSet()) { "$it->$member" } + value
    }
}

internal object V3Varint {
    fun writeUnsigned(output: DataOutputStream, value: Long) {
        require(value >= 0) { "unsigned varint cannot encode a negative value" }
        var current = value
        while (current ushr 7 != 0L) {
            output.writeByte(((current and 0x7fL) or 0x80L).toInt())
            current = current ushr 7
        }
        output.writeByte(current.toInt())
    }

    fun writeUnsigned(output: java.io.ByteArrayOutputStream, value: Long) {
        require(value >= 0) { "unsigned varint cannot encode a negative value" }
        var current = value
        while (current ushr 7 != 0L) {
            output.write(((current and 0x7fL) or 0x80L).toInt())
            current = current ushr 7
        }
        output.write(current.toInt())
    }

    fun readUnsigned(input: DataInputStream): Long {
        var result = 0L
        var shift = 0
        repeat(10) {
            val byte = input.readUnsignedByte()
            val bits = (byte and 0x7f).toLong()
            if (shift == 63 && bits > 1) throw IOException("unsigned varint overflow")
            result = result or (bits shl shift)
            if (byte and 0x80 == 0) return result
            shift += 7
        }
        throw IOException("unsigned varint is too long")
    }

    fun readUnsigned(bytes: ByteArray, start: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var position = start
        repeat(10) {
            if (position >= bytes.size) throw IOException("truncated unsigned varint")
            val byte = bytes[position++].toInt() and 0xff
            val bits = (byte and 0x7f).toLong()
            if (shift == 63 && bits > 1) throw IOException("unsigned varint overflow")
            result = result or (bits shl shift)
            if (byte and 0x80 == 0) return result to position
            shift += 7
        }
        throw IOException("unsigned varint is too long")
    }

    fun zigZag(value: Long): Long = (value shl 1) xor (value shr 63)
    fun unZigZag(value: Long): Long = (value ushr 1) xor -(value and 1L)

    fun writeZigZag(output: java.io.ByteArrayOutputStream, value: Long) = writeUnsigned(output, zigZag(value))
    fun writeZigZag(output: DataOutputStream, value: Long) = writeUnsigned(output, zigZag(value))
}

internal data class V3PoolIndexEntry(
    val valueId: Long,
    val kind: V3ValueKind,
    val offset: Long,
    val byteLength: Long,
)

/** A read-only pool resolver used by both builders and warm readers. */
internal class V3PoolReader(
    private val path: Path,
    private val indexPath: Path,
    private val validate: Boolean = false,
) : AutoCloseable {
    private val channel = FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)
    private val indexChannel = FileChannel.open(indexPath, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)
    val valueCount: Long
    private val contentSha256: ByteArray
    private val recordsOffset: Long

    private val mappedIndex: MappedByteBuffer? = try {
        if (indexChannel.size() <= Int.MAX_VALUE.toLong()) {
            indexChannel.map(FileChannel.MapMode.READ_ONLY, 0, indexChannel.size()).apply {
                order(ByteOrder.BIG_ENDIAN)
            }
        } else null
    } catch (_: Throwable) {
        null
    }

    private val mappedChannel: MappedByteBuffer? = try {
        if (channel.size() <= Int.MAX_VALUE.toLong()) {
            channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size())
        } else null
    } catch (_: Throwable) {
        null
    }

    private val textCache = java.util.concurrent.ConcurrentHashMap<Long, String>(4096)

    init {
        val header = ByteBuffer.allocate(V3PoolCodec.HEADER_BYTES).order(ByteOrder.BIG_ENDIAN)
        readFully(channel, header, 0)
        header.flip()
        val magic = ByteArray(V3PoolCodec.MAGIC.size)
        header.get(magic)
        require(magic.contentEquals(V3PoolCodec.MAGIC)) { "invalid V3 pool magic" }
        require(header.int == V3PoolCodec.SCHEMA) { "unsupported V3 pool schema" }
        valueCount = header.long
        require(valueCount in 0..V3PoolCodec.MAX_POOL_VALUES) { "invalid V3 pool value count" }
        contentSha256 = ByteArray(32)
        header.get(contentSha256)
        recordsOffset = header.long
        require(recordsOffset >= V3PoolCodec.HEADER_BYTES && recordsOffset <= channel.size()) { "invalid V3 pool records offset" }
        val expectedIndexBytes = try {
            Math.multiplyExact(valueCount, V3PoolCodec.INDEX_ENTRY_BYTES.toLong())
        } catch (_: ArithmeticException) {
            throw IOException("V3 pool index size overflows the supported file range")
        }
        require(indexChannel.size() == expectedIndexBytes) { "V3 pool index size does not match value count" }
        if (validate) validateIndexAndRecords()
    }

    fun entry(valueId: Long): V3PoolIndexEntry {
        require(valueId in 1..valueCount) { "pool value id $valueId is outside 1..$valueCount" }
        return readIndex(valueId - 1)
    }

    fun bytes(valueId: Long): ByteArray {
        val entry = entry(valueId)
        require(entry.offset >= recordsOffset && entry.offset < channel.size()) { "V3 pool record offset is outside pool.bin" }
        val kind = readByte(entry.offset)
        require(kind == entry.kind.ordinal) { "V3 pool record kind does not match pool index" }
        val (encodedLength, dataStart) = readRecordLength(entry.offset + 1)
        require(encodedLength == entry.byteLength) { "V3 pool record length does not match pool index" }
        require(encodedLength in 0..V3PoolCodec.MAX_VALUE_BYTES.toLong()) { "V3 pool record is too large" }
        val length = encodedLength.toInt()
        val dataEnd = try {
            Math.addExact(entry.offset, Math.addExact(1L + dataStart.toLong(), encodedLength))
        } catch (_: ArithmeticException) {
            throw IOException("V3 pool record range overflows the supported file range")
        }
        require(dataEnd <= channel.size()) { "V3 pool record extends past pool.bin" }
        val bytes = ByteArray(length)
        val mapped = mappedChannel
        if (mapped != null) {
            val start = (entry.offset + 1 + dataStart).toInt()
            val slice = mapped.duplicate()
            slice.position(start)
            slice.get(bytes)
        } else {
            readFully(channel, ByteBuffer.wrap(bytes), entry.offset + 1 + dataStart)
        }
        return bytes
    }

    fun text(valueId: Long): String {
        return textCache.computeIfAbsent(valueId) { id ->
            val entry = entry(id)
            val bytes = bytes(id)
            if (entry.kind == V3ValueKind.INTEGER_ANCHOR) {
                V3PoolCodec.canonicalIntegerText(V3PoolCodec.integerValue(bytes))
            } else {
                bytes.toString(Charsets.UTF_8)
            }
        }
    }

    fun findExact(key: V3PoolKey): Long? {
        var low = 0L
        var high = valueCount - 1
        while (low <= high) {
            val middle = (low + high) ushr 1
            val entry = readIndex(middle)
            val order = compareEntry(entry, key)
            when {
                order < 0 -> low = middle + 1
                order > 0 -> high = middle - 1
                else -> return entry.valueId
            }
        }
        return null
    }

    fun values(kind: V3ValueKind, predicate: (ByteArray) -> Boolean): List<Long> {
        val result = ArrayList<Long>()
        for (index in 0 until valueCount) {
            val entry = readIndex(index)
            if (entry.kind == kind && predicate(bytes(entry.valueId))) {
                if (result.size >= V3PoolCodec.MAX_POOL_CANDIDATES) throw IOException("V3 pool candidate set exceeds the bounded reader limit")
                result += entry.valueId
            }
        }
        return result
    }

    /** Returns the sorted value IDs whose canonical bytes begin with [prefix]. */
    fun prefixValues(kind: V3ValueKind, prefix: ByteArray): List<Long> {
        val start = lowerBound(V3PoolKey(kind, prefix))
        val end = nextPrefix(prefix)?.let { lowerBound(V3PoolKey(kind, it)) }
            ?: kindAfter(kind)?.let { lowerBound(V3PoolKey(it, ByteArray(0))) } ?: valueCount
        val result = ArrayList<Long>()
        var index = start
        while (index < end) {
            val entry = readIndex(index)
            if (entry.kind != kind) break
            val bytes = bytes(entry.valueId)
            if (bytes.size < prefix.size || !bytes.copyOf(prefix.size).contentEquals(prefix)) break
            if (result.size >= V3PoolCodec.MAX_POOL_CANDIDATES) throw IOException("V3 pool prefix candidate set exceeds the bounded reader limit")
            result += entry.valueId
            index++
        }
        return result
    }

    /** Verifies the pool's internal content digest over its encoded records. */
    fun verifyContentHash(): Boolean {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteBuffer.allocate(64 * 1024)
        var position = recordsOffset
        while (position < channel.size()) {
            buffer.clear()
            val requested = minOf(buffer.capacity().toLong(), channel.size() - position).toInt()
            buffer.limit(requested)
            readFully(channel, buffer, position)
            digest.update(buffer.array(), 0, requested)
            position += requested
        }
        return digest.digest().contentEquals(contentSha256)
    }

    private fun compareEntry(entry: V3PoolIndexEntry, key: V3PoolKey): Int {
        val kind = entry.kind.ordinal.compareTo(key.kind.ordinal)
        if (kind != 0) return kind
        return V3Collation.compareBytes(bytes(entry.valueId), key.bytes)
    }

    private fun compareEntries(left: V3PoolIndexEntry, right: V3PoolIndexEntry): Int {
        val kind = left.kind.ordinal.compareTo(right.kind.ordinal)
        if (kind != 0) return kind
        return V3Collation.compareBytes(bytes(left.valueId), bytes(right.valueId))
    }

    private fun validateIndexAndRecords() {
        var previous: V3PoolIndexEntry? = null
        var nextRecordOffset = recordsOffset
        for (index in 0 until valueCount) {
            val entry = readIndex(index)
            previous?.let { prior ->
                require(compareEntries(prior, entry) < 0) { "V3 pool index is not strictly sorted" }
            }
            require(entry.offset == nextRecordOffset) { "V3 pool records are not contiguous" }
            require(readByte(entry.offset) == entry.kind.ordinal) { "V3 pool record kind does not match pool index" }
            val (encodedLength, dataStart) = readRecordLength(entry.offset + 1L)
            require(encodedLength == entry.byteLength) { "V3 pool record length does not match pool index" }
            val dataEnd = try {
                Math.addExact(entry.offset, Math.addExact(1L + dataStart.toLong(), encodedLength))
            } catch (_: ArithmeticException) {
                throw IOException("V3 pool record range overflows the supported file range")
            }
            require(dataEnd <= channel.size()) { "V3 pool record extends past pool.bin" }
            nextRecordOffset = dataEnd
            previous = entry
        }
        require(nextRecordOffset == channel.size()) { "V3 pool contains trailing bytes" }
    }

    private fun readIndex(index: Long): V3PoolIndexEntry {
        require(index in 0 until valueCount) { "pool index $index is outside 0..${valueCount - 1}" }
        val mapped = mappedIndex
        if (mapped != null) {
            val base = (index * V3PoolCodec.INDEX_ENTRY_BYTES).toInt()
            val id = mapped.getLong(base)
            val kindOrdinal = mapped.get(base + 8).toInt() and 0xff
            val offset = mapped.getLong(base + 9)
            val length = mapped.getLong(base + 17)
            require(id == index + 1) { "V3 pool IDs are not dense" }
            require(kindOrdinal in V3ValueKind.entries.indices) { "unknown V3 pool value kind $kindOrdinal" }
            require(offset >= recordsOffset && offset < channel.size()) { "V3 pool index offset is outside pool.bin" }
            require(length in 0..V3PoolCodec.MAX_VALUE_BYTES.toLong()) { "V3 pool index length is invalid" }
            return V3PoolIndexEntry(id, V3ValueKind.entries[kindOrdinal], offset, length)
        }
        val buffer = ByteBuffer.allocate(V3PoolCodec.INDEX_ENTRY_BYTES).order(ByteOrder.BIG_ENDIAN)
        readFully(indexChannel, buffer, index * V3PoolCodec.INDEX_ENTRY_BYTES)
        buffer.flip()
        val id = buffer.long
        val kindOrdinal = buffer.get().toInt() and 0xff
        val offset = buffer.long
        val length = buffer.long
        require(id == index + 1) { "V3 pool IDs are not dense" }
        require(kindOrdinal in V3ValueKind.entries.indices) { "unknown V3 pool value kind $kindOrdinal" }
        require(offset >= recordsOffset && offset < channel.size()) { "V3 pool index offset is outside pool.bin" }
        require(length in 0..V3PoolCodec.MAX_VALUE_BYTES.toLong()) { "V3 pool index length is invalid" }
        return V3PoolIndexEntry(id, V3ValueKind.entries[kindOrdinal], offset, length)
    }

    override fun close() {
        textCache.clear()
        mappedIndex?.let { unmap(it) }
        mappedChannel?.let { unmap(it) }
        indexChannel.close()
        channel.close()
    }

    private fun unmap(buffer: MappedByteBuffer) {
        try {
            val unsafeField = sun.misc.Unsafe::class.java.getDeclaredField("theUnsafe")
            unsafeField.isAccessible = true
            val unsafe = unsafeField.get(null) as sun.misc.Unsafe
            unsafe.invokeCleaner(buffer)
        } catch (_: Throwable) {
            // Best effort
        }
    }

    private fun readByte(position: Long): Int {
        val mapped = mappedChannel
        if (mapped != null) {
            return mapped.get(position.toInt()).toInt() and 0xff
        }
        val buffer = ByteBuffer.allocate(1)
        readFully(channel, buffer, position)
        buffer.flip()
        return buffer.get().toInt() and 0xff
    }

    private fun readRecordLength(position: Long): Pair<Long, Int> {
        var current = position
        var value = 0L
        var shift = 0
        repeat(10) { index ->
            val byte = readByte(current)
            val bits = (byte and 0x7f).toLong()
            if (shift == 63 && bits > 1) throw IOException("V3 pool record length varint overflows")
            value = value or (bits shl shift)
            if (byte and 0x80 == 0) return value to (index + 1)
            current++
            shift += 7
        }
        throw IOException("V3 pool record length varint is too long")
    }

    private fun lowerBound(key: V3PoolKey): Long {
        var low = 0L
        var high = valueCount
        while (low < high) {
            val middle = (low + high) ushr 1
            if (compareEntry(readIndex(middle), key) < 0) low = middle + 1 else high = middle
        }
        return low
    }

    private fun kindAfter(kind: V3ValueKind): V3ValueKind? =
        V3ValueKind.entries.getOrNull(kind.ordinal + 1)

    private fun nextPrefix(prefix: ByteArray): ByteArray? {
        if (prefix.isEmpty()) return null
        val next = prefix.copyOf()
        for (index in next.lastIndex downTo 0) {
            val value = next[index].toInt() and 0xff
            if (value != 0xff) {
                next[index] = (value + 1).toByte()
                return next.copyOf(index + 1)
            }
            next[index] = 0
        }
        return null
    }

    private companion object {
        fun readFully(channel: FileChannel, buffer: ByteBuffer, position: Long) {
            var offset = position
            while (buffer.hasRemaining()) {
                val count = channel.read(buffer, offset)
                if (count < 0) throw EOFException("truncated V3 pool file")
                if (count == 0) throw IOException("zero-progress V3 pool read")
                offset += count
            }
        }
    }
}

internal class V3ValueRunWriter(
    private val directory: Path,
    private val maxMemoryBytes: Long,
    private val beforeFlush: ((Long) -> Unit)? = null,
    private val maxRunFiles: Int = V3InputLimits.DEFAULT_MAX_RUN_FILES,
) : AutoCloseable {
    private val values = ArrayList<V3PoolKey>()
    private var memoryBytes = 0L
    private var runSequence = 0
    private val runs = ArrayList<Path>()

    fun add(value: V3PoolKey) {
        // Account for the V3PoolKey object, its ByteArray, and the backing
        // ArrayList slot in addition to the serialized value bytes.
        val recordBytes = 64L + value.bytes.size
        if (recordBytes > maxMemoryBytes) throw IOException("one V3 value record exceeds the builder memory budget")
        if (memoryBytes > maxMemoryBytes - recordBytes && values.isNotEmpty()) flush()
        values += value
        memoryBytes += recordBytes
    }

    fun finish(): List<Path> {
        if (values.isNotEmpty()) flush()
        return runs.toList()
    }

    private fun flush() {
        if (runs.size >= maxRunFiles) {
            throw V3InputTooLargeException("run files", maxRunFiles.toLong(), runs.size.toLong() + 1L)
        }
        values.sortWith(V3Collation.poolComparator)
        val serializedBytes = values.fold(0L) { total, value ->
            val recordBytes = 8L + value.bytes.size.toLong()
            if (total > Long.MAX_VALUE - recordBytes) Long.MAX_VALUE else total + recordBytes
        }
        beforeFlush?.invoke(serializedBytes)
        val path = directory.resolve("values-${runSequence++}.run")
        V3IndexFilePermissions.createPrivateFile(path)
        Files.newOutputStream(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS).use { raw ->
            DataOutputStream(BufferedOutputStream(raw)).use { output ->
                values.forEach { value ->
                    output.writeInt(value.kind.ordinal)
                    output.writeInt(value.bytes.size)
                    output.write(value.bytes)
                }
            }
        }
        V3IndexFilePermissions.restrict(path, false)
        runs.add(path)
        values.clear()
        memoryBytes = 0
    }

    override fun close() {
        values.clear()
    }
}

internal object V3PoolWriter {
    private const val MAX_MERGE_INPUTS = 64

    fun write(
        runs: List<Path>,
        poolPath: Path,
        indexPath: Path,
        ngramPath: Path,
        maxPoolValues: Long = V3InputLimits.DEFAULT_MAX_POOL_VALUES,
        maxRunFiles: Int = V3InputLimits.DEFAULT_MAX_RUN_FILES,
    ): Long {
        if (runs.size > maxRunFiles) {
            throw V3InputTooLargeException("run files", maxRunFiles.toLong(), runs.size.toLong())
        }
        val unique = poolPath.resolveSibling("${poolPath.fileName}.unique")
        var count = 0L
        try {
            mergeUnique(runs, unique) {
                if (count >= maxPoolValues) {
                    throw V3InputTooLargeException("pool values", maxPoolValues, count + 1L)
                }
                count++
            }
            val contentDigest = MessageDigest.getInstance("SHA-256")
            V3IndexFilePermissions.createPrivateFile(poolPath)
            DataOutputStream(Files.newOutputStream(poolPath, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)).use { pool ->
                pool.write(V3PoolCodec.MAGIC)
                pool.writeInt(V3PoolCodec.SCHEMA)
                pool.writeLong(count)
                pool.write(ByteArray(32))
                pool.writeLong(V3PoolCodec.HEADER_BYTES.toLong())
                var position = V3PoolCodec.HEADER_BYTES.toLong()
                V3IndexFilePermissions.createPrivateFile(indexPath)
                DataOutputStream(Files.newOutputStream(indexPath, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)).use { index ->
                    DataInputStream(BufferedInputStream(Files.newInputStream(unique, LinkOption.NOFOLLOW_LINKS))).use { input ->
                        var valueId = 0L
                        while (true) {
                            val record = readRecordOrNull(input) ?: break
                            valueId++
                            val offset = position
                            val kindByte = record.kind.ordinal
                            pool.writeByte(kindByte)
                            contentDigest.update(kindByte.toByte())
                            val varintSize = writeUnsignedAndCount(pool, record.bytes.size.toLong(), contentDigest)
                            pool.write(record.bytes)
                            contentDigest.update(record.bytes)
                            position += 1L + varintSize + record.bytes.size.toLong()
                            index.writeLong(valueId)
                            index.writeByte(record.kind.ordinal)
                            index.writeLong(offset)
                            index.writeLong(record.bytes.size.toLong())
                        }
                        check(valueId == count) { "V3 pool unique count changed during write" }
                    }
                }
            }
            FileChannel.open(poolPath, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                channel.position(8L + 4L + 8L)
                channel.write(ByteBuffer.wrap(contentDigest.digest()))
                channel.force(true)
            }
            writeEmptyNgram(ngramPath)
            V3IndexFilePermissions.restrict(poolPath, false)
            V3IndexFilePermissions.restrict(indexPath, false)
            V3IndexFilePermissions.restrict(ngramPath, false)
            return count
        } finally {
            Files.deleteIfExists(unique)
        }
    }

    private data class Record(val kind: V3ValueKind, val bytes: ByteArray)

    private class RunCursor(val input: DataInputStream, val run: Int) {
        var record: Record? = readRecordOrNull(input)
    }

    private fun mergeUnique(runs: List<Path>, output: Path, consumer: (V3PoolKey) -> Unit) {
        if (runs.isEmpty()) {
            V3IndexFilePermissions.createPrivateFile(output)
            Files.newOutputStream(output, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS).use { }
            V3IndexFilePermissions.restrict(output, false)
            return
        }
        if (runs.size <= MAX_MERGE_INPUTS) {
            mergeGroup(runs, output, consumer)
            return
        }

        var current = runs.toList()
        val intermediates = ArrayList<Path>()
        var pass = 0
        try {
            while (current.size > MAX_MERGE_INPUTS) {
                val next = ArrayList<Path>((current.size + MAX_MERGE_INPUTS - 1) / MAX_MERGE_INPUTS)
                current.chunked(MAX_MERGE_INPUTS).forEachIndexed { group, inputRuns ->
                    val intermediate = output.resolveSibling("${output.fileName}.pass-$pass-$group.run")
                    mergeGroup(inputRuns, intermediate, null)
                    next.add(intermediate)
                    intermediates.add(intermediate)
                }
                current.filter { it in intermediates && it !in next }.forEach { Files.deleteIfExists(it) }
                current = next
                pass++
            }
            mergeGroup(current, output, consumer)
        } finally {
            intermediates.forEach { Files.deleteIfExists(it) }
        }
    }

    private fun mergeGroup(runs: List<Path>, output: Path, consumer: ((V3PoolKey) -> Unit)?) {
        require(runs.size <= MAX_MERGE_INPUTS) { "V3 pool merge fan-in exceeded" }
        val cursors = runs.mapIndexed { index, path ->
            RunCursor(DataInputStream(BufferedInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS))), index)
        }
        val queue = PriorityQueue<RunCursor> { left, right ->
            val leftRecord = left.record!!
            val rightRecord = right.record!!
            val order = V3Collation.poolComparator.compare(
                V3PoolKey(leftRecord.kind, leftRecord.bytes),
                V3PoolKey(rightRecord.kind, rightRecord.bytes),
            )
            if (order != 0) order else left.run - right.run
        }
        cursors.filter { it.record != null }.forEach(queue::add)
        try {
            V3IndexFilePermissions.createPrivateFile(output)
            DataOutputStream(BufferedOutputStream(Files.newOutputStream(output, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))).use { destination ->
                var previous: V3PoolKey? = null
                while (queue.isNotEmpty()) {
                    val cursor = queue.remove()
                    val record = cursor.record!!
                    val key = V3PoolKey(record.kind, record.bytes)
                    if (previous == null || previous != key) {
                        destination.writeInt(record.kind.ordinal)
                        destination.writeInt(record.bytes.size)
                        destination.write(record.bytes)
                        consumer?.invoke(key)
                        previous = key
                    }
                    cursor.record = readRecordOrNull(cursor.input)
                    if (cursor.record != null) queue += cursor
                }
            }
            V3IndexFilePermissions.restrict(output, false)
        } finally {
            cursors.forEach { it.input.close() }
        }
    }

    private fun readRecordOrNull(input: DataInputStream): Record? {
        val ordinal = try {
            input.readInt()
        } catch (_: EOFException) {
            return null
        }
        val length = try {
            input.readInt()
        } catch (_: EOFException) {
            throw IOException("truncated V3 value run record length")
        }
        if (ordinal !in V3ValueKind.entries.indices || length < 0 || length > V3PoolCodec.MAX_VALUE_BYTES) {
            throw IOException("invalid V3 value run record")
        }
        val bytes = ByteArray(length)
        try {
            input.readFully(bytes)
        } catch (error: EOFException) {
            throw IOException("truncated V3 value run record payload", error)
        }
        return Record(V3ValueKind.entries[ordinal], bytes)
    }

    private fun writeEmptyNgram(path: Path) {
        V3IndexFilePermissions.createPrivateFile(path)
        DataOutputStream(BufferedOutputStream(Files.newOutputStream(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))).use { output ->
            output.write(V3PoolCodec.NGRAM_MAGIC)
            output.writeInt(V3PoolCodec.SCHEMA)
            output.writeInt(3)
            output.writeLong(0)
        }
    }

    private fun writeUnsignedAndCount(output: DataOutputStream, value: Long, digest: MessageDigest): Long {
        require(value >= 0) { "unsigned varint cannot encode a negative value" }
        var current = value
        var count = 0L
        while (current ushr 7 != 0L) {
            val byte = ((current and 0x7fL) or 0x80L).toInt()
            output.writeByte(byte)
            digest.update(byte.toByte())
            current = current ushr 7
            count++
        }
        val byte = current.toInt()
        output.writeByte(byte)
        digest.update(byte.toByte())
        return count + 1
    }
}

/** Simple permission helper shared by all V3 files. */
internal object V3IndexFilePermissions {
    private val PRIVATE_FILE_PERMISSIONS = setOf(
        PosixFilePermission.OWNER_READ,
        PosixFilePermission.OWNER_WRITE,
    )
    private val PRIVATE_DIRECTORY_PERMISSIONS = setOf(
        PosixFilePermission.OWNER_READ,
        PosixFilePermission.OWNER_WRITE,
        PosixFilePermission.OWNER_EXECUTE,
    )

    fun createPrivateDirectory(path: Path) {
        try {
            val attributes: FileAttribute<Set<PosixFilePermission>> = PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY_PERMISSIONS)
            Files.createDirectory(path, attributes)
        } catch (_: UnsupportedOperationException) {
            Files.createDirectory(path)
        }
    }

    fun createPrivateFile(path: Path) {
        try {
            val attributes: FileAttribute<Set<PosixFilePermission>> = PosixFilePermissions.asFileAttribute(PRIVATE_FILE_PERMISSIONS)
            Files.createFile(path, attributes)
        } catch (_: UnsupportedOperationException) {
            Files.createFile(path)
        }
    }

    fun restrict(path: Path, directory: Boolean) {
        try {
            val permissions = java.nio.file.attribute.PosixFilePermissions.fromString(if (directory) "rwx------" else "rw-------")
            val view = Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
            if (view != null) view.setPermissions(permissions) else Files.setPosixFilePermissions(path, permissions)
        } catch (_: UnsupportedOperationException) {
        } catch (_: SecurityException) {
            throw SecurityException("could not restrict V3 path permissions: $path")
        } catch (error: IOException) {
            throw UncheckedIOException("could not restrict V3 path permissions: $path", error)
        }
    }
}

internal object V3Sqlite {
    fun open(path: Path, readOnly: Boolean): Connection {
        if (Files.isSymbolicLink(path)) throw IOException("V3 SQLite path may not be a symlink: $path")
        rejectSymlinkSidecars(path)
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !readOnly) {
            try {
                V3IndexFilePermissions.createPrivateFile(path)
            } catch (_: java.nio.file.FileAlreadyExistsException) {
                // A concurrent writer won creation; validate it below without
                // following a raced symlink.
            }
        }
        if (Files.isSymbolicLink(path)) throw IOException("V3 SQLite path may not be a symlink: $path")
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("V3 SQLite path is not a regular file: $path")
        }
        if (readOnly && !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("V3 read-only SQLite path is not a regular file: $path")
        }
        if (!readOnly) V3IndexFilePermissions.restrict(path, false)
        val config = SQLiteConfig()
        config.enforceForeignKeys(true)
        config.setCacheSize(-8192)
        // SQLite's FILE temp store can create etilqs_* files in the JVM temp
        // directory, outside the V3 quota/accounting tree. Keep transient
        // query/build sorting in bounded process memory instead.
        config.setTempStore(SQLiteConfig.TempStore.MEMORY)
        config.setBusyTimeout(if (readOnly) 50 else 5_000)
        config.setReadOnly(readOnly)
        config.setJournalMode(SQLiteConfig.JournalMode.DELETE)
        config.setSynchronous(SQLiteConfig.SynchronousMode.NORMAL)
        val connection = config.createConnection("jdbc:sqlite:${path.toAbsolutePath()}")
        try {
            connection.createStatement().use { statement ->
                statement.execute("PRAGMA foreign_keys = ON")
                statement.execute("PRAGMA temp_store = MEMORY")
                statement.execute("PRAGMA cache_size = -8192")
                if (readOnly) statement.execute("PRAGMA query_only = ON")
                else {
                    statement.execute("PRAGMA journal_mode = DELETE")
                    statement.execute("PRAGMA synchronous = NORMAL")
                }
                statement.executeQuery("PRAGMA journal_mode").use { rows ->
                    if (!rows.next() || !rows.getString(1).equals("delete", ignoreCase = true)) {
                        throw IOException("V3 SQLite connection did not use DELETE journal mode")
                    }
                }
            }
            return connection
        } catch (error: Throwable) {
            try { connection.close() } catch (_: SQLException) { }
            throw error
        }
    }

    private fun rejectSymlinkSidecars(path: Path) {
        val base = path.fileName.toString()
        listOf(
            "-journal", "-wal", "-shm",
            ".db-journal", ".db-wal", ".db-shm",
            ".sqlite-journal", ".sqlite-wal", ".sqlite-shm",
        ).forEach { suffix ->
            val sidecar = path.resolveSibling(base + suffix)
            if (Files.isSymbolicLink(sidecar)) throw IOException("V3 SQLite sidecar may not be a symlink: $sidecar")
        }
    }
}

internal fun v3Sha256(path: Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

internal const val MAX_CACHE_ENTRIES = 4_096

internal fun v3CacheEntryLimit(): Nothing = throw DexAnalysisFailure(
    code = "INDEX_CACHE_TOO_MANY_ENTRIES",
    message = "V3 index contains more than $MAX_CACHE_ENTRIES filesystem entries.",
    recovery = "Remove excess cache entries or use a fresh V3 index root, then retry.",
    retryable = false,
)

internal fun v3DirectoryBytes(path: Path, maxEntries: Int = MAX_CACHE_ENTRIES): Long {
    if (!Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return 0
    var total = 0L
    var entries = 0
    Files.walk(path).use { paths ->
        paths.forEach { file ->
            if (++entries > maxEntries) {
                v3CacheEntryLimit()
            }
            if (Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                val bytes = try { Files.size(file) } catch (_: IOException) { 0L }
                total = when {
                    bytes < 0L || total < 0L || total > Long.MAX_VALUE - bytes -> Long.MAX_VALUE
                    else -> total + bytes
                }
            }
        }
    }
    return total
}

internal fun v3Now(): Long = System.currentTimeMillis()
