package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Field
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.MultiDexContainer
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.debug.LineNumber
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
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
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.DirectoryStream
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.SQLException
import java.time.Duration
import java.time.Instant
import java.util.Collections
import java.util.Comparator
import java.util.LinkedHashMap
import java.util.Locale
import java.util.PriorityQueue
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipFile

/**
 * Finite limits for the in-memory and staging portions of a V3 build.
 *
 * These are deliberately separate from the disk quota: a quota bounds bytes
 * after they have been produced, while these limits stop a hostile DEX graph
 * from being materialized before the quota can help.  The defaults are above
 * the normal multidex workload covered by the V3 specification, but every
 * value remains finite and can be lowered for constrained deployments.
 */
data class V3InputLimits(
    val maxDexEntries: Int = DEFAULT_MAX_DEX_ENTRIES,
    val maxClasses: Int = DEFAULT_MAX_CLASSES,
    val maxMethods: Int = DEFAULT_MAX_METHODS,
    val maxFields: Int = DEFAULT_MAX_FIELDS,
    val maxMethodsPerClass: Int = DEFAULT_MAX_METHODS_PER_CLASS,
    val maxFieldsPerClass: Int = DEFAULT_MAX_FIELDS_PER_CLASS,
    val maxInterfacesPerClass: Int = DEFAULT_MAX_INTERFACES_PER_CLASS,
    val maxInstructionsPerMethod: Int = DEFAULT_MAX_INSTRUCTIONS_PER_METHOD,
    val maxDebugItemsPerMethod: Int = DEFAULT_MAX_DEBUG_ITEMS_PER_METHOD,
    val maxArrayElements: Int = DEFAULT_MAX_ARRAY_ELEMENTS,
    val maxRunFiles: Int = DEFAULT_MAX_RUN_FILES,
    val maxPostingFacts: Long = DEFAULT_MAX_POSTING_FACTS,
    val maxPoolValues: Long = DEFAULT_MAX_POOL_VALUES,
) {
    init {
        require(maxDexEntries in 1..MAX_CONFIGURED_COUNT)
        require(maxClasses in 1..MAX_CONFIGURED_COUNT)
        require(maxMethods in 1..MAX_CONFIGURED_COUNT)
        require(maxFields in 1..MAX_CONFIGURED_COUNT)
        require(maxMethodsPerClass in 1..MAX_CONFIGURED_COUNT)
        require(maxFieldsPerClass in 1..MAX_CONFIGURED_COUNT)
        require(maxInterfacesPerClass in 1..MAX_CONFIGURED_COUNT)
        require(maxInstructionsPerMethod in 1..MAX_CONFIGURED_COUNT)
        require(maxDebugItemsPerMethod in 1..MAX_CONFIGURED_COUNT)
        require(maxArrayElements in 1..MAX_CONFIGURED_COUNT)
        require(maxRunFiles in 1..MAX_CONFIGURED_RUN_FILES)
        require(maxPostingFacts in 1L..MAX_CONFIGURED_POSTING_FACTS)
        require(maxPoolValues in 1L..V3PoolCodec.MAX_POOL_VALUES)
    }

    companion object {
        const val DEFAULT_MAX_DEX_ENTRIES = 64
        const val DEFAULT_MAX_CLASSES = 1_000_000
        const val DEFAULT_MAX_METHODS = 5_000_000
        const val DEFAULT_MAX_FIELDS = 5_000_000
        const val DEFAULT_MAX_METHODS_PER_CLASS = 100_000
        const val DEFAULT_MAX_FIELDS_PER_CLASS = 100_000
        const val DEFAULT_MAX_INTERFACES_PER_CLASS = 65_536
        const val DEFAULT_MAX_INSTRUCTIONS_PER_METHOD = 1_000_000
        const val DEFAULT_MAX_DEBUG_ITEMS_PER_METHOD = 1_000_000
        const val DEFAULT_MAX_ARRAY_ELEMENTS = 1_000_000
        const val DEFAULT_MAX_RUN_FILES = 4_096
        const val DEFAULT_MAX_POSTING_FACTS = 100_000_000L
        const val DEFAULT_MAX_POOL_VALUES = V3PoolCodec.MAX_POOL_VALUES

        private const val MAX_CONFIGURED_COUNT = 50_000_000
        private const val MAX_CONFIGURED_RUN_FILES = 16_384
        private const val MAX_CONFIGURED_POSTING_FACTS = 500_000_000L

        fun fromEnvironment(): V3InputLimits = V3InputLimits(
            maxDexEntries = configuredInt("DEXSCOPE_INDEX_MAX_DEX_ENTRIES", DEFAULT_MAX_DEX_ENTRIES),
            maxClasses = configuredInt("DEXSCOPE_INDEX_MAX_CLASSES", DEFAULT_MAX_CLASSES),
            maxMethods = configuredInt("DEXSCOPE_INDEX_MAX_METHODS", DEFAULT_MAX_METHODS),
            maxFields = configuredInt("DEXSCOPE_INDEX_MAX_FIELDS", DEFAULT_MAX_FIELDS),
            maxMethodsPerClass = configuredInt("DEXSCOPE_INDEX_MAX_METHODS_PER_CLASS", DEFAULT_MAX_METHODS_PER_CLASS),
            maxFieldsPerClass = configuredInt("DEXSCOPE_INDEX_MAX_FIELDS_PER_CLASS", DEFAULT_MAX_FIELDS_PER_CLASS),
            maxInterfacesPerClass = configuredInt("DEXSCOPE_INDEX_MAX_INTERFACES_PER_CLASS", DEFAULT_MAX_INTERFACES_PER_CLASS),
            maxInstructionsPerMethod = configuredInt("DEXSCOPE_INDEX_MAX_INSTRUCTIONS_PER_METHOD", DEFAULT_MAX_INSTRUCTIONS_PER_METHOD),
            maxDebugItemsPerMethod = configuredInt("DEXSCOPE_INDEX_MAX_DEBUG_ITEMS_PER_METHOD", DEFAULT_MAX_DEBUG_ITEMS_PER_METHOD),
            maxArrayElements = configuredInt("DEXSCOPE_INDEX_MAX_ARRAY_ELEMENTS", DEFAULT_MAX_ARRAY_ELEMENTS),
            maxRunFiles = configuredInt("DEXSCOPE_INDEX_MAX_RUN_FILES", DEFAULT_MAX_RUN_FILES, MAX_CONFIGURED_RUN_FILES),
            maxPostingFacts = configuredLong("DEXSCOPE_INDEX_MAX_POSTING_FACTS", DEFAULT_MAX_POSTING_FACTS, MAX_CONFIGURED_POSTING_FACTS),
            maxPoolValues = configuredLong("DEXSCOPE_INDEX_MAX_POOL_VALUES", DEFAULT_MAX_POOL_VALUES, V3PoolCodec.MAX_POOL_VALUES),
        )

        private fun configuredInt(name: String, default: Int, maximum: Int = MAX_CONFIGURED_COUNT): Int = try {
            System.getenv(name)?.trim()?.toLongOrNull()?.takeIf { it in 1L..maximum }?.toInt() ?: default
        } catch (_: SecurityException) {
            default
        }

        private fun configuredLong(name: String, default: Long, maximum: Long): Long = try {
            System.getenv(name)?.trim()?.toLongOrNull()?.takeIf { it in 1L..maximum } ?: default
        } catch (_: SecurityException) {
            default
        }
    }
}

internal class V3InputTooLargeException(
    val limitName: String,
    val limit: Long,
    val observed: Long,
) : RuntimeException(
    "V3 input exceeds the $limitName limit of $limit (observed at least $observed).",
)

/**
 * V3 content-addressed storage. It deliberately knows nothing about command
 * output types; the application adapter maps [Reader] records to the existing
 * analysis result records.
 */
internal class V3IndexStore(
    private val indexHome: Path,
    private val toolVersion: String,
    configuredMaxBytes: Long,
    private val builderMemoryBytes: Long = configuredBuilderMemoryBytes(),
    private val inputLimits: V3InputLimits = V3InputLimits.fromEnvironment(),
) : AutoCloseable {
    companion object {
        const val FORMAT = "dexscope-index-v3"
        const val FORMAT_MAJOR = 3
        const val CATALOG_SCHEMA = 300
        const val POOL_SCHEMA = 300
        const val SHARD_SCHEMA = 300
        const val QUERY_SEMANTICS = 1
        const val ENCODING = "varint-delta-v1"
        const val DEFAULT_MAX_BYTES = 4_294_967_296L
        private const val DEFAULT_BUILDER_MEMORY = 256L * 1024L * 1024L
        private const val MAX_BUILD_MEMORY = 512L * 1024L * 1024L
        private const val GRACE_MILLIS = 60L * 60L * 1000L
        private const val LEASE_HEARTBEAT_MILLIS = 30_000L
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val MAX_MANIFEST_BYTES = 1L * 1024L * 1024L
        private const val MAX_MANIFEST_FILES = 64
        private const val MAX_MANIFEST_COUNTS = 32
        private const val MAX_MANIFEST_STRING_LENGTH = 4096
        private const val MAX_BUILD_EVENTS = 256
        private const val BUILD_EVENT_COALESCE_MILLIS = 60_000L
        private const val MAX_TRACKED_ACCESS_UPDATES = 1024
        private const val MAX_CACHED_VALIDATIONS = 256
        private const val ACCESS_UPDATE_INTERVAL_MILLIS = 60_000L
        private const val MAX_GC_ACTIONS = 128
        private const val MAX_GC_UNKNOWN_FILES = 128
        private const val MAX_GC_PATH_LENGTH = 1024
        private val SQLITE_HEADER = "SQLite format 3\u0000".toByteArray(Charsets.ISO_8859_1)
        private const val COMPLETION_MARKER = "COMPLETE"
        private const val MAX_RUN_RECORDS = 4096
        private const val RESERVATION_HEARTBEAT_MILLIS = 30_000L
        // Includes the Kotlin object/array-list overhead around the 44-byte
        // on-disk record; the external-sort budget is a heap budget, not a
        // serialized-file budget.
        private const val POSTING_RECORD_BYTES = 128L
        private const val MIN_PHASE_DISK_HEADROOM = 4L * 1024L * 1024L
        private const val MAX_PHASE_DISK_HEADROOM = 64L * 1024L * 1024L

        fun configuredMaxBytes(): Long {
            val raw = try { System.getenv("DEXSCOPE_INDEX_MAX_BYTES")?.trim() } catch (_: SecurityException) { null }
            return raw?.toLongOrNull()?.takeIf { it > 0 } ?: DEFAULT_MAX_BYTES
        }

        private fun configuredBuilderMemoryBytes(): Long {
            val raw = try { System.getenv("DEXSCOPE_INDEX_BUILDER_MEMORY")?.trim() } catch (_: SecurityException) { null }
            return raw?.toLongOrNull()?.takeIf { it in 1L..MAX_BUILD_MEMORY } ?: DEFAULT_BUILDER_MEMORY
        }

        /**
         * Resolve the configured root through pre-existing ancestors once.
         * macOS exposes /tmp as a root-owned symlink to /private/tmp; keeping
         * the physical path after this step means later V3 writes do not
         * traverse that alias. User-owned symlink components are rejected.
         */
        private fun resolveConfiguredRoot(configured: Path): Path {
            val candidate = configured.toAbsolutePath().normalize()
            var current = candidate.root ?: throw IOException("V3 index root must be absolute")
            for (part in candidate) {
                current = current.resolve(part)
                if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) break
                if (Files.isSymbolicLink(current)) {
                    if (current == candidate || !isTrustedSystemAlias(current)) {
                        throw IOException("V3 index root may not use a user-controlled symlink: $current")
                    }
                }
            }

            var existing = candidate
            while (!Files.exists(existing, LinkOption.NOFOLLOW_LINKS)) {
                existing = existing.parent ?: throw IOException("V3 index root has no existing parent")
            }
            if (Files.isSymbolicLink(existing) && !isTrustedSystemAlias(existing)) {
                throw IOException("V3 index root parent may not use a user-controlled symlink: $existing")
            }
            val realExisting = existing.toRealPath()
            val resolved = realExisting.resolve(existing.relativize(candidate)).normalize()
            if (!resolved.startsWith(realExisting)) throw IOException("V3 index root escapes its resolved parent")
            return resolved
        }

        private fun isTrustedSystemAlias(alias: Path): Boolean {
            if (!Files.isSymbolicLink(alias) || alias.parent != alias.root) return false
            return try {
                val target = alias.toRealPath()
                if (!Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) return false
                val aliasOwner = Files.getOwner(alias, LinkOption.NOFOLLOW_LINKS).name
                val targetOwner = Files.getOwner(target, LinkOption.NOFOLLOW_LINKS).name
                val parentPermissions = Files.getPosixFilePermissions(alias.parent, LinkOption.NOFOLLOW_LINKS)
                aliasOwner == "root" && targetOwner == "root" &&
                    PosixFilePermission.GROUP_WRITE !in parentPermissions &&
                    PosixFilePermission.OTHERS_WRITE !in parentPermissions
            } catch (_: UnsupportedOperationException) {
                false
            } catch (_: IOException) {
                false
            }
        }
    }

    data class BuildResult(
        val status: String,
        val buildId: String,
        val scope: String,
        val reservedBytes: Long = 0,
        val finalBytes: Long = 0,
        val postingCount: Long = 0,
        val diagnostic: String? = null,
        val poolBytes: Long = 0,
        val runHighWaterBytes: Long = 0,
        val peakBuilderMemory: Long = 0,
    )

    data class ScopeIdentity(
        val sha256: String,
        val size: Long,
        val apkPath: Path,
        val scope: SqliteIndexStore.Scope,
    )

    internal data class ManifestFile(
        val bytes: Long,
        val sha256: String,
        val scope: String? = null,
        val postingCount: Long? = null,
        val catalogBacked: Boolean? = null,
        val logicalUnion: Boolean? = null,
    )

    internal data class Manifest(
        val format: String,
        val formatMajor: Int,
        val catalogSchema: Int,
        val poolSchema: Int,
        val shardSchema: Int,
        val querySemantics: Int,
        val encoding: String,
        val toolCompatibility: String,
        val apkSha256: String,
        val apkSize: Long,
        val apkPathAtBuild: String,
        val createdAt: String,
        val counts: Map<String, Long>,
        val files: LinkedHashMap<String, ManifestFile>,
        val state: String,
    ) {
        fun toJson(mapper: ObjectMapper): ByteArray {
            val root = mapper.createObjectNode()
            root.put("format", format)
            root.put("format_major", formatMajor)
            root.put("catalog_schema", catalogSchema)
            root.put("pool_schema", poolSchema)
            root.put("shard_schema", shardSchema)
            root.put("query_semantics", querySemantics)
            root.put("encoding", encoding)
            root.put("tool_compatibility", toolCompatibility)
            root.put("apk_sha256", apkSha256)
            root.put("apk_size", apkSize)
            root.put("apk_path_at_build", apkPathAtBuild)
            root.put("created_at", createdAt)
            val countNode = root.putObject("counts")
            counts.forEach { (key, value) -> countNode.put(key, value) }
            val filesNode = root.putObject("files")
            files.forEach { (path, file) ->
                val fileNode = filesNode.putObject(path)
                fileNode.put("bytes", file.bytes)
                fileNode.put("sha256", file.sha256)
                file.scope?.let { fileNode.put("scope", it) }
                file.postingCount?.let { fileNode.put("posting_count", it) }
                file.catalogBacked?.let { fileNode.put("catalog_backed", it) }
                file.logicalUnion?.let { fileNode.put("logical_union", it) }
            }
            root.put("state", state)
            return mapper.writeValueAsBytes(root)
        }
    }

    private val logger: Logger = LoggerFactory.getLogger(V3IndexStore::class.java)
    private val mapper = ObjectMapper(
        JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(
                StreamReadConstraints.builder()
                    .maxNestingDepth(32)
                    .maxStringLength(MAX_MANIFEST_BYTES.toInt())
                    .maxNameLength(MAX_MANIFEST_STRING_LENGTH)
                    .maxNumberLength(128)
                    .build(),
            )
            .build(),
    ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
    private val configuredRoot = indexHome.toAbsolutePath().normalize()
    private val root = resolveConfiguredRoot(indexHome)
    private val v3Root = root.resolve("v3")
    private val stagingRoot = v3Root.resolve("staging")
    private val bundlesRoot = v3Root.resolve("bundles")
    private val quotaLockPath = v3Root.resolve("quota.lock")
    private val usagePath = v3Root.resolve("usage.sqlite")
    private val accessUpdateEpochs = object : LinkedHashMap<String, Long>(MAX_TRACKED_ACCESS_UPDATES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean = size > MAX_TRACKED_ACCESS_UPDATES
    }
    @Volatile
    private var maxBytes = configuredMaxBytes.coerceAtLeast(1L)
    private val closed = AtomicLong(0)
    /**
     * Generations that already passed full bundle validation in this process.
     *
     * Key is `sha256 + "|" + manifest.createdAt + "|" + requested scope`. Full validation
     * re-hashes every bundle file and runs SQLite integrity checks over the catalog and all
     * shards (~10s per warm query on a 300MB bundle), so repeating it on every request made
     * every indexed query slow. A bundle generation is immutable once published: shard extension
     * keeps `createdAt` but only adds new shard files (each new scope gets its own cache key and
     * full validation), while replacement/deletion changes `createdAt` or removes the manifest
     * and therefore misses the cache. The manifest itself is re-read on every request, so a
     * generation change is always detected. In-place tampering that preserves the manifest is
     * no longer re-detected per request, which matches the documented residual risk posture
     * (the in-RAM DEX cache is never revalidated either).
     */
    /** File stamp used to detect bundle mutation without re-hashing gigabytes per request. */
    private data class WarmFileStamp(
        val size: Long,
        val modifiedMillis: Long,
        val head: Long,
        val tail: Long,
    )
    private val validatedWarmManifests = ConcurrentHashMap<String, Map<String, WarmFileStamp>>()
    /**
     * Generations where a requested scope proved unusable (negative counterpart of
     * [validatedWarmManifests]). Without this, a bundle that lacks a scope (e.g. no
     * `references_all` shard) paid a full multi-second validation on *every* query just to
     * rediscover the miss, because [SqliteIndexStore] probes `references_all` before the
     * operation-specific scope. The key additionally fingerprints the manifest file set, since
     * incremental shard extension adds files while keeping `createdAt`: a later build that
     * adds the missing scope changes the fingerprint and revalidates instead of trusting the
     * stale miss.
     */
    private val invalidWarmManifests = ConcurrentHashMap<String, Unit>()

    fun setMaxBytes(value: Long) {
        require(value > 0) { "max index bytes must be positive" }
        maxBytes = value
    }

    fun scopePath(sha256: String, scope: SqliteIndexStore.Scope): Path =
        bundlesRoot.resolve(sha256).resolve("shards").resolve("${scope.fileName}.sqlite")

    fun buildLockPath(sha256: String): Path = bundlesRoot.resolve("$sha256.build.lock")

    fun identity(apkPath: Path, scope: SqliteIndexStore.Scope, sha256: String, size: Long): ScopeIdentity =
        ScopeIdentity(sha256, size, apkPath, scope)

    private data class ApkContentStamp(
        val size: Long,
        val modifiedMillis: Long,
        val fileKey: Any?,
    )
    private val contentIdentityCache = ConcurrentHashMap<Path, Pair<ApkContentStamp, Pair<String, Long>>>()

    fun contentIdentity(apkPath: Path, scope: SqliteIndexStore.Scope): Pair<String, Long> {
        // The scope is part of the caller's identity contract even though the
        // content hash itself is shared by every V3 scope.
        require(scope in SqliteIndexStore.Scope.entries) { "unknown V3 scope" }
        val normalized = apkPath.toAbsolutePath().normalize()
        val attributes = try {
            Files.readAttributes(normalized, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (error: IOException) {
            contentIdentityCache.remove(normalized)
            throw error
        }
        if (!attributes.isRegularFile || Files.isSymbolicLink(normalized)) {
            contentIdentityCache.remove(normalized)
            throw IOException("APK is not a regular file")
        }
        val currentStamp = ApkContentStamp(
            size = attributes.size(),
            modifiedMillis = attributes.lastModifiedTime().toMillis(),
            fileKey = attributes.fileKey(),
        )
        contentIdentityCache[normalized]?.let { (cachedStamp, identity) ->
            if (cachedStamp == currentStamp) {
                return identity
            }
        }
        val identity = hashAndSize(normalized)
        contentIdentityCache[normalized] = currentStamp to identity
        if (contentIdentityCache.size > 256) {
            contentIdentityCache.clear()
        }
        return identity
    }

    fun startupRecovery() {
        try {
            ensureLayout()
            ensureUsageSchema()
            gcInternal(dryRun = false, legacy = false, staleTemp = true, startup = true)
        } catch (error: Throwable) {
            // Startup maintenance is an accelerator feature. A permissions or
            // database problem must not prevent a cold request from running.
            logger.debug("V3 startup recovery skipped: {}", safeMessage(error))
        }
    }

    fun <T> tryOpenCompletedScope(
        identity: ScopeIdentity,
        block: (Reader) -> T,
    ): T? {
        if (closed.get() != 0L) return null
        val bundle = bundlePath(identity.sha256)
        return try {
            // Validation happens while holding the same per-bundle lock that
            // GC takes exclusively. Without this shared acquisition, GC could
            // remove a file between manifest validation and the read lease.
            val bundleLock = tryAcquireBundleReadLock(bundle) ?: return null
            var completed = false
            var result: T? = null
            try {
                val manifest = tryReadUsableManifest(bundle, identity, identity.scope) ?: return null
                val lease = tryAcquireReadLease(bundle, identity.sha256, manifest.createdAt) ?: return null
                try {
                    val reader = try {
                        Reader(bundle, identity.scope, manifest, lease)
                    } catch (_: Throwable) {
                        null
                    }
                    if (reader == null) return null
                    try {
                        result = block(reader)
                        completed = true
                    } finally {
                        reader.close()
                    }
                } finally {
                    lease.close()
                }
            } finally {
                bundleLock.close()
            }
            // GC takes quota.lock before the bundle lock. Record access only
            // after releasing the shared bundle lock so readers never acquire
            // the locks in the inverse order and deadlock with GC.
            if (completed) recordAccess(identity.sha256, bundle)
            result
        } catch (error: DexAnalysisFailure) {
            throw error
        } catch (_: SQLException) {
            null
        } catch (_: IOException) {
            // A checksum-valid SQLite file can still contain a malformed
            // packed payload. Treat decode failures exactly like any other
            // rejected warm scope so the operation-specific cold path gets
            // the request instead of leaking a storage exception.
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    fun buildScope(identity: ScopeIdentity, explicit: Boolean = false): BuildResult {
        if (closed.get() != 0L) return BuildResult("cancelled", "closed", identity.scope.fileName)
        ensureLayout()
        val buildId = buildId()
        val started = System.nanoTime()
        val result = try {
            tryWithContentLock(identity.sha256, wait = explicit) {
                val destination = bundlePath(identity.sha256)
                if (tryReadUsableManifest(destination, identity, identity.scope) != null) {
                    return@tryWithContentLock BuildResult("duplicate", buildId, identity.scope.fileName)
                }
                if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
                    if (Files.isSymbolicLink(destination) || !Files.isDirectory(destination, LinkOption.NOFOLLOW_LINKS)) {
                        throw IOException("cannot build through an unsafe V3 bundle path")
                    }
                    val existingManifest = readManifest(destination.resolve("manifest.json"))
                    val existingBaseIsUsable = existingManifest != null && validateBaseManifest(destination, existingManifest, identity)
                    if (!existingBaseIsUsable) {
                        if (hasActiveReadLease(destination)) {
                            throw IOException("cannot replace an invalid V3 bundle while a reader lease is active")
                        }
                        deleteBundle(destination, ignoreBuildLock = true)
                    }
                }

                val scopes = if (identity.scope == SqliteIndexStore.Scope.REFERENCES_ALL) {
                    listOf(
                        SqliteIndexStore.Scope.REFERENCES_METHOD,
                        SqliteIndexStore.Scope.REFERENCES_FIELD,
                        SqliteIndexStore.Scope.REFERENCES_TYPE,
                        SqliteIndexStore.Scope.REFERENCES_ALL,
                    )
                } else listOf(identity.scope)
                val reservationEstimate = estimateReservation(identity, scopes)
                val reservation = reserve(buildId, identity, "base+${identity.scope.fileName}", reservationEstimate)
                    ?: throw V3QuotaException(
                        "INDEX_QUOTA_EXCEEDED: reservation of $reservationEstimate bytes does not fit under the configured index quota",
                    )
                var staging: Path? = null
                var reservationHeartbeat: ScheduledExecutorService? = null
                try {
                    staging = Files.createDirectory(stagingRoot.resolve("${identity.sha256}-$buildId.tmp"))
                    V3IndexFilePermissions.restrict(staging, true)
                    reservationHeartbeat = startReservationHeartbeat(reservation, staging)
                    val lease = BuildLease(staging, identity.sha256, buildId)
                    try {
                        ensureReservationCapacity(reservation, staging, "base")
                        val base = ensureBase(identity, staging, reservation)
                        if (identity.scope == SqliteIndexStore.Scope.REFERENCES_ALL) {
                            scopes.dropLast(1).forEach { scope ->
                                if (!scopeUsable(identity, scope)) {
                                    ensureReservationCapacity(reservation, staging, scope.fileName)
                                    buildShard(identity, base, staging, reservation, scope)
                                }
                            }
                            if (!scopeUsable(identity, SqliteIndexStore.Scope.REFERENCES_ALL)) {
                                ensureReservationCapacity(reservation, staging, SqliteIndexStore.Scope.REFERENCES_ALL.fileName)
                                buildLogicalReferencesAll(identity, staging, reservation)
                            }
                        } else if (!scopeUsable(identity, identity.scope)) {
                            ensureReservationCapacity(reservation, staging, identity.scope.fileName)
                            buildShard(identity, base, staging, reservation, identity.scope)
                        }
                        verifyApkUnchanged(identity)
                        ensureReservationCapacity(reservation, staging, "publish")
                        reservationHeartbeat?.shutdownNow()
                        reservationHeartbeat = null
                        // The build lease is staging metadata and must be
                        // closed before an initial directory rename; it must
                        // never become a stale file inside a published bundle.
                        lease.close()
                        publishStagingFiles(identity, staging, base, identity.scope)
                        val bytes = v3DirectoryBytes(bundlePath(identity.sha256))
                        updateReservation(reservation.id, "published", bytes, reservation.estimatedBytes)
                        recordBundle(identity.sha256, bundlePath(identity.sha256), bytes)
                        BuildResult(
                            status = "published",
                            buildId = buildId,
                            scope = identity.scope.fileName,
                            reservedBytes = reservation.estimatedBytes,
                            finalBytes = bytes,
                            postingCount = postingCount(bundlePath(identity.sha256), identity.scope),
                            poolBytes = Files.size(bundlePath(identity.sha256).resolve("pool.bin")),
                            runHighWaterBytes = reservation.runHighWaterBytes,
                            peakBuilderMemory = builderMemoryBytes,
                        )
                    } finally {
                        lease.close()
                    }
                } finally {
                    reservationHeartbeat?.shutdownNow()
                    releaseReservation(reservation.id)
                    // The content lock is still held by this build here, so
                    // the owner may remove its own staging tree directly.
                    // GC cannot acquire the same build lock until this
                    // action returns.
                    staging?.let { if (Files.exists(it, LinkOption.NOFOLLOW_LINKS)) deleteTree(it) }
                }
            }
        } catch (error: Throwable) {
            val failure = when (error) {
                is V3InputTooLargeException -> indexFailure(
                    code = "INDEX_INPUT_TOO_LARGE",
                    message = error.message ?: "V3 input exceeds a configured hard limit",
                    retryable = false,
                    diagnostics = linkedMapOf(
                        "limit" to error.limitName,
                        "limit_value" to error.limit,
                        "observed_at_least" to error.observed,
                    ),
                )
                else -> error
            }
            val result = when (failure) {
                is V3QuotaException -> "quota"
                is BuildCancelledException -> "skipped"
                is DexAnalysisFailure -> if (failure.code == "APK_CHANGED_DURING_INDEX_BUILD") "changed" else "failed"
                else -> "failed"
            }
            recordBuildEvent(identity, buildId, result, 0L, 0L, 0L, 0L, 0L, System.nanoTime() - started, 0L, safeMessage(failure))
            throw failure
        }
        val finalResult = result ?: BuildResult("skipped", buildId, identity.scope.fileName, diagnostic = "A builder owns the content lock")
        recordBuildEvent(
            identity = identity,
            buildId = buildId,
            result = finalResult.status,
            reservedBytes = finalResult.reservedBytes,
            finalBytes = finalResult.finalBytes,
            poolBytes = finalResult.poolBytes,
            postingCount = finalResult.postingCount,
            runHighWaterBytes = finalResult.runHighWaterBytes,
            elapsedNanos = System.nanoTime() - started,
            peakBuilderMemory = finalResult.peakBuilderMemory,
            diagnostic = finalResult.diagnostic,
        )
        return finalResult
    }

    fun prewarm(apkPath: Path, scopes: List<SqliteIndexStore.Scope>): List<BuildResult> {
        val shaAndSize = hashAndSize(apkPath)
        val results = ArrayList<BuildResult>()
        val selected = if (scopes.isEmpty()) SqliteIndexStore.Scope.entries.toList() else scopes.distinct()
        selected.forEach { scope ->
            val identity = ScopeIdentity(shaAndSize.first, shaAndSize.second, apkPath, scope)
            try {
                results += buildScope(identity, explicit = true)
            } catch (error: V3QuotaException) {
                throw indexFailure("INDEX_QUOTA_EXCEEDED", error.message ?: "index quota exceeded", retryable = false)
            }
        }
        return results
    }

    fun stats(): Map<String, Any?> {
        ensureLayout()
        ensureUsageSchema()
        val inventory = inventory()
        val usage = readUsageRows()
        val reservations = readReservationRows()
        val reservedBytes = reservations.sumOfCapped { maxOf(it.estimated, it.actual) }
        val bundleRows = inventory.bundles
        val accessTimes = usage.map { it.lastAccess }.filter { it > 0 }
        val reclaimable = cappedAdd(
            inventory.items.filter { it.reclaimable }.sumOfCapped { it.bytes },
            inventory.incomplete.sumOfCapped(::v3DirectoryBytes),
            maxBytes,
        )
        return linkedMapOf(
            "format" to FORMAT,
            "quota_bytes" to maxBytes,
            "measured_bytes" to inventory.totalBytes,
            "reserved_bytes" to reservedBytes,
            "reclaimable_bytes" to reclaimable,
            "available_build_bytes" to (maxBytes - inventory.totalBytes - reservedBytes).coerceAtLeast(0),
            "bundle_count" to bundleRows.size,
            "bundles" to bundleRows.map { row ->
                linkedMapOf<String, Any?>(
                    "content_sha256" to row.sha,
                    "bytes" to row.bytes,
                    "last_access_epoch_ms" to (usage.firstOrNull { it.sha == row.sha }?.lastAccess ?: 0L),
                    "pinned" to (usage.firstOrNull { it.sha == row.sha }?.pinned ?: false),
                )
            },
            "categories" to inventory.categories,
            "oldest_access_epoch_ms" to accessTimes.minOrNull(),
            "newest_access_epoch_ms" to accessTimes.maxOrNull(),
            "largest_bundles" to bundleRows.sortedByDescending { it.bytes }.take(10).map { linkedMapOf("content_sha256" to it.sha, "bytes" to it.bytes) },
            "incomplete_bundles" to inventory.incomplete.map(::displayPath),
            "orphan_sidecars" to inventory.orphanSidecars.map { linkedMapOf("path" to displayPath(it.path), "bytes" to it.bytes) },
            "active_leases" to inventory.activeLeases,
            "active_builds" to reservations.size,
            "reservations" to reservations.map { it.toMap() },
            "queue_depth" to 0,
            "last_gc" to readLastGc(),
        )
    }

    fun list(): List<Map<String, Any?>> {
        ensureLayout()
        return inventory().bundles.map { bundle ->
            val manifest = readManifest(bundle.path.resolve("manifest.json"))
            linkedMapOf(
                "content_sha256" to bundle.sha,
                "path" to displayPath(bundle.path),
                "bytes" to bundle.bytes,
                "state" to manifest?.state,
                "apk_size" to manifest?.apkSize,
                "counts" to manifest?.counts,
                "scopes" to manifest?.files?.values?.mapNotNull { it.scope }?.distinct()?.sorted(),
                "last_access_epoch_ms" to readUsageRows().firstOrNull { it.sha == bundle.sha }?.lastAccess,
                "pinned" to readUsageRows().firstOrNull { it.sha == bundle.sha }?.pinned,
            )
        }
    }

    fun verify(apk: String?, scope: SqliteIndexStore.Scope?): Map<String, Any?> {
        ensureLayout()
        val targets = if (apk == null) {
            inventory().bundles.map { it.path.fileName.toString() to null }
        } else {
            val path = Path.of(apk).toAbsolutePath().normalize()
            val (sha, size) = hashAndSize(path)
            listOf(sha to size)
        }
        val results = ArrayList<Map<String, Any?>>()
        targets.forEach { (sha, expectedSize) ->
            val bundle = bundlePath(sha)
            val identity = if (expectedSize == null) null else ScopeIdentity(sha, expectedSize, Path.of(apk!!).toAbsolutePath().normalize(), scope ?: SqliteIndexStore.Scope.CLASS_HEADERS)
            val manifest = readManifest(bundle.resolve("manifest.json"))
            val valid = manifest != null && (identity == null || (manifest.apkSha256 == sha && manifest.apkSize == expectedSize)) && validateManifestFiles(bundle, manifest, scope)
            results += linkedMapOf(
                "content_sha256" to sha,
                "valid" to valid,
                "scope" to scope?.fileName,
                "reason" to if (valid) null else "manifest, checksum, schema, or identity validation failed",
            )
        }
        return linkedMapOf("verified" to results, "ok" to results.all { it["valid"] == true })
    }

    fun gc(dryRun: Boolean, legacy: Boolean, staleTemp: Boolean): Map<String, Any?> {
        ensureLayout()
        ensureUsageSchema()
        return gcInternal(dryRun, legacy, staleTemp, startup = false)
    }

    override fun close() {
        closed.compareAndSet(0, 1)
        synchronized(accessUpdateEpochs) { accessUpdateEpochs.clear() }
    }

    private fun bundlePath(sha256: String): Path = bundlesRoot.resolve(sha256)

    /** Keep user-facing paths in the configured spelling while I/O uses [root]. */
    private fun displayPath(path: Path): String {
        val absolute = path.toAbsolutePath().normalize()
        return if (absolute.startsWith(root)) {
            configuredRoot.resolve(root.relativize(absolute)).toString()
        } else {
            absolute.toString()
        }
    }

    private fun buildId(): String = "${ProcessHandle.current().pid()}-${UUID.randomUUID().toString().replace("-", "").take(12)}"

    private fun ensureLayout() {
        ensureDirectory(root)
        ensureDirectory(v3Root)
        ensureDirectory(stagingRoot)
        ensureDirectory(bundlesRoot)
        touchPrivate(quotaLockPath)
    }

    private fun ensureDirectory(path: Path) {
        val absolute = path.toAbsolutePath().normalize()
        if (absolute != root && !absolute.startsWith(root)) {
            throw IOException("V3 directory is outside the configured root: $path")
        }
        var current = absolute.root ?: throw IOException("V3 directory must be absolute: $path")
        for (part in absolute) {
            current = current.resolve(part)
            val insideConfiguredRoot = current == root || current.startsWith(root)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    // Create one component at a time with a private mode. The
                    // common validation below also covers a creator that won
                    // a race after this existence check.
                    V3IndexFilePermissions.createPrivateDirectory(current)
                } catch (_: FileAlreadyExistsException) {
                    // Revalidate the raced entry without following it.
                }
            }
            if (Files.isSymbolicLink(current)) throw IOException("V3 path may not traverse a symlink: $current")
            if (!Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("V3 path is not a directory: $current")
            }
            if (insideConfiguredRoot) {
                V3IndexFilePermissions.restrict(current, true)
                // Revalidate after creation/permission changes as well as
                // after FileAlreadyExistsException. A raced symlink is never
                // accepted as a directory component.
                if (Files.isSymbolicLink(current) || !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                    throw IOException("V3 path became an unsafe directory: $current")
                }
                ensureSecurePath(current)
            }
        }
        if (absolute == current && absolute == root && absolute.root == absolute) {
            ensureSecurePath(absolute)
        }
    }

    private fun touchPrivate(path: Path) {
        ensureNoSymlinkAncestors(path)
        if (Files.isSymbolicLink(path)) throw IOException("V3 lock may not be a symlink: $path")
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            try {
                Files.createFile(path)
            } catch (_: FileAlreadyExistsException) {
                // Another V3 store may have created the lock namespace after
                // the existence check. The no-follow check below still
                // rejects a raced symlink.
            }
        }
        if (Files.isSymbolicLink(path)) throw IOException("V3 lock may not be a symlink: $path")
        ensureNoSymlinkAncestors(path)
        V3IndexFilePermissions.restrict(path, false)
        ensureSecurePath(path)
    }

    private fun ensureNoSymlinkAncestors(path: Path) {
        val absolute = path.toAbsolutePath().normalize()
        var current = absolute.root ?: return
        for (part in absolute) {
            current = current.resolve(part)
            if (Files.isSymbolicLink(current)) throw IOException("V3 path may not traverse a symlink: $current")
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) break
        }
    }

    /** Materializes at most [MAX_CACHE_ENTRIES] immediate directory entries. */
    private fun boundedDirectoryEntries(directory: Path): List<Path> {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(directory)) return emptyList()
        val result = ArrayList<Path>()
        Files.newDirectoryStream(directory).use { stream ->
            var entries = 0
            for (entry in stream) {
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                result.add(entry)
            }
        }
        return result
    }

    private fun ensureSecurePath(path: Path) {
        try {
            val ownerName = Files.getOwner(path, LinkOption.NOFOLLOW_LINKS).name
            val currentUser = try { System.getProperty("user.name")?.takeIf(String::isNotBlank) } catch (_: SecurityException) { null }
            if (currentUser != null && ownerName != currentUser) {
                throw IOException("V3 path is not owned by the current user: $path")
            }
            val permissions = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
            if (permissions.any { it in setOf(PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE) }) {
                throw IOException("V3 path is writable by group or other users: $path")
            }
        } catch (_: UnsupportedOperationException) {
            // Non-POSIX filesystems have no portable owner/permission query.
        }
    }

    private fun tryWithContentLock(sha256: String, wait: Boolean, action: () -> BuildResult): BuildResult? {
        val path = buildLockPath(sha256)
        touchPrivate(path)
        FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = tryAcquire(channel, wait) ?: return null
            lock.use { return action() }
        }
    }

    private fun <T> withExclusiveBundleLock(sha256: String, action: () -> T): T {
        val path = bundlesRoot.resolve("$sha256.gc.lock")
        touchPrivate(path)
        FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = tryAcquire(channel, wait = true)
                ?: throw IOException("could not acquire V3 bundle publication lock for $sha256")
            lock.use { return action() }
        }
    }

    private fun tryAcquire(channel: FileChannel, wait: Boolean): FileLock? {
        val deadline = System.nanoTime() + if (wait) 30_000_000_000L else 0L
        while (true) {
            try {
                channel.tryLock()?.let { return it }
            } catch (_: OverlappingFileLockException) {
            }
            if (!wait || System.nanoTime() >= deadline) return null
            try { Thread.sleep(50) } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
    }

    private fun ensureUsageSchema() {
        if (Files.isSymbolicLink(usagePath)) throw IOException("V3 usage database may not be a symlink: $usagePath")
        if (Files.exists(usagePath, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("V3 usage path is not a regular file: $usagePath")
        }
        if (!Files.exists(usagePath, LinkOption.NOFOLLOW_LINKS)) {
            try {
                V3IndexFilePermissions.createPrivateFile(usagePath)
            } catch (_: FileAlreadyExistsException) {
                // A concurrent store won the create race; the no-follow
                // checks above and below still validate the resulting file.
            }
            if (Files.isSymbolicLink(usagePath)) throw IOException("V3 usage database may not be a symlink: $usagePath")
            V3IndexFilePermissions.restrict(usagePath, false)
        }
        if (Files.isSymbolicLink(usagePath) || !Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("V3 usage path is not a safe regular file: $usagePath")
        }
        ensureSecurePath(usagePath)
        V3Sqlite.open(usagePath, false).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeUpdate(
                    """
                    CREATE TABLE IF NOT EXISTS bundle_usage(
                        content_sha256 BLOB NOT NULL,
                        format_major INTEGER NOT NULL,
                        bundle_path TEXT NOT NULL,
                        bytes INTEGER NOT NULL,
                        last_access_epoch_ms INTEGER NOT NULL,
                        last_verified_epoch_ms INTEGER,
                        pinned INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY(content_sha256, format_major)
                    )
                    """.trimIndent(),
                )
                statement.executeUpdate(
                    """
                    CREATE TABLE IF NOT EXISTS reservations(
                        build_id TEXT PRIMARY KEY,
                        content_sha256 TEXT NOT NULL,
                        phase TEXT NOT NULL,
                        owner_identity TEXT NOT NULL,
                        estimated_bytes INTEGER NOT NULL,
                        actual_bytes INTEGER NOT NULL,
                        heartbeat_epoch_ms INTEGER NOT NULL,
                        expires_epoch_ms INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
                statement.executeUpdate(
                    """
                    CREATE TABLE IF NOT EXISTS build_events(
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        build_id TEXT NOT NULL,
                        content_sha256 TEXT NOT NULL,
                        phase TEXT NOT NULL,
                        reserved_bytes INTEGER NOT NULL,
                        final_bytes INTEGER NOT NULL,
                        pool_bytes INTEGER NOT NULL,
                        posting_count INTEGER NOT NULL,
                        run_high_water_bytes INTEGER NOT NULL,
                        elapsed_ms INTEGER NOT NULL,
                        peak_builder_memory INTEGER NOT NULL,
                        result TEXT NOT NULL,
                        diagnostic TEXT,
                        created_epoch_ms INTEGER NOT NULL DEFAULT 0
                    )
                    """.trimIndent(),
                )
                statement.executeUpdate(
                    "CREATE TABLE IF NOT EXISTS gc_state(id INTEGER PRIMARY KEY CHECK(id = 1), result_json TEXT NOT NULL, completed_epoch_ms INTEGER NOT NULL)",
                )
                statement.executeUpdate(
                    "CREATE TABLE IF NOT EXISTS manifest_validations(generation_key TEXT PRIMARY KEY, stamp_json TEXT NOT NULL, validated_epoch_ms INTEGER NOT NULL)",
                )
                try {
                    statement.executeUpdate("ALTER TABLE build_events ADD COLUMN created_epoch_ms INTEGER NOT NULL DEFAULT 0")
                } catch (_: SQLException) {
                    // The column is already present in a V3 usage database.
                }
            }
        }
    }

    private data class Reservation(
        val id: String,
        val sha: String,
        val phase: String,
        var estimatedBytes: Long,
        var runHighWaterBytes: Long = 0L,
        @Volatile var quotaExceeded: Boolean = false,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "build_id" to id,
            "content_sha256" to sha,
            "phase" to phase,
            "estimated_bytes" to estimatedBytes,
        )
    }

    private fun reserve(buildId: String, identity: ScopeIdentity, phase: String, estimate: Long): Reservation? =
        withQuotaLock {
            ensureUsageSchema()
            expireReservations()
            reclaimForQuota(estimate)
            val measured = accountedBytes()
            val reserved = readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }
            if (!quotaFits(measured, reserved, estimate)) return@withQuotaLock null
            val now = v3Now()
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement(
                    "INSERT INTO reservations(build_id, content_sha256, phase, owner_identity, estimated_bytes, actual_bytes, heartbeat_epoch_ms, expires_epoch_ms) VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
                ).use { statement ->
                    statement.setString(1, buildId)
                    statement.setString(2, identity.sha256)
                    statement.setString(3, phase)
                    statement.setString(4, ownerIdentity())
                    statement.setLong(5, estimate)
                    statement.setLong(6, now)
                    statement.setLong(7, now + GRACE_MILLIS)
                    statement.executeUpdate()
                }
            }
            Reservation(buildId, identity.sha256, phase, estimate)
        }

    private fun ensureReservationCapacity(reservation: Reservation, staging: Path, phase: String, additionalBytes: Long = 0L) {
        if (reservation.quotaExceeded) {
            throw V3QuotaException("INDEX_QUOTA_EXCEEDED: V3 build exceeded its durable reservation")
        }
        if (additionalBytes < 0L) throw V3QuotaException("INDEX_QUOTA_EXCEEDED: invalid V3 reservation extension")
        checkBuildActive()
        reservation.runHighWaterBytes = maxOf(reservation.runHighWaterBytes, runFileBytes(staging))
        val stagingBytes = v3DirectoryBytes(staging)
        val requested = try {
            val phaseHeadroom = maxOf(MIN_PHASE_DISK_HEADROOM, minOf(builderMemoryBytes / 16L, MAX_PHASE_DISK_HEADROOM))
            Math.addExact(Math.addExact(stagingBytes, additionalBytes), phaseHeadroom)
        } catch (_: ArithmeticException) {
            throw V3QuotaException("INDEX_QUOTA_EXCEEDED: V3 reservation size overflow")
        }
        if (requested > maxBytes) {
            throw V3QuotaException("INDEX_QUOTA_EXCEEDED: phase '$phase' would exceed the configured index quota")
        }
        withQuotaLock {
            ensureUsageSchema()
            expireReservations()
            val current = readReservationRows().firstOrNull { it.id == reservation.id }
                ?: throw V3QuotaException("INDEX_QUOTA_EXCEEDED: V3 build reservation disappeared")
            val target = maxOf(current.estimated, current.actual, requested)
            val extension = target - current.estimated
            if (extension > 0L) {
                reclaimForQuota(extension)
            }
            val measured = accountedBytes()
            val reservedWithoutCurrent = readReservationRows()
                .filter { it.id != reservation.id }
                .sumOfCapped { it.estimated }
            if (!quotaFits(measured, reservedWithoutCurrent, target)) {
                throw V3QuotaException("INDEX_QUOTA_EXCEEDED: reservation for phase '$phase' does not fit under the configured index quota")
            }
            val now = v3Now()
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement("UPDATE reservations SET phase = ?, estimated_bytes = ?, actual_bytes = ?, heartbeat_epoch_ms = ?, expires_epoch_ms = ? WHERE build_id = ?").use { statement ->
                    statement.setString(1, phase)
                    statement.setLong(2, target)
                    statement.setLong(3, stagingBytes)
                    statement.setLong(4, now)
                    statement.setLong(5, now + GRACE_MILLIS)
                    statement.setString(6, reservation.id)
                    statement.executeUpdate()
                }
            }
            reservation.estimatedBytes = target
        }
    }

    private fun updateReservation(buildId: String, phase: String, actualBytes: Long, estimatedBytes: Long) {
        withQuotaLock {
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement("UPDATE reservations SET phase = ?, estimated_bytes = ?, actual_bytes = ?, heartbeat_epoch_ms = ?, expires_epoch_ms = ? WHERE build_id = ?").use { statement ->
                    val now = v3Now()
                    statement.setString(1, phase)
                    statement.setLong(2, estimatedBytes)
                    statement.setLong(3, actualBytes)
                    statement.setLong(4, now)
                    statement.setLong(5, now + GRACE_MILLIS)
                    statement.setString(6, buildId)
                    statement.executeUpdate()
                }
            }
        }
    }

    private fun startReservationHeartbeat(reservation: Reservation, staging: Path): ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "dexscope-v3-reservation-heartbeat").apply { isDaemon = true }
        }.also { executor ->
            executor.scheduleWithFixedDelay({
                heartbeatReservation(reservation, staging)
            }, RESERVATION_HEARTBEAT_MILLIS, RESERVATION_HEARTBEAT_MILLIS, TimeUnit.MILLISECONDS)
        }

    private fun heartbeatReservation(reservation: Reservation, staging: Path) {
        try {
            ensureReservationCapacity(reservation, staging, "heartbeat")
        } catch (error: V3QuotaException) {
            reservation.quotaExceeded = true
            logger.debug("V3 reservation {} cannot be extended: {}", reservation.id, safeMessage(error))
        } catch (error: Throwable) {
            logger.debug("Could not heartbeat V3 reservation {}: {}", reservation.id, safeMessage(error))
        }
    }

    private fun releaseReservation(buildId: String) {
        try {
            withQuotaLock {
                V3Sqlite.open(usagePath, false).use { connection ->
                    connection.prepareStatement("DELETE FROM reservations WHERE build_id = ?").use { statement ->
                        statement.setString(1, buildId)
                        statement.executeUpdate()
                    }
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun expireReservations() {
        val now = v3Now()
        V3Sqlite.open(usagePath, false).use { connection ->
            val abandoned = ArrayList<String>()
            connection.prepareStatement("SELECT build_id, owner_identity, expires_epoch_ms FROM reservations").use { statement ->
                statement.executeQuery().use { rows ->
                    var rowCount = 0
                    while (rows.next()) {
                        if (++rowCount > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                        val buildId = rows.getString(1)
                        val ownerAlive = ownerProcessAlive(rows.getString(2))
                        if (rows.getLong(3) < now || ownerAlive == false) abandoned += buildId
                    }
                }
            }
            if (abandoned.isNotEmpty()) {
                connection.prepareStatement("DELETE FROM reservations WHERE build_id = ?").use { statement ->
                    abandoned.forEach { buildId ->
                        statement.setString(1, buildId)
                        statement.addBatch()
                    }
                    statement.executeBatch()
                }
            }
        }
    }

    /**
     * Reservation ownership is tied to the daemon process, not to a builder
     * thread. A PID alone is unsafe because the operating system can reuse it;
     * compare the recorded process start identity before reclaiming a live
     * reservation. An unparseable identity is retained until its normal
     * expiration rather than guessed to be abandoned.
     */
    private fun ownerProcessAlive(identity: String): Boolean? {
        return try {
            val separator = identity.indexOf('@')
            if (separator <= 0 || separator == identity.lastIndex) return null
            val pid = identity.substring(0, separator).toLongOrNull()?.takeIf { it > 0L } ?: return null
            val expectedStart = identity.substring(separator + 1).toLongOrNull() ?: return null
            val process = ProcessHandle.of(pid).orElse(null) ?: return false
            if (!process.isAlive) return false
            val actualStart = process.info().startInstant()
            if (!actualStart.isPresent) return null
            actualStart.get().toEpochMilli() == expectedStart
        } catch (_: SecurityException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    private fun <T> withQuotaLock(action: () -> T): T {
        ensureLayout()
        FileChannel.open(quotaLockPath, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = tryAcquire(channel, wait = true) ?: throw IOException("could not acquire V3 quota lock")
            lock.use { return action() }
        }
    }

    /** All bytes below the configured index home are persistent-index bytes. */
    private fun accountedBytes(): Long = v3DirectoryBytes(root)

    private fun runFileBytes(staging: Path): Long {
        if (!Files.isDirectory(staging, LinkOption.NOFOLLOW_LINKS)) return 0L
        var total = 0L
        Files.walk(staging).use { paths ->
            var entries = 0
            paths.forEach { path ->
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) &&
                    (path.fileName.toString().endsWith(".run") || path.fileName.toString().endsWith(".unique"))
                ) {
                    val bytes = try { Files.size(path) } catch (_: IOException) { 0L }
                    total = cappedAdd(total, bytes)
                }
            }
        }
        return total
    }

    private fun quotaFits(vararg values: Long): Boolean {
        var total = 0L
        for (value in values) {
            if (value < 0L || value > maxBytes || total > maxBytes - value) return false
            total += value
        }
        return true
    }

    private fun cappedAdd(left: Long, right: Long, cap: Long = Long.MAX_VALUE): Long = when {
        left < 0L || right < 0L -> cap
        left >= cap || right >= cap - left -> cap
        else -> left + right
    }

    private fun cappedMultiply(value: Long, multiplier: Long, cap: Long = Long.MAX_VALUE): Long = when {
        value < 0L || multiplier < 0L -> cap
        value == 0L || multiplier == 0L -> 0L
        value >= cap / multiplier -> cap
        else -> value * multiplier
    }

    private fun reclaimForQuota(required: Long) {
        if (quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) return

        // Match the documented eviction order. In particular, do not evict a
        // warm bundle while an expired run directory or orphan sidecar could
        // satisfy the reservation first.
        val now = v3Now()
        if (Files.isDirectory(stagingRoot, LinkOption.NOFOLLOW_LINKS)) {
            boundedDirectoryEntries(stagingRoot)
                .filter { path ->
                    Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) &&
                        !Files.isSymbolicLink(path) &&
                        isRecognizedStagingDirectory(path.fileName.toString()) &&
                        now - safeModified(path) >= GRACE_MILLIS
                }.forEach { path ->
                    if (quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) return@forEach
                    deleteStagingIfUnleased(path)
            }
        }
        if (!quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) {
            inventory().orphanSidecars
                .filter { now - safeModified(it.path) >= GRACE_MILLIS && !isLegacyProtected(it.path) && !isBundleSidecarProtected(it.path) }
                .forEach { item ->
                    if (quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) return@forEach
                    deleteUnleasedFile(item.path)
                }
        }
        if (!quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) {
            inventory().legacy
                .filter { !isLegacyProtected(it.path) }
                .forEach { item ->
                    if (quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) return@forEach
                    deleteFileAndSidecars(item.path)
                }
        }
        val candidates = inventory().bundles
            .filter { !isBundleProtected(it.path) && !isPinned(it.sha) }
            .sortedBy { usageLastAccess(it.sha) }
        for (candidate in candidates) {
            if (quotaFits(accountedBytes(), readReservationRows().sumOfCapped { maxOf(it.estimated, it.actual) }, required)) break
            deleteBundle(candidate.path)
        }
    }

    private fun recordAccess(sha: String, bundle: Path) {
        try {
            val now = v3Now()
            synchronized(accessUpdateEpochs) {
                val previous = accessUpdateEpochs[sha]
                if (previous != null && now - previous < ACCESS_UPDATE_INTERVAL_MILLIS) return
                accessUpdateEpochs[sha] = now
            }
            ensureUsageSchema()
            val bytes = v3DirectoryBytes(bundle)
            withQuotaLock {
                V3Sqlite.open(usagePath, false).use { connection ->
                    connection.prepareStatement(
                        "INSERT INTO bundle_usage(content_sha256, format_major, bundle_path, bytes, last_access_epoch_ms, last_verified_epoch_ms, pinned) VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT(content_sha256, format_major) DO UPDATE SET bundle_path=excluded.bundle_path, bytes=excluded.bytes, last_access_epoch_ms=excluded.last_access_epoch_ms, last_verified_epoch_ms=excluded.last_verified_epoch_ms",
                    ).use { statement ->
                        statement.setString(1, sha)
                        statement.setInt(2, FORMAT_MAJOR)
                        statement.setString(3, bundle.toString())
                        statement.setLong(4, bytes)
                        statement.setLong(5, now)
                        statement.setLong(6, now)
                        statement.executeUpdate()
                    }
                }
            }
        } catch (error: Throwable) {
            synchronized(accessUpdateEpochs) { accessUpdateEpochs.remove(sha) }
            logger.debug("Could not record V3 access for {}: {}", sha.take(12), safeMessage(error))
        }
    }

    private fun recordBundle(sha: String, bundle: Path, bytes: Long) {
        withQuotaLock {
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement(
                    "INSERT INTO bundle_usage(content_sha256, format_major, bundle_path, bytes, last_access_epoch_ms, last_verified_epoch_ms, pinned) VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT(content_sha256, format_major) DO UPDATE SET bundle_path=excluded.bundle_path, bytes=excluded.bytes, last_verified_epoch_ms=excluded.last_verified_epoch_ms",
                ).use { statement ->
                    statement.setString(1, sha)
                    statement.setInt(2, FORMAT_MAJOR)
                    statement.setString(3, bundle.toString())
                    statement.setLong(4, bytes)
                    statement.setLong(5, v3Now())
                    statement.setLong(6, v3Now())
                    statement.executeUpdate()
                }
            }
        }
    }

    private fun readReservationRows(): List<ReservationRow> {
        if (!Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) return emptyList()
        return try {
            V3Sqlite.open(usagePath, true).use { connection ->
                connection.prepareStatement("SELECT build_id, content_sha256, phase, owner_identity, estimated_bytes, actual_bytes, heartbeat_epoch_ms, expires_epoch_ms FROM reservations ORDER BY build_id").use { statement ->
                    statement.executeQuery().use { rows ->
                        val result = ArrayList<ReservationRow>()
                        var rowCount = 0
                        while (rows.next()) {
                            if (++rowCount > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                            result += ReservationRow(rows.getString(1), rows.getString(2), rows.getString(3), rows.getString(4), rows.getLong(5), rows.getLong(6), rows.getLong(7), rows.getLong(8))
                        }
                        result
                    }
                }
            }
        } catch (_: SQLException) { emptyList() }
    }

    private fun recordBuildEvent(
        identity: ScopeIdentity,
        buildId: String,
        result: String,
        reservedBytes: Long,
        finalBytes: Long,
        poolBytes: Long,
        postingCount: Long,
        runHighWaterBytes: Long,
        elapsedNanos: Long,
        peakBuilderMemory: Long,
        diagnostic: String?,
    ) {
        try {
            withQuotaLock {
                V3Sqlite.open(usagePath, false).use connectionUse@{ connection ->
                    val now = v3Now()
                    var coalesced = false
                    if (result in setOf("failed", "quota", "skipped", "changed")) {
                        connection.prepareStatement("SELECT created_epoch_ms FROM build_events WHERE content_sha256 = ? AND phase = ? AND result = ? ORDER BY event_id DESC LIMIT 1").use { previous ->
                            previous.setString(1, identity.sha256)
                            previous.setString(2, identity.scope.fileName)
                            previous.setString(3, result)
                            previous.executeQuery().use { rows ->
                                coalesced = rows.next() && now - rows.getLong(1) < BUILD_EVENT_COALESCE_MILLIS
                            }
                        }
                    }
                    if (coalesced) return@connectionUse
                    connection.prepareStatement(
                        "INSERT INTO build_events(build_id, content_sha256, phase, reserved_bytes, final_bytes, pool_bytes, posting_count, run_high_water_bytes, elapsed_ms, peak_builder_memory, result, diagnostic, created_epoch_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ).use { statement ->
                        statement.setString(1, buildId)
                        statement.setString(2, identity.sha256)
                        statement.setString(3, identity.scope.fileName)
                        statement.setLong(4, reservedBytes.coerceAtLeast(0L))
                        statement.setLong(5, finalBytes.coerceAtLeast(0L))
                        statement.setLong(6, poolBytes.coerceAtLeast(0L))
                        statement.setLong(7, postingCount.coerceAtLeast(0L))
                        statement.setLong(8, runHighWaterBytes.coerceAtLeast(0L))
                        statement.setLong(9, (elapsedNanos / 1_000_000L).coerceAtLeast(0L))
                        statement.setLong(10, peakBuilderMemory.coerceAtLeast(0L))
                        statement.setString(11, result.take(MAX_DIAGNOSTIC_LENGTH))
                        if (diagnostic == null) statement.setNull(12, java.sql.Types.VARCHAR) else statement.setString(12, diagnostic.take(MAX_DIAGNOSTIC_LENGTH))
                        statement.setLong(13, now)
                        statement.executeUpdate()
                    }
                    connection.createStatement().use { statement ->
                        statement.executeUpdate("DELETE FROM build_events WHERE event_id NOT IN (SELECT event_id FROM build_events ORDER BY event_id DESC LIMIT $MAX_BUILD_EVENTS)")
                    }
                }
            }
        } catch (error: Throwable) {
            logger.debug("Could not record V3 build event for {}: {}", identity.sha256.take(12), safeMessage(error))
        }
    }

    private data class ReservationRow(val id: String, val sha: String, val phase: String, val ownerIdentity: String, val estimated: Long, val actual: Long, val heartbeat: Long, val expires: Long) {
        fun toMap(): Map<String, Any?> = linkedMapOf("build_id" to id, "content_sha256" to sha, "phase" to phase, "owner_identity" to ownerIdentity, "estimated_bytes" to estimated, "actual_bytes" to actual, "heartbeat_epoch_ms" to heartbeat, "expires_epoch_ms" to expires)
    }

    private data class UsageRow(val sha: String, val bytes: Long, val lastAccess: Long, val pinned: Boolean)

    private fun readUsageRows(): List<UsageRow> {
        if (!Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) return emptyList()
        return try {
            V3Sqlite.open(usagePath, true).use { connection ->
                connection.prepareStatement("SELECT content_sha256, bytes, last_access_epoch_ms, pinned FROM bundle_usage WHERE format_major = ?").use { statement ->
                    statement.setInt(1, FORMAT_MAJOR)
                    statement.executeQuery().use { rows ->
                        val result = ArrayList<UsageRow>()
                        var rowCount = 0
                        while (rows.next()) {
                            if (++rowCount > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                            result += UsageRow(rows.getString(1), rows.getLong(2), rows.getLong(3), rows.getInt(4) != 0)
                        }
                        result
                    }
                }
            }
        } catch (_: SQLException) { emptyList() }
    }

    private fun usageLastAccess(sha: String): Long = readUsageRows().firstOrNull { it.sha == sha }?.lastAccess ?: 0L
    private fun isPinned(sha: String): Boolean = readUsageRows().firstOrNull { it.sha == sha }?.pinned == true

    private fun ownerIdentity(): String {
        val start = ProcessHandle.current().info().startInstant().orElse(Instant.EPOCH)
        return "${ProcessHandle.current().pid()}@${start.toEpochMilli()}"
    }

    private fun estimateReservation(identity: ScopeIdentity, scopes: List<SqliteIndexStore.Scope>): Long {
        val apkPart = identity.size.coerceAtMost(maxBytes / 2)
        val base = cappedAdd(8L * 1024L * 1024L, cappedMultiply(apkPart, 2L), maxBytes)
        val shard = cappedAdd(2L * 1024L * 1024L, apkPart, maxBytes)
        val total = if (scopes.contains(SqliteIndexStore.Scope.REFERENCES_ALL)) {
            cappedAdd(base, cappedMultiply(shard, 4L, maxBytes), maxBytes)
        } else {
            cappedAdd(base, shard, maxBytes)
        }
        return total.coerceAtMost(maxBytes)
    }

    private fun hashAndSize(path: Path): Pair<String, Long> {
        val beforeAttributes = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!beforeAttributes.isRegularFile || Files.isSymbolicLink(path)) throw IOException("APK is not a regular file")
        val before = beforeAttributes.size()
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                if (closed.get() != 0L) throw BuildCancelledException()
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val afterAttributes = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        val after = afterAttributes.size()
        if (!afterAttributes.isRegularFile || Files.isSymbolicLink(path) ||
            before != after || beforeAttributes.fileKey() != afterAttributes.fileKey() ||
            beforeAttributes.lastModifiedTime() != afterAttributes.lastModifiedTime()
        ) {
            throw indexFailure("APK_CHANGED_DURING_INDEX_BUILD", "APK changed while it was being hashed", retryable = true)
        }
        val sha = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val identity = sha to after
        val normalized = path.toAbsolutePath().normalize()
        contentIdentityCache[normalized] = ApkContentStamp(
            size = after,
            modifiedMillis = afterAttributes.lastModifiedTime().toMillis(),
            fileKey = afterAttributes.fileKey(),
        ) to identity
        return identity
    }

    private fun verifyApkUnchanged(identity: ScopeIdentity) {
        val (sha, size) = hashAndSize(identity.apkPath)
        if (sha != identity.sha256 || size != identity.size) {
            throw indexFailure(
                "APK_CHANGED_DURING_INDEX_BUILD",
                "APK changed while V3 index ${identity.scope.fileName} was being built",
                retryable = true,
            )
        }
    }

    private fun indexFailure(
        code: String,
        message: String,
        retryable: Boolean,
        diagnostics: Map<String, Any?>? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = if (retryable) "Retry after the APK write has completed." else "Use index stats or GC to make persistent storage available, then retry.",
        retryable = retryable,
        diagnostics = diagnostics,
    )

    private fun safeMessage(error: Throwable): String =
        (error.message ?: error::class.simpleName.orEmpty()).take(MAX_DIAGNOSTIC_LENGTH)

    private fun inputLimit(name: String, limit: Long, observed: Long): Nothing =
        throw V3InputTooLargeException(name, limit, observed)

    private fun <T> boundedList(values: Iterable<T>, limit: Int, name: String): List<T> {
        if (values is Collection<*> && values.size > limit) inputLimit(name, limit.toLong(), values.size.toLong())
        val result = ArrayList<T>(minOf(limit, 256))
        for (value in values) {
            if (result.size >= limit) inputLimit(name, limit.toLong(), result.size.toLong() + 1L)
            result += value
        }
        return result
    }

    private fun <T> boundedElementAt(values: Iterable<T>, index: Int, limit: Int, name: String): T? {
        if (values is Collection<*> && values.size > limit) inputLimit(name, limit.toLong(), values.size.toLong())
        var current = 0
        for (value in values) {
            if (current == index) return value
            current++
            if (current >= limit && index >= current) inputLimit(name, limit.toLong(), current.toLong() + 1L)
        }
        return null
    }

    private fun remainingLimit(totalLimit: Int, used: Int, perItemLimit: Int, name: String): Int {
        return minOf(perItemLimit, (totalLimit - used).coerceAtLeast(0))
    }

    private class V3QuotaException(message: String) : RuntimeException(message)
    private class BuildCancelledException : RuntimeException(null, null, false, false)

    private data class DexInfo(
        val ordinal: Int,
        val name: String,
        val byteSize: Long,
        val sha256: ByteArray,
        val classCount: Int,
        val methodCount: Int,
        val fieldCount: Int,
    )

    private data class ClassKey(
        val dexOrdinal: Int,
        val dexName: String,
        val classDefIndex: Int,
        val descriptor: String,
        val fieldCount: Int,
        val methodCount: Int,
        val classId: Long = 0,
    )

    private data class BaseModel(
        val dexEntries: List<DexInfo>,
        val classes: List<ClassKey>,
        val classIds: Map<String, Long>,
        val methodIds: MutableMap<String, Long>,
        val fieldIds: MutableMap<String, Long>,
        val classCount: Long,
        val methodCount: Long,
        val fieldCount: Long,
    ) {
        fun locationKey(dexName: String, classDefIndex: Int): String = "$dexName\u0000$classDefIndex"
        fun methodKey(classId: Long, signature: String): String = "$classId\u0000$signature"
        fun fieldKey(classId: Long, name: String, type: String): String = "$classId\u0000$name:$type"
    }

    private data class MethodOrder(val method: Method, val signature: String, val originalIndex: Int)

    private data class FieldOrder(val field: Field, val originalIndex: Int)

    private fun ensureBase(identity: ScopeIdentity, staging: Path, reservation: Reservation): BaseModel {
        val bundle = bundlePath(identity.sha256)
        val manifest = readManifest(bundle.resolve("manifest.json"))
        if (manifest != null && validateBaseManifest(bundle, manifest, identity)) {
            return readBaseModel(bundle)
        }

        val model = extractBase(identity, staging, reservation)
        val catalogEstimate = cappedAdd(
            8L * 1024L * 1024L,
            cappedMultiply(model.classCount + model.methodCount + model.fieldCount, 128L, maxBytes),
            maxBytes,
        )
        ensureReservationCapacity(reservation, staging, "catalog", catalogEstimate)
        writeCatalog(identity, model, staging.resolve("catalog.sqlite"))
        ensureReservationCapacity(reservation, staging, "catalog-complete")
        fsyncDataFiles(staging, listOf("catalog.sqlite", "pool.bin", "pool.idx", "pool.ngram"))
        return model
    }

    private fun extractBase(identity: ScopeIdentity, staging: Path, reservation: Reservation): BaseModel {
        val runs = staging.resolve("runs")
        ensureDirectory(runs)
        V3IndexFilePermissions.restrict(runs, true)
        val valueWriter = V3ValueRunWriter(
            directory = runs,
            maxMemoryBytes = builderMemoryBytes,
            beforeFlush = { additionalBytes -> ensureReservationCapacity(reservation, staging, "pool-run", additionalBytes) },
            maxRunFiles = inputLimits.maxRunFiles,
        )
        val classes = ArrayList<ClassKey>()
        val dexInfos = ArrayList<DexInfo>()
        val valueRuns = try {
            val container = loadContainer(identity.apkPath)
            val entryNames = boundedList(container.dexEntryNames, inputLimits.maxDexEntries, "DEX entries").sorted()
            if (entryNames.isEmpty()) throw indexFailure("NO_DEX", "APK contains no readable DEX entries", retryable = false)
            var totalMethodCount = 0
            var totalFieldCount = 0
            entryNames.forEachIndexed { dexOrdinal, entryName ->
                checkBuildActive()
                val entry = container.getEntry(entryName) ?: throw indexFailure("DEX_PARSE_FAILED", "DEX entry '$entryName' disappeared while building the V3 catalog", retryable = false)
                addText(valueWriter, V3ValueKind.DEX_ENTRY_NAME, entryName)
                var classDefIndex = 0
                var methodCount = 0
                var fieldCount = 0
                try {
                    for (classDef in entry.dexFile.classes) {
                        if (classes.size >= inputLimits.maxClasses) inputLimit("classes", inputLimits.maxClasses.toLong(), classes.size.toLong() + 1L)
                        checkBuildActive()
                        val fields = boundedList(
                            classDef.fields,
                            remainingLimit(inputLimits.maxFields, totalFieldCount, inputLimits.maxFieldsPerClass, "fields"),
                            "fields per class",
                        )
                        val methods = boundedList(
                            classDef.methods,
                            remainingLimit(inputLimits.maxMethods, totalMethodCount, inputLimits.maxMethodsPerClass, "methods"),
                            "methods per class",
                        )
                        val interfaces = boundedList(classDef.interfaces, inputLimits.maxInterfacesPerClass, "interfaces per class")
                        methodCount += methods.size
                        fieldCount += fields.size
                        totalMethodCount += methods.size
                        totalFieldCount += fields.size
                        classes += ClassKey(dexOrdinal, entryName, classDefIndex, classDef.type, fields.size, methods.size)
                        addText(valueWriter, V3ValueKind.CLASS_DESCRIPTOR, classDef.type)
                        classDef.superclass?.let { addText(valueWriter, V3ValueKind.SUPERCLASS_DESCRIPTOR, it) }
                        classDef.sourceFile?.let { addText(valueWriter, V3ValueKind.SOURCE_FILE, it) }
                        interfaces.forEach { addText(valueWriter, V3ValueKind.INTERFACE_DESCRIPTOR, it) }
                        fields.forEach { field ->
                            addText(valueWriter, V3ValueKind.MEMBER_NAME, field.name)
                            addText(valueWriter, V3ValueKind.FIELD_TYPE, field.type)
                            if (AccessFlags.STATIC.isSet(field.accessFlags)) {
                                compactEncodedValue(field.initialValue)?.let { addText(valueWriter, V3ValueKind.COMPACT_INITIAL_VALUE, it) }
                            }
                        }
                        methods.forEach { method ->
                            addText(valueWriter, V3ValueKind.MEMBER_NAME, method.name)
                            addText(valueWriter, V3ValueKind.METHOD_SIGNATURE, methodSignature(method))
                            scanMethodValues(classDef, method, valueWriter)
                        }
                        classDefIndex++
                    }
                } catch (error: V3InputTooLargeException) {
                    throw error
                } catch (error: RuntimeException) {
                    throw indexFailure("DEX_PARSE_FAILED", "Could not parse DEX entry '$entryName': ${safeMessage(error)}", retryable = false)
                }
                val metadata = dexEntryMetadata(identity.apkPath, entryName)
                dexInfos += DexInfo(dexOrdinal, entryName, metadata.first, metadata.second, classDefIndex, methodCount, fieldCount)
            }
            val finishedRuns = valueWriter.finish()
            ensureReservationCapacity(reservation, staging, "pool")
            finishedRuns
        } finally {
            valueWriter.close()
        }

        val runBytes = valueRuns.sumOfCapped { path -> try { Files.size(path) } catch (_: IOException) { Long.MAX_VALUE } }
        ensureReservationCapacity(
            reservation,
            staging,
            "pool-finalize",
            additionalBytes = cappedAdd(cappedMultiply(runBytes, 1L, maxBytes), 32L * 1024L * 1024L, maxBytes),
        )
        val poolCount = V3PoolWriter.write(
            runs = valueRuns,
            poolPath = staging.resolve("pool.bin"),
            indexPath = staging.resolve("pool.idx"),
            ngramPath = staging.resolve("pool.ngram"),
            maxPoolValues = inputLimits.maxPoolValues,
            maxRunFiles = inputLimits.maxRunFiles,
        )
        check(poolCount >= 0) { "negative V3 pool count" }
        valueRuns.forEach { Files.deleteIfExists(it) }
        Files.deleteIfExists(runs)
        ensureReservationCapacity(reservation, staging, "catalog")
        return assignIds(dexInfos, classes)
    }

    private fun assignIds(dexInfos: List<DexInfo>, inputClasses: List<ClassKey>): BaseModel {
        val sortedClasses = inputClasses.sortedWith(
            Comparator { left, right ->
                val descriptor = V3Collation.compareText(left.descriptor, right.descriptor)
                if (descriptor != 0) descriptor else {
                    val dex = left.dexOrdinal.compareTo(right.dexOrdinal)
                    if (dex != 0) dex else left.classDefIndex.compareTo(right.classDefIndex)
                }
            },
        ).mapIndexed { index, key -> key.copy(classId = index.toLong() + 1L) }
        val classIds = sortedClasses.associate { key -> locationKey(key.dexName, key.classDefIndex) to key.classId }
        // Member IDs are assigned in the same descriptor/signature order that
        // the warm readers use. A later reader therefore never substitutes an
        // arbitrary insertion ID for an output-order comparison.
        val methodIds = LinkedHashMap<String, Long>()
        val fieldIds = LinkedHashMap<String, Long>()
        return BaseModel(
            dexEntries = dexInfos,
            classes = sortedClasses,
            classIds = classIds,
            methodIds = methodIds,
            fieldIds = fieldIds,
            classCount = sortedClasses.size.toLong(),
            methodCount = dexInfos.sumOf { it.methodCount.toLong() },
            fieldCount = dexInfos.sumOf { it.fieldCount.toLong() },
        )
    }

    private fun scanMethodValues(classDef: ClassDef, method: Method, writer: V3ValueRunWriter) {
        val implementation = method.implementation ?: return
        var codeOffset = 0
        var instructionCount = 0
        for (instruction in implementation.instructions) {
            if (instructionCount >= inputLimits.maxInstructionsPerMethod) {
                inputLimit("instructions per method", inputLimits.maxInstructionsPerMethod.toLong(), instructionCount.toLong() + 1L)
            }
            instructionCount++
            checkBuildActive()
            val width = checkedWidth(classDef, method, instruction)
            codeOffset = Math.addExact(codeOffset, width)
            anchorValueKeys(instruction).forEach { writer.add(it) }
            val reference = (instruction as? ReferenceInstruction)?.reference ?: continue
            try { reference.validateReference() } catch (error: RuntimeException) {
                throw indexFailure("INDEX_BUILD_FAILED", "Reference validation failed in ${classDef.type}->${methodSignature(method)}: ${safeMessage(error)}", retryable = false)
            }
            referencePoolKey(reference)?.let(writer::add)
        }
    }

    private fun addText(writer: V3ValueRunWriter, kind: V3ValueKind, value: String) {
        try {
            writer.add(V3PoolCodec.text(kind, value))
        } catch (error: IllegalArgumentException) {
            throw indexFailure("INDEX_BUILD_FAILED", "A $kind value is too large for the bounded V3 pool", retryable = false)
        }
    }

    private fun loadContainer(path: Path): MultiDexContainer<out DexFile> {
        return try {
            DexFileFactory.loadDexContainer(path.toFile(), Opcodes.getDefault()).also { container ->
                if (container.dexEntryNames.size > inputLimits.maxDexEntries) {
                    inputLimit("DEX entries", inputLimits.maxDexEntries.toLong(), container.dexEntryNames.size.toLong())
                }
            }
        } catch (error: DexFileFactory.DexFileNotFoundException) {
            throw indexFailure("NO_DEX", "APK does not contain readable DEX files", retryable = false)
        } catch (error: V3InputTooLargeException) {
            throw error
        } catch (error: IOException) {
            throw indexFailure("DEX_PARSE_FAILED", "Could not open APK DEX entries: ${safeMessage(error)}", retryable = false)
        }
    }

    private fun dexEntryMetadata(apk: Path, entryName: String): Pair<Long, ByteArray> {
        return try {
            ZipFile(apk.toFile()).use { zip ->
                val entry = zip.getEntry(entryName)
                    ?: throw IOException("DEX entry '$entryName' is missing from the APK")
                if (entry.size < 0L) throw IOException("DEX entry '$entryName' has no reliable byte size")
                val digest = MessageDigest.getInstance("SHA-256")
                zip.getInputStream(entry).use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (count == 0) continue
                        digest.update(buffer, 0, count)
                    }
                }
                entry.size to digest.digest()
            }
        } catch (error: IOException) {
            throw indexFailure("INDEX_BUILD_FAILED", "Could not read DEX metadata for '$entryName': ${safeMessage(error)}", retryable = false)
        }
    }

    private fun checkedWidth(classDef: ClassDef, method: Method, instruction: Instruction): Int {
        val width = instruction.codeUnits
        if (width <= 0) throw indexFailure("INDEX_BUILD_FAILED", "Could not verify Dalvik width in ${classDef.type}->${methodSignature(method)}", retryable = false)
        return width
    }

    private fun anchorValueKeys(instruction: Instruction): Sequence<V3PoolKey> = sequence {
        val opcodeName = instruction.opcode.name.uppercase(Locale.ROOT).replace('-', '_')
        when {
                instruction is WideLiteralInstruction && opcodeName.startsWith("CONST_WIDE") ->
                    yield(V3PoolCodec.integer(instruction.wideLiteral))
                instruction is NarrowLiteralInstruction ->
                    yield(V3PoolCodec.integer(instruction.narrowLiteral.toLong()))
                instruction is WideLiteralInstruction ->
                    yield(V3PoolCodec.integer(instruction.wideLiteral))
                instruction is ArrayPayload -> {
                    var elementIndex = 0
                    for (element in instruction.arrayElements) {
                        if (elementIndex >= inputLimits.maxArrayElements) {
                            inputLimit("array elements", inputLimits.maxArrayElements.toLong(), elementIndex.toLong() + 1L)
                        }
                        if (element is Number) yield(V3PoolCodec.integer(element.toLong()))
                        elementIndex++
                    }
                }
            else -> Unit
        }
        val reference = (instruction as? ReferenceInstruction)?.reference ?: return@sequence
        when (reference) {
            is StringReference -> yield(V3PoolCodec.text(V3ValueKind.STRING_ANCHOR, reference.string))
            is TypeReference -> yield(V3PoolCodec.text(V3ValueKind.TYPE_ANCHOR, reference.type))
            is MethodReference -> yield(V3PoolCodec.text(V3ValueKind.METHOD_ANCHOR, methodReferenceSignature(reference)))
        }
    }

    private fun referencePoolKey(reference: Reference): V3PoolKey? = when (reference) {
        is MethodReference -> V3PoolCodec.text(V3ValueKind.METHOD_REFERENCE, methodReferenceSignature(reference))
        is FieldReference -> V3PoolCodec.text(V3ValueKind.FIELD_REFERENCE, fieldReferenceSignature(reference))
        is TypeReference -> V3PoolCodec.text(V3ValueKind.TYPE_REFERENCE, reference.type)
        else -> null
    }

    private fun methodSignature(method: Method): String = "${method.name}(${method.parameterTypes.joinToString(separator = "") { it.toString() }})${method.returnType}"
    private fun methodReferenceSignature(reference: MethodReference): String = "${reference.definingClass}->${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"
    private fun fieldReferenceSignature(reference: FieldReference): String = "${reference.definingClass}->${reference.name}:${reference.type}"

    private fun locationKey(dexName: String, classDefIndex: Int): String = "$dexName\u0000$classDefIndex"

    private fun writeCatalog(identity: ScopeIdentity, model: BaseModel, path: Path) {
        val container = loadContainer(identity.apkPath)
        val entries = model.dexEntries.associateBy { it.name }
        V3PoolReader(path.parent.resolve("pool.bin"), path.parent.resolve("pool.idx")).use { pool ->
            V3Sqlite.open(path, false).use { connection ->
            createCatalogSchema(connection)
            connection.autoCommit = false
            connection.prepareStatement("INSERT INTO index_meta(key, value) VALUES (?, ?)").use { meta ->
                fun meta(key: String, value: String) {
                    meta.setString(1, key)
                    meta.setBytes(2, value.toByteArray(Charsets.UTF_8))
                    meta.addBatch()
                }
                meta("application_magic", "DEXSCOPE_INDEX_V3")
                meta("catalog_schema", CATALOG_SCHEMA.toString())
                meta("pool_schema", POOL_SCHEMA.toString())
                meta("query_semantics", QUERY_SEMANTICS.toString())
                meta("apk_sha256", identity.sha256)
                meta("class_count", model.classCount.toString())
                meta("method_count", model.methodCount.toString())
                meta("field_count", model.fieldCount.toString())
                meta.executeBatch()
            }

            connection.prepareStatement(
                "INSERT INTO dex_files(dex_id, dex_ordinal, name_value_id, byte_size, dex_sha256, class_count, method_count, field_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ).use { statement ->
                model.dexEntries.forEach { dex ->
                    statement.setInt(1, dex.ordinal + 1)
                    statement.setInt(2, dex.ordinal)
                    statement.setLong(3, poolId(pool, V3ValueKind.DEX_ENTRY_NAME, dex.name))
                    statement.setLong(4, dex.byteSize)
                    statement.setBytes(5, dex.sha256)
                    statement.setInt(6, dex.classCount)
                    statement.setInt(7, dex.methodCount)
                    statement.setInt(8, dex.fieldCount)
                    statement.addBatch()
                }
                statement.executeBatch()
            }

            val mutableMethodIds = model.methodIds
            val mutableFieldIds = model.fieldIds
            var nextMethodId = 1L
            var nextFieldId = 1L
            // ReferenceIndex's cold order is sorted DEX-entry/class traversal
            // followed by each class's original method table. Method IDs are
            // the explicit V3 tie-break/order rank for reference results, so
            // assign them in that same order rather than catalog member order.
            val referenceOrderClasses = model.classes.sortedWith(
                compareBy<ClassKey> { it.dexOrdinal }.thenBy { it.classDefIndex },
            )
            referenceOrderClasses.forEach { key ->
                checkBuildActive()
                val classDef = classDef(container, key)
                val classId = key.classId
                boundedList(classDef.methods, inputLimits.maxMethodsPerClass, "methods per class").forEach { method ->
                    if (nextMethodId - 1L >= inputLimits.maxMethods) inputLimit("methods", inputLimits.maxMethods.toLong(), nextMethodId)
                    mutableMethodIds[model.methodKey(classId, methodSignature(method))] = nextMethodId++
                }
                boundedList(classDef.fields, inputLimits.maxFieldsPerClass, "fields per class").forEach { field ->
                    if (nextFieldId - 1L >= inputLimits.maxFields) inputLimit("fields", inputLimits.maxFields.toLong(), nextFieldId)
                    mutableFieldIds[model.fieldKey(classId, field.name, field.type)] = nextFieldId++
                }
            }
            check(nextMethodId - 1 == model.methodCount) { "V3 method ID count mismatch" }
            check(nextFieldId - 1 == model.fieldCount) { "V3 field ID count mismatch" }

            connection.prepareStatement(
                "INSERT INTO classes(class_id, dex_id, class_def_index, descriptor_value_id, superclass_value_id, source_file_value_id, access_flags, class_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ).use { statement ->
                model.classes.forEach { key ->
                    val classDef = classDef(container, key)
                    statement.setLong(1, key.classId)
                    statement.setInt(2, key.dexOrdinal + 1)
                    statement.setInt(3, key.classDefIndex)
                    statement.setLong(4, poolId(pool, V3ValueKind.CLASS_DESCRIPTOR, classDef.type))
                    setNullableLong(statement, 5, classDef.superclass?.let { poolId(pool, V3ValueKind.SUPERCLASS_DESCRIPTOR, it) })
                    setNullableLong(statement, 6, classDef.sourceFile?.let { poolId(pool, V3ValueKind.SOURCE_FILE, it) })
                    statement.setInt(7, classDef.accessFlags)
                    statement.setLong(8, key.classId)
                    statement.addBatch()
                }
                statement.executeBatch()
            }

            connection.prepareStatement("INSERT INTO class_counts(class_id, field_count, method_count) VALUES (?, ?, ?)").use { statement ->
                model.classes.forEach { key ->
                    statement.setLong(1, key.classId)
                    statement.setInt(2, key.fieldCount)
                    statement.setInt(3, key.methodCount)
                    statement.addBatch()
                }
                statement.executeBatch()
            }

            connection.prepareStatement("INSERT INTO class_interfaces(class_id, interface_order, interface_value_id) VALUES (?, ?, ?)").use { statement ->
                model.classes.forEach { key ->
                    val classDef = classDef(container, key)
                    boundedList(classDef.interfaces, inputLimits.maxInterfacesPerClass, "interfaces per class").forEachIndexed { index, descriptor ->
                        statement.setLong(1, key.classId)
                        statement.setInt(2, index)
                        statement.setLong(3, poolId(pool, V3ValueKind.INTERFACE_DESCRIPTOR, descriptor))
                        statement.addBatch()
                    }
                }
                statement.executeBatch()
            }

            connection.prepareStatement(
                "INSERT INTO methods(method_id, class_id, member_order, name_value_id, signature_value_id, access_flags, register_count, instruction_count, code_units, has_implementation, is_direct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ).use { statement ->
                model.classes.forEach { key ->
                    val classDef = classDef(container, key)
                    orderedMethods(classDef).forEachIndexed { index, ordered ->
                        val implementation = ordered.method.implementation
                        val metrics = implementation?.let { scanMetrics(classDef, ordered.method, it) }
                        statement.setLong(1, model.methodIds.getValue(model.methodKey(key.classId, ordered.signature)))
                        statement.setLong(2, key.classId)
                        statement.setInt(3, index)
                        statement.setLong(4, poolId(pool, V3ValueKind.MEMBER_NAME, ordered.method.name))
                        statement.setLong(5, poolId(pool, V3ValueKind.METHOD_SIGNATURE, ordered.signature))
                        statement.setInt(6, ordered.method.accessFlags)
                        setNullableInt(statement, 7, metrics?.registerCount)
                        setNullableInt(statement, 8, metrics?.instructionCount)
                        setNullableInt(statement, 9, metrics?.codeUnits)
                        statement.setInt(10, if (implementation == null) 0 else 1)
                        statement.setInt(11, if (MethodUtil.isDirect(ordered.method)) 1 else 0)
                        statement.addBatch()
                    }
                }
                statement.executeBatch()
            }

            connection.prepareStatement(
                "INSERT INTO fields(field_id, class_id, member_order, name_value_id, type_value_id, access_flags, is_static, compact_initial_value_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ).use { statement ->
                model.classes.forEach { key ->
                    val classDef = classDef(container, key)
                    orderedFields(classDef).forEachIndexed { index, ordered ->
                        val field = ordered.field
                        statement.setLong(1, model.fieldIds.getValue(model.fieldKey(key.classId, field.name, field.type)))
                        statement.setLong(2, key.classId)
                        statement.setInt(3, index)
                        statement.setLong(4, poolId(pool, V3ValueKind.MEMBER_NAME, field.name))
                        statement.setLong(5, poolId(pool, V3ValueKind.FIELD_TYPE, field.type))
                        statement.setInt(6, field.accessFlags)
                        statement.setInt(7, if (AccessFlags.STATIC.isSet(field.accessFlags)) 1 else 0)
                        val compact = if (AccessFlags.STATIC.isSet(field.accessFlags)) compactEncodedValue(field.initialValue) else null
                        setNullableLong(statement, 8, compact?.let { poolId(pool, V3ValueKind.COMPACT_INITIAL_VALUE, it) })
                        statement.addBatch()
                    }
                }
                statement.executeBatch()
            }
            connection.createStatement().use { statement ->
                statement.executeUpdate("CREATE INDEX classes_descriptor_order ON classes(class_order)")
                statement.executeUpdate("CREATE INDEX classes_descriptor_value ON classes(descriptor_value_id)")
                statement.executeUpdate("CREATE INDEX classes_superclass ON classes(superclass_value_id)")
                statement.executeUpdate("CREATE INDEX methods_class_order ON methods(class_id, member_order)")
                statement.executeUpdate("CREATE INDEX fields_class_order ON fields(class_id, member_order)")
                statement.executeUpdate("CREATE INDEX class_interfaces_lookup ON class_interfaces(interface_value_id, class_id)")
                statement.executeUpdate("PRAGMA user_version = $CATALOG_SCHEMA")
            }
            connection.commit()
            checkCatalogCounts(connection, model)
        }
        }
        V3IndexFilePermissions.restrict(path, false)
    }

    private fun poolId(pool: V3PoolReader, kind: V3ValueKind, value: String): Long {
        val key = if (kind == V3ValueKind.INTEGER_ANCHOR) V3PoolCodec.integer(V3PoolCodec.canonicalInteger(value)) else V3PoolCodec.text(kind, value)
        return pool.findExact(key) ?: throw IOException("catalog value is missing from the V3 pool")
    }

    private fun classDef(container: MultiDexContainer<out DexFile>, key: ClassKey): ClassDef {
        val entry = container.getEntry(key.dexName) ?: throw IOException("DEX entry '${key.dexName}' disappeared while writing catalog")
        return boundedElementAt(entry.dexFile.classes, key.classDefIndex, inputLimits.maxClasses, "classes")
            ?: throw IOException("class definition ${key.classDefIndex} disappeared from DEX entry '${key.dexName}'")
    }

    private fun orderedMethods(classDef: ClassDef): List<MethodOrder> = boundedList(classDef.methods, inputLimits.maxMethodsPerClass, "methods per class").mapIndexed { index, method ->
        MethodOrder(method, methodSignature(method), index)
    }.sortedWith(Comparator { left, right ->
        val signature = V3Collation.compareText(left.signature, right.signature)
        if (signature != 0) signature else {
            val access = left.method.accessFlags.compareTo(right.method.accessFlags)
            if (access != 0) access else left.originalIndex.compareTo(right.originalIndex)
        }
    })

    private fun orderedFields(classDef: ClassDef): List<FieldOrder> = boundedList(classDef.fields, inputLimits.maxFieldsPerClass, "fields per class").mapIndexed { index, field ->
        FieldOrder(field, index)
    }.sortedWith(Comparator { left, right ->
        val static = (if (AccessFlags.STATIC.isSet(right.field.accessFlags)) 1 else 0).compareTo(if (AccessFlags.STATIC.isSet(left.field.accessFlags)) 1 else 0)
        if (static != 0) static else {
            val name = V3Collation.compareText(left.field.name, right.field.name)
            if (name != 0) name else {
                val type = V3Collation.compareText(left.field.type, right.field.type)
                if (type != 0) type else left.originalIndex.compareTo(right.originalIndex)
            }
        }
    })

    private data class Metrics(val registerCount: Int, val instructionCount: Int, val codeUnits: Int)

    private fun scanMetrics(classDef: ClassDef, method: Method, implementation: MethodImplementation): Metrics {
        if (implementation.registerCount < 0) throw indexFailure("INDEX_BUILD_FAILED", "Negative register count in ${classDef.type}->${methodSignature(method)}", retryable = false)
        var instructions = 0
        var codeUnits = 0
        implementation.instructions.forEach { instruction ->
            if (instructions >= inputLimits.maxInstructionsPerMethod) {
                inputLimit("instructions per method", inputLimits.maxInstructionsPerMethod.toLong(), instructions.toLong() + 1L)
            }
            checkBuildActive()
            codeUnits = Math.addExact(codeUnits, checkedWidth(classDef, method, instruction))
            instructions = Math.addExact(instructions, 1)
        }
        return Metrics(implementation.registerCount, instructions, codeUnits)
    }

    private fun createCatalogSchema(connection: Connection) {
        connection.createStatement().use { statement ->
            statement.executeUpdate("CREATE TABLE index_meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            statement.executeUpdate("CREATE TABLE dex_files(dex_id INTEGER PRIMARY KEY, dex_ordinal INTEGER NOT NULL UNIQUE, name_value_id INTEGER NOT NULL, byte_size INTEGER NOT NULL, dex_sha256 BLOB NOT NULL, class_count INTEGER NOT NULL, method_count INTEGER NOT NULL, field_count INTEGER NOT NULL)")
            statement.executeUpdate("CREATE TABLE classes(class_id INTEGER PRIMARY KEY, dex_id INTEGER NOT NULL, class_def_index INTEGER NOT NULL, descriptor_value_id INTEGER NOT NULL, superclass_value_id INTEGER, source_file_value_id INTEGER, access_flags INTEGER NOT NULL, class_order INTEGER NOT NULL UNIQUE, FOREIGN KEY(dex_id) REFERENCES dex_files(dex_id), UNIQUE(dex_id, class_def_index))")
            statement.executeUpdate("CREATE TABLE class_interfaces(class_id INTEGER NOT NULL, interface_order INTEGER NOT NULL, interface_value_id INTEGER NOT NULL, PRIMARY KEY(class_id, interface_order), FOREIGN KEY(class_id) REFERENCES classes(class_id))")
            statement.executeUpdate("CREATE TABLE methods(method_id INTEGER PRIMARY KEY, class_id INTEGER NOT NULL, member_order INTEGER NOT NULL, name_value_id INTEGER NOT NULL, signature_value_id INTEGER NOT NULL, access_flags INTEGER NOT NULL, register_count INTEGER, instruction_count INTEGER, code_units INTEGER, has_implementation INTEGER NOT NULL, is_direct INTEGER NOT NULL, FOREIGN KEY(class_id) REFERENCES classes(class_id), UNIQUE(class_id, signature_value_id))")
            statement.executeUpdate("CREATE TABLE fields(field_id INTEGER PRIMARY KEY, class_id INTEGER NOT NULL, member_order INTEGER NOT NULL, name_value_id INTEGER NOT NULL, type_value_id INTEGER NOT NULL, access_flags INTEGER NOT NULL, is_static INTEGER NOT NULL, compact_initial_value_id INTEGER, FOREIGN KEY(class_id) REFERENCES classes(class_id), UNIQUE(class_id, name_value_id, type_value_id))")
            statement.executeUpdate("CREATE TABLE class_counts(class_id INTEGER PRIMARY KEY, field_count INTEGER NOT NULL, method_count INTEGER NOT NULL, FOREIGN KEY(class_id) REFERENCES classes(class_id))")
        }
    }

    private fun checkCatalogCounts(connection: Connection, model: BaseModel) {
        listOf("classes" to model.classCount, "methods" to model.methodCount, "fields" to model.fieldCount).forEach { (table, expected) ->
            connection.createStatement().use { statement ->
                statement.executeQuery("SELECT COUNT(*) FROM $table").use { rows ->
                    check(rows.next() && rows.getLong(1) == expected) { "V3 catalog $table count mismatch" }
                }
            }
        }
    }

    private fun setNullableLong(statement: PreparedStatement, index: Int, value: Long?) {
        if (value == null) statement.setNull(index, java.sql.Types.INTEGER) else statement.setLong(index, value)
    }

    private fun setNullableInt(statement: PreparedStatement, index: Int, value: Int?) {
        if (value == null) statement.setNull(index, java.sql.Types.INTEGER) else statement.setInt(index, value)
    }

    private data class PostingFact(
        val keyKind: Int,
        val valueId: Long,
        val methodId: Long,
        val codeOffset: Int,
        val instructionIndex: Int,
        val ordinal: Int,
        val opcodeValue: Int,
        val sourceLine: Int?,
    )

    private val POSTING_COMPARATOR: Comparator<PostingFact> = Comparator { left, right ->
        val kind = left.keyKind.compareTo(right.keyKind)
        if (kind != 0) kind else {
            val value = left.valueId.compareTo(right.valueId)
            if (value != 0) value else {
                val method = left.methodId.compareTo(right.methodId)
                if (method != 0) method else {
                    val offset = left.codeOffset.compareTo(right.codeOffset)
                    if (offset != 0) offset else {
                        val instruction = left.instructionIndex.compareTo(right.instructionIndex)
                        if (instruction != 0) instruction else left.ordinal.compareTo(right.ordinal)
                    }
                }
            }
        }
    }

    private inner class PostingRunWriter(
        private val directory: Path,
        private val maxMemoryBytes: Long,
        private val beforeFlush: ((Long) -> Unit)? = null,
        private val maxRunFiles: Int = inputLimits.maxRunFiles,
        private val maxFacts: Long = inputLimits.maxPostingFacts,
    ) : AutoCloseable {
        private val values = ArrayList<PostingFact>()
        private var memoryBytes = 0L
        private var sequence = 0
        private val runs = ArrayList<Path>()
        private var factCount = 0L

        fun add(fact: PostingFact) {
            if (factCount >= maxFacts) inputLimit("posting facts", maxFacts, factCount + 1L)
            if (POSTING_RECORD_BYTES > maxMemoryBytes) throw IOException("one V3 posting record exceeds the builder memory budget")
            if (memoryBytes > maxMemoryBytes - POSTING_RECORD_BYTES && values.isNotEmpty()) flush()
            values += fact
            memoryBytes = cappedAdd(memoryBytes, POSTING_RECORD_BYTES)
            factCount++
        }

        fun finish(): List<Path> {
            if (values.isNotEmpty()) flush()
            return runs.toList()
        }

        private fun flush() {
            if (runs.size >= maxRunFiles) inputLimit("run files", maxRunFiles.toLong(), runs.size.toLong() + 1L)
            values.sortWith(POSTING_COMPARATOR)
            val serializedBytes = cappedMultiply(values.size.toLong(), 40L)
            beforeFlush?.invoke(serializedBytes)
            val path = directory.resolve("postings-${sequence++}.run")
            V3IndexFilePermissions.createPrivateFile(path)
            DataOutputStream(BufferedOutputStream(Files.newOutputStream(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))).use { output ->
                values.forEach { fact ->
                    output.writeInt(fact.keyKind)
                    output.writeLong(fact.valueId)
                    output.writeLong(fact.methodId)
                    output.writeInt(fact.codeOffset)
                    output.writeInt(fact.instructionIndex)
                    output.writeInt(fact.ordinal)
                    output.writeInt(fact.opcodeValue)
                    output.writeInt(fact.sourceLine ?: Int.MIN_VALUE)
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

    private data class PostingRunCursor(val input: DataInputStream, val sequence: Int, var fact: PostingFact?)

    private fun buildShard(
        identity: ScopeIdentity,
        model: BaseModel,
        staging: Path,
        reservation: Reservation,
        scope: SqliteIndexStore.Scope,
    ): Long {
        val runsDirectory = staging.resolve("runs-${scope.fileName}")
        ensureDirectory(runsDirectory)
        V3IndexFilePermissions.restrict(runsDirectory, true)
        val writer = PostingRunWriter(
            directory = runsDirectory,
            maxMemoryBytes = builderMemoryBytes,
            beforeFlush = { additionalBytes -> ensureReservationCapacity(reservation, staging, "${scope.fileName}-run", additionalBytes) },
            maxRunFiles = inputLimits.maxRunFiles,
            maxFacts = inputLimits.maxPostingFacts,
        )
        try {
            val poolPath = if (Files.isRegularFile(bundlePath(identity.sha256).resolve("pool.bin"), LinkOption.NOFOLLOW_LINKS)) {
                bundlePath(identity.sha256).resolve("pool.bin")
            } else staging.resolve("pool.bin")
            val poolIndex = if (Files.isRegularFile(bundlePath(identity.sha256).resolve("pool.idx"), LinkOption.NOFOLLOW_LINKS)) {
                bundlePath(identity.sha256).resolve("pool.idx")
            } else staging.resolve("pool.idx")
            V3PoolReader(poolPath, poolIndex).use { pool ->
                val container = loadContainer(identity.apkPath)
                if (scope == SqliteIndexStore.Scope.CLASS_HEADERS || scope == SqliteIndexStore.Scope.CLASS_MEMBERS) {
                    buildClassFacts(model, container, pool, scope, writer)
                } else {
                    buildInstructionFacts(model, container, pool, scope, writer)
                }
            }
            val runs = writer.finish()
            val runBytes = runs.sumOfCapped { path -> try { Files.size(path) } catch (_: IOException) { Long.MAX_VALUE } }
            ensureReservationCapacity(
                reservation,
                staging,
                "${scope.fileName}-sqlite",
                additionalBytes = cappedAdd(cappedMultiply(runBytes, 4L, maxBytes), 8L * 1024L * 1024L, maxBytes),
            )
            val shardPath = staging.resolve("shards").resolve("${scope.fileName}.sqlite")
            ensureDirectory(shardPath.parent)
            V3IndexFilePermissions.restrict(shardPath.parent, true)
            val count = writeShardDatabase(identity, scope, runs, shardPath)
            ensureReservationCapacity(reservation, staging, "${scope.fileName}-complete")
            runs.forEach { Files.deleteIfExists(it) }
            Files.deleteIfExists(runsDirectory)
            return count
        } finally {
            writer.close()
        }
    }

    private fun buildClassFacts(
        model: BaseModel,
        container: MultiDexContainer<out DexFile>,
        pool: V3PoolReader,
        scope: SqliteIndexStore.Scope,
        writer: PostingRunWriter,
    ) {
        model.classes.forEach { key ->
            val classDef = classDef(container, key)
            val classId = key.classId
            val descriptor = pool.findExact(V3PoolCodec.text(V3ValueKind.CLASS_DESCRIPTOR, classDef.type)) ?: return@forEach
            writer.add(PostingFact(0, descriptor, classId, 0, 0, 0, 0, null))
            if (scope == SqliteIndexStore.Scope.CLASS_HEADERS) {
                classDef.superclass?.let { superclass ->
                    pool.findExact(V3PoolCodec.text(V3ValueKind.SUPERCLASS_DESCRIPTOR, superclass))?.let { valueId ->
                        writer.add(PostingFact(1, valueId, classId, 0, 0, 0, 0, null))
                    }
                }
                boundedList(classDef.interfaces, inputLimits.maxInterfacesPerClass, "interfaces per class").forEachIndexed { index, interfaceType ->
                    pool.findExact(V3PoolCodec.text(V3ValueKind.INTERFACE_DESCRIPTOR, interfaceType))?.let { valueId ->
                        writer.add(PostingFact(2, valueId, classId, 0, index, 0, 0, null))
                    }
                }
            } else {
                orderedMethods(classDef).forEach { ordered ->
                    val methodId = model.methodIds[model.methodKey(classId, ordered.signature)] ?: return@forEach
                    writer.add(PostingFact(1, descriptor, methodId, 0, 0, 1, 0, null))
                }
                orderedFields(classDef).forEach { ordered ->
                    val field = ordered.field
                    val fieldId = model.fieldIds[model.fieldKey(classId, field.name, field.type)] ?: return@forEach
                    writer.add(PostingFact(1, descriptor, fieldId, 0, 0, 0, 0, null))
                }
            }
        }
    }

    private fun buildInstructionFacts(
        model: BaseModel,
        container: MultiDexContainer<out DexFile>,
        pool: V3PoolReader,
        scope: SqliteIndexStore.Scope,
        writer: PostingRunWriter,
    ) {
        val anchorKind = scope.anchorKind()
        val referenceKinds = scope.referenceKinds()
        model.classes.forEach { key ->
            val classDef = classDef(container, key)
            orderedMethods(classDef).forEach { ordered ->
                checkBuildActive()
                val methodId = model.methodIds[model.methodKey(key.classId, ordered.signature)]
                    ?: throw IOException("method ID is missing from the V3 catalog")
                val implementation = ordered.method.implementation ?: return@forEach
                var codeOffset = 0
                var instructionIndex = 0
                var currentLine: Int? = null
                val lineNumbers = boundedList(implementation.debugItems, inputLimits.maxDebugItemsPerMethod, "debug items per method")
                    .filterIsInstance<LineNumber>()
                var lineIndex = 0
                for (instruction in implementation.instructions) {
                    if (instructionIndex >= inputLimits.maxInstructionsPerMethod) {
                        inputLimit("instructions per method", inputLimits.maxInstructionsPerMethod.toLong(), instructionIndex.toLong() + 1L)
                    }
                    val width = checkedWidth(classDef, ordered.method, instruction)
                    val currentOffset = codeOffset
                    codeOffset = Math.addExact(codeOffset, width)
                    while (lineIndex < lineNumbers.size && lineNumbers[lineIndex].codeAddress <= currentOffset) {
                        currentLine = lineNumbers[lineIndex].lineNumber
                        lineIndex++
                    }
                    val opcodeValue = opcodeValue(instruction)
                    if (anchorKind != null) {
                        anchorFacts(instruction, anchorKind).forEach { (ordinal, value) ->
                            val valueId = pool.findExact(value) ?: throw IOException("anchor value is missing from the V3 pool")
                            writer.add(PostingFact(anchorKind.ordinal, valueId, methodId, currentOffset, instructionIndex, ordinal, opcodeValue, null))
                        }
                    }
                    if (referenceKinds.isNotEmpty()) {
                        val referenceInstruction = instruction as? ReferenceInstruction
                        if (referenceInstruction != null) {
                            val reference = referenceInstruction.reference
                            try { reference.validateReference() } catch (error: RuntimeException) {
                                throw indexFailure("INDEX_BUILD_FAILED", "Reference validation failed in ${classDef.type}->${ordered.signature}: ${safeMessage(error)}", retryable = false)
                            }
                            val kind = referenceKind(reference)
                            if (kind != null && kind in referenceKinds) {
                                val keyValue = referencePoolKey(reference) ?: error("unsupported reference")
                                val valueId = pool.findExact(keyValue) ?: throw IOException("reference value is missing from the V3 pool")
                                writer.add(PostingFact(kind.ordinal, valueId, methodId, currentOffset, instructionIndex, 0, opcodeValue, currentLine))
                            }
                        }
                    }
                    instructionIndex = Math.addExact(instructionIndex, 1)
                }
            }
        }
    }

    private fun anchorFacts(instruction: Instruction, kind: AnchorKind): Sequence<Pair<Int, V3PoolKey>> = sequence {
        if (kind == AnchorKind.INTEGER) {
            val opcodeName = instruction.opcode.name.uppercase(Locale.ROOT).replace('-', '_')
            when {
                instruction is WideLiteralInstruction && opcodeName.startsWith("CONST_WIDE") ->
                    yield(0 to V3PoolCodec.integer(instruction.wideLiteral))
                instruction is NarrowLiteralInstruction ->
                    yield(0 to V3PoolCodec.integer(instruction.narrowLiteral.toLong()))
                instruction is WideLiteralInstruction ->
                    yield(0 to V3PoolCodec.integer(instruction.wideLiteral))
                instruction is ArrayPayload -> {
                    var elementIndex = 0
                    for (element in instruction.arrayElements) {
                        if (elementIndex >= inputLimits.maxArrayElements) {
                            inputLimit("array elements", inputLimits.maxArrayElements.toLong(), elementIndex.toLong() + 1L)
                        }
                        if (element is Number) yield(elementIndex to V3PoolCodec.integer(element.toLong()))
                        elementIndex++
                    }
                }
                else -> Unit
            }
        } else {
            val reference = (instruction as? ReferenceInstruction)?.reference
            val value = when (kind) {
                AnchorKind.STRING -> (reference as? StringReference)?.let { V3PoolCodec.text(V3ValueKind.STRING_ANCHOR, it.string) }
                AnchorKind.TYPE -> (reference as? TypeReference)?.let { V3PoolCodec.text(V3ValueKind.TYPE_ANCHOR, it.type) }
                AnchorKind.METHOD -> (reference as? MethodReference)?.let { V3PoolCodec.text(V3ValueKind.METHOD_ANCHOR, methodReferenceSignature(it)) }
                AnchorKind.INTEGER -> null
            }
            if (value != null) yield(0 to value)
        }
    }

    private fun referenceKind(reference: Reference): ReferenceKind? = when (reference) {
        is MethodReference -> ReferenceKind.METHOD
        is FieldReference -> ReferenceKind.FIELD
        is TypeReference -> ReferenceKind.TYPE
        else -> null
    }

    private fun opcodeValue(instruction: Instruction): Int =
        Opcodes.forApi(35).getOpcodeValue(instruction.opcode)?.toInt()
            ?: throw IOException("opcode ${instruction.opcode.name} is not in the V3 opcode table")

    private fun writeShardDatabase(identity: ScopeIdentity, scope: SqliteIndexStore.Scope, runs: List<Path>, path: Path): Long {
        V3Sqlite.open(path, false).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeUpdate("CREATE TABLE shard_meta(scope TEXT PRIMARY KEY, catalog_schema INTEGER NOT NULL, pool_schema INTEGER NOT NULL, posting_encoding TEXT NOT NULL, posting_count INTEGER NOT NULL, complete INTEGER NOT NULL, completion_marker TEXT NOT NULL, materialized INTEGER NOT NULL DEFAULT 1, catalog_backed INTEGER NOT NULL DEFAULT 0, logical_union INTEGER NOT NULL DEFAULT 0, content_sha256 TEXT NOT NULL)")
                statement.executeUpdate("CREATE TABLE posting_blocks(key_kind INTEGER NOT NULL, value_id INTEGER NOT NULL, block_no INTEGER NOT NULL, first_order BLOB NOT NULL, last_order BLOB NOT NULL, row_count INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(key_kind, value_id, block_no))")
                statement.executeUpdate("PRAGMA user_version = $SHARD_SCHEMA")
            }
            connection.autoCommit = false
            val blockInsert = connection.prepareStatement("INSERT INTO posting_blocks(key_kind, value_id, block_no, first_order, last_order, row_count, payload) VALUES (?, ?, ?, ?, ?, ?, ?)")
            var postingCount = 0L
            var blockNo = 0
            var currentKey: Pair<Int, Long>? = null
            val block = ArrayList<PostingFact>(MAX_RUN_RECORDS)
            fun flushBlock() {
                if (block.isEmpty()) return
                val first = block.first()
                val last = block.last()
                blockInsert.setInt(1, first.keyKind)
                blockInsert.setLong(2, first.valueId)
                blockInsert.setInt(3, blockNo++)
                blockInsert.setBytes(4, orderBytes(first))
                blockInsert.setBytes(5, orderBytes(last))
                blockInsert.setInt(6, block.size)
                blockInsert.setBytes(7, encodePostingBlock(block, scope))
                blockInsert.executeUpdate()
                postingCount += block.size.toLong()
                block.clear()
            }
            try {
                mergePostingRuns(runs) { fact ->
                    val key = fact.keyKind to fact.valueId
                    if (currentKey != null && currentKey != key) {
                        flushBlock()
                        blockNo = 0
                    }
                    currentKey = key
                    block += fact
                    if (block.size >= MAX_RUN_RECORDS) flushBlock()
                }
                flushBlock()
            } finally {
                blockInsert.close()
            }
            val materialized = 1
            val catalogBacked = 0
            connection.prepareStatement("INSERT INTO shard_meta(scope, catalog_schema, pool_schema, posting_encoding, posting_count, complete, completion_marker, materialized, catalog_backed, logical_union, content_sha256) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?)").use { statement ->
                statement.setString(1, scope.metadataName)
                statement.setInt(2, CATALOG_SCHEMA)
                statement.setInt(3, POOL_SCHEMA)
                statement.setString(4, ENCODING)
                statement.setLong(5, postingCount)
                statement.setString(6, COMPLETION_MARKER)
                statement.setInt(7, materialized)
                statement.setInt(8, catalogBacked)
                statement.setString(9, identity.sha256)
                statement.executeUpdate()
            }
            connection.createStatement().use { statement ->
                statement.executeUpdate("CREATE INDEX posting_key ON posting_blocks(key_kind, value_id, block_no)")
            }
            connection.commit()
            checkShardCounts(connection, postingCount)
            return postingCount
        }
    }

    private fun mergePostingRuns(runs: List<Path>, consumer: (PostingFact) -> Unit) {
        if (runs.size > inputLimits.maxRunFiles) inputLimit("run files", inputLimits.maxRunFiles.toLong(), runs.size.toLong())
        val cursors = runs.mapIndexed { index, path ->
            PostingRunCursor(DataInputStream(BufferedInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS))), index, null).also { it.fact = readPostingFactOrNull(it.input) }
        }
        val queue = PriorityQueue< PostingRunCursor > { left, right ->
            val order = POSTING_COMPARATOR.compare(left.fact!!, right.fact!!)
            if (order != 0) order else left.sequence.compareTo(right.sequence)
        }
        cursors.filter { it.fact != null }.forEach(queue::add)
        var previous: PostingFact? = null
        try {
            while (queue.isNotEmpty()) {
                val cursor = queue.remove()
                val fact = cursor.fact!!
                if (previous == null || previous != fact) {
                    consumer(fact)
                    previous = fact
                }
                cursor.fact = readPostingFactOrNull(cursor.input)
                if (cursor.fact != null) queue += cursor
            }
        } finally {
            cursors.forEach { it.input.close() }
        }
    }

    private fun readPostingFactOrNull(input: DataInputStream): PostingFact? {
        val keyKind = try {
            input.readInt()
        } catch (_: java.io.EOFException) {
            return null
        }
        return try {
            PostingFact(keyKind, input.readLong(), input.readLong(), input.readInt(), input.readInt(), input.readInt(), input.readInt(), input.readInt().takeUnless { it == Int.MIN_VALUE })
        } catch (error: java.io.EOFException) {
            throw IOException("truncated V3 posting run record", error)
        }
    }

    private fun orderBytes(fact: PostingFact): ByteArray = ByteArrayOutputStream().also { output ->
        V3Varint.writeUnsigned(output, fact.methodId)
        V3Varint.writeUnsigned(output, fact.codeOffset.toLong())
        V3Varint.writeUnsigned(output, fact.instructionIndex.toLong())
        V3Varint.writeUnsigned(output, fact.ordinal.toLong())
    }.toByteArray()

    private fun encodePostingBlock(facts: List<PostingFact>, scope: SqliteIndexStore.Scope): ByteArray {
        val output = ByteArrayOutputStream()
        var previousMethod = 0L
        var previousOffset = 0
        var previousInstruction = 0
        var previousOrdinal = 0
        var previousLine = 0
        facts.forEachIndexed { index, fact ->
            val methodChanged = index == 0 || fact.methodId != previousMethod
            val methodDelta = if (index == 0) fact.methodId else fact.methodId - previousMethod
            V3Varint.writeUnsigned(output, methodDelta)
            if (methodChanged) {
                V3Varint.writeUnsigned(output, fact.codeOffset.toLong())
                V3Varint.writeUnsigned(output, fact.instructionIndex.toLong())
                V3Varint.writeUnsigned(output, fact.ordinal.toLong())
            } else {
                V3Varint.writeUnsigned(output, fact.codeOffset - previousOffset.toLong())
                V3Varint.writeUnsigned(output, fact.instructionIndex - previousInstruction.toLong())
                V3Varint.writeUnsigned(output, fact.ordinal - previousOrdinal.toLong())
            }
            V3Varint.writeUnsigned(output, fact.opcodeValue.toLong())
            if (scope.referenceKinds().isNotEmpty()) {
                val line = fact.sourceLine
                if (line == null) {
                    if (methodChanged) previousLine = 0
                    V3Varint.writeUnsigned(output, 0)
                }
                else {
                    val lineDelta = if (methodChanged) line.toLong() else line.toLong() - previousLine.toLong()
                    V3Varint.writeUnsigned(output, V3Varint.zigZag(lineDelta) + 1L)
                    previousLine = line
                }
            }
            previousMethod = fact.methodId
            previousOffset = fact.codeOffset
            previousInstruction = fact.instructionIndex
            previousOrdinal = fact.ordinal
        }
        return output.toByteArray()
    }

    private fun checkShardCounts(connection: Connection, expected: Long) {
        connection.createStatement().use { statement ->
            statement.executeQuery("SELECT COALESCE(SUM(row_count), 0) FROM posting_blocks").use { rows ->
                check(rows.next() && rows.getLong(1) == expected) { "V3 shard posting count mismatch" }
            }
        }
    }

    private fun checkBuildActive() {
        if (closed.get() != 0L || Thread.currentThread().isInterrupted) throw BuildCancelledException()
    }

    private fun compactEncodedValue(value: EncodedValue?): String? = when (value) {
        null, is NullEncodedValue -> null
        is StringEncodedValue -> quoteSmali(value.value)
        is LongEncodedValue -> "${value.value}L"
        is CharEncodedValue -> "'${escapeSmali(value.value.toString())}'"
        is IntEncodedValue -> value.value.toString()
        is BooleanEncodedValue -> value.value.toString()
        is ByteEncodedValue -> value.value.toInt().toString()
        is ShortEncodedValue -> value.value.toInt().toString()
        is FloatEncodedValue -> value.value.toString()
        is DoubleEncodedValue -> value.value.toString()
        is TypeEncodedValue -> value.value
        else -> value.toString()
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

    private fun fsyncDataFiles(directory: Path, names: List<String>) {
        names.forEach { name ->
            val path = directory.resolve(name)
            FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.force(true) }
        }
    }

    private fun fsyncDirectory(directory: Path) {
        try {
            FileChannel.open(directory, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.force(true) }
        } catch (_: UnsupportedOperationException) {
            // Some non-POSIX filesystems do not expose directory handles.
        } catch (error: IOException) {
            throw error
        }
    }

    private fun buildLogicalReferencesAll(identity: ScopeIdentity, staging: Path, reservation: Reservation) {
        val path = staging.resolve("shards").resolve("${SqliteIndexStore.Scope.REFERENCES_ALL.fileName}.sqlite")
        ensureDirectory(path.parent)
        V3Sqlite.open(path, false).use { connection ->
            connection.autoCommit = false
            connection.createStatement().use { statement ->
                statement.executeUpdate("CREATE TABLE shard_meta(scope TEXT PRIMARY KEY, catalog_schema INTEGER NOT NULL, pool_schema INTEGER NOT NULL, posting_encoding TEXT NOT NULL, posting_count INTEGER NOT NULL, complete INTEGER NOT NULL, completion_marker TEXT NOT NULL, materialized INTEGER NOT NULL DEFAULT 0, catalog_backed INTEGER NOT NULL DEFAULT 0, logical_union INTEGER NOT NULL DEFAULT 1, content_sha256 TEXT NOT NULL)")
                statement.executeUpdate("CREATE TABLE posting_blocks(key_kind INTEGER NOT NULL, value_id INTEGER NOT NULL, block_no INTEGER NOT NULL, first_order BLOB NOT NULL, last_order BLOB NOT NULL, row_count INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(key_kind, value_id, block_no))")
                statement.executeUpdate("PRAGMA user_version = $SHARD_SCHEMA")
            }
            connection.prepareStatement("INSERT INTO shard_meta(scope, catalog_schema, pool_schema, posting_encoding, posting_count, complete, completion_marker, materialized, catalog_backed, logical_union, content_sha256) VALUES (?, ?, ?, ?, 0, 1, ?, 0, 0, 1, ?)").use { statement ->
                statement.setString(1, SqliteIndexStore.Scope.REFERENCES_ALL.metadataName)
                statement.setInt(2, CATALOG_SCHEMA)
                statement.setInt(3, POOL_SCHEMA)
                statement.setString(4, ENCODING)
                statement.setString(5, COMPLETION_MARKER)
                statement.setString(6, identity.sha256)
                statement.executeUpdate()
            }
            connection.commit()
        }
        V3IndexFilePermissions.restrict(path, false)
    }

    private fun publishStagingFiles(identity: ScopeIdentity, staging: Path, model: BaseModel, requestedScope: SqliteIndexStore.Scope) {
        // Readers and GC use the same namespace. Holding the exclusive bundle
        // lock across both initial publication and shard extension prevents a
        // shared reader from observing a directory while files or its manifest
        // are being moved into place.
        withExclusiveBundleLock(identity.sha256) {
            val destination = bundlePath(identity.sha256)
            val existing = Files.exists(destination, LinkOption.NOFOLLOW_LINKS)
            if (!existing) {
                val files = linkedMapOf<String, ManifestFile>()
                listDataFiles(staging).forEach { relative ->
                    val file = staging.resolve(relative)
                    files[relative.toString().replace('\\', '/')] = manifestFile(file, relative.toString().replace('\\', '/'))
                }
                val manifest = Manifest(
                    format = FORMAT,
                    formatMajor = FORMAT_MAJOR,
                    catalogSchema = CATALOG_SCHEMA,
                    poolSchema = POOL_SCHEMA,
                    shardSchema = SHARD_SCHEMA,
                    querySemantics = QUERY_SEMANTICS,
                    encoding = ENCODING,
                    toolCompatibility = toolVersionCompatibility(),
                    apkSha256 = identity.sha256,
                    apkSize = identity.size,
                    apkPathAtBuild = identity.apkPath.toString(),
                    createdAt = Instant.now().toString(),
                    counts = linkedMapOf(
                        "dex_entries" to model.dexEntries.size.toLong(),
                        "classes" to model.classCount,
                        "methods" to model.methodCount,
                        "fields" to model.fieldCount,
                        "pool_values" to poolValueCount(staging.resolve("pool.bin")),
                    ),
                    files = files,
                    state = "COMPLETE",
                )
                writeManifest(staging.resolve("manifest.json"), manifest)
                fsyncDataFiles(staging, listDataFiles(staging).map(Path::toString) + "manifest.json")
                fsyncDirectory(staging)
                ensureDirectory(destination.parent)
                moveNoReplace(staging, destination)
                fsyncDirectory(destination.parent)
            } else {
                val stagedShards = listDataFiles(staging).filter { it.toString().replace('\\', '/').startsWith("shards/") }
                fsyncDataFiles(staging, stagedShards.map(Path::toString))
                ensureDirectory(destination.resolve("shards"))
                stagedShards.forEach { relative ->
                    val from = staging.resolve(relative)
                    val to = destination.resolve(relative)
                    if (Files.exists(to, LinkOption.NOFOLLOW_LINKS)) {
                        Files.deleteIfExists(from)
                    } else {
                        moveNoReplace(from, to)
                    }
                    V3IndexFilePermissions.restrict(to, false)
                }
                fsyncDataFiles(destination, stagedShards.map(Path::toString))
                fsyncDirectory(destination.resolve("shards"))
                val manifest = readManifest(destination.resolve("manifest.json"))
                    ?: throw IOException("cannot extend a V3 bundle without a valid manifest")
                val files = LinkedHashMap(manifest.files)
                stagedShards.forEach { relative ->
                    val normalized = relative.toString().replace('\\', '/')
                    files[normalized] = manifestFile(destination.resolve(relative), normalized)
                }
                writeManifestAtomically(destination, manifest.copy(files = files, state = "COMPLETE"))
                fsyncDirectory(destination)
            }
        }
    }

    private fun listDataFiles(directory: Path): List<Path> {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) return emptyList()
        val result = ArrayList<Path>()
        Files.walk(directory).use { paths ->
            var entries = 0
            paths.forEach { path ->
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return@forEach
                val relative = directory.relativize(path).toString().replace('\\', '/')
                if (relative != "manifest.json" &&
                    path.fileName.toString() != "build.lease" &&
                    !relative.startsWith("leases/") &&
                    !relative.startsWith("runs/") &&
                    !relative.startsWith("runs-")
                ) result.add(directory.relativize(path))
            }
        }
        return result.sortedBy { it.toString() }
    }

    private fun manifestFile(path: Path, relative: String): ManifestFile {
        val scope = if (relative.startsWith("shards/") && relative.endsWith(".sqlite")) {
            SqliteIndexStore.Scope.entries.firstOrNull { relative == "shards/${it.fileName}.sqlite" }?.metadataName
        } else null
        val postingCount = if (scope != null) readShardPostingCount(path) else null
        val logical = scope == SqliteIndexStore.Scope.REFERENCES_ALL.metadataName
        val catalogBacked = false
        return ManifestFile(Files.size(path), v3Sha256(path), scope, postingCount, catalogBacked, logical)
    }

    private fun readShardPostingCount(path: Path): Long? = try {
        V3Sqlite.open(path, true).use { connection ->
            connection.prepareStatement("SELECT posting_count FROM shard_meta LIMIT 1").use { statement ->
                statement.executeQuery().use { rows -> if (rows.next()) rows.getLong(1) else null }
            }
        }
    } catch (_: Throwable) { null }

    private fun poolValueCount(path: Path): Long = try {
        V3PoolReader(path, path.resolveSibling("pool.idx")).use { it.valueCount }
    } catch (_: Throwable) { 0L }

    private fun toolVersionCompatibility(): String {
        val parts = toolVersion.split('.')
        return if (parts.size >= 2) "${parts[0]}.${parts[1]}.x" else toolVersion
    }

    private fun writeManifest(path: Path, manifest: Manifest) {
        if (Files.isSymbolicLink(path)) throw IOException("V3 manifest may not be a symlink: $path")
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) V3IndexFilePermissions.createPrivateFile(path)
        Files.write(path, manifest.toJson(mapper), StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        V3IndexFilePermissions.restrict(path, false)
    }

    private fun writeManifestAtomically(bundle: Path, manifest: Manifest) {
        val temporary = bundle.resolve("manifest.json.tmp-${buildId()}")
        writeManifest(temporary, manifest)
        fsyncDataFiles(bundle, listOf(bundle.relativize(temporary).toString()))
        moveReplace(temporary, bundle.resolve("manifest.json"))
        V3IndexFilePermissions.restrict(bundle.resolve("manifest.json"), false)
    }

    private fun moveNoReplace(source: Path, destination: Path) {
        try {
            Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(source, destination)
        }
    }

    private fun moveReplace(source: Path, destination: Path) {
        try {
            Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(source, destination, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun writeStampJson(stamp: Map<String, WarmFileStamp>): String {
        val root = mapper.createObjectNode()
        for ((file, s) in stamp) {
            val node = root.putObject(file)
            node.put("size", s.size)
            node.put("mtime", s.modifiedMillis)
            node.put("head", s.head)
            node.put("tail", s.tail)
        }
        return mapper.writeValueAsString(root)
    }

    private fun readStampJson(json: String): Map<String, WarmFileStamp>? {
        return try {
            val root = mapper.readTree(json)
            if (!root.isObject) return null
            val map = HashMap<String, WarmFileStamp>()
            val fields = root.fields()
            while (fields.hasNext()) {
                val entry = fields.next()
                val node = entry.value
                map[entry.key] = WarmFileStamp(
                    size = node.get("size").asLong(),
                    modifiedMillis = node.get("mtime").asLong(),
                    head = node.get("head").asLong(),
                    tail = node.get("tail").asLong(),
                )
            }
            map
        } catch (_: Throwable) {
            null
        }
    }

    private fun readPersistedManifestStamp(generationKey: String): Map<String, WarmFileStamp>? {
        if (!Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) return null
        return try {
            V3Sqlite.open(usagePath, true).use { connection ->
                connection.prepareStatement("SELECT stamp_json FROM manifest_validations WHERE generation_key = ?").use { statement ->
                    statement.setString(1, generationKey)
                    statement.executeQuery().use { rows ->
                        if (rows.next()) {
                            readStampJson(rows.getString(1))
                        } else null
                    }
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun savePersistedManifestStamp(generationKey: String, stamp: Map<String, WarmFileStamp>) {
        if (!Files.isRegularFile(usagePath, LinkOption.NOFOLLOW_LINKS)) return
        try {
            val json = writeStampJson(stamp)
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement(
                    "INSERT INTO manifest_validations(generation_key, stamp_json, validated_epoch_ms) VALUES(?, ?, ?) ON CONFLICT(generation_key) DO UPDATE SET stamp_json = excluded.stamp_json, validated_epoch_ms = excluded.validated_epoch_ms",
                ).use { statement ->
                    statement.setString(1, generationKey)
                    statement.setString(2, json)
                    statement.setLong(3, System.currentTimeMillis())
                    statement.executeUpdate()
                }
            }
        } catch (_: Throwable) {
            // Persisting the stamp is best-effort acceleration
        }
    }

    private fun tryReadUsableManifest(bundle: Path, identity: ScopeIdentity, scope: SqliteIndexStore.Scope): Manifest? {
        if (!Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(bundle)) return null
        val manifestPath = bundle.resolve("manifest.json")
        val manifest = readManifest(manifestPath) ?: return null
        if (manifest.apkSha256 != identity.sha256 || manifest.apkSize != identity.size) return null
        if (!compatible(manifest)) return null
        val required = if (scope == SqliteIndexStore.Scope.REFERENCES_ALL) {
            listOf(
                SqliteIndexStore.Scope.REFERENCES_METHOD,
                SqliteIndexStore.Scope.REFERENCES_FIELD,
                SqliteIndexStore.Scope.REFERENCES_TYPE,
                SqliteIndexStore.Scope.REFERENCES_ALL,
            )
        } else listOf(scope)
        if (required.any { "shards/${it.fileName}.sqlite" !in manifest.files }) return null
        val generationKey = identity.sha256 + "|" + manifest.createdAt + "|" + scope.fileName
        val stamp = try {
            stampWarmFiles(bundle, manifest)
        } catch (_: Throwable) {
            return null
        }
        if (validatedWarmManifests[generationKey] == stamp) return manifest
        val persisted = readPersistedManifestStamp(generationKey)
        if (persisted != null && persisted == stamp) {
            validatedWarmManifests[generationKey] = stamp
            return manifest
        }
        val missKey = "$generationKey|${stamp.keys.sorted().joinToString(",")}"
        if (invalidWarmManifests[missKey] != null) return null
        if (!validateManifestFiles(bundle, manifest, scope)) {
            invalidWarmManifests[missKey] = Unit
            if (invalidWarmManifests.size > MAX_CACHED_VALIDATIONS) invalidWarmManifests.clear()
            return null
        }
        validatedWarmManifests[generationKey] = stamp
        if (validatedWarmManifests.size > MAX_CACHED_VALIDATIONS) validatedWarmManifests.clear()
        savePersistedManifestStamp(generationKey, stamp)
        return manifest
    }

    /**
     * Stats every validated bundle file plus the manifest itself: size, mtime, and the first
     * and last 8 bytes. A few dozen preads (~sub-millisecond) instead of re-hashing hundreds
     * of megabytes and re-running SQLite integrity checks on every warm open. Any
     * same-size rewrite (bit flips, partial writes, truncation+repad) changes mtime or an
     * edge sample and forces full revalidation; only an attacker that rewrites file bytes
     * while preserving size, mtime, and both edge samples escapes detection until restart,
     * which is within the documented residual risk posture for same-user races.
     */
    private fun stampWarmFiles(bundle: Path, manifest: Manifest): Map<String, WarmFileStamp> {
        val result = LinkedHashMap<String, WarmFileStamp>(manifest.files.size + 1)
        result["manifest.json"] = stampWarmFile(bundle.resolve("manifest.json"))
        for (relative in manifest.files.keys) {
            result[relative] = stampWarmFile(safeChild(bundle, relative))
        }
        return result
    }

    private fun stampWarmFile(path: Path): WarmFileStamp {
        FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val size = channel.size()
            val modified = Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).toMillis()
            return WarmFileStamp(size, modified, edgeSample(channel, 0L), edgeSample(channel, maxOf(0L, size - 8L)))
        }
    }

    private fun edgeSample(channel: FileChannel, position: Long): Long {
        val buffer = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        var offset = position
        while (buffer.hasRemaining()) {
            val count = channel.read(buffer, offset)
            if (count <= 0) break
            offset += count
        }
        var value = 0L
        buffer.flip()
        while (buffer.hasRemaining()) value = (value shl 8) or (buffer.get().toLong() and 0xffL)
        return value
    }

    private fun compatible(manifest: Manifest): Boolean =
        manifest.format == FORMAT && manifest.formatMajor == FORMAT_MAJOR &&
            manifest.catalogSchema == CATALOG_SCHEMA && manifest.poolSchema == POOL_SCHEMA &&
            manifest.shardSchema == SHARD_SCHEMA && manifest.querySemantics == QUERY_SEMANTICS &&
            manifest.encoding == ENCODING && manifest.state == "COMPLETE" &&
            manifest.apkSha256.matches(Regex("[0-9a-f]{64}")) &&
            (manifest.toolCompatibility == toolVersion || manifest.toolCompatibility == toolVersionCompatibility())

    private fun validateBaseManifest(bundle: Path, manifest: Manifest, identity: ScopeIdentity): Boolean {
        if (manifest.apkSha256 != identity.sha256 || manifest.apkSize != identity.size || !compatible(manifest)) return false
        return validateManifestFiles(bundle, manifest, null)
    }

    private fun validateManifestFiles(bundle: Path, manifest: Manifest, requestedScope: SqliteIndexStore.Scope?): Boolean {
        fun reject(reason: String): Boolean {
            logger.debug("Rejected V3 bundle {}: {}", bundle.fileName, reason)
            return false
        }
        if (!Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(bundle)) {
            return reject("bundle path is not a safe directory")
        }
        if (requestedScope != null) {
            val required = if (requestedScope == SqliteIndexStore.Scope.REFERENCES_ALL) {
                listOf(
                    SqliteIndexStore.Scope.REFERENCES_METHOD,
                    SqliteIndexStore.Scope.REFERENCES_FIELD,
                    SqliteIndexStore.Scope.REFERENCES_TYPE,
                    SqliteIndexStore.Scope.REFERENCES_ALL,
                )
            } else listOf(requestedScope)
            if (required.any { scope ->
                    val relative = "shards/${scope.fileName}.sqlite"
                    relative !in manifest.files || manifest.files[relative]?.scope != scope.metadataName
                }) return reject("requested scope is missing from manifest")
        }
        val requiredBase = listOf("catalog.sqlite", "pool.bin", "pool.idx", "pool.ngram")
        if (requiredBase.any { it !in manifest.files }) return reject("required base file is missing")
        val countLimits = linkedMapOf(
            "dex_entries" to inputLimits.maxDexEntries.toLong(),
            "classes" to inputLimits.maxClasses.toLong(),
            "methods" to inputLimits.maxMethods.toLong(),
            "fields" to inputLimits.maxFields.toLong(),
            "pool_values" to inputLimits.maxPoolValues,
        )
        for ((name, limit) in countLimits) {
            val count = manifest.counts[name] ?: return reject("manifest count is missing: $name")
            if (count < 0L || count > limit) return reject("manifest count exceeds the configured $name limit")
        }
        try {
            var entries = 0
            val hasSymlink = Files.walk(bundle).use { paths ->
                paths.anyMatch {
                    if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                    Files.isSymbolicLink(it)
                }
            }
            if (hasSymlink) return reject("bundle contains a symlink")
        } catch (error: DexAnalysisFailure) {
            throw error
        } catch (_: Throwable) {
            return reject("bundle contents could not be scanned safely")
        }
        val actualFiles = LinkedHashSet<String>()
        Files.walk(bundle).use { paths ->
            var entries = 0
            paths.forEach { path ->
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
                    val relative = bundle.relativize(path).toString().replace('\\', '/')
                    if (relative != "manifest.json" && !relative.startsWith("leases/")) actualFiles += relative
                }
            }
        }
        if (actualFiles != manifest.files.keys) return reject("manifest file set does not match directory contents")
        val unexpectedMetadata = Files.walk(bundle).use { paths ->
            var entries = 0
            paths.anyMatch { path ->
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) false
                else {
                    val relative = bundle.relativize(path).toString().replace('\\', '/')
                    relative == "build.lease" || relative.startsWith("runs/") || relative.startsWith("runs-") ||
                        (relative.startsWith("leases/") && !relative.endsWith(".lease"))
                }
            }
        }
        if (unexpectedMetadata) return reject("bundle contains unrecognized metadata or temporary files")
        for ((relative, info) in manifest.files) {
            val path = try { safeChild(bundle, relative) } catch (_: Throwable) { return reject("unsafe manifest path '$relative'") }
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) return reject("manifest entry is not a regular file: $relative")
            if (info.bytes < 0L || !info.sha256.matches(Regex("[0-9a-f]{64}"))) return reject("invalid metadata for $relative")
            try {
                if (Files.size(path) != info.bytes || v3Sha256(path) != info.sha256) return reject("size or checksum mismatch for $relative")
            } catch (_: Throwable) { return reject("could not measure $relative") }
            val shardScope = if (relative.startsWith("shards/") && relative.endsWith(".sqlite")) {
                SqliteIndexStore.Scope.entries.firstOrNull { relative == "shards/${it.fileName}.sqlite" }
            } else null
            if (info.scope != null && shardScope == null) return reject("non-shard entry carries scope: $relative")
            if (shardScope != null && info.scope != shardScope.metadataName) return reject("shard scope metadata mismatch: $relative")
            if (shardScope == null && relative !in requiredBase) return reject("unexpected non-shard file: $relative")
        }
        val catalog = bundle.resolve("catalog.sqlite")
        var validatedPoolCount = -1L
        try {
            V3Sqlite.open(catalog, true).use { connection ->
                if (userVersion(connection) != CATALOG_SCHEMA || !catalogComplete(connection, manifest)) return reject("catalog schema or counts are invalid")
            }
            V3PoolReader(bundle.resolve("pool.bin"), bundle.resolve("pool.idx"), validate = false).use { pool ->
                if (pool.valueCount != (manifest.counts["pool_values"] ?: pool.valueCount)) return reject("pool value count is invalid")
                if (!pool.verifyContentHash()) return reject("pool content digest is invalid")
                validatedPoolCount = pool.valueCount
                V3Sqlite.open(catalog, true).use { connection ->
                    if (!catalogPoolIdsInRange(connection, pool.valueCount)) return reject("catalog contains an out-of-range pool ID")
                }
                manifest.files.keys.filter { it.startsWith("shards/") }.forEach { relative ->
                    val shardScope = SqliteIndexStore.Scope.entries.firstOrNull { relative == "shards/${it.fileName}.sqlite" } ?: return reject("unknown shard path: $relative")
                    val info = manifest.files[relative] ?: return reject("shard metadata is missing: $relative")
                    val path = bundle.resolve(relative)
                    if (!validateShard(path, shardScope, manifest.apkSha256, validatedPoolCount, pool)) return reject("shard contents are invalid: $relative")
                    if (info.postingCount != null && info.postingCount != readShardPostingCount(path)) return reject("shard posting count metadata is invalid: $relative")
                    if (info.catalogBacked != false) return reject("shard catalog-backed metadata is invalid: $relative")
                    if (info.logicalUnion != (shardScope == SqliteIndexStore.Scope.REFERENCES_ALL)) return reject("shard logical-union metadata is invalid: $relative")
                }
            }
            if (!validateNgram(bundle.resolve("pool.ngram"))) return reject("pool substring index is invalid")
        } catch (_: Throwable) { return reject("catalog or pool could not be opened") }
        if (requestedScope != null) {
            val required = if (requestedScope == SqliteIndexStore.Scope.REFERENCES_ALL) {
                listOf(
                    SqliteIndexStore.Scope.REFERENCES_METHOD,
                    SqliteIndexStore.Scope.REFERENCES_FIELD,
                    SqliteIndexStore.Scope.REFERENCES_TYPE,
                    SqliteIndexStore.Scope.REFERENCES_ALL,
                )
            } else listOf(requestedScope)
            if (required.any { scope ->
                    val relative = "shards/${scope.fileName}.sqlite"
                    relative !in manifest.files || manifest.files[relative]?.scope != scope.metadataName ||
                        !validateShard(bundle.resolve(relative), scope, manifest.apkSha256, validatedPoolCount)
                }) return reject("requested scope is missing or invalid")
        }
        return true
    }

    private fun validateShard(
        path: Path,
        scope: SqliteIndexStore.Scope,
        sha: String,
        poolValueCount: Long = -1L,
        pool: V3PoolReader? = null,
    ): Boolean = try {
        V3Sqlite.open(path, true).use { connection ->
            if (userVersion(connection) != SHARD_SCHEMA) {
                logger.debug("Rejected V3 shard {}: wrong user_version", path.fileName)
                return false
            }
            if (!sqliteIntegrityValid(connection)) {
                logger.debug("Rejected V3 shard {}: SQLite integrity check failed", path.fileName)
                return false
            }
            connection.prepareStatement("SELECT scope, catalog_schema, pool_schema, posting_encoding, posting_count, complete, completion_marker, content_sha256, logical_union, materialized, catalog_backed FROM shard_meta LIMIT 2").use { statement ->
                statement.executeQuery().use { rows ->
                    if (!rows.next()) {
                        logger.debug("Rejected V3 shard {}: shard_meta row count", path.fileName)
                        return false
                    }
                    val actualScope = rows.getString(1)
                    val actualCatalogSchema = rows.getInt(2)
                    val actualPoolSchema = rows.getInt(3)
                    val actualPostingEncoding = rows.getString(4)
                    val actualComplete = rows.getInt(6)
                    val actualMarker = rows.getString(7)
                    val actualSha = rows.getString(8)
                    val actualLogicalUnion = rows.getInt(9)
                    val actualMaterialized = rows.getInt(10)
                    val actualCatalogBacked = rows.getInt(11)
                    val expected = rows.getLong(5)
                    if (expected < 0L || expected > inputLimits.maxPostingFacts) {
                        logger.debug("Rejected V3 shard {}: posting count exceeds configured limit", path.fileName)
                        return false
                    }
                    if (rows.next()) {
                        logger.debug("Rejected V3 shard {}: shard_meta row count", path.fileName)
                        return false
                    }
                    val expectedMaterialized = if (scope == SqliteIndexStore.Scope.REFERENCES_ALL) 0 else 1
                    val expectedLogicalUnion = if (scope == SqliteIndexStore.Scope.REFERENCES_ALL) 1 else 0
                    if (actualScope != scope.metadataName || actualCatalogSchema != CATALOG_SCHEMA || actualPoolSchema != POOL_SCHEMA || actualPostingEncoding != ENCODING || actualComplete == 0 || actualMarker != COMPLETION_MARKER || actualSha != sha || actualMaterialized != expectedMaterialized || actualCatalogBacked != 0 || actualLogicalUnion != expectedLogicalUnion) {
                        logger.debug("Rejected V3 shard {}: shard_meta values scope={} schema={}/{} encoding={} complete={} marker={} sha={} materialized={} catalog_backed={} logical_union={}", path.fileName, actualScope, actualCatalogSchema, actualPoolSchema, actualPostingEncoding, actualComplete, actualMarker, actualSha, actualMaterialized, actualCatalogBacked, actualLogicalUnion)
                        return false
                    }
                    connection.createStatement().use { countStatement ->
                        countStatement.executeQuery("SELECT COALESCE(SUM(row_count), 0) FROM posting_blocks").use { counts ->
                            val actual = if (counts.next()) counts.getLong(1) else -1L
                            val valid = actual == expected
                            if (!valid) logger.debug("Rejected V3 shard {}: posting count {} != {}", path.fileName, actual, expected)
                            valid && validateShardBlocks(connection, scope, poolValueCount, pool)
                        }
                    }
                }
            }
        }
    } catch (error: Throwable) {
        logger.debug("Rejected V3 shard {}: ${safeMessage(error)}", path.fileName)
        false
    }

    private fun catalogComplete(connection: Connection, manifest: Manifest): Boolean {
        if (!sqliteIntegrityValid(connection)) return false
        val requiredMeta = mapOf(
            "application_magic" to "DEXSCOPE_INDEX_V3",
            "catalog_schema" to CATALOG_SCHEMA.toString(),
            "pool_schema" to POOL_SCHEMA.toString(),
            "query_semantics" to QUERY_SEMANTICS.toString(),
            "apk_sha256" to manifest.apkSha256,
        )
        val metadataValid = requiredMeta.all { (key, expected) ->
            connection.prepareStatement("SELECT value FROM index_meta WHERE key = ?").use { statement ->
                statement.setString(1, key)
                statement.executeQuery().use { rows ->
                    rows.next() && rows.getBytes(1)?.toString(Charsets.UTF_8) == expected && !rows.next()
                }
            }
        }
        if (!metadataValid) return false
        val expected = mapOf("dex_entries" to "dex_files", "classes" to "classes", "methods" to "methods", "fields" to "fields")
        if (!expected.all { (countKey, table) ->
            connection.createStatement().use { statement ->
                statement.executeQuery("SELECT COUNT(*) FROM $table").use { rows -> rows.next() && rows.getLong(1) == (manifest.counts[countKey] ?: -1L) }
            }
        }) return false
        connection.createStatement().use { statement ->
            statement.executeQuery("SELECT COALESCE(SUM(class_count), 0), COALESCE(SUM(method_count), 0), COALESCE(SUM(field_count), 0) FROM dex_files").use { rows ->
                if (!rows.next()) return false
                if (rows.getLong(1) != (manifest.counts["classes"] ?: -1L)) return false
                if (rows.getLong(2) != (manifest.counts["methods"] ?: -1L)) return false
                if (rows.getLong(3) != (manifest.counts["fields"] ?: -1L)) return false
            }
            statement.executeQuery("SELECT COALESCE(SUM(field_count), 0), COALESCE(SUM(method_count), 0) FROM class_counts").use { rows ->
                if (!rows.next()) return false
                if (rows.getLong(1) != (manifest.counts["fields"] ?: -1L)) return false
                if (rows.getLong(2) != (manifest.counts["methods"] ?: -1L)) return false
            }
        }
        return true
    }

    private fun sqliteIntegrityValid(connection: Connection): Boolean {
        connection.createStatement().use { statement ->
            statement.executeQuery("PRAGMA integrity_check").use { rows ->
                if (!rows.next() || rows.getString(1) != "ok") return false
            }
            statement.executeQuery("PRAGMA foreign_key_check").use { rows ->
                if (rows.next()) return false
            }
        }
        return true
    }

    private fun catalogPoolIdsInRange(connection: Connection, valueCount: Long): Boolean {
        val columns = listOf(
            "dex_files:name_value_id",
            "classes:descriptor_value_id",
            "classes:superclass_value_id",
            "classes:source_file_value_id",
            "class_interfaces:interface_value_id",
            "methods:name_value_id",
            "methods:signature_value_id",
            "fields:name_value_id",
            "fields:type_value_id",
            "fields:compact_initial_value_id",
        )
        return columns.all { specification ->
            val table = specification.substringBefore(':')
            val column = specification.substringAfter(':')
            connection.prepareStatement("SELECT COUNT(*) FROM $table WHERE $column IS NOT NULL AND ($column < 1 OR $column > ?)").use { statement ->
                statement.setLong(1, valueCount)
                statement.executeQuery().use { rows -> rows.next() && rows.getLong(1) == 0L }
            }
        }
    }

    private data class ValidatedPostingOrder(
        val methodId: Long,
        val codeOffset: Int,
        val instructionIndex: Int,
        val ordinal: Int,
    )

    private fun validateShardBlocks(connection: Connection, scope: SqliteIndexStore.Scope, poolValueCount: Long, pool: V3PoolReader?): Boolean {
        val allowedKeyKinds = when {
            scope.anchorKind() != null -> setOf(scope.anchorKind()!!.ordinal)
            scope.referenceKinds().isNotEmpty() -> scope.referenceKinds().map { it.ordinal }.toSet()
            scope == SqliteIndexStore.Scope.CLASS_HEADERS -> setOf(0, 1, 2)
            scope == SqliteIndexStore.Scope.CLASS_MEMBERS -> setOf(0, 1)
            else -> emptySet()
        }
        val reference = scope.referenceKinds().isNotEmpty()
        var previousKeyKind = -1
        var previousValueId = -1L
        var expectedBlock = 0
        var previousBlockLast: ValidatedPostingOrder? = null
        connection.prepareStatement(
            "SELECT key_kind, value_id, block_no, first_order, last_order, row_count, payload FROM posting_blocks ORDER BY key_kind, value_id, block_no",
        ).use { statement ->
            statement.executeQuery().use { rows ->
                while (rows.next()) {
                    val keyKind = rows.getInt(1)
                    val valueId = rows.getLong(2)
                    val blockNo = rows.getInt(3)
                    val firstOrder = decodePostingOrder(rows.getBytes(4)) ?: return false
                    val lastOrder = decodePostingOrder(rows.getBytes(5)) ?: return false
                    val rowCount = rows.getInt(6)
                    val payload = rows.getBytes(7) ?: return false
                    if (keyKind !in allowedKeyKinds || valueId < 1L || (poolValueCount >= 0L && valueId > poolValueCount)) return false
                    if (pool != null && pool.entry(valueId).kind != expectedPoolKind(scope, keyKind)) return false
                    if (rowCount !in 1..MAX_RUN_RECORDS) return false
                    if (keyKind == previousKeyKind && valueId == previousValueId) {
                        if (blockNo != expectedBlock) return false
                    } else {
                        if (blockNo != 0) return false
                        previousKeyKind = keyKind
                        previousValueId = valueId
                        previousBlockLast = null
                    }
                    val decoded = decodePostingPayloadForValidation(payload, rowCount, reference) ?: return false
                    if (decoded.first != firstOrder || decoded.second != lastOrder) return false
                    if (previousBlockLast != null && comparePostingOrder(previousBlockLast!!, decoded.first) >= 0) return false
                    previousBlockLast = decoded.second
                    expectedBlock = blockNo + 1
                }
            }
        }
        return true
    }

    private fun expectedPoolKind(scope: SqliteIndexStore.Scope, keyKind: Int): V3ValueKind? = when (scope) {
        SqliteIndexStore.Scope.CLASS_HEADERS -> when (keyKind) {
            0 -> V3ValueKind.CLASS_DESCRIPTOR
            1 -> V3ValueKind.SUPERCLASS_DESCRIPTOR
            2 -> V3ValueKind.INTERFACE_DESCRIPTOR
            else -> null
        }
        SqliteIndexStore.Scope.CLASS_MEMBERS -> V3ValueKind.CLASS_DESCRIPTOR
        SqliteIndexStore.Scope.ANCHORS_STRING -> V3ValueKind.STRING_ANCHOR
        SqliteIndexStore.Scope.ANCHORS_TYPE -> V3ValueKind.TYPE_ANCHOR
        SqliteIndexStore.Scope.ANCHORS_METHOD -> V3ValueKind.METHOD_ANCHOR
        SqliteIndexStore.Scope.ANCHORS_INTEGER -> V3ValueKind.INTEGER_ANCHOR
        SqliteIndexStore.Scope.REFERENCES_METHOD -> V3ValueKind.METHOD_REFERENCE
        SqliteIndexStore.Scope.REFERENCES_FIELD -> V3ValueKind.FIELD_REFERENCE
        SqliteIndexStore.Scope.REFERENCES_TYPE -> V3ValueKind.TYPE_REFERENCE
        SqliteIndexStore.Scope.REFERENCES_ALL -> null
    }

    private fun decodePostingOrder(bytes: ByteArray?): ValidatedPostingOrder? {
        if (bytes == null) return null
        return try {
        var position = 0
        fun read(): Long {
            val decoded = V3Varint.readUnsigned(bytes, position)
            position = decoded.second
            return decoded.first
        }
        val result = ValidatedPostingOrder(
            methodId = read(),
            codeOffset = Math.toIntExact(read()),
            instructionIndex = Math.toIntExact(read()),
            ordinal = Math.toIntExact(read()),
        )
        if (result.methodId <= 0L || result.codeOffset < 0 || result.instructionIndex < 0 || result.ordinal < 0) null
        else if (position != bytes.size) null else result
    } catch (_: Throwable) {
        null
        }
    }

    private fun decodePostingPayloadForValidation(
        payload: ByteArray,
        rowCount: Int,
        reference: Boolean,
    ): Pair<ValidatedPostingOrder, ValidatedPostingOrder>? {
        return try {
        var position = 0
        var methodId = 0L
        var offset = 0
        var instruction = 0
        var ordinal = 0
        var previousLine = 0
        var first: ValidatedPostingOrder? = null
        var last: ValidatedPostingOrder? = null
        var previous: ValidatedPostingOrder? = null
        repeat(rowCount) { index ->
            fun read(): Long {
                val decoded = V3Varint.readUnsigned(payload, position)
                position = decoded.second
                return decoded.first
            }
            val previousMethodId = methodId
            methodId = if (index == 0) read() else Math.addExact(methodId, read())
            if (methodId <= 0L) return null
            val methodChanged = index == 0 || methodId != previousMethodId
            offset = if (methodChanged) Math.toIntExact(read()) else Math.addExact(offset, Math.toIntExact(read()))
            instruction = if (methodChanged) Math.toIntExact(read()) else Math.addExact(instruction, Math.toIntExact(read()))
            ordinal = if (methodChanged) Math.toIntExact(read()) else Math.addExact(ordinal, Math.toIntExact(read()))
            val opcode = Math.toIntExact(read())
            if (offset < 0 || instruction < 0 || ordinal < 0 || opcode !in 0..255) return null
            val order = ValidatedPostingOrder(methodId, offset, instruction, ordinal)
            if (previous != null && comparePostingOrder(previous!!, order) >= 0) return null
            if (first == null) first = order
            last = order
            previous = order
            if (reference) {
                if (methodChanged) previousLine = 0
                val encoded = read()
                if (encoded != 0L) {
                    val delta = Math.toIntExact(V3Varint.unZigZag(encoded - 1L))
                    previousLine = if (methodChanged) delta else Math.addExact(previousLine, delta)
                }
            }
        }
        if (position != payload.size || first == null || last == null) null else first!! to last!!
    } catch (_: Throwable) {
        null
        }
    }

    private fun comparePostingOrder(left: ValidatedPostingOrder, right: ValidatedPostingOrder): Int {
        val method = left.methodId.compareTo(right.methodId)
        if (method != 0) return method
        val offset = left.codeOffset.compareTo(right.codeOffset)
        if (offset != 0) return offset
        val instruction = left.instructionIndex.compareTo(right.instructionIndex)
        return if (instruction != 0) instruction else left.ordinal.compareTo(right.ordinal)
    }

    private fun validateNgram(path: Path): Boolean {
        return try {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return false
            FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                if (channel.size() != V3PoolCodec.NGRAM_HEADER_BYTES.toLong()) return false
                val header = ByteBuffer.allocate(V3PoolCodec.NGRAM_HEADER_BYTES).order(ByteOrder.BIG_ENDIAN)
                var position = 0L
            while (header.hasRemaining()) {
                val count = channel.read(header, position)
                if (count < 0) return false
                if (count == 0) return false
                position += count
            }
                header.flip()
                val magic = ByteArray(V3PoolCodec.NGRAM_MAGIC.size)
                header.get(magic)
                magic.contentEquals(V3PoolCodec.NGRAM_MAGIC) &&
                    header.int == POOL_SCHEMA &&
                    header.int == 3 &&
                    header.long == 0L
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun userVersion(connection: Connection): Int = connection.createStatement().use { statement ->
        statement.executeQuery("PRAGMA user_version").use { rows ->
            if (!rows.next()) throw SQLException("PRAGMA user_version returned no row")
            rows.getInt(1)
        }
    }

    private fun readManifest(path: Path): Manifest? {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) return null
        return try {
            val root = mapper.readTree(readBoundedFile(path, MAX_MANIFEST_BYTES))
            if (!root.isObject) return null
            if (root.size() > 16) return null
            val allowedRootFields = setOf(
                "format", "format_major", "catalog_schema", "pool_schema", "shard_schema",
                "query_semantics", "encoding", "tool_compatibility", "apk_sha256", "apk_size",
                "apk_path_at_build", "created_at", "counts", "files", "state",
            )
            val rootFields = root.fieldNames()
            while (rootFields.hasNext()) if (rootFields.next() !in allowedRootFields) return null
            val filesNode = root["files"] ?: return null
            if (!filesNode.isObject || filesNode.size() > MAX_MANIFEST_FILES) return null
            val files = LinkedHashMap<String, ManifestFile>()
            val fileFields = filesNode.fields()
            while (fileFields.hasNext()) {
                val entry = fileFields.next()
                val name = entry.key
                val node = entry.value
                if (name.length > 256 || node.size() > 8) return null
                if (!node.isObject) throw IOException("manifest file entry is not an object")
                val bytes = node.longValue("bytes") ?: throw IOException("manifest file size is missing")
                val sha = node.textValue("sha256") ?: throw IOException("manifest file checksum is missing")
                if (bytes < 0L || sha.length > 64) return null
                files[name] = ManifestFile(
                    bytes = bytes,
                    sha256 = sha,
                    scope = node.boundedTextValue("scope", 128),
                    postingCount = node.longValue("posting_count")?.also { if (it < 0L) throw IOException("manifest posting count is negative") },
                    catalogBacked = node.booleanValue("catalog_backed"),
                    logicalUnion = node.booleanValue("logical_union"),
                )
            }
            val countsNode = root["counts"] ?: return null
            if (!countsNode.isObject || countsNode.size() > MAX_MANIFEST_COUNTS) return null
            val counts = LinkedHashMap<String, Long>()
            val countFields = countsNode.fields()
            while (countFields.hasNext()) {
                val entry = countFields.next()
                if (entry.key.length > 64) return null
                val value = entry.value.longValue()
                if (!entry.value.isIntegralNumber || value < 0L) return null
                counts[entry.key] = value
            }
            val createdAt = root.boundedTextValue("created_at", 64) ?: return null
            Instant.parse(createdAt)
            val apkSize = root.longValue("apk_size") ?: return null
            if (apkSize < 0L) return null
            Manifest(
                format = root.boundedTextValue("format", 128) ?: return null,
                formatMajor = root.intValue("format_major") ?: return null,
                catalogSchema = root.intValue("catalog_schema") ?: return null,
                poolSchema = root.intValue("pool_schema") ?: return null,
                shardSchema = root.intValue("shard_schema") ?: return null,
                querySemantics = root.intValue("query_semantics") ?: return null,
                encoding = root.boundedTextValue("encoding", 128) ?: return null,
                toolCompatibility = root.boundedTextValue("tool_compatibility", 128) ?: return null,
                apkSha256 = root.boundedTextValue("apk_sha256", 64) ?: return null,
                apkSize = apkSize,
                apkPathAtBuild = root.boundedTextValue("apk_path_at_build", MAX_MANIFEST_STRING_LENGTH) ?: return null,
                createdAt = createdAt,
                counts = counts,
                files = files,
                state = root.boundedTextValue("state", 64) ?: return null,
            )
        } catch (_: Throwable) { null }
    }

    private fun readBoundedFile(path: Path, maximumBytes: Long): ByteArray {
        val initialSize = Files.size(path)
        if (initialSize !in 1L..maximumBytes) throw IOException("file exceeds the bounded V3 metadata size")
        val output = ByteArrayOutputStream(minOf(initialSize, 64L * 1024L).toInt())
        Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (output.size().toLong() > maximumBytes - count) throw IOException("file exceeds the bounded V3 metadata size")
                output.write(buffer, 0, count)
            }
        }
        return output.toByteArray()
    }

    private fun safeChild(root: Path, relative: String): Path {
        val path = Path.of(relative)
        require(!path.isAbsolute && path.none { it.toString() == ".." })
        val resolved = root.resolve(path).normalize()
        require(resolved.startsWith(root))
        return resolved
    }

    private fun JsonNode.textValue(name: String): String? = get(name)?.takeIf { it.isTextual }?.textValue()
    private fun JsonNode.boundedTextValue(name: String, maximumLength: Int): String? = get(name)?.takeIf { it.isTextual && it.textValue().length <= maximumLength }?.textValue()
    private fun JsonNode.intValue(name: String): Int? = get(name)?.takeIf { it.canConvertToInt() }?.intValue()
    private fun JsonNode.longValue(name: String): Long? = get(name)?.takeIf { it.isIntegralNumber }?.longValue()
    private fun JsonNode.booleanValue(name: String): Boolean? = get(name)?.takeIf { it.isBoolean }?.booleanValue()

    private fun readBaseModel(bundle: Path): BaseModel {
        val pool = V3PoolReader(bundle.resolve("pool.bin"), bundle.resolve("pool.idx"))
        try {
            val dexEntries = ArrayList<DexInfo>()
            val classes = ArrayList<ClassKey>()
            val classIds = LinkedHashMap<String, Long>()
            val methodIds = LinkedHashMap<String, Long>()
            val fieldIds = LinkedHashMap<String, Long>()
            V3Sqlite.open(bundle.resolve("catalog.sqlite"), true).use { connection ->
                connection.createStatement().use { statement ->
                    statement.executeQuery("SELECT dex_id, dex_ordinal, name_value_id, byte_size, dex_sha256, class_count, method_count, field_count FROM dex_files ORDER BY dex_ordinal").use { rows ->
                        while (rows.next()) {
                            if (dexEntries.size >= inputLimits.maxDexEntries) {
                                inputLimit("DEX entries", inputLimits.maxDexEntries.toLong(), dexEntries.size.toLong() + 1L)
                            }
                            val classCount = rows.getInt(6)
                            val methodCount = rows.getInt(7)
                            val fieldCount = rows.getInt(8)
                            if (classCount < 0 || classCount > inputLimits.maxClasses) inputLimit("classes", inputLimits.maxClasses.toLong(), classCount.toLong())
                            if (methodCount < 0 || methodCount > inputLimits.maxMethods) inputLimit("methods", inputLimits.maxMethods.toLong(), methodCount.toLong())
                            if (fieldCount < 0 || fieldCount > inputLimits.maxFields) inputLimit("fields", inputLimits.maxFields.toLong(), fieldCount.toLong())
                            dexEntries += DexInfo(
                                ordinal = rows.getInt(2),
                                name = pool.text(rows.getLong(3)),
                                byteSize = rows.getLong(4),
                                sha256 = rows.getBytes(5),
                                classCount = classCount,
                                methodCount = methodCount,
                                fieldCount = fieldCount,
                            )
                        }
                    }
                }
                connection.createStatement().use { statement ->
                    statement.executeQuery("SELECT c.class_id, d.name_value_id, c.class_def_index, c.descriptor_value_id, cc.field_count, cc.method_count FROM classes c JOIN dex_files d ON d.dex_id = c.dex_id JOIN class_counts cc ON cc.class_id = c.class_id ORDER BY c.class_order").use { rows ->
                        while (rows.next()) {
                            if (classes.size >= inputLimits.maxClasses) {
                                inputLimit("classes", inputLimits.maxClasses.toLong(), classes.size.toLong() + 1L)
                            }
                            val fieldCount = rows.getInt(5)
                            val methodCount = rows.getInt(6)
                            if (fieldCount < 0 || fieldCount > inputLimits.maxFieldsPerClass) inputLimit("fields per class", inputLimits.maxFieldsPerClass.toLong(), fieldCount.toLong())
                            if (methodCount < 0 || methodCount > inputLimits.maxMethodsPerClass) inputLimit("methods per class", inputLimits.maxMethodsPerClass.toLong(), methodCount.toLong())
                            val classId = rows.getLong(1)
                            val dexName = pool.text(rows.getLong(2))
                            val classDefIndex = rows.getInt(3)
                            val descriptor = pool.text(rows.getLong(4))
                            classes += ClassKey(dexEntries.first { it.name == dexName }.ordinal, dexName, classDefIndex, descriptor, fieldCount, methodCount, classId)
                            classIds[locationKey(dexName, classDefIndex)] = classId
                        }
                    }
                }
                connection.createStatement().use { statement ->
                    statement.executeQuery("SELECT m.method_id, m.class_id, m.signature_value_id FROM methods m ORDER BY m.method_id").use { rows ->
                        while (rows.next()) {
                            if (methodIds.size >= inputLimits.maxMethods) {
                                inputLimit("methods", inputLimits.maxMethods.toLong(), methodIds.size.toLong() + 1L)
                            }
                            methodIds["${rows.getLong(2)}\u0000${pool.text(rows.getLong(3))}"] = rows.getLong(1)
                        }
                    }
                }
                connection.createStatement().use { statement ->
                    statement.executeQuery("SELECT f.field_id, f.class_id, f.name_value_id, f.type_value_id FROM fields f ORDER BY f.field_id").use { rows ->
                        while (rows.next()) {
                            if (fieldIds.size >= inputLimits.maxFields) {
                                inputLimit("fields", inputLimits.maxFields.toLong(), fieldIds.size.toLong() + 1L)
                            }
                            fieldIds["${rows.getLong(2)}\u0000${pool.text(rows.getLong(3))}:${pool.text(rows.getLong(4))}"] = rows.getLong(1)
                        }
                    }
                }
            }
            return BaseModel(
                dexEntries = dexEntries,
                classes = classes,
                classIds = classIds,
                methodIds = methodIds,
                fieldIds = fieldIds,
                classCount = classes.size.toLong(),
                methodCount = methodIds.size.toLong(),
                fieldCount = fieldIds.size.toLong(),
            )
        } finally {
            pool.close()
        }
    }

    private fun scopeUsable(identity: ScopeIdentity, scope: SqliteIndexStore.Scope): Boolean =
        tryReadUsableManifest(bundlePath(identity.sha256), identity, scope) != null

    private fun postingCount(bundle: Path, scope: SqliteIndexStore.Scope): Long {
        val manifest = readManifest(bundle.resolve("manifest.json")) ?: return 0
        return manifest.files["shards/${scope.fileName}.sqlite"]?.postingCount ?: 0L
    }

    private fun tryAcquireReadLease(bundle: Path, sha: String, generation: String): ReadLease? {
        val leases = bundle.resolve("leases")
        return try {
            ensureDirectory(leases)
            var attempts = 0
            while (attempts++ < 8) {
                val path = leases.resolve("${ProcessHandle.current().pid()}-${UUID.randomUUID()}.lease")
                try {
                    V3IndexFilePermissions.createPrivateFile(path)
                    val channel = FileChannel.open(
                        path,
                        StandardOpenOption.READ,
                        StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS,
                    )
                    try {
                        V3IndexFilePermissions.restrict(path, false)
                        val lock = channel.tryLock(0L, Long.MAX_VALUE, true)
                        if (lock == null) {
                            channel.close()
                            Files.deleteIfExists(path)
                            return null
                        }
                        val now = v3Now()
                        val start = ProcessHandle.current().info().startInstant().orElse(Instant.EPOCH)
                        return ReadLease(path, channel, lock, sha, generation, start.toEpochMilli(), now)
                    } catch (error: Throwable) {
                        try { channel.close() } catch (_: IOException) { }
                        Files.deleteIfExists(path)
                        throw error
                    }
                } catch (_: java.nio.file.FileAlreadyExistsException) {
                    continue
                }
            }
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun tryAcquireBundleReadLock(bundle: Path): BundleReadLock? {
        if (!Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS)) return null
        val sha = bundle.fileName.toString()
        val path = bundlesRoot.resolve("$sha.gc.lock")
        return try {
            touchPrivate(path)
            val channel = FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
            val lock = try {
                channel.tryLock(0L, Long.MAX_VALUE, true)
            } catch (_: OverlappingFileLockException) {
                null
            }
            if (lock == null) {
                channel.close()
                null
            } else {
                BundleReadLock(channel, lock)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private class BundleReadLock(
        private val channel: FileChannel,
        private val lock: FileLock,
    ) : AutoCloseable {
        override fun close() {
            try { lock.release() } catch (_: IOException) { }
            try { channel.close() } catch (_: IOException) { }
        }
    }

    internal class ReadLease(
        private val path: Path,
        private val channel: FileChannel,
        private val lock: FileLock,
        private val sha: String,
        private val generation: String,
        private val processStartEpochMs: Long,
        private val startedEpochMs: Long,
    ) : AutoCloseable {
        private val closed = AtomicBoolean(false)
        private val heartbeatExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "dexscope-v3-read-lease-heartbeat").apply { isDaemon = true }
        }

        init {
            writeHeartbeat(force = true)
            heartbeatExecutor.scheduleWithFixedDelay({ writeHeartbeat() }, LEASE_HEARTBEAT_MILLIS, LEASE_HEARTBEAT_MILLIS, TimeUnit.MILLISECONDS)
        }

        private fun writeHeartbeat(force: Boolean = false) {
            if (closed.get()) return
            try {
                val payload = """{"content_sha256":"$sha","bundle_generation":"$generation","pid":${ProcessHandle.current().pid()},"process_start_epoch_ms":$processStartEpochMs,"started_epoch_ms":$startedEpochMs,"heartbeat_epoch_ms":${v3Now()}}"""
                val bytes = payload.toByteArray(Charsets.UTF_8)
                synchronized(channel) {
                    if (closed.get()) return
                    channel.position(0L)
                    channel.truncate(0L)
                    writeV3Fully(channel, ByteBuffer.wrap(bytes))
                    if (force) channel.force(false)
                }
            } catch (_: Throwable) {
            }
        }

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            heartbeatExecutor.shutdownNow()
            try { lock.release() } catch (_: IOException) { }
            try { channel.close() } catch (_: IOException) { }
            try { Files.deleteIfExists(path) } catch (_: IOException) { }
        }
    }

    internal class Reader(
        private val bundle: Path,
        private val scope: SqliteIndexStore.Scope,
        private val manifest: Manifest,
        private val lease: ReadLease,
    ) : AutoCloseable {
        data class ClassRecord(
            val classId: Long,
            val descriptor: String,
            val dexEntry: String,
            val accessFlags: Int,
            val superclass: String?,
            val sourceFile: String?,
            val interfaces: List<String>,
            val fieldCount: Int,
            val methodCount: Int,
        )

        data class FieldRecord(
            val fieldId: Long,
            val classId: Long,
            val name: String,
            val type: String,
            val accessFlags: Int,
            val isStatic: Boolean,
            val compactInitialValue: String?,
        )

        data class MethodRecord(
            val methodId: Long,
            val classId: Long,
            val name: String,
            val signature: String,
            val accessFlags: Int,
            val registerCount: Int?,
            val instructionCount: Int?,
            val codeUnits: Int?,
            val hasImplementation: Boolean,
            val isDirect: Boolean,
        )

        data class AnchorRecord(
            val kind: AnchorKind,
            val value: String,
            val classDescriptor: String,
            val method: String,
            val methodId: Long,
            val codeOffset: Int,
            val instructionIndex: Int,
            val opcode: String,
            val methodAccessFlags: Int,
            val anchorOrdinal: Int,
        )

        data class ReferenceRecord(
            val kind: ReferenceKind,
            val symbol: String,
            val enclosingClass: String,
            val enclosingMethod: String,
            val enclosingMethodAccessFlags: Int,
            val opcode: String,
            val codeOffset: Int,
            val instructionIndex: Int,
            val sourceLine: Int?,
            val methodId: Long,
        )

        data class AnchorPage(val matches: List<AnchorRecord>, val hasMore: Boolean, val cursorValid: Boolean)
        data class ReferencePage(val matches: List<ReferenceRecord>, val totalCount: Long)

        private data class MethodLookup(
            val methodId: Long,
            val classId: Long,
            val descriptor: String,
            val signature: String,
            val accessFlags: Int,
        )

        private data class Posting(
            val valueId: Long,
            val methodId: Long,
            val codeOffset: Int,
            val instructionIndex: Int,
            val ordinal: Int,
            val opcodeValue: Int,
            val sourceLine: Int?,
            val referenceKind: ReferenceKind?,
        )

        private data class PostingCursor(val values: List<Posting>, var index: Int = 0) {
            fun current(): Posting = values[index]
            fun advance(): Boolean { index++; return index < values.size }
            fun skipTo(predicate: (Posting) -> Boolean): Boolean {
                while (index < values.size && !predicate(values[index])) index++
                return index < values.size
            }
        }

        private data class ReferenceCandidate(val kind: ReferenceKind, val valueId: Long, val symbol: String, val connection: Connection)

        private val catalog = V3Sqlite.open(bundle.resolve("catalog.sqlite"), true)
        private val pool = V3PoolReader(bundle.resolve("pool.bin"), bundle.resolve("pool.idx"))
        private val shardConnections = ArrayList<Pair<SqliteIndexStore.Scope, Connection>>()
        private val methodCache = object : LinkedHashMap<Long, MethodLookup>(8192, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, MethodLookup>?): Boolean = size > 8192
        }
        private var closed = false

        init {
            try {
                val scopes = if (scope == SqliteIndexStore.Scope.REFERENCES_ALL) {
                    listOf(SqliteIndexStore.Scope.REFERENCES_METHOD, SqliteIndexStore.Scope.REFERENCES_FIELD, SqliteIndexStore.Scope.REFERENCES_TYPE)
                } else listOf(scope)
                scopes.forEach { shardScope -> shardConnections += shardScope to V3Sqlite.open(bundle.resolve("shards/${shardScope.fileName}.sqlite"), true) }
            } catch (error: Throwable) {
                try { catalog.close() } catch (_: SQLException) { }
                try { pool.close() } catch (_: Throwable) { }
                shardConnections.forEach { try { it.second.close() } catch (_: SQLException) { } }
                throw error
            }
        }

        private val cachedDexNames by lazy {
            val map = HashMap<Int, String>()
            catalog.createStatement().use { stmt ->
                stmt.executeQuery("SELECT dex_id, name_value_id FROM dex_files").use { rows ->
                    while (rows.next()) {
                        map[rows.getInt(1)] = pool.text(rows.getLong(2))
                    }
                }
            }
            map
        }

        fun forEachClass(consumer: (ClassRecord) -> Unit) {
            val dexNames = cachedDexNames
            val sql = """
                SELECT c.class_id, c.descriptor_value_id, c.dex_id, c.access_flags,
                       c.superclass_value_id, c.source_file_value_id,
                       cc.field_count, cc.method_count, ci.interface_value_id
                FROM classes c
                JOIN class_counts cc ON cc.class_id = c.class_id
                LEFT JOIN class_interfaces ci ON ci.class_id = c.class_id
                ORDER BY c.class_order, ci.interface_order
            """.trimIndent()
            catalog.prepareStatement(sql).use { statement ->
                statement.executeQuery().use { rows -> readGroupedClasses(rows, dexNames, consumer) }
            }
        }

        fun classesByDescriptor(descriptor: String): List<ClassRecord> {
            val ids = V3PoolCodec.descriptorAliases(descriptor).mapNotNull { alias ->
                pool.findExact(V3PoolKey(V3ValueKind.CLASS_DESCRIPTOR, alias.toByteArray(Charsets.UTF_8)))
            }.distinct()
            if (ids.isEmpty()) return emptyList()
            val dexNames = cachedDexNames
            val placeholders = ids.joinToString(",") { "?" }
            val result = ArrayList<ClassRecord>()
            catalog.prepareStatement(
                """
                SELECT c.class_id, c.descriptor_value_id, c.dex_id, c.access_flags,
                       c.superclass_value_id, c.source_file_value_id,
                       cc.field_count, cc.method_count, ci.interface_value_id
                FROM classes c
                JOIN class_counts cc ON cc.class_id = c.class_id
                LEFT JOIN class_interfaces ci ON ci.class_id = c.class_id
                WHERE c.descriptor_value_id IN ($placeholders)
                ORDER BY c.class_order, ci.interface_order
                """.trimIndent(),
            ).use { statement ->
                ids.forEachIndexed { index, id -> statement.setLong(index + 1, id) }
                statement.executeQuery().use { rows -> readGroupedClasses(rows, dexNames, result::add) }
            }
            return result
        }

        fun fieldsForClass(classId: Long): List<FieldRecord> {
            val result = ArrayList<FieldRecord>()
            catalog.prepareStatement("SELECT field_id, class_id, name_value_id, type_value_id, access_flags, is_static, compact_initial_value_id FROM fields WHERE class_id = ?").use { statement ->
                statement.setLong(1, classId)
                statement.executeQuery().use { rows ->
                    while (rows.next()) {
                        result += FieldRecord(
                            fieldId = rows.getLong(1),
                            classId = rows.getLong(2),
                            name = pool.text(rows.getLong(3)),
                            type = pool.text(rows.getLong(4)),
                            accessFlags = rows.getInt(5),
                            isStatic = rows.getInt(6) != 0,
                            compactInitialValue = rows.getLong(7).takeIf { !rows.wasNull() }?.let(pool::text),
                        )
                    }
                }
            }
            return result.sortedWith(compareByDescending<FieldRecord> { it.isStatic }.thenWithText { it.name }.thenWithText { it.type }.thenBy { it.fieldId })
        }

        fun methodsForClass(classId: Long): List<MethodRecord> {
            val result = ArrayList<MethodRecord>()
            catalog.prepareStatement("SELECT method_id, class_id, name_value_id, signature_value_id, access_flags, register_count, instruction_count, code_units, has_implementation, is_direct FROM methods WHERE class_id = ?").use { statement ->
                statement.setLong(1, classId)
                statement.executeQuery().use { rows ->
                    while (rows.next()) {
                        result += MethodRecord(
                            methodId = rows.getLong(1),
                            classId = rows.getLong(2),
                            name = pool.text(rows.getLong(3)),
                            signature = pool.text(rows.getLong(4)),
                            accessFlags = rows.getInt(5),
                            registerCount = nullableInt(rows, 6),
                            instructionCount = nullableInt(rows, 7),
                            codeUnits = nullableInt(rows, 8),
                            hasImplementation = rows.getInt(9) != 0,
                            isDirect = rows.getInt(10) != 0,
                        )
                    }
                }
            }
            return result.sortedWith(compareByDescending<MethodRecord> { it.isDirect }.thenWithText { it.signature }.thenBy { it.methodId })
        }

        fun forEachAnchor(kind: AnchorKind, anchor: String, packagePrefix: String?, consumer: (AnchorRecord) -> Unit) {
            check(scope.anchorKind() == kind) { "V3 anchor reader scope does not match $kind" }
            mergeAnchors(kind, anchor, packagePrefix) { row ->
                consumer(row)
                true
            }
        }

        fun anchorPage(kind: AnchorKind, anchor: String, packagePrefix: String?, cursor: Int, limit: Int): AnchorPage {
            check(scope.anchorKind() == kind) { "V3 anchor reader scope does not match $kind" }
            if (cursor < 0) return AnchorPage(emptyList(), false, false)
            val matches = ArrayList<AnchorRecord>(limit)
            var hasMore = false
            var available = 0
            mergeAnchors(kind, anchor, packagePrefix) { row ->
                available++
                if (available <= cursor) return@mergeAnchors true
                if (matches.size < limit) {
                    matches += row
                    true
                } else {
                    hasMore = true
                    false
                }
            }
            val valid = cursor == 0 || available >= cursor
            return AnchorPage(matches, hasMore, valid)
        }

        fun forEachContainingStringAnchor(value: String, packagePrefix: String?, consumer: (AnchorRecord) -> Unit) {
            check(scope == SqliteIndexStore.Scope.ANCHORS_STRING) { "V3 string anchor reader scope required" }
            mergeAnchors(AnchorKind.STRING, value, packagePrefix, contains = true) { row ->
                consumer(row)
                true
            }
        }

        fun forEachIncomingReference(target: ResolvedTarget, requestedKind: FindReferences.Kind, consumer: (ReferenceRecord) -> Unit) {
            incomingReferences(target, requestedKind, null, OpcodeFilter.none(), consumer)
        }

        fun incomingReferencePage(target: ResolvedTarget, requestedKind: FindReferences.Kind, packageFilter: String?, opcodeFilter: OpcodeFilter, offset: Int, limit: Int): ReferencePage {
            var total = 0L
            val rows = ArrayList<ReferenceRecord>(limit)
            incomingReferences(target, requestedKind, packageFilter, opcodeFilter) { row ->
                val resultIndex = total
                total = Math.addExact(total, 1L)
                if (resultIndex >= offset.toLong() && rows.size < limit) rows += row
            }
            return ReferencePage(rows, total)
        }

        fun forEachOutgoingReference(classId: Long, methodId: Long?, methodName: String?, consumer: (ReferenceRecord) -> Unit) {
            val methodIds = outgoingMethodIds(classId, methodId, methodName)
            if (methodIds.isEmpty()) return
            val cursors = allReferenceCursors(methodIds)
            val queue = PriorityQueue<PostingCursor> { left, right ->
                val a = left.current()
                val b = right.current()
                val method = a.methodId.compareTo(b.methodId)
                if (method != 0) method else {
                    val offset = a.codeOffset.compareTo(b.codeOffset)
                    if (offset != 0) offset else a.instructionIndex.compareTo(b.instructionIndex)
                }
            }
            val matchesMethod = { posting: Posting -> posting.methodId in methodIds }
            cursors.filter { it.skipTo(matchesMethod) }.forEach(queue::add)
            while (queue.isNotEmpty()) {
                val cursor = queue.remove()
                consumer(referenceRecord(cursor.current()))
                if (cursor.advance() && cursor.skipTo(matchesMethod)) queue += cursor
            }
        }

        private fun outgoingMethodIds(classId: Long, methodId: Long?, methodName: String?): Set<Long> {
            if (methodId != null) return setOf(methodId)
            val result = LinkedHashSet<Long>()
            catalog.prepareStatement("SELECT method_id, signature_value_id FROM methods WHERE class_id = ? ORDER BY method_id").use { statement ->
                statement.setLong(1, classId)
                statement.executeQuery().use { rows ->
                    while (rows.next()) {
                        val signature = pool.text(rows.getLong(2))
                        if (methodName == null || signature.substringBefore('(') == methodName) result += rows.getLong(1)
                    }
                }
            }
            return result
        }

        private fun readGroupedClasses(
            rows: ResultSet,
            dexNames: Map<Int, String>? = null,
            consumer: (ClassRecord) -> Unit,
        ) {
            var currentId: Long? = null
            var descriptor = ""
            var dexEntry = ""
            var accessFlags = 0
            var superclass: String? = null
            var source: String? = null
            var fieldCount = 0
            var methodCount = 0
            var interfaces = ArrayList<String>()
            fun emit() {
                currentId ?: return
                consumer(ClassRecord(currentId!!, descriptor, dexEntry, accessFlags, superclass, source, interfaces.toList(), fieldCount, methodCount))
            }
            while (rows.next()) {
                val id = rows.getLong(1)
                if (currentId != null && currentId != id) {
                    emit()
                    interfaces = ArrayList()
                }
                if (currentId == null || currentId != id) {
                    currentId = id
                    descriptor = pool.text(rows.getLong(2))
                    dexEntry = dexNames?.get(rows.getInt(3)) ?: pool.text(rows.getLong(3))
                    accessFlags = rows.getInt(4)
                    superclass = rows.getLong(5).takeIf { !rows.wasNull() }?.let(pool::text)
                    source = rows.getLong(6).takeIf { !rows.wasNull() }?.let(pool::text)
                    fieldCount = rows.getInt(7)
                    methodCount = rows.getInt(8)
                }
                rows.getLong(9).takeIf { !rows.wasNull() }?.let { interfaces += pool.text(it) }
            }
            emit()
        }

        private fun nullableInt(rows: ResultSet, column: Int): Int? = rows.getInt(column).takeUnless { rows.wasNull() }

        private fun mergeAnchors(kind: AnchorKind, anchor: String, packagePrefix: String?, contains: Boolean = false, consumer: (AnchorRecord) -> Boolean) {
            val ids = anchorValueIds(kind, anchor, contains)
            val connection = shardConnections.single().second
            val cursors = ids.flatMap { valueId -> loadPostingCursors(connection, kind.ordinal, valueId, null) }
            val queue = PriorityQueue<PostingCursor> { left, right -> compareAnchors(left.current(), right.current()) }
            cursors.forEach { cursor ->
                if (packagePrefix == null || packageMatches(methodLookup(cursor.current().methodId).descriptor, packagePrefix)) queue += cursor
            }
            while (queue.isNotEmpty()) {
                val cursor = queue.remove()
                val row = anchorRecord(kind, cursor.current())
                val keepGoing = if (packagePrefix == null || packageMatches(row.classDescriptor, packagePrefix)) consumer(row) else true
                if (!keepGoing) break
                if (cursor.advance()) queue += cursor
            }
        }

        private fun compareAnchors(left: Posting, right: Posting): Int {
            if (left.methodId == right.methodId) {
                val offset = left.codeOffset.compareTo(right.codeOffset)
                if (offset != 0) return offset
                val instruction = left.instructionIndex.compareTo(right.instructionIndex)
                return if (instruction != 0) instruction else left.ordinal.compareTo(right.ordinal)
            }
            val a = methodLookup(left.methodId)
            val b = methodLookup(right.methodId)
            val descriptor = V3Collation.compareText(a.descriptor, b.descriptor)
            if (descriptor != 0) return descriptor
            val signature = V3Collation.compareText(a.signature, b.signature)
            if (signature != 0) return signature
            val access = a.accessFlags.compareTo(b.accessFlags)
            if (access != 0) return access
            val method = a.methodId.compareTo(b.methodId)
            if (method != 0) return method
            val offset = left.codeOffset.compareTo(right.codeOffset)
            if (offset != 0) return offset
            val instruction = left.instructionIndex.compareTo(right.instructionIndex)
            return if (instruction != 0) instruction else left.ordinal.compareTo(right.ordinal)
        }

        private fun anchorRecord(kind: AnchorKind, posting: Posting): AnchorRecord {
            val method = methodLookup(posting.methodId)
            return AnchorRecord(kind, pool.text(posting.valueId), method.descriptor, method.signature, method.methodId, posting.codeOffset, posting.instructionIndex, opcodeName(posting.opcodeValue), method.accessFlags, posting.ordinal)
        }

        private fun anchorValueIds(kind: AnchorKind, raw: String, contains: Boolean): List<Long> {
            val poolKind = when (kind) {
                AnchorKind.STRING -> V3ValueKind.STRING_ANCHOR
                AnchorKind.TYPE -> V3ValueKind.TYPE_ANCHOR
                AnchorKind.METHOD -> V3ValueKind.METHOD_ANCHOR
                AnchorKind.INTEGER -> V3ValueKind.INTEGER_ANCHOR
            }
            if (kind == AnchorKind.INTEGER) {
                return V3PoolCodec.integerQueryValues(raw)
                    .mapNotNull { value -> pool.findExact(V3PoolCodec.integer(value)) }
                    .distinct()
            }
            val aliases = when (kind) {
                AnchorKind.STRING -> setOf(raw)
                AnchorKind.TYPE -> V3PoolCodec.descriptorAliases(raw)
                AnchorKind.METHOD -> V3PoolCodec.methodAliases(raw)
                AnchorKind.INTEGER -> emptySet()
            }
            if (kind == AnchorKind.METHOD && !contains) {
                val exact = aliases.mapNotNull { alias ->
                    pool.findExact(V3PoolKey(poolKind, alias.toByteArray(Charsets.UTF_8)))
                }.distinct()
                if (exact.isNotEmpty()) return exact
                // `contains(prefix)` on a "->suffix" raw target is a true substring search, so it
                // keeps the linear scan; every startsWith case uses the sorted pool index instead.
                if (raw.startsWith("->")) {
                    val prefix = if (raw.contains('(')) raw else "$raw("
                    return pool.values(poolKind) { bytes -> bytes.toString(Charsets.UTF_8).contains(prefix) }
                }
                val prefix = when {
                    !raw.contains('(') -> if (raw.contains("->")) "$raw(" else raw
                    !raw.endsWith(')') -> raw
                    else -> return emptyList()
                }
                return pool.prefixValues(poolKind, prefix.toByteArray(Charsets.UTF_8))
            }
            if (!contains) {
                return aliases.mapNotNull { alias ->
                    pool.findExact(V3PoolKey(poolKind, alias.toByteArray(Charsets.UTF_8)))
                }.distinct()
            }
            return pool.values(poolKind) { bytes -> bytes.toString(Charsets.UTF_8).contains(raw) }
        }

        private fun incomingReferences(
            target: ResolvedTarget,
            requestedKind: FindReferences.Kind,
            packageFilter: String?,
            opcodeFilter: OpcodeFilter,
            consumer: (ReferenceRecord) -> Unit,
        ) {
            val candidates = referenceCandidates(target, requestedKind)
            val cursors = candidates.flatMap { candidate ->
                loadPostingCursors(candidate.connection, candidate.kind.ordinal, candidate.valueId, candidate.kind)
            }
            val queue = PriorityQueue<PostingCursor> { left, right -> compareReferences(left.current(), right.current()) }
            cursors.forEach { queue += it }
            while (queue.isNotEmpty()) {
                val cursor = queue.remove()
                val row = referenceRecord(cursor.current())
                if (opcodeFilter.matches(row.opcode) && (packageFilter == null || packageMatches(row.enclosingClass, packageFilter))) {
                    consumer(row)
                }
                if (cursor.advance()) queue += cursor
            }
        }

        private fun referenceCandidates(target: ResolvedTarget, requestedKind: FindReferences.Kind): List<ReferenceCandidate> {
            val result = ArrayList<ReferenceCandidate>()
            val allType = requestedKind == FindReferences.Kind.ALL && target.kind == ReferenceKind.TYPE
            shardConnections.forEach { (shardScope, connection) ->
                val poolKind = when (shardScope) {
                    SqliteIndexStore.Scope.REFERENCES_METHOD -> V3ValueKind.METHOD_REFERENCE
                    SqliteIndexStore.Scope.REFERENCES_FIELD -> V3ValueKind.FIELD_REFERENCE
                    SqliteIndexStore.Scope.REFERENCES_TYPE -> V3ValueKind.TYPE_REFERENCE
                    else -> null
                } ?: return@forEach
                val referenceKind = when (shardScope) {
                    SqliteIndexStore.Scope.REFERENCES_METHOD -> ReferenceKind.METHOD
                    SqliteIndexStore.Scope.REFERENCES_FIELD -> ReferenceKind.FIELD
                    else -> ReferenceKind.TYPE
                }
                if (!allType && referenceKind != target.kind) return@forEach
                // Exact and prefix targets resolve through the sorted pool index (binary search)
                // instead of scanning every pool value; a full scan over ~1M values cost ~18s per warm query.
                fun exactIds(aliases: Set<String>): List<Long> =
                    aliases.mapNotNull { alias ->
                        pool.findExact(V3PoolKey(poolKind, alias.toByteArray(Charsets.UTF_8)))
                    }.distinct()
                fun prefixIds(prefix: String): List<Long> =
                    pool.prefixValues(poolKind, prefix.toByteArray(Charsets.UTF_8))
                val ids = when {
                    allType && referenceKind == ReferenceKind.TYPE ->
                        exactIds(V3PoolCodec.descriptorAliases(target.definingClass))
                    allType && referenceKind != ReferenceKind.TYPE ->
                        prefixIds("${target.definingClass}->")
                    target.kind == ReferenceKind.METHOD && !target.descriptor.contains('(') ->
                        prefixIds("${target.definingClass}->${target.name}(")
                    target.kind == ReferenceKind.METHOD ->
                        exactIds(V3PoolCodec.methodAliases(target.descriptor))
                    target.kind == ReferenceKind.FIELD ->
                        exactIds(V3PoolCodec.fieldAliases(target.descriptor))
                    else -> exactIds(V3PoolCodec.descriptorAliases(target.descriptor))
                }
                ids.forEach { result += ReferenceCandidate(referenceKind, it, pool.text(it), connection) }
            }
            return result
        }

        private fun compareReferences(left: Posting, right: Posting): Int {
            val leftKind = postingKind(left)
            val rightKind = postingKind(right)
            val kind = referenceKindOrder(leftKind).compareTo(referenceKindOrder(rightKind))
            if (kind != 0) return kind
            val symbol = V3Collation.compareText(pool.text(left.valueId), pool.text(right.valueId))
            if (symbol != 0) return symbol
            val method = left.methodId.compareTo(right.methodId)
            if (method != 0) return method
            val offset = left.codeOffset.compareTo(right.codeOffset)
            return if (offset != 0) offset else left.instructionIndex.compareTo(right.instructionIndex)
        }

        private fun postingKind(posting: Posting): ReferenceKind =
            posting.referenceKind ?: throw IOException("V3 anchor posting was used as a reference")

        private fun referenceKindOrder(kind: ReferenceKind): Int = when (kind) {
            // This is the order emitted by the existing cold ReferenceIndex for
            // kind=all type targets.
            ReferenceKind.TYPE -> 0
            ReferenceKind.METHOD -> 1
            ReferenceKind.FIELD -> 2
        }

        private fun referenceRecord(posting: Posting): ReferenceRecord {
            val method = methodLookup(posting.methodId)
            val kind = postingKind(posting)
            return ReferenceRecord(kind, pool.text(posting.valueId), method.descriptor, method.signature, method.accessFlags, opcodeName(posting.opcodeValue), posting.codeOffset, posting.instructionIndex, posting.sourceLine, posting.methodId)
        }

        private fun allReferenceCursors(methodIds: Set<Long>): List<PostingCursor> = shardConnections.flatMap { (shardScope, connection) ->
            val result = ArrayList<PostingCursor>()
            val referenceKind = shardScope.referenceKinds().singleOrNull()
                ?: throw IOException("V3 references_all reader opened a non-reference shard")
            val minimumMethodId = methodIds.minOrNull() ?: return@flatMap emptyList()
            val maximumMethodId = methodIds.maxOrNull() ?: return@flatMap emptyList()
            connection.prepareStatement("SELECT value_id, payload, row_count, first_order, last_order FROM posting_blocks ORDER BY key_kind, value_id, block_no").use { statement ->
                statement.executeQuery().use { rows ->
                    while (rows.next()) {
                        val firstMethodId = orderMethodId(rows.getBytes(4))
                        val lastMethodId = orderMethodId(rows.getBytes(5))
                        if (firstMethodId <= maximumMethodId && lastMethodId >= minimumMethodId) {
                            result += PostingCursor(decodePostingBlock(rows.getLong(1), rows.getBytes(2), rows.getInt(3), reference = true, referenceKind = referenceKind))
                        }
                    }
                }
            }
            result
        }

        private fun orderMethodId(encodedOrder: ByteArray): Long = V3Varint.readUnsigned(encodedOrder, 0).first

        private fun loadPostingCursors(connection: Connection, keyKind: Int, valueId: Long, referenceKind: ReferenceKind?): List<PostingCursor> {
            val result = ArrayList<PostingCursor>()
            connection.prepareStatement("SELECT payload, row_count FROM posting_blocks WHERE key_kind = ? AND value_id = ? ORDER BY block_no").use { statement ->
                statement.setInt(1, keyKind)
                statement.setLong(2, valueId)
                statement.executeQuery().use { rows ->
                    while (rows.next()) result += PostingCursor(decodePostingBlock(valueId, rows.getBytes(1), rows.getInt(2), reference = referenceKind != null, referenceKind = referenceKind))
                }
            }
            return result
        }

        private fun decodePostingBlock(valueId: Long, payload: ByteArray, rowCount: Int, reference: Boolean, referenceKind: ReferenceKind?): List<Posting> {
            require(!reference || referenceKind != null) { "reference postings require a reference kind" }
            require(reference || referenceKind == null) { "anchor postings may not carry a reference kind" }
            val result = ArrayList<Posting>(rowCount)
            var position = 0
            var methodId = 0L
            var offset = 0
            var instruction = 0
            var ordinal = 0
            var previousLine = 0
            repeat(rowCount) { index ->
                fun read(): Long {
                    val decoded = V3Varint.readUnsigned(payload, position)
                    position = decoded.second
                    return decoded.first
                }
                val previousMethodId = methodId
                methodId = if (index == 0) read() else Math.addExact(methodId, read())
                val methodChanged = index == 0 || methodId != previousMethodId
                offset = if (methodChanged) Math.toIntExact(read()) else Math.addExact(offset, Math.toIntExact(read()))
                instruction = if (methodChanged) Math.toIntExact(read()) else Math.addExact(instruction, Math.toIntExact(read()))
                ordinal = if (methodChanged) Math.toIntExact(read()) else Math.addExact(ordinal, Math.toIntExact(read()))
                val opcode = Math.toIntExact(read())
                val line = if (!reference) null else {
                    if (methodChanged) previousLine = 0
                    val encoded = read()
                    if (encoded == 0L) null else {
                        val delta = Math.toIntExact(V3Varint.unZigZag(encoded - 1L))
                        previousLine = if (methodChanged) delta else Math.addExact(previousLine, delta)
                        previousLine
                    }
                }
                result += Posting(valueId, methodId, offset, instruction, ordinal, opcode, line, referenceKind)
            }
            if (position != payload.size) throw IOException("V3 posting block has trailing bytes")
            return result
        }

        private fun methodLookup(methodId: Long): MethodLookup {
            methodCache[methodId]?.let { return it }
            val result = catalog.prepareStatement("SELECT m.method_id, m.class_id, c.descriptor_value_id, m.signature_value_id, m.access_flags FROM methods m JOIN classes c ON c.class_id = m.class_id WHERE m.method_id = ?").use { statement ->
                statement.setLong(1, methodId)
                statement.executeQuery().use { rows ->
                    if (!rows.next()) throw IOException("V3 posting references an unknown method ID")
                    MethodLookup(rows.getLong(1), rows.getLong(2), pool.text(rows.getLong(3)), pool.text(rows.getLong(4)), rows.getInt(5))
                }
            }
            methodCache[methodId] = result
            return result
        }

        private fun packageMatches(descriptor: String, packagePrefix: String): Boolean {
            val normalized = packagePrefix.trim().removePrefix("L").removePrefix("[")
            return descriptor.removePrefix("[").removePrefix("L").startsWith(normalized)
        }

        private fun opcodeName(value: Int): String = com.android.tools.smali.dexlib2.Opcode.values().firstOrNull { Opcodes.forApi(35).getOpcodeValue(it)?.toInt() == value }?.name?.uppercase(Locale.ROOT)?.replace('-', '_')
            ?: throw IOException("V3 posting references an unknown opcode value $value")

        private fun <T> Comparator<T>.thenWithText(selector: (T) -> String): Comparator<T> = thenComparator { left, right -> V3Collation.compareText(selector(left), selector(right)) }
        private fun <T> Comparator<T>.thenComparator(next: Comparator<T>): Comparator<T> = Comparator { left, right -> compare(left, right).takeIf { it != 0 } ?: next.compare(left, right) }

        override fun close() {
            if (closed) return
            closed = true
            shardConnections.forEach { try { it.second.close() } catch (_: SQLException) { } }
            try { catalog.close() } catch (_: SQLException) { }
            try { pool.close() } catch (_: Throwable) { }
            methodCache.clear()
            lease.close()
        }
    }

    private class BuildLease(
        private val directory: Path,
        private val sha: String,
        private val buildId: String,
    ) : AutoCloseable {
        private val path = directory.resolve("build.lease")
        private val channel: FileChannel
        private val lock: FileLock
        private val closed = AtomicBoolean(false)
        private val heartbeatExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "dexscope-v3-build-lease-heartbeat").apply { isDaemon = true }
        }

        init {
            V3IndexFilePermissions.createPrivateFile(path)
            channel = FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
            V3IndexFilePermissions.restrict(path, false)
            lock = try {
                channel.tryLock() ?: throw IOException("could not acquire build lease")
            } catch (error: Throwable) {
                try { channel.close() } catch (_: IOException) { }
                throw error
            }
            val start = ProcessHandle.current().info().startInstant().orElse(Instant.EPOCH)
            val value = """{"content_sha256":"$sha","pid":${ProcessHandle.current().pid()},"process_start_epoch_ms":${start.toEpochMilli()},"build_id":"$buildId","started_epoch_ms":${v3Now()},"heartbeat_epoch_ms":${v3Now()}}"""
            write(value, force = true)
            heartbeatExecutor.scheduleWithFixedDelay({
                val now = v3Now()
                write("""{"content_sha256":"$sha","pid":${ProcessHandle.current().pid()},"process_start_epoch_ms":${start.toEpochMilli()},"build_id":"$buildId","started_epoch_ms":${now},"heartbeat_epoch_ms":${now}}""")
            }, LEASE_HEARTBEAT_MILLIS, LEASE_HEARTBEAT_MILLIS, TimeUnit.MILLISECONDS)
        }

        private fun write(value: String, force: Boolean = false) {
            if (closed.get()) return
            try {
                synchronized(channel) {
                    if (closed.get()) return
                    channel.position(0L)
                    channel.truncate(0L)
                    writeV3Fully(channel, ByteBuffer.wrap(value.toByteArray(Charsets.UTF_8)))
                    if (force) channel.force(false)
                }
            } catch (_: Throwable) {
            }
        }

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            heartbeatExecutor.shutdownNow()
            try { lock.release() } catch (_: IOException) { }
            try { channel.close() } catch (_: IOException) { }
            try { Files.deleteIfExists(path) } catch (_: IOException) { }
        }
    }

    private data class InventoryItem(
        val path: Path,
        val bytes: Long,
        val category: String,
        val reclaimable: Boolean,
    )

    private data class BundleInventory(val sha: String, val path: Path, val bytes: Long)

    private data class Inventory(
        val totalBytes: Long,
        val items: List<InventoryItem>,
        val bundles: List<BundleInventory>,
        val legacy: List<InventoryItem>,
        val incomplete: List<Path>,
        val orphanSidecars: List<InventoryItem>,
        val activeLeases: List<Map<String, Any?>>,
        val categories: Map<String, Map<String, Any>>,
    )

    private fun inventory(): Inventory {
        val items = ArrayList<InventoryItem>()
        val bundles = ArrayList<BundleInventory>()
        val legacy = ArrayList<InventoryItem>()
        val incomplete = ArrayList<Path>()
        val orphanSidecars = ArrayList<InventoryItem>()
        val activeLeases = ArrayList<Map<String, Any?>>()
        var total = 0L
        if (Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            Files.walk(root).use { paths ->
                var entries = 0
                paths.forEach { path ->
                    if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
                    if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
                        val bytes = try { Files.size(path) } catch (_: IOException) { 0L }
                        total = cappedAdd(total, bytes)
                        val category = classify(path)
                        val reclaimable = category in setOf("staging", "sidecar", "v1", "v2", "incomplete")
                        items += InventoryItem(path, bytes, category, reclaimable)
                        if (category == "v1" || category == "v2") legacy += items.last()
                        if (category == "sidecar" && !hasKnownBase(path)) orphanSidecars += items.last()
                        if (path.fileName.toString() == "manifest.json") {
                            val bundle = path.parent
                            if (bundle != null && bundle.parent == bundlesRoot && !isManifestValidWithoutIdentity(bundle)) incomplete.add(bundle)
                        }
                        if (category == "lease" && !leaseLocked(path)) activeLeases += linkedMapOf("path" to displayPath(path), "active" to false)
                        else if (category == "lease") activeLeases += linkedMapOf("path" to displayPath(path), "active" to true)
                    }
                }
            }
        }
        if (Files.isDirectory(bundlesRoot, LinkOption.NOFOLLOW_LINKS)) {
            boundedDirectoryEntries(bundlesRoot).forEach { bundle ->
                if (Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(bundle)) {
                    val sha = bundle.fileName.toString()
                    val bytes = v3DirectoryBytes(bundle)
                    if (sha.matches(Regex("[0-9a-f]{64}"))) {
                        bundles += BundleInventory(sha, bundle, bytes)
                        if (bundle !in incomplete && !isManifestValidWithoutIdentity(bundle)) incomplete.add(bundle)
                    }
                }
            }
        }
        val grouped = items.groupBy { it.category }.mapValues { (_, values) ->
            linkedMapOf<String, Any>("count" to values.size, "bytes" to values.sumOfCapped { it.bytes })
        }
        return Inventory(total, items, bundles, legacy, incomplete.distinct(), orphanSidecars, activeLeases, grouped)
    }

    private fun classify(path: Path): String {
        val name = path.fileName.toString()
        return when {
            path.startsWith(stagingRoot) -> "staging"
            name.endsWith(".lease") -> "lease"
            name.endsWith("-journal") || name.endsWith("-wal") || name.endsWith("-shm") || name.endsWith(".db-journal") || name.endsWith(".sqlite-journal") || name.endsWith(".db-wal") || name.endsWith(".sqlite-wal") || name.endsWith(".db-shm") || name.endsWith(".sqlite-shm") -> "sidecar"
            isKnownV2Name(name) && isRecognizedLegacyArtifact(path) -> "v2"
            isKnownV1Name(name) && isRecognizedLegacyArtifact(path) -> "v1"
            name == "quota.lock" || name.endsWith(".lock") -> "lock"
            path.fileName.toString() == "usage.sqlite" -> "usage"
            path.fileName.toString() == "manifest.json" -> "manifest"
            path.startsWith(bundlesRoot) -> "v3"
            else -> "unknown"
        }
    }

    private fun isKnownV2Name(name: String): Boolean = name.matches(Regex("[0-9a-f]{64}-v2-[A-Za-z0-9_:-]+(?:\\.db|\\.lock|\\.tmp(?:-[^/]*)?)")) || name.matches(Regex("\\.[0-9a-f]{64}-v2-[A-Za-z0-9_:-]+-.*\\.tmp"))
    private fun isKnownV1Name(name: String): Boolean = name.matches(Regex("[0-9a-f]{64}(?:-v1)?(?:\\.db|\\.lock|\\.tmp|\\.db-journal|\\.db-wal|\\.db-shm)")) || name.matches(Regex("\\.[0-9a-f]{64}.*\\.tmp"))

    private fun isRecognizedLegacyArtifact(path: Path): Boolean {
        val name = path.fileName.toString()
        if (!isKnownV1Name(name) && !isKnownV2Name(name)) return false
        return legacyDatabaseCandidates(path).any(::isSqliteDatabase)
    }

    private fun legacyDatabaseCandidates(path: Path): List<Path> {
        val name = path.fileName.toString()
        return when {
            name.endsWith(".db") || name.endsWith(".sqlite") -> listOf(path)
            name.endsWith(".lock") -> {
                val stem = name.removeSuffix(".lock")
                listOf(path.resolveSibling("$stem.db"), path.resolveSibling("$stem.sqlite"))
            }
            else -> {
                val stem = listOf(".db-journal", ".db-wal", ".db-shm", ".sqlite-journal", ".sqlite-wal", ".sqlite-shm")
                    .firstOrNull(name::endsWith)
                    ?.let(name::removeSuffix)
                    ?: name
                listOf(path.resolveSibling("$stem.db"), path.resolveSibling("$stem.sqlite"))
            }
        }
    }

    private fun isSqliteDatabase(path: Path): Boolean {
        return try {
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return false
            Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                val header = ByteArray(SQLITE_HEADER.size)
                var offset = 0
                while (offset < header.size) {
                    val count = input.read(header, offset, header.size - offset)
                    if (count < 0) return false
                    if (count == 0) throw IOException("could not read legacy SQLite header")
                    offset += count
                }
                header.contentEquals(SQLITE_HEADER)
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun hasKnownBase(sidecar: Path): Boolean {
        if (legacyDatabaseCandidates(sidecar).any(::isSqliteDatabase)) return true
        val baseName = sidecar.fileName.toString()
            .removeSuffix("-journal").removeSuffix("-wal").removeSuffix("-shm")
            .removeSuffix(".db-journal").removeSuffix(".sqlite-journal")
            .removeSuffix(".db-wal").removeSuffix(".sqlite-wal")
            .removeSuffix(".db-shm").removeSuffix(".sqlite-shm")
        return sidecar.parent?.parent?.let { parent ->
            listOf(parent.resolve("$baseName.db"), parent.resolve("$baseName.sqlite")).any(::isSqliteDatabase)
        } == true
    }

    private fun isManifestValidWithoutIdentity(bundle: Path): Boolean {
        val manifest = readManifest(bundle.resolve("manifest.json")) ?: return false
        if (manifest.state != "COMPLETE" || !compatible(manifest)) return false
        val generationKey = manifest.apkSha256 + "|" + manifest.createdAt + "|base"
        val stamp = try {
            stampWarmFiles(bundle, manifest)
        } catch (_: Throwable) {
            return false
        }
        if (validatedWarmManifests[generationKey] == stamp) return true
        val persisted = readPersistedManifestStamp(generationKey)
        if (persisted != null && persisted == stamp) {
            validatedWarmManifests[generationKey] = stamp
            return true
        }
        if (!validateManifestFiles(bundle, manifest, null)) return false
        validatedWarmManifests[generationKey] = stamp
        savePersistedManifestStamp(generationKey, stamp)
        return true
    }

    private fun leaseLocked(path: Path): Boolean = try {
        FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = try { channel.tryLock() } catch (_: OverlappingFileLockException) { null }
            if (lock == null) true else { lock.release(); false }
        }
    } catch (_: Throwable) {
        // Failure to inspect a lease is not proof that it is stale. Refuse
        // reclamation until ownership can be established safely.
        true
    }

    private fun hasActiveReadLease(bundle: Path): Boolean {
        val leases = bundle.resolve("leases")
        if (!Files.isDirectory(leases, LinkOption.NOFOLLOW_LINKS)) return false
        Files.newDirectoryStream(leases, "*.lease").use { stream -> return stream.any { leaseLocked(it) } }
    }

    private fun isBundleProtected(bundle: Path, ignoreBuildLock: Boolean = false): Boolean {
        if (!Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS)) return false
        val sha = bundle.fileName.toString()
        if (!ignoreBuildLock && buildLockHeld(sha)) return true
        return hasActiveReadLease(bundle)
    }

    private fun buildLockHeld(sha: String): Boolean {
        val path = buildLockPath(sha)
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return false
        return try {
            FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val lock = try { channel.tryLock() } catch (_: OverlappingFileLockException) { null }
                if (lock == null) true else { lock.release(); false }
            }
        } catch (_: Throwable) { true }
    }

    private fun isLegacyProtected(path: Path): Boolean {
        val name = path.fileName.toString()
        val locks = if (name.endsWith(".lock")) {
            listOf(path)
        } else {
            val withoutDatabaseSuffix = name.removeSuffix(".db").removeSuffix(".sqlite")
            listOf(
                path.resolveSibling("$name.lock"),
                path.resolveSibling("$withoutDatabaseSuffix.lock"),
            ).distinct()
        }
        return locks.any { lock ->
            if (!Files.exists(lock, LinkOption.NOFOLLOW_LINKS)) false else try {
                FileChannel.open(lock, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                    val held = try { channel.tryLock() } catch (_: OverlappingFileLockException) { null }
                    if (held == null) true else { held.release(); false }
                }
            } catch (_: Throwable) { true }
        }
    }

    private fun bundleShaFor(path: Path): String? {
        if (!path.startsWith(bundlesRoot)) return null
        val relative = try { bundlesRoot.relativize(path) } catch (_: IllegalArgumentException) { return null }
        if (relative.nameCount < 2) return null
        val sha = relative.getName(0).toString()
        return sha.takeIf { it.matches(Regex("[0-9a-f]{64}")) }
    }

    private fun isBundleSidecarProtected(path: Path): Boolean {
        val sha = bundleShaFor(path) ?: return false
        return isBundleProtected(bundlePath(sha))
    }

    private fun gcInternal(dryRun: Boolean, legacy: Boolean, staleTemp: Boolean, startup: Boolean): Map<String, Any?> {
        return withQuotaLock {
            ensureUsageSchema()
            expireReservations()
            val inventory = inventory()
            val actions = ArrayList<Map<String, Any?>>()
            var omittedActions = 0
            fun addAction(path: Path, bytes: Long, reason: String) {
                if (actions.size >= MAX_GC_ACTIONS) {
                    omittedActions++
                    return
                }
                actions += linkedMapOf(
                    "path" to displayPath(path).take(MAX_GC_PATH_LENGTH),
                    "bytes" to bytes,
                    "reason" to reason.take(256),
                )
            }
            var reclaimedBytes = 0L
            val now = v3Now()
            val stagingDirectories = boundedDirectoryEntries(stagingRoot).filter { path ->
                Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) &&
                    !Files.isSymbolicLink(path) &&
                    isRecognizedStagingDirectory(path.fileName.toString())
            }
            stagingDirectories.forEach { path ->
                val age = now - safeModified(path)
                val sha = path.fileName.toString().substringBefore('-')
                val protected = sha.matches(Regex("[0-9a-f]{64}")) && buildLockHeld(sha)
                if ((staleTemp || age >= GRACE_MILLIS) && !protected) {
                    val bytes = v3DirectoryBytes(path)
                    addAction(path, bytes, "expired staging directory")
                    if (!dryRun) reclaimedBytes += deleteStagingIfUnleased(path)
                }
            }

            inventory.items.filter { it.category == "lease" && !leaseLocked(it.path) }.forEach { item ->
                if (staleTemp || now - safeModified(item.path) >= GRACE_MILLIS) {
                    addAction(item.path, item.bytes, "expired V3 lease")
                    if (!dryRun) reclaimedBytes += deleteUnleasedFile(item.path)
                }
            }

            inventory.orphanSidecars.forEach { item ->
                if (!isLegacyProtected(item.path) && !isBundleSidecarProtected(item.path) && (staleTemp || now - safeModified(item.path) >= GRACE_MILLIS)) {
                    addAction(item.path, item.bytes, "orphan SQLite sidecar")
                    if (!dryRun) reclaimedBytes += deleteUnleasedFile(item.path)
                }
            }

            if (legacy) {
                inventory.legacy.forEach { item ->
                    if (!isLegacyProtected(item.path)) {
                        addAction(item.path, item.bytes, "obsolete V1/V2 artifact; V3 is the only supported format")
                        if (!dryRun) reclaimedBytes += deleteFileAndSidecars(item.path)
                    }
                }
            }

            inventory.incomplete.forEach { bundle ->
                if (!isBundleProtected(bundle)) {
                    val bytes = v3DirectoryBytes(bundle)
                    addAction(bundle, bytes, "incomplete or invalid V3 bundle")
                    if (!dryRun && deleteBundle(bundle)) reclaimedBytes += bytes
                }
            }

            var measured = accountedBytes()
            if (!dryRun && measured > maxBytes) {
                inventory().bundles.filter { !isPinned(it.sha) && !isBundleProtected(it.path) }
                    .sortedBy { usageLastAccess(it.sha) }
                    .forEach { bundle ->
                        if (measured <= maxBytes) return@forEach
                        addAction(bundle.path, bundle.bytes, "oldest unpinned V3 bundle over quota")
                        if (deleteBundle(bundle.path)) reclaimedBytes += bundle.bytes
                        measured = accountedBytes()
                    }
            } else if (dryRun && measured > maxBytes) {
                inventory.bundles.filter { !isPinned(it.sha) && !isBundleProtected(it.path) }
                    .sortedBy { usageLastAccess(it.sha) }
                    .forEach { bundle -> addAction(bundle.path, bundle.bytes, "eligible LRU V3 bundle over quota") }
            }

            val unknownFiles = inventory.items.asSequence()
                .filter { it.category == "unknown" }
                .take(MAX_GC_UNKNOWN_FILES)
                .map { displayPath(it.path).take(MAX_GC_PATH_LENGTH) }
                .toList()
            val unknownFileCount = inventory.items.count { it.category == "unknown" }
            val result = linkedMapOf<String, Any?>(
                "dry_run" to dryRun,
                "startup" to startup,
                "quota_bytes" to maxBytes,
                "measured_bytes" to accountedBytes(),
                "reclaimed_bytes" to if (dryRun) 0L else reclaimedBytes,
                "actions" to actions,
                "actions_omitted" to omittedActions,
                "unknown_files" to unknownFiles,
                "unknown_files_omitted" to (unknownFileCount - unknownFiles.size).coerceAtLeast(0),
            )
            if (!dryRun) writeLastGc(result)
            result
        }
    }

    private fun safeModified(path: Path): Long = try { Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).toMillis() } catch (_: IOException) { 0L }

    private fun isRecognizedStagingDirectory(name: String): Boolean =
        name.matches(Regex("[0-9a-f]{64}-[A-Za-z0-9._-]+\\.tmp(?:-[A-Za-z0-9._-]+)?"))

    /**
     * Acquire the build namespace before deleting a staging tree. A plain
     * check followed by delete lets a new builder appear in the gap; holding
     * the same lock used by builders closes that GC race.
     */
    private fun deleteStagingIfUnleased(path: Path): Long {
        if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) return 0L
        val sha = path.fileName.toString().substringBefore('-')
        if (!sha.matches(Regex("[0-9a-f]{64}"))) return deleteTree(path)
        val lockPath = buildLockPath(sha)
        return try {
            touchPrivate(lockPath)
            FileChannel.open(lockPath, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val lock = tryAcquire(channel, wait = false) ?: return 0L
                lock.use {
                    if (hasActiveLeaseUnder(path)) return 0L
                    deleteTree(path)
                }
            }
        } catch (_: Throwable) {
            0L
        }
    }

    private fun hasActiveLeaseUnder(directory: Path): Boolean {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) return false
        Files.newDirectoryStream(directory, "*.lease").use { leases ->
            if (leases.any { leaseLocked(it) }) return true
        }
        val buildLease = directory.resolve("build.lease")
        return Files.isRegularFile(buildLease, LinkOption.NOFOLLOW_LINKS) && leaseLocked(buildLease)
    }

    private fun deleteTree(path: Path): Long {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return 0L
        if (Files.isSymbolicLink(path)) return 0L
        val bytes = v3DirectoryBytes(path)
        var entries = 0
        Files.walkFileTree(path, object : SimpleFileVisitor<Path>() {
            private fun checkEntry() {
                if (++entries > MAX_CACHE_ENTRIES) v3CacheEntryLimit()
            }

            override fun preVisitDirectory(directory: Path, attributes: BasicFileAttributes): FileVisitResult {
                checkEntry()
                return FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attributes: BasicFileAttributes): FileVisitResult {
                checkEntry()
                // The default walk does not follow symlinks; deleting a
                // symlink unlinks only the directory entry.
                Files.deleteIfExists(file)
                return FileVisitResult.CONTINUE
            }

            override fun visitFileFailed(file: Path, error: IOException): FileVisitResult {
                throw error
            }

            override fun postVisitDirectory(directory: Path, error: IOException?): FileVisitResult {
                if (error != null) throw error
                Files.deleteIfExists(directory)
                return FileVisitResult.CONTINUE
            }
        })
        return bytes
    }

    private fun deleteFileAndSidecars(path: Path): Long {
        if (Files.isSymbolicLink(path)) return 0L
        var deletedBytes = 0L
        deletedBytes += deleteUnleasedFile(path)
        listOf("-journal", "-wal", "-shm", ".db-journal", ".db-wal", ".db-shm", ".sqlite-journal", ".sqlite-wal", ".sqlite-shm").forEach { suffix ->
            val sidecar = path.resolveSibling(path.fileName.toString() + suffix)
            deletedBytes += deleteUnleasedFile(sidecar)
        }
        return deletedBytes
    }

    private fun deleteUnleasedFile(path: Path): Long {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) return 0L
        val bundleSha = bundleShaFor(path)
        if (bundleSha != null) {
            val lockPath = bundlesRoot.resolve("$bundleSha.gc.lock")
            return try {
                touchPrivate(lockPath)
                FileChannel.open(lockPath, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                    val lock = tryAcquire(channel, wait = false) ?: return 0L
                    lock.use {
                        if (isBundleProtected(bundlePath(bundleSha))) return 0L
                        deleteUnleasedFileUnderLock(path)
                    }
                }
            } catch (_: Throwable) {
                0L
            }
        }
        return deleteUnleasedFileUnderLock(path)
    }

    private fun deleteUnleasedFileUnderLock(path: Path): Long {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) return 0L
        return try {
                FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val lock = tryAcquire(channel, wait = false) ?: return 0L
                lock.use {
                    if (Files.isSymbolicLink(path)) return 0L
                    val bytes = Files.size(path)
                    if (Files.deleteIfExists(path)) bytes else 0L
                }
            }
        } catch (_: Throwable) {
            0L
        }
    }

    private fun deleteBundle(bundle: Path, ignoreBuildLock: Boolean = false): Boolean {
        if (!Files.isDirectory(bundle, LinkOption.NOFOLLOW_LINKS)) return false
        val sha = bundle.fileName.toString()
        val lockPath = bundlesRoot.resolve("$sha.gc.lock")
        return try {
            touchPrivate(lockPath)
            FileChannel.open(lockPath, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val lock = tryAcquire(channel, wait = false) ?: return false
                lock.use {
                    if (isBundleProtected(bundle, ignoreBuildLock)) return false
                    deleteTree(bundle)
                }
            }
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement("DELETE FROM bundle_usage WHERE content_sha256 = ? AND format_major = ?").use { statement ->
                    statement.setString(1, sha)
                    statement.setInt(2, FORMAT_MAJOR)
                    statement.executeUpdate()
                }
                connection.prepareStatement("DELETE FROM manifest_validations WHERE generation_key LIKE ?").use { statement ->
                    statement.setString(1, "$sha|%")
                    statement.executeUpdate()
                }
            }
            true
        } catch (_: Throwable) {
            // A concurrent reader or a filesystem race makes this candidate
            // ineligible for this GC pass; it remains auditable in stats.
            false
        }
    }

    private fun writeLastGc(result: Map<String, Any?>) {
        try {
            V3Sqlite.open(usagePath, false).use { connection ->
                connection.prepareStatement("INSERT INTO gc_state(id, result_json, completed_epoch_ms) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET result_json=excluded.result_json, completed_epoch_ms=excluded.completed_epoch_ms").use { statement ->
                    statement.setString(1, mapper.writeValueAsString(result))
                    statement.setLong(2, v3Now())
                    statement.executeUpdate()
                }
            }
        } catch (_: Throwable) { }
    }

    private fun readLastGc(): Map<String, Any?>? = try {
            V3Sqlite.open(usagePath, true).use { connection ->
                connection.prepareStatement("SELECT result_json FROM gc_state WHERE id = 1 AND length(CAST(result_json AS BLOB)) <= ?").use { statement ->
                    statement.setLong(1, MAX_MANIFEST_BYTES)
                    statement.executeQuery().use { rows ->
                    if (!rows.next()) {
                        null
                    } else {
                        val decoded: Map<*, *> = mapper.readValue(rows.getString(1), Map::class.java)
                        decoded.entries.associate { entry -> entry.key.toString() to entry.value }
                    }
                }
            }
        }
    } catch (_: Throwable) { null }


}

private inline fun <T> Iterable<T>.sumOfCapped(selector: (T) -> Long): Long {
    var total = 0L
    for (item in this) {
        val value = selector(item)
        if (value < 0L || total > Long.MAX_VALUE - value) return Long.MAX_VALUE
        total += value
    }
    return total
}

private fun writeV3Fully(channel: FileChannel, buffer: ByteBuffer) {
    while (buffer.hasRemaining()) {
        val written = channel.write(buffer)
        if (written <= 0) throw IOException("could not write V3 lease heartbeat")
    }
}
