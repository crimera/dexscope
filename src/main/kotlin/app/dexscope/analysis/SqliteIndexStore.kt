package app.dexscope.analysis

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.slf4j.LoggerFactory

/**
 * Application-facing persistent index API.
 *
 * V3 is the only persistent format. This class intentionally contains no
 * legacy database reader, compatibility alias, migration path, or flat-file
 * publication path. In-memory indexes remain the correctness fallback while
 * a bounded V3 build is pending.
 */
class SqliteIndexStore(
    private val apkPathResolver: ApkPathResolver = ApkPathResolver(),
    configuredHome: Path = configuredIndexHomePath(),
    private val toolVersion: String = TOOL_VERSION,
    configuredMaxBytes: Long = V3IndexStore.configuredMaxBytes(),
    private val inputLimits: V3InputLimits = V3InputLimits.fromEnvironment(),
) : AutoCloseable {
    enum class Scope(val fileName: String, val metadataName: String = fileName) {
        CLASS_HEADERS("class_headers"),
        CLASS_MEMBERS("class_members"),
        ANCHORS_STRING("anchors_string", "anchors:string"),
        ANCHORS_TYPE("anchors_type", "anchors:type"),
        ANCHORS_METHOD("anchors_method", "anchors:method"),
        ANCHORS_INTEGER("anchors_integer", "anchors:integer"),
        REFERENCES_METHOD("references_method", "references:method"),
        REFERENCES_FIELD("references_field", "references:field"),
        REFERENCES_TYPE("references_type", "references:type"),
        REFERENCES_ALL("references_all", "references:all"),
        ;

        fun anchorKind(): AnchorKind? = when (this) {
            ANCHORS_STRING -> AnchorKind.STRING
            ANCHORS_TYPE -> AnchorKind.TYPE
            ANCHORS_METHOD -> AnchorKind.METHOD
            ANCHORS_INTEGER -> AnchorKind.INTEGER
            else -> null
        }

        fun referenceKinds(): Set<ReferenceKind> = when (this) {
            REFERENCES_METHOD -> setOf(ReferenceKind.METHOD)
            REFERENCES_FIELD -> setOf(ReferenceKind.FIELD)
            REFERENCES_TYPE -> setOf(ReferenceKind.TYPE)
            REFERENCES_ALL -> ReferenceKind.entries.toSet()
            else -> emptySet()
        }

        companion object {
            fun forAnchor(kind: AnchorKind): Scope = when (kind) {
                AnchorKind.STRING -> ANCHORS_STRING
                AnchorKind.TYPE -> ANCHORS_TYPE
                AnchorKind.METHOD -> ANCHORS_METHOD
                AnchorKind.INTEGER -> ANCHORS_INTEGER
            }

            fun forReference(kind: ReferenceKind): Scope = when (kind) {
                ReferenceKind.METHOD -> REFERENCES_METHOD
                ReferenceKind.FIELD -> REFERENCES_FIELD
                ReferenceKind.TYPE -> REFERENCES_TYPE
            }
        }
    }

    data class IndexIdentity(
        val apkPath: Path,
        val sha256: String,
        val apkSize: Long,
        val databasePath: Path,
        val lockPath: Path,
        val scope: Scope,
    )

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

    data class AnchorPage(
        val matches: List<AnchorRecord>,
        val hasMore: Boolean,
        val cursorValid: Boolean,
    )

    data class BuildResult(
        val status: String,
        val buildId: String,
        val scope: String,
        val reservedBytes: Long,
        val finalBytes: Long,
        val postingCount: Long,
        val diagnostic: String?,
        val poolBytes: Long = 0L,
        val runHighWaterBytes: Long = 0L,
        val peakBuilderMemory: Long = 0L,
    )

    class IndexReader internal constructor(
        private val reader: V3IndexStore.Reader,
    ) {
        data class ReferencePage(
            val matches: List<ReferenceRecord>,
            val totalCount: Long,
        )

        fun forEachClass(consumer: (ClassRecord) -> Unit) {
            reader.forEachClass { consumer(it.toPublic()) }
        }

        fun classesByDescriptor(descriptor: String): List<ClassRecord> =
            reader.classesByDescriptor(descriptor).map { it.toPublic() }

        fun fieldsForClass(classId: Long): List<FieldRecord> =
            reader.fieldsForClass(classId).map { it.toPublic() }

        fun methodsForClass(classId: Long): List<MethodRecord> =
            reader.methodsForClass(classId).map { it.toPublic() }

        fun forEachAnchor(
            kind: AnchorKind,
            anchor: String,
            packagePrefix: String?,
            consumer: (AnchorRecord) -> Unit,
        ) {
            reader.forEachAnchor(kind, anchor, packagePrefix) { consumer(it.toPublic()) }
        }

        fun anchorPage(
            kind: AnchorKind,
            anchor: String,
            packagePrefix: String?,
            cursor: Int,
            limit: Int,
        ): AnchorPage {
            val page = reader.anchorPage(kind, anchor, packagePrefix, cursor, limit)
            return AnchorPage(page.matches.map { it.toPublic() }, page.hasMore, page.cursorValid)
        }

        fun forEachContainingStringAnchor(
            value: String,
            packagePrefix: String?,
            consumer: (AnchorRecord) -> Unit,
        ) {
            reader.forEachContainingStringAnchor(value, packagePrefix) { consumer(it.toPublic()) }
        }

        fun forEachIncomingReference(
            target: ResolvedTarget,
            requestedKind: FindReferences.Kind,
            consumer: (ReferenceRecord) -> Unit,
        ) {
            reader.forEachIncomingReference(target, requestedKind) { consumer(it.toPublic()) }
        }

        fun incomingReferencePage(
            target: ResolvedTarget,
            requestedKind: FindReferences.Kind,
            packageFilter: String?,
            opcodeFilter: OpcodeFilter,
            offset: Int,
            limit: Int,
        ): ReferencePage {
            val page = reader.incomingReferencePage(target, requestedKind, packageFilter, opcodeFilter, offset, limit)
            return ReferencePage(page.matches.map { it.toPublic() }, page.totalCount)
        }

        fun forEachOutgoingReference(
            classId: Long,
            methodId: Long?,
            methodName: String?,
            consumer: (ReferenceRecord) -> Unit,
        ) {
            reader.forEachOutgoingReference(classId, methodId, methodName) { consumer(it.toPublic()) }
        }

        private fun V3IndexStore.Reader.ClassRecord.toPublic() = ClassRecord(
            classId,
            descriptor,
            dexEntry,
            accessFlags,
            superclass,
            sourceFile,
            interfaces,
            fieldCount,
            methodCount,
        )

        private fun V3IndexStore.Reader.FieldRecord.toPublic() = FieldRecord(
            fieldId,
            classId,
            name,
            type,
            accessFlags,
            isStatic,
            compactInitialValue,
        )

        private fun V3IndexStore.Reader.MethodRecord.toPublic() = MethodRecord(
            methodId,
            classId,
            name,
            signature,
            accessFlags,
            registerCount,
            instructionCount,
            codeUnits,
            hasImplementation,
            isDirect,
        )

        private fun V3IndexStore.Reader.AnchorRecord.toPublic() = AnchorRecord(
            kind,
            value,
            classDescriptor,
            method,
            methodId,
            codeOffset,
            instructionIndex,
            opcode,
            methodAccessFlags,
        )

        private fun V3IndexStore.Reader.ReferenceRecord.toPublic() = ReferenceRecord(
            kind,
            symbol,
            enclosingClass,
            enclosingMethod,
            enclosingMethodAccessFlags,
            opcode,
            codeOffset,
            instructionIndex,
            sourceLine,
            methodId,
        )
    }

    private val logger = LoggerFactory.getLogger(SqliteIndexStore::class.java)
    private val indexHome = configuredHome.toAbsolutePath().normalize()
    private val v3 = V3IndexStore(indexHome, toolVersion, configuredMaxBytes, inputLimits = inputLimits)
    private val closed = AtomicBoolean(false)
    private val buildSequence = AtomicInteger(0)
    private val queuedBuilds = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val executor = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(1),
        ThreadFactory { runnable ->
            Thread(runnable, "dexscope-v3-builder-${buildSequence.incrementAndGet()}").apply { isDaemon = true }
        },
        ThreadPoolExecutor.AbortPolicy(),
    )

    init {
        v3.startupRecovery()
    }


    fun scopeIdentity(apk: String, scope: Scope): IndexIdentity {
        val path = apkPathResolver.resolve(apk).toAbsolutePath().normalize()
        val (sha, size) = try {
            v3.contentIdentity(path, scope)
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: IOException) {
            throw DexAnalysisFailure(
                code = "APK_NOT_READABLE",
                message = "Could not read APK '$path': ${safeMessage(error)}",
                recovery = "Check the APK path and permissions, then retry.",
                retryable = false,
                cause = error,
            )
        }
        return IndexIdentity(
            apkPath = path,
            sha256 = sha,
            apkSize = size,
            databasePath = v3.scopePath(sha, scope),
            lockPath = v3.buildLockPath(sha),
            scope = scope,
        )
    }

    fun <T> withCompletedScopeOrElse(
        apk: String,
        scope: Scope,
        indexed: (IndexReader) -> T,
        fallback: () -> T,
    ): T {
        val identity = scopeIdentity(apk, scope)
        val indexedResult = referenceLookupScopes(scope).firstNotNullOfOrNull { candidate ->
            val v3Identity = v3.identity(identity.apkPath, candidate, identity.sha256, identity.apkSize)
            v3.tryOpenCompletedScope(v3Identity) { reader -> indexed(IndexReader(reader)) }
        }
        if (indexedResult != null) return indexedResult
        val fallbackResult = fallback()
        requestBackgroundBuild(identity)
        return fallbackResult
    }

    fun <T> tryOpenCompletedScope(
        apk: String,
        scope: Scope,
        block: (IndexReader) -> T,
    ): T? {
        val identity = scopeIdentity(apk, scope)
        return referenceLookupScopes(scope).firstNotNullOfOrNull { candidate ->
            val v3Identity = v3.identity(identity.apkPath, candidate, identity.sha256, identity.apkSize)
            v3.tryOpenCompletedScope(v3Identity) { reader -> block(IndexReader(reader)) }
        }
    }

    fun requestBackgroundBuild(apk: String, scope: Scope) {
        if (closed.get()) return
        try {
            requestBackgroundBuild(scopeIdentity(apk, scope))
        } catch (failure: DexAnalysisFailure) {
            logger.debug("Could not schedule V3 {} build: {}", scope.fileName, failure.code)
        } catch (error: RuntimeException) {
            logger.debug("Could not schedule V3 {} build: {}", scope.fileName, error.javaClass.simpleName)
        }
    }

    private fun requestBackgroundBuild(identity: IndexIdentity) {
        val key = "${identity.sha256}:${identity.scope.fileName}"
        if (!queuedBuilds.add(key)) return
        try {
            executor.execute {
                try {
                    val v3Identity = v3.identity(identity.apkPath, identity.scope, identity.sha256, identity.apkSize)
                    v3.buildScope(v3Identity, explicit = false)
                } catch (error: Throwable) {
                    logger.debug("Background V3 {} build failed: {}", identity.scope.fileName, error.javaClass.simpleName)
                } finally {
                    queuedBuilds.remove(key)
                }
            }
        } catch (_: RejectedExecutionException) {
            queuedBuilds.remove(key)
        }
    }

    fun stats(): Map<String, Any?> = v3.stats().toMutableMap().also { values ->
        values["queue_depth"] = executor.queue.size
    }
    fun list(): List<Map<String, Any?>> = v3.list()
    fun verify(apk: String? = null, scope: Scope? = null): Map<String, Any?> = v3.verify(apk, scope)
    fun gc(dryRun: Boolean = false, legacy: Boolean = false, staleTemp: Boolean = false): Map<String, Any?> = v3.gc(dryRun, legacy, staleTemp)
    fun prewarm(apk: String, scopes: List<Scope>): List<BuildResult> {
        val path = apkPathResolver.resolve(apk).toAbsolutePath().normalize()
        return v3.prewarm(path, scopes).map { result ->
            BuildResult(
                status = result.status,
                buildId = result.buildId,
                scope = result.scope,
                reservedBytes = result.reservedBytes,
                finalBytes = result.finalBytes,
                postingCount = result.postingCount,
                diagnostic = result.diagnostic,
                poolBytes = result.poolBytes,
                runHighWaterBytes = result.runHighWaterBytes,
                peakBuilderMemory = result.peakBuilderMemory,
            )
        }
    }

    fun setMaxBytes(value: Long) = v3.setMaxBytes(value)

    /**
     * A references_all publication contains the three exact kind shards and
     * their logical-union marker. Try the operation-specific shard first: it carries the
     * same postings for a kind-specific query with one shard to open and one bundle
     * validation instead of two, which halves first-touch latency per APK. Fall back to the
     * union publication when the standalone shard is missing; a hit on either path returns
     * before any extension build is scheduled, so no needless build can race the query.
     */
    private fun referenceLookupScopes(scope: Scope): List<Scope> = when (scope) {
        Scope.REFERENCES_METHOD,
        Scope.REFERENCES_FIELD,
        Scope.REFERENCES_TYPE,
        -> listOf(scope, Scope.REFERENCES_ALL)
        else -> listOf(scope)
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        executor.shutdownNow()
        try {
            executor.awaitTermination(2, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        queuedBuilds.clear()
        v3.close()
    }

    private fun safeMessage(error: Throwable): String =
        (error.message ?: error::class.simpleName.orEmpty()).take(500)
}

internal fun configuredIndexHomePath(): Path {
    val configured = try {
        System.getenv("DEXSCOPE_INDEX_HOME")?.trim()?.takeIf(String::isNotEmpty)
    } catch (_: SecurityException) {
        null
    }
    if (configured != null) return Path.of(configured)
    val userHome = try {
        System.getProperty("user.home")
    } catch (_: SecurityException) {
        null
    }?.takeIf(String::isNotBlank) ?: "."
    return Path.of(userHome).resolve(".cache").resolve("dexscope").resolve("index")
}

private const val TOOL_VERSION = "0.3.0"
