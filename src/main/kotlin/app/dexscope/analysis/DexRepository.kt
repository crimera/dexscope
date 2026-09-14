package app.dexscope.analysis

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.MultiDexContainer
import java.io.File
import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermission
import java.util.Collections
import java.util.IdentityHashMap
import java.util.LinkedHashMap

/** Container extensions recognized by archive-backed readers. */
val SUPPORTED_CONTAINER_EXTENSIONS = setOf("apk", "apkm", "xapk", "zip")

/**
 * Resolves an APK identity to one normalized, readable file path.
 *
 * This resolver deliberately has no project-directory knowledge. A
 * relative path is resolved against [workingDirectory] (normally the process
 * working directory); callers that cross a daemon boundary should normalize
 * paths before sending them so the daemon's working directory is irrelevant.
 * The extension is intentionally not enforced: known container extensions are
 * accepted for diagnostics, while an explicit readable path with another
 * extension is allowed to reach the archive parser.
 */
class ApkPathResolver(
    workingDirectory: Path = defaultWorkingDirectory(),
) {
    private val normalizedWorkingDirectory = workingDirectory.toAbsolutePath().normalize()

    /** Normalizes an identity without requiring the file to exist yet. */
    fun normalize(apk: String): Path {
        val identity = apk.takeIf { it.isNotBlank() }
            ?: throw invalidIdentity(apk)
        if (identity.trim() == "." || identity.trim() == "..") {
            throw invalidIdentity(apk)
        }

        val rawPath = try {
            Path.of(identity)
        } catch (error: InvalidPathException) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "apk '$identity' is not a valid filesystem path: ${safePathMessage(error)}",
                recovery = "Provide a valid absolute or relative path to an APK/container file.",
                retryable = false,
                cause = error,
            )
        } catch (error: RuntimeException) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "apk '$identity' is not a valid filesystem path: ${safePathMessage(error)}",
                recovery = "Provide a valid absolute or relative path to an APK/container file.",
                retryable = false,
                cause = error,
            )
        }

        return try {
            (if (rawPath.isAbsolute) rawPath else normalizedWorkingDirectory.resolve(rawPath))
                .toAbsolutePath()
                .normalize()
        } catch (error: RuntimeException) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "Could not normalize APK path '$identity': ${safePathMessage(error)}",
                recovery = "Provide a valid absolute or relative path to an APK/container file.",
                retryable = false,
                cause = error,
            )
        }
    }

    /** Normalizes and validates the path as a regular readable file. */
    fun resolve(apk: String): Path {
        val path = resolveNoFollowAncestors(normalize(apk), apk)
        // V3 hashes the exact path without following symlinks. Keep the
        // cold resolver equally strict so a symlink cannot make cold and warm
        // identity/security semantics diverge.
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw DexAnalysisFailure(
                code = "APK_NOT_FOUND",
                message = "APK '$apk' was not found or is not a regular file.",
                recovery = "Provide an existing readable APK/container path on disk.",
                retryable = false,
            )
        }
        if (!Files.isReadable(path)) {
            throw DexAnalysisFailure(
                code = "APK_NOT_READABLE",
                message = "APK '$apk' is not readable.",
                recovery = "Check permissions or replace the APK at the supplied path.",
                retryable = false,
            )
        }
        return path
    }

    /**
     * Resolve existing path components one at a time. A root-owned system
     * alias such as macOS /tmp -> /private/tmp is converted to its physical
     * spelling; all other symlink components are rejected before parsing.
     */
    private fun resolveNoFollowAncestors(candidate: Path, original: String): Path {
        var current = candidate.root ?: throw invalidIdentity(original)
        val parts = candidate.iterator().asSequence().toList()
        for ((index, part) in parts.withIndex()) {
            current = current.resolve(part)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                return parts.drop(index + 1).fold(current) { parent, next -> parent.resolve(next) }.normalize()
            }
            if (Files.isSymbolicLink(current)) {
                if (!isTrustedSystemAlias(current)) {
                    throw DexAnalysisFailure(
                        code = "APK_NOT_FOUND",
                        message = "APK '$original' uses a symlinked path component and was rejected.",
                        recovery = "Provide a regular APK path without user-controlled symlink components.",
                        retryable = false,
                    )
                }
                current = try {
                    current.toRealPath()
                } catch (error: IOException) {
                    throw DexAnalysisFailure(
                        code = "APK_NOT_FOUND",
                        message = "APK '$original' could not resolve its system path alias.",
                        recovery = "Provide an existing readable APK/container path on disk.",
                        retryable = false,
                        cause = error,
                    )
                }
            }
        }
        return current
    }

    private fun isTrustedSystemAlias(alias: Path): Boolean {
        if (!Files.isSymbolicLink(alias) || alias.parent != alias.root) return false
        return try {
            val target = alias.toRealPath()
            if (!Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) return false
            val aliasOwner = Files.getOwner(alias, LinkOption.NOFOLLOW_LINKS).name
            val targetOwner = Files.getOwner(target, LinkOption.NOFOLLOW_LINKS).name
            val rootPermissions = Files.getPosixFilePermissions(alias.root, LinkOption.NOFOLLOW_LINKS)
            aliasOwner == "root" && targetOwner == "root" &&
                PosixFilePermission.GROUP_WRITE !in rootPermissions &&
                PosixFilePermission.OTHERS_WRITE !in rootPermissions
        } catch (_: UnsupportedOperationException) {
            false
        } catch (_: IOException) {
            false
        }
    }

    private fun invalidIdentity(apk: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "INVALID_ARGUMENT",
        message = "apk must be a non-empty absolute or relative path; '.' and '..' are not valid APK identities.",
        recovery = "Provide a path such as /data/sample.apk or ./sample.apk.",
        retryable = false,
        diagnostics = mapOf("apk" to apk.take(MAX_DIAGNOSTIC_LENGTH)),
    )

    private fun safePathMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private companion object {
        const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}

private fun defaultWorkingDirectory(): Path = try {
    Path.of(System.getProperty("user.dir", "."))
} catch (_: SecurityException) {
    Path.of(".")
}

/**
 * Lazily loads APK DEX entries and keeps a small per-process LRU cache.
 *
 * A loaded APK exposes one class collection regardless of how many DEX files
 * the APK contains. The container itself is retained through the class
 * implementations returned by dexlib2, so later tools can reuse the parsed
 * representation without reopening the APK.
 */
class DexRepository(
    internal val apkPathResolver: ApkPathResolver = ApkPathResolver(),
    private val maxCachedApks: Int = configuredMaxCachedApks(),
    internal val persistentIndex: SqliteIndexStore = SqliteIndexStore(apkPathResolver),
    private val containerLoader: DexContainerLoader = DexContainerLoader { path ->
        DexFileFactory.loadDexContainer(path.toFile(), Opcodes.getDefault())
    },
    private val inputLimits: V3InputLimits = V3InputLimits.fromEnvironment(),
) {
    init {
        require(maxCachedApks > 0) { "maxCachedApks must be positive" }
    }

    data class LoadedApk(
        val apk: String,
        val classes: List<ClassDef>,
        val anchorIndex: AnchorIndex,
        /** Lazily materializes incoming reference postings for this unified APK namespace. */
        val referenceIndex: ReferenceIndex = ReferenceIndex(classes),
        /** Maps each loaded class object to the sorted DEX entry that provided it. */
        val dexEntryByClass: Map<ClassDef, String> = emptyMap(),
        /** Maps each canonical descriptor to its sorted DEX entry for reusable provenance lookups. */
        val dexEntryByDescriptor: Map<String, String> = emptyMap(),
    ) {
        val classesByDescriptor: Map<String, List<ClassDef>> by lazy {
            classes.groupBy { it.type }
        }

        fun findClasses(descriptor: String): List<ClassDef> =
            classesByDescriptor[descriptor].orEmpty()

        /**
         * Returns the DEX entry containing [descriptor] in this unified APK.
         *
         * The descriptor map is populated while the APK is loaded, so callers
         * do not need to know which multidex entry owns a class or scan split
         * DEX collections themselves.
         */
        fun dexEntryForClass(descriptor: String): String {
            dexEntryByDescriptor[descriptor]?.let { return it }

            // Keep manually constructed LoadedApk values useful for callers
            // that only provide the original identity-based provenance map.
            classes.firstOrNull { it.type == descriptor }?.let { classDef ->
                dexEntryByClass[classDef]?.let { return it }
            }

            throw DexAnalysisFailure(
                code = "DEX_PARSE_FAILED",
                message = "Could not determine the DEX entry containing class '$descriptor' in APK '$apk'.",
                recovery = "Replace or re-obtain the APK and retry the class search.",
                retryable = false,
            )
        }
    }

    private data class CacheStamp(
        val size: Long,
        val modifiedTime: FileTime,
        val fileKey: Any?,
    )

    private data class CachedApk(
        val stamp: CacheStamp,
        val loaded: LoadedApk,
    )

    private val cache = object : LinkedHashMap<String, CachedApk>(maxCachedApks, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedApk>?): Boolean =
            size > maxCachedApks
    }

    private data class CachedClassIndex(
        val stamp: CacheStamp,
        val index: ClassIndex,
    )

    private val classIndexCache = object : LinkedHashMap<String, CachedClassIndex>(maxCachedApks, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedClassIndex>?): Boolean =
            size > maxCachedApks
    }

    @Synchronized
    internal fun classIndex(apk: String): ClassIndex {
        val apkPath = apkPathResolver.resolve(apk)
        val cacheKey = apkPath.toString()
        val stamp = cacheStamp(apkPath)

        // 1. Check in-memory class index cache
        classIndexCache[cacheKey]?.let { cached ->
            if (cached.stamp == stamp) return cached.index
            classIndexCache.remove(cacheKey)
        }

        // 2. Check if LoadedApk is in memory
        cache[cacheKey]?.let { cached ->
            if (cached.stamp == stamp) {
                val index = ClassIndex.fromLoadedClasses(
                    apk = apk,
                    classes = cached.loaded.classes,
                    dexEntryByDescriptor = cached.loaded.dexEntryByDescriptor,
                    dexEntryByClass = cached.loaded.dexEntryByClass,
                )
                classIndexCache[cacheKey] = CachedClassIndex(stamp, index)
                return index
            }
        }

        // 3. Check if CLASS_HEADERS is indexed on disk in persistentIndex
        val indexed = persistentIndex.withCompletedScopeOrElse(
            apk = apk,
            scope = SqliteIndexStore.Scope.CLASS_HEADERS,
            indexed = { reader ->
                ClassIndex.fromIndexReader(apk, reader)
            },
            fallback = { null },
        )
        if (indexed != null) {
            classIndexCache[cacheKey] = CachedClassIndex(stamp, indexed)
            return indexed
        }

        // 4. Fallback: load container into LoadedApk
        val loaded = load(apk)
        val index = ClassIndex.fromLoadedClasses(
            apk = apk,
            classes = loaded.classes,
            dexEntryByDescriptor = loaded.dexEntryByDescriptor,
            dexEntryByClass = loaded.dexEntryByClass,
        )
        classIndexCache[cacheKey] = CachedClassIndex(stamp, index)
        return index
    }

    @Synchronized
    fun load(apk: String): LoadedApk {
        return loadInternal(apk, null)
    }

    /**
     * Loads on the caller's thread under an existing absolute deadline. The
     * parser API is synchronous and opaque, so this path combines a size /
     * remaining-time preflight with checks immediately before and after the
     * parser call. It deliberately creates no worker or executor: there is no
     * thread to orphan when a load times out.
     */
    @Synchronized
    internal fun loadBounded(
        apk: String,
        deadlineNanos: Long,
        timeoutCode: String,
        timeoutMillis: Long,
    ): LoadedApk = loadInternal(
        apk,
        BoundedLoadBudget(deadlineNanos, timeoutCode, timeoutMillis, apk),
    )

    private fun loadInternal(apk: String, budget: BoundedLoadBudget?): LoadedApk {
        budget?.check("resolving APK")
        val apkPath = apkPathResolver.resolve(apk)
        budget?.check("resolving APK")
        val apkFile = apkPath.toFile()
        val cacheKey = apkPath.toString()
        val stamp = cacheStamp(apkPath)
        budget?.check("reading APK metadata")
        cache[cacheKey]?.let { cached ->
            if (cached.stamp == stamp) {
                budget?.check("using cached APK")
                return cached.loaded
            }
            cache.remove(cacheKey)
        }
        budget?.preflight(stamp.size)

        val loaded = try {
            loadContainer(apkFile, apkPath.toString(), budget)
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: V3InputTooLargeException) {
            throw DexAnalysisFailure(
                code = "INDEX_INPUT_TOO_LARGE",
                message = error.message ?: "APK exceeds a configured DEX input limit.",
                recovery = "Use an APK within the configured bounded input limits, then retry.",
                retryable = false,
                diagnostics = mapOf(
                    "limit" to error.limitName,
                    "limit_value" to error.limit,
                    "observed_at_least" to error.observed,
                ),
            )
        } catch (error: IOException) {
            throw DexAnalysisFailure(
                code = "DEX_PARSE_FAILED",
                message = "Could not parse DEX entries in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the search.",
                retryable = false,
                cause = error,
            )
        } catch (error: RuntimeException) {
            throw DexAnalysisFailure(
                code = "DEX_PARSE_FAILED",
                message = "Could not parse DEX entries in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the search.",
                retryable = false,
                cause = error,
            )
        }

        budget?.check("loading APK")
        val finalStamp = cacheStamp(apkPath)
        if (finalStamp != stamp) {
            throw DexAnalysisFailure(
                code = "APK_CHANGED_DURING_LOAD",
                message = "APK '$apk' changed while its DEX entries were being loaded.",
                recovery = "Wait for the APK write to complete, then retry.",
                retryable = true,
            )
        }
        budget?.check("validating APK after load")
        cache[cacheKey] = CachedApk(finalStamp, loaded)
        return loaded
    }

    /** Drops parsed DEX state so a long-lived daemon can release APK memory. */
    @Synchronized
    fun clearCache() {
        cache.clear()
    }

    /** Resolves an explicit APK path without parsing its DEX entries. */
    internal fun resolveApkFile(apk: String): File = apkPathResolver.resolve(apk).toFile()

    /** Normalizes an explicit path for request-level duplicate validation. */
    internal fun normalizeApkPath(apk: String): Path = apkPathResolver.normalize(apk)

    private fun cacheStamp(path: Path): CacheStamp = try {
        val attributes = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!attributes.isRegularFile || Files.isSymbolicLink(path)) {
            throw IOException("APK is not a regular file")
        }
        CacheStamp(
            size = attributes.size(),
            modifiedTime = attributes.lastModifiedTime(),
            fileKey = attributes.fileKey(),
        )
    } catch (error: IOException) {
        throw DexAnalysisFailure(
            code = "APK_NOT_READABLE",
            message = "Could not read APK metadata for '$path': ${safeMessage(error)}",
            recovery = "Check the APK path and permissions, then retry.",
            retryable = false,
            cause = error,
        )
    }

    private fun loadContainer(apkFile: File, apk: String, budget: BoundedLoadBudget? = null): LoadedApk {
        budget?.check("starting DEX load")
        val container = try {
            containerLoader.load(apkFile.toPath())
        } catch (error: DexFileFactory.DexFileNotFoundException) {
            throw DexAnalysisFailure(
                code = "NO_DEX",
                message = "APK '$apk' does not contain readable DEX files.",
                recovery = "Use an APK containing readable classes.dex entries.",
                retryable = false,
                cause = error,
            )
        }
        budget?.check("loading DEX container")

        val entryNames = limitedEntryNames(container.dexEntryNames, apk)
        if (entryNames.isEmpty()) {
            throw DexAnalysisFailure(
                code = "NO_DEX",
                message = "APK '$apk' does not contain DEX entries.",
                recovery = "Use an APK containing readable classes.dex entries.",
                retryable = false,
            )
        }

        val dexEntryByClass = IdentityHashMap<ClassDef, String>()
        val dexEntryByDescriptor = LinkedHashMap<String, String>()
        val classes = ArrayList<ClassDef>(minOf(inputLimits.maxClasses, 16384))
        entryNames.sorted().forEach { entryName ->
                budget?.check("reading DEX entry '$entryName'")
                val entry = try {
                    container.getEntry(entryName)
                } catch (error: IOException) {
                    throw DexAnalysisFailure(
                        code = "DEX_PARSE_FAILED",
                        message = "Could not read DEX entry '$entryName' in APK '$apk': ${safeMessage(error)}",
                        recovery = "Replace or re-obtain the APK, then retry the search.",
                        retryable = false,
                        cause = error,
                    )
                }
                    ?: throw DexAnalysisFailure(
                        code = "DEX_PARSE_FAILED",
                        message = "DEX entry '$entryName' disappeared while reading APK '$apk'.",
                        recovery = "Replace or re-obtain the APK, then retry the search.",
                        retryable = false,
                    )

                try {
                    for (classDef in entry.dexFile.classes) {
                        if (classes.size >= inputLimits.maxClasses) {
                            throw V3InputTooLargeException("classes", inputLimits.maxClasses.toLong(), classes.size.toLong() + 1L)
                        }
                        budget?.check("reading classes from DEX entry '$entryName'")
                        classes += classDef
                        dexEntryByClass[classDef] = entryName
                        dexEntryByDescriptor.putIfAbsent(classDef.type, entryName)
                    }
                } catch (error: RuntimeException) {
                    if (error is V3InputTooLargeException) throw error
                    throw DexAnalysisFailure(
                        code = "DEX_PARSE_FAILED",
                        message = "Could not parse DEX entry '$entryName' in APK '$apk': ${safeMessage(error)}",
                        recovery = "Replace or re-obtain the APK, then retry the search.",
                        retryable = false,
                        cause = error,
                    )
            }
        }

        return LoadedApk(
            apk = apk,
            classes = classes,
            anchorIndex = AnchorIndex(classes),
            referenceIndex = ReferenceIndex(classes),
            dexEntryByClass = Collections.unmodifiableMap(dexEntryByClass),
            dexEntryByDescriptor = Collections.unmodifiableMap(dexEntryByDescriptor),
        )
    }

    private fun limitedEntryNames(names: List<String>, apk: String): List<String> {
        if (names.size > inputLimits.maxDexEntries) {
            throw V3InputTooLargeException("DEX entries", inputLimits.maxDexEntries.toLong(), names.size.toLong())
        }
        return ArrayList<String>(names.size).also { result ->
            names.forEach { name ->
                if (result.size >= inputLimits.maxDexEntries) {
                    throw V3InputTooLargeException("DEX entries", inputLimits.maxDexEntries.toLong(), result.size.toLong() + 1L)
                }
                result += name
            }
        }
    }

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    companion object {
        const val DEFAULT_MAX_CACHED_APKS = 2
        /** Legacy upper-bound name retained for source compatibility. */
        const val MAX_CACHED_APKS = 4
        private const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}

/** Explicit parser seam used by bounded-load tests and controlled deployments. */
fun interface DexContainerLoader {
    fun load(path: Path): MultiDexContainer<out DexFile>
}

private class BoundedLoadBudget(
    private val deadlineNanos: Long,
    private val timeoutCode: String,
    private val timeoutMillis: Long,
    private val apk: String,
) {
    fun check(stage: String) {
        if (Thread.currentThread().isInterrupted || System.nanoTime() >= deadlineNanos) {
            throw timeout(stage)
        }
    }

    fun preflight(size: Long) {
        check("preflighting APK load")
        val remainingNanos = (deadlineNanos - System.nanoTime()).coerceAtLeast(0L)
        val remainingMillis = (remainingNanos / 1_000_000L).coerceAtLeast(1L)
        val timeBytes = if (remainingMillis > Long.MAX_VALUE / LOAD_BYTES_PER_MILLISECOND) {
            MAX_PREFLIGHT_BYTES
        } else {
            remainingMillis * LOAD_BYTES_PER_MILLISECOND
        }
        val allowedBytes = minOf(MAX_PREFLIGHT_BYTES, maxOf(MIN_PREFLIGHT_BYTES, timeBytes))
        if (size > allowedBytes) {
            throw timeout("preflighting APK load size")
        }
    }

    private fun timeout(stage: String): DexAnalysisFailure = DexAnalysisFailure(
        code = timeoutCode,
        message = "Bounded DEX load for '$apk' exceeded its ${timeoutMillis} ms deadline while $stage.",
        recovery = "Retry after the APK is available and the process is not under load, or raise the bounded timeout.",
        retryable = true,
        diagnostics = mapOf(
            "stage" to stage.take(MAX_DIAGNOSTIC_LENGTH),
            "timeout_millis" to timeoutMillis,
            "load_policy" to "same-thread size preflight plus post-load deadline check",
        ),
    )

    private companion object {
        const val LOAD_BYTES_PER_MILLISECOND = 256L * 1024L
        const val MIN_PREFLIGHT_BYTES = 64L * 1024L
        const val MAX_PREFLIGHT_BYTES = 1L * 1024L * 1024L * 1024L
        const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}

private const val MAX_CONFIGURED_CACHED_APKS = DexRepository.MAX_CACHED_APKS

/**
 * Two cached APKs cover the usual old-vs-new pairwise diff without reloads while
 * keeping heap bounded (each cached Twitter-size APK is a few hundred MB against a
 * 3g default heap). Comparisons and batch requests still load entries sequentially;
 * callers sweeping 3+ versions can opt up to [MAX_CACHED_APKS] with
 * DEXSCOPE_MAX_CACHED_APKS (and DEXSCOPE_MAX_HEAP for headroom).
 */
internal fun configuredMaxCachedApks(): Int = try {
    System.getenv("DEXSCOPE_MAX_CACHED_APKS")
        ?.toIntOrNull()
        ?.takeIf { it in 1..MAX_CONFIGURED_CACHED_APKS }
        ?: DexRepository.DEFAULT_MAX_CACHED_APKS
} catch (_: SecurityException) {
    DexRepository.DEFAULT_MAX_CACHED_APKS
}

data class DexAnalysisFailure(
    val code: String,
    override val message: String,
    val recovery: String,
    val retryable: Boolean,
    override val cause: Throwable? = null,
    val diagnostics: Map<String, Any?>? = null,
) : RuntimeException(message, cause)
