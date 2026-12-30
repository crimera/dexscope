package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import java.io.BufferedOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Collections
import java.util.LinkedHashMap
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.LongAdder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Rewrites an APK the way an R8 upgrade might, so a patch set can be tested against churn before
 * the app ships it.
 *
 * The input is parsed into private DEX views; nothing cached by [DexRepository] is read or changed.
 * The output is unsigned and meant for patch tooling. Strings that name classes, such as generic
 * signatures and reflection targets, keep their old values.
 */
class ChurnApk(private val apkPathResolver: ApkPathResolver) {
    enum class Mode(val option: String) {
        NAMES("names"),
        MEMBERS("members"),
        REPACK("repack"),
        APPEND_I("append-i"),
        PREPEND_PARAM("prepend-param"),
        SWAP("swap"),
        HOIST("hoist"),
        DECOY("decoy"),
        NOP("nop"),
        ;

        /** True when the mode changes instructions rather than names. */
        val editsCode: Boolean get() = editsPrototypes || this == HOIST || this == NOP

        /** True when the mode changes parameter lists and the calls that use them. */
        val editsPrototypes: Boolean get() = this == APPEND_I || this == PREPEND_PARAM || this == SWAP

        companion object {
            private val PRESETS: Map<String, Set<Mode>> = mapOf(
                "strict" to linkedSetOf(NAMES, APPEND_I, HOIST, DECOY),
                "stress" to linkedSetOf(NAMES, APPEND_I, HOIST, DECOY, SWAP, PREPEND_PARAM),
            )

            fun parse(value: String): Mode = entries.firstOrNull { it.option == value.trim().lowercase() }
                ?: throw IllegalArgumentException(
                    "Unknown churn mode '$value'. Use ${entries.joinToString { it.option }}, or preset strict/stress.",
                )

            fun parseAll(values: List<String>): Set<Mode> = linkedSetOf<Mode>().apply {
                values.forEach { raw ->
                    val normalized = raw.trim().lowercase()
                    PRESETS[normalized]?.let(::addAll) ?: add(parse(normalized))
                }
            }
        }
    }

    data class Request(
        val apk: String,
        val output: String,
        val modes: Set<Mode>,
        val scopes: List<String> = emptyList(),
        val seed: Long = DEFAULT_SEED,
        val repackTo: String? = null,
        val map: String? = null,
        /** A patched copy of [apk]; limits the churn to what the patches changed and what that calls. */
        val touchedFrom: String? = null,
    )

    data class Result(
        val apk: String,
        val output: String,
        val map: String?,
        val seed: Long,
        val modes: List<String>,
        val scopes: List<String>,
        val touchedFrom: String?,
        val mutatedClasses: Int,
        val mutatedMethods: Int,
        val counts: Map<String, Int>,
        val dexFiles: Int,
        val rewrittenDexFiles: Int,
        val unresolvedReferences: Int,
        val unresolvedSamples: List<String>,
        val invalidRegisters: Int,
        val durationMillis: Long,
    ) {
        val valid: Boolean get() = unresolvedReferences == 0 && invalidRegisters == 0

        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "status" to if (valid) "OK" else "INVALID",
            "apk" to apk,
            "output" to output,
            "map" to map,
            "seed" to seed,
            "modes" to modes,
            "scopes" to scopes,
            "touched_from" to touchedFrom,
            "mutated_classes" to mutatedClasses,
            "mutated_methods" to mutatedMethods,
            "counts" to counts,
            "dex_files" to dexFiles,
            "rewritten_dex_files" to rewrittenDexFiles,
            "unresolved_references" to unresolvedReferences,
            "unresolved_samples" to unresolvedSamples,
            "invalid_registers" to invalidRegisters,
            "duration_ms" to durationMillis,
        )

        fun toCompact(): String = buildString {
            if (!valid) append("FAILED: ")
            append("churned ").append(mutatedClasses).append(" class(es), ").append(mutatedMethods)
                .append(" method(s) with ").append(modes.joinToString("+")).append(" (seed ").append(seed)
                .append(", scope ").append(scopes.joinToString(","))
            touchedFrom?.let { append(", touched from ").append(it) }
            append(")\n")
            append("  ").append(counts.entries.joinToString(", ") { "${it.key}=${it.value}" }).append('\n')
            append("  unresolved references: ").append(unresolvedReferences)
                .append(", invalid registers: ").append(invalidRegisters).append('\n')
            unresolvedSamples.forEach { append("    ").append(it).append('\n') }
            append("  output: ").append(output).append(" (").append(rewrittenDexFiles).append(" of ")
                .append(dexFiles).append(" dex rewritten, unsigned)\n")
            map?.let { append("  map: ").append(it).append('\n') }
            append("  duration: ").append(durationMillis).append(" ms")
        }
    }

    /** One at a time: a large APK needs most of the default daemon heap. */
    @Synchronized
    fun churn(request: Request): Result {
        val started = System.nanoTime()
        require(request.modes.isNotEmpty()) { "At least one churn mode is required." }
        val modes = Mode.entries.filter(request.modes::contains)
        val scopes = request.scopes.map(::normalizeScope).ifEmpty { listOf("L") }
        require(request.repackTo == null || Mode.REPACK in modes) { "repack_to requires the repack mode." }

        val input = apkPathResolver.resolve(request.apk)
        val output = writablePath(request.output, "output")
        val mapPath = request.map?.let { writablePath(it, "map") }
        require(!sameFile(input, output)) { "The output must not be the input APK." }
        require(mapPath == null || (!sameFile(input, mapPath) && !sameFile(output, mapPath))) {
            "The map must not be the input or output APK."
        }

        val touchedFrom = request.touchedFrom?.let(apkPathResolver::resolve)
        require(touchedFrom == null || !sameFile(touchedFrom, input)) {
            "touched_from must be a patched copy, not the input APK."
        }
        require(touchedFrom == null || (!sameFile(touchedFrom, output) && (mapPath == null || !sameFile(touchedFrom, mapPath)))) {
            "The output and map must not be the touched_from APK."
        }

        val dexFiles = ChurnDexFiles.read(input)
        val inputIndex = ChurnClassIndex(dexFiles.values)
        val touched = touchedFrom?.let { ChurnTouched.find(inputIndex, ChurnClassIndex(ChurnDexFiles.read(it).values)) }
        val scope = ChurnScope(scopes, touched?.touched)
        if (touched != null && touched.touched.classes.none(scope::includes)) {
            throw DexAnalysisFailure(
                code = "NOTHING_TOUCHED",
                message = "'$touchedFrom' changes no class of '$input' in scope ${scopes.joinToString(",")}.",
                recovery = "Pass the same APK version after patching, and check --scope.",
                retryable = false,
            )
        }
        val plan = plan(dexFiles, inputIndex, request, modes, scope)
        val rewritten = rewrite(dexFiles, plan)
        val check = check(rewritten, modes.any(Mode::editsCode))
        // An APK may ship dangling references. Only references broken by the churn count against it.
        val unresolved = if (check.unresolved.isEmpty()) 0
        else (check.unresolved.size - unresolvedReferences(plan.index, dexFiles.values).size).coerceAtLeast(0)

        writeAtomically(output) { temporary -> writeApk(input, temporary, rewritten) }
        mapPath?.let { path -> writeAtomically(path) { Files.newOutputStream(it).buffered().use(plan.map::write) } }

        return Result(
            apk = input.toString(),
            output = output.toString(),
            map = mapPath?.toString(),
            seed = request.seed,
            modes = modes.map(Mode::option),
            scopes = scopes,
            touchedFrom = touchedFrom?.toString(),
            mutatedClasses = plan.touchedClasses.size,
            mutatedMethods = plan.editedMethods.toInt() + plan.renamedMethods,
            counts = touched?.let {
                linkedMapOf(
                    "modified_classes" to it.modifiedClasses,
                    "modified_methods" to it.modifiedMethods,
                    "direct_callees" to it.callees,
                )
            }.orEmpty() + plan.counts + plan.bodyCounts.mapValues { it.value.toInt() },
            dexFiles = rewritten.size,
            rewrittenDexFiles = rewritten.count { (name, dex) -> dexFiles[name]?.raw !== dex.raw },
            unresolvedReferences = unresolved,
            unresolvedSamples = if (unresolved == 0) emptyList() else check.unresolved.take(MAX_SAMPLES),
            invalidRegisters = check.invalidRegisters,
            durationMillis = (System.nanoTime() - started) / 1_000_000,
        )
    }

    private class Plan(
        val map: ChurnMap,
        val index: ChurnClassIndex,
        val decoys: List<ClassDef>,
        val counts: Map<String, Int>,
        val renamedMethods: Int,
        /** Filled in while the DEX files are rewritten. */
        val bodyCounts: Map<String, LongAdder>,
        val edit: ((Method) -> Method?)?,
    ) {
        val touchedClasses: MutableSet<String> = ConcurrentHashMap.newKeySet<String>().also {
            it += map.classes.keys
            it += map.fields.keys
            it += map.methods.keys
            it += map.decoys.keys
        }
        val editedMethods = LongAdder()
    }

    /**
     * Plans every mode against the input names. Code edits run first and renames last, so modes
     * compose without knowing about each other. `repack` wins over `names` for a class both move.
     */
    private fun plan(
        dexFiles: Map<String, ChurnDexFile>,
        inputIndex: ChurnClassIndex,
        request: Request,
        modes: List<Mode>,
        inputScope: ChurnScope,
    ): Plan {
        val seed = request.seed
        val counts = LinkedHashMap<String, Int>()

        val decoys = if (Mode.DECOY in modes) ChurnNames(inputIndex, inputScope).decoys(seed) else null
        val scope = inputScope.withClasses(decoys?.imitated?.keys.orEmpty())
        decoys?.let { counts["decoy_classes"] = it.classes.size }
        val index = if (decoys == null) inputIndex
        else ChurnClassIndex(dexFiles.values + EditedDexFile(dexFiles.values.first().opcodes, decoys.classes.toSet()))

        val prototypes = if (modes.any(Mode::editsPrototypes)) {
            ChurnPrototypeEdits(
                index,
                scope::includes,
                swap = Mode.SWAP in modes,
                append = Mode.APPEND_I in modes,
                prepend = Mode.PREPEND_PARAM in modes,
                seed = seed,
            )
        } else null
        prototypes?.let {
            counts["edited_prototypes"] = it.all.size
            counts["skipped_prototypes"] = it.skipped
            if (Mode.PREPEND_PARAM in modes) {
                val (constructors, helpers) = it.all.filter { edit -> edit.prepend }.partition { edit -> edit.constructor }
                counts["prepended_static_methods"] = helpers.size
                counts["prepended_constructors"] = constructors.size
            }
        }

        val names = ChurnNames(index, scope)
        val classes = HashMap<String, String>()
        if (Mode.NAMES in modes) {
            classes += names.shuffleClasses(seed)
            counts["renamed_classes"] = classes.size
        }
        if (Mode.REPACK in modes) {
            val target = normalizePackage(request.repackTo ?: (packageOf(scope.prefixes.first()) + "r8repacked/"))
            val moved = names.repackage(seed, target)
            classes += moved.classes
            counts["repackaged_classes"] = moved.classes.size
            counts["skipped_illegal_moves"] = moved.illegal
        }
        val members = if (Mode.MEMBERS in modes) names.shuffleMembers(seed) else null
        var renamedMethods = 0
        members?.let {
            renamedMethods = it.methods.entries.sumOf { (type, renamed) ->
                index.classes.getValue(type).methods.count { method -> method.name in renamed }
            }
            counts["renamed_fields"] = it.fields.values.sumOf(Map<String, String>::size)
            counts["renamed_static_methods"] = renamedMethods
        }

        val hoist = Mode.HOIST in modes
        val nop = Mode.NOP in modes
        val hoisted = LongAdder()
        val padded = LongAdder()
        val edit: ((Method) -> Method?)? = if (prototypes == null && !hoist && !nop) null else { method ->
            var result = prototypes?.apply(method)
            if (scope.includes(method)) {
                if (hoist && ChurnCodeEdits.canHoist(result ?: method)) {
                    result = ChurnCodeEdits.hoist(result ?: method)
                    hoisted.increment()
                }
                if (nop) ChurnCodeEdits.insertNops(result ?: method, seed)?.let {
                    result = it
                    padded.increment()
                }
            }
            result
        }
        return Plan(
            map = ChurnMap(
                seed = seed,
                modes = modes.map(Mode::option),
                scopes = scope.prefixes,
                classes = classes,
                fields = members?.fields.orEmpty(),
                methods = members?.methods.orEmpty(),
                prototypes = prototypes?.all.orEmpty().associate {
                    it.method.toString() to ChurnMap.Prototype(it.method, it.parameters, it.order, it.append, it.prepend, it.appendedIndex)
                },
                decoys = decoys?.imitated.orEmpty(),
                touched = scope.touched,
            ),
            index = index,
            decoys = decoys?.classes.orEmpty(),
            counts = counts,
            renamedMethods = renamedMethods,
            bodyCounts = buildMap {
                if (hoist) put("hoisted_methods", hoisted)
                if (nop) put("nop_padded_methods", padded)
            },
            edit = edit,
        )
    }

    private fun rewrite(dexFiles: Map<String, ChurnDexFile>, plan: Plan): LinkedHashMap<String, ChurnDexFile> {
        val sources = LinkedHashMap<String, DexFile>(dexFiles)
        decoyDexFiles(plan.decoys).forEach { classes ->
            sources[ChurnDexFiles.entryName(sources.size + 1)] =
                EditedDexFile(dexFiles.values.first().opcodes, classes)
        }
        val executor = Executors.newFixedThreadPool(WRITER_THREADS)
        try {
            val pending = sources.map { (name, dex) ->
                name to executor.submit(Callable { rewriteDex(name, dex, plan) })
            }
            return pending.associateTo(LinkedHashMap()) { (name, result) -> name to result.get() }
        } catch (error: ExecutionException) {
            val cause = error.cause ?: error
            if (cause is DexAnalysisFailure || cause is Error) throw cause
            throw DexAnalysisFailure(
                code = "CHURN_FAILED",
                message = "Could not write the churned DEX files: ${cause.message ?: cause.javaClass.simpleName}",
                recovery = "Narrow --scope or run the modes separately.",
                retryable = false,
                cause = cause,
            )
        } finally {
            executor.shutdownNow()
        }
    }

    private fun rewriteDex(name: String, source: DexFile, plan: Plan): ChurnDexFile {
        var dex = source
        plan.edit?.let { edit ->
            var changed = false
            val classes = LinkedHashSet<ClassDef>()
            source.classes.forEach { original ->
                val edited = if (plan.index.isLoaded(original.type, source) || source !is ChurnDexFile) {
                    editClass(original, plan, edit)
                } else {
                    // ART ignores a second definition, and call sites were only validated for the first.
                    original
                }
                changed = changed || edited !== original
                classes += edited
            }
            if (changed) dex = EditedDexFile(source.opcodes, classes)
        }
        val map = plan.map
        val renamed = source !is ChurnDexFile || source.typeSection.any { type ->
            val element = elementType(type)
            element in map.classes || element in map.fields || element in map.methods
        }
        if (renamed) dex = ChurnNames.rename(dex, map)
        if (dex is ChurnDexFile) return dex
        val store = MemoryDataStore((source as? ChurnDexFile)?.raw?.size ?: INITIAL_DEX_BYTES)
        DexPool.writeTo(store, dex)
        return ChurnDexFiles.parse(name, store.data)
    }

    private fun editClass(original: ClassDef, plan: Plan, edit: (Method) -> Method?): ClassDef {
        var count = 0
        val methods = original.methods.map { method -> edit(method)?.also { count++ } ?: method }
        if (count == 0) return original
        plan.touchedClasses += original.type
        plan.editedMethods.add(count.toLong())
        return EditedClass(original, methods)
    }

    /** Splits decoys so that no DEX comes near the 65,536 method or field reference limit. */
    private fun decoyDexFiles(decoys: List<ClassDef>): List<Set<ClassDef>> {
        val result = ArrayList<MutableSet<ClassDef>>()
        var members = 0
        decoys.forEach { decoy ->
            val size = decoy.methods.count() + decoy.fields.count() + 1
            if (result.isEmpty() || members + size > MAX_DECOY_MEMBERS) {
                result += LinkedHashSet<ClassDef>()
                members = 0
            }
            result.last() += decoy
            members += size
        }
        return result
    }

    private class Check(val unresolved: List<String>, val invalidRegisters: Int)

    private fun check(dexFiles: Map<String, ChurnDexFile>, codeEdited: Boolean): Check {
        val index = ChurnClassIndex(dexFiles.values)
        val invalid = LongAdder()
        if (codeEdited) {
            index.classes.values.parallelStream().forEach { owner ->
                owner.methods.forEach { invalid.add(invalidRegisters(it).toLong()) }
            }
        }
        return Check(unresolvedReferences(index, dexFiles.values), invalid.toInt())
    }

    /** Reads the DEX reference tables, which list every member any instruction can name. */
    private fun unresolvedReferences(index: ChurnClassIndex, dexFiles: Collection<ChurnDexFile>): List<String> {
        val missing = ConcurrentHashMap.newKeySet<String>()
        dexFiles.parallelStream().forEach { dex ->
            dex.fieldSection.forEach {
                if (it.definingClass in index.classes &&
                    index.resolveField(it) == ChurnClassIndex.Resolution.Missing
                ) missing += "${it.definingClass}->${it.name}:${it.type}"
            }
            dex.methodSection.forEach {
                if (it.definingClass in index.classes && !ChurnClassIndex.isObjectMethod(it) &&
                    index.resolveMethod(it) == ChurnClassIndex.Resolution.Missing
                ) missing += MethodId.of(it).toString()
            }
        }
        return missing.sorted()
    }

    private fun invalidRegisters(method: Method): Int {
        val body = method.implementation ?: return 0
        val limit = body.registerCount
        var count = if (incomingRegisters(method) > limit) 1 else 0
        body.instructions.forEach { instruction ->
            val registers = SoundCfgMapper.registersOf(instruction)
            if (registers.any { it >= limit }) count++
            val receiver = when {
                isStaticInvoke(instruction.opcode) -> 0
                isDirectInvoke(instruction.opcode) -> 1
                else -> return@forEach
            }
            val target = (instruction as ReferenceInstruction).reference as MethodReference
            if (registers.size != receiver + target.parameterTypes.sumOf(::registerWidth)) count++
        }
        return count
    }

    private fun writeApk(input: Path, output: Path, dexFiles: Map<String, ChurnDexFile>) {
        ZipFile(input.toFile()).use { source ->
            ZipOutputStream(BufferedOutputStream(Files.newOutputStream(output), COPY_BUFFER_BYTES)).use { target ->
                // The output is a throwaway test input, so speed matters more than size.
                target.setLevel(1)
                Collections.list(source.entries()).forEach { entry ->
                    if (entry.isDirectory || ChurnDexFiles.DEX_ENTRY.matches(entry.name)) return@forEach
                    val bytes = source.getInputStream(entry).use { it.readBytes() }
                    put(target, entry.name, bytes, stored = entry.method == ZipEntry.STORED)
                }
                dexFiles.forEach { (name, dex) -> put(target, name, dex.raw, stored = true) }
            }
        }
    }

    private fun put(target: ZipOutputStream, name: String, bytes: ByteArray, stored: Boolean) {
        val entry = ZipEntry(name)
        if (stored) {
            entry.method = ZipEntry.STORED
            entry.size = bytes.size.toLong()
            entry.compressedSize = bytes.size.toLong()
            entry.crc = CRC32().apply { update(bytes) }.value
        }
        target.putNextEntry(entry)
        target.write(bytes)
        target.closeEntry()
    }

    private fun writeAtomically(path: Path, write: (Path) -> Unit) {
        try {
            // Unlike createTempFile, this leaves the permissions of the finished file to the umask.
            val temporary = path.resolveSibling(".${path.fileName}.${UUID.randomUUID()}.tmp")
            try {
                write(temporary)
                Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } finally {
                Files.deleteIfExists(temporary)
            }
        } catch (error: IOException) {
            throw DexAnalysisFailure(
                code = "OUTPUT_NOT_WRITABLE",
                message = "Could not write '$path': ${error.message ?: error.javaClass.simpleName}",
                recovery = "Check the directory's permissions and free space.",
                retryable = false,
                cause = error,
            )
        }
    }

    private fun writablePath(value: String, name: String): Path {
        val path = try {
            Path.of(value)
        } catch (_: InvalidPathException) {
            null
        }
        require(path != null && path.isAbsolute) { "$name must be an absolute path." }
        val normalized = path.normalize()
        require(normalized.parent != null && Files.isDirectory(normalized.parent)) {
            "The directory for $name '$normalized' does not exist."
        }
        require(!Files.isDirectory(normalized)) { "$name '$normalized' is a directory." }
        return normalized
    }

    private fun sameFile(first: Path, second: Path): Boolean =
        first == second || (Files.exists(first) && Files.exists(second) && Files.isSameFile(first, second))

    companion object {
        const val DEFAULT_SEED = 42L
        private const val MAX_SAMPLES = 10
        private const val WRITER_THREADS = 4
        private const val MAX_DECOY_MEMBERS = 40_000
        private const val INITIAL_DEX_BYTES = 1 shl 20
        private const val COPY_BUFFER_BYTES = 1 shl 20

        /** Accepts `Lcom/x/`, `com/x/`, and `com.x.`; the result is a descriptor prefix. */
        internal fun normalizeScope(value: String): String {
            val path = value.trim().replace('.', '/')
            require(path.isNotEmpty()) { "A churn scope must not be empty." }
            return if (path.startsWith("L") && (path.length == 1 || '/' in path)) path else "L$path"
        }

        internal fun normalizePackage(value: String): String =
            normalizeScope(value).let { if (it == "L" || it.endsWith("/")) it else "$it/" }
    }
}
