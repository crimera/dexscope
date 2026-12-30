package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.ReferenceType
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import java.nio.file.Path
import java.util.BitSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Compares the extension calls a patch set inserted into an APK with those it inserted into a
 * churned copy. A patch that reports success but hooks nothing, or hooks with stale registers,
 * shows up here and nowhere in the patcher's own report.
 */
class HookDiff(private val apkPathResolver: ApkPathResolver) {
    data class Request(
        val baselineApk: String,
        val churnedApk: String,
        val map: String,
        val hookPrefix: String,
        val excludedHooks: List<String> = emptyList(),
        val limit: Int = DEFAULT_LIMIT,
    )

    /** Calls to [hook] from one method. [method] uses input names and [churnedMethod] churned names. */
    data class Site(
        val hook: String,
        val method: String,
        val churnedMethod: String,
        val baselineCalls: Int,
        val churnedCalls: Int,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hook" to hook,
            "method" to method,
            "churned_method" to churnedMethod,
            "baseline_calls" to baselineCalls,
            "churned_calls" to churnedCalls,
        )
    }

    /** A read of an argument register after the hoisted prologue cleared it. */
    data class ClobberedRead(
        val method: String,
        val churnedMethod: String,
        val instructionIndex: Int,
        val register: Int,
        val argumentWord: Int,
        val instruction: String,
        val hook: String?,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "method" to method,
            "churned_method" to churnedMethod,
            "instruction_index" to instructionIndex,
            "register" to register,
            "argument_word" to argumentWord,
            "instruction" to instruction,
            "hook" to hook,
        )
    }

    data class Result(
        val baselineApk: String,
        val churnedApk: String,
        val hookPrefix: String,
        val modes: List<String>,
        val baselineCalls: Int,
        val churnedCalls: Int,
        val missing: List<Site>,
        val added: List<Site>,
        val clobbered: List<ClobberedRead>,
        /** Calls left in the churned APK for every hook in [missing]. */
        val remainingCalls: Map<String, Int>,
        val limit: Int,
        val durationMillis: Long,
    ) {
        val missingCalls: Int get() = missing.sumOf { it.baselineCalls - it.churnedCalls }
        val passed: Boolean get() = missing.isEmpty() && clobbered.isEmpty()

        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "status" to if (passed) "OK" else "REGRESSED",
            "baseline_apk" to baselineApk,
            "churned_apk" to churnedApk,
            "hook_prefix" to hookPrefix,
            "modes" to modes,
            "baseline_calls" to baselineCalls,
            "churned_calls" to churnedCalls,
            "missing_calls" to missingCalls,
            "missing_count" to missing.size,
            "clobbered_count" to clobbered.size,
            "added_count" to added.size,
            "missing" to missing.take(limit).map {
                it.toMap() + ("hook_calls_remaining" to remainingCalls.getValue(it.hook))
            },
            "clobbered" to clobbered.take(limit).map(ClobberedRead::toMap),
            "added" to added.take(limit).map(Site::toMap),
            "truncated" to (missing.size > limit || clobbered.size > limit || added.size > limit),
            "duration_ms" to durationMillis,
        )

        fun toCompact(): String = buildString {
            append(if (passed) "OK: " else "FAILED: ")
            append(missingCalls).append(" missing hook call(s) in ")
                .append(missing.distinctBy(Site::method).size).append(" method(s), ")
                .append(clobbered.size).append(" clobbered register read(s), ")
                .append(added.size).append(" new hook site(s); ")
                .append(baselineCalls).append(" baseline and ").append(churnedCalls).append(" churned call(s)\n")
            missing.take(limit).groupBy(Site::hook).forEach { (hook, sites) ->
                append("MISSING ").append(hook).append(" (")
                    .append(remainingCalls.getValue(hook)).append(" call(s) remain in the churned APK)\n")
                sites.forEach { site ->
                    append("  ").append(site.method).append(": ").append(site.baselineCalls).append(" -> ")
                        .append(site.churnedCalls)
                    appendChurnedName(site.method, site.churnedMethod)
                }
            }
            more(missing.size)
            clobbered.take(limit).forEach { read ->
                append("CLOBBERED ").append(read.method).append(" @").append(read.instructionIndex)
                    .append(" reads v").append(read.register).append(" (argument word ").append(read.argumentWord)
                    .append(") in ").append(read.instruction)
                if (read.hook != null && read.hook !in read.instruction) append(" before ").append(read.hook)
                appendChurnedName(read.method, read.churnedMethod)
            }
            more(clobbered.size)
            added.take(limit).forEach { site ->
                append("NEW ").append(site.hook).append(" in ").append(site.method).append(": ")
                    .append(site.baselineCalls).append(" -> ").append(site.churnedCalls)
                appendChurnedName(site.method, site.churnedMethod)
            }
            more(added.size)
            append("duration: ").append(durationMillis).append(" ms")
        }

        private fun StringBuilder.appendChurnedName(method: String, churned: String) {
            if (method != churned) append(" [churned: ").append(churned).append(']')
            append('\n')
        }

        private fun StringBuilder.more(count: Int) {
            if (count > limit) append("  ... and ").append(count - limit).append(" more; raise --limit\n")
        }
    }

    @Synchronized
    fun diff(request: Request): Result {
        val started = System.nanoTime()
        require(request.limit > 0) { "limit must be positive." }
        val prefix = ChurnApk.normalizeScope(request.hookPrefix)
        val excluded = request.excludedHooks.map(ChurnApk::normalizeScope)
        val baseline = apkPathResolver.resolve(request.baselineApk)
        val churned = apkPathResolver.resolve(request.churnedApk)
        val map = ChurnMap.read(apkPathResolver.resolve(request.map))
        val counted = { target: String -> target.startsWith(prefix) && excluded.none(target::startsWith) }

        // Ordinary code can look like the hoisted prologue, so only check methods the churn hoisted.
        val hoisted = { type: String -> map.scopes.any(type::startsWith) }
        val before = scan(baseline, prefix, counted, hoisted = null) { it }
        val after = scan(
            churned, prefix, counted, hoisted.takeIf { ChurnApk.Mode.HOIST.option in map.modes }, map::toOriginal,
        )
        if (before.calls.isEmpty()) {
            throw DexAnalysisFailure(
                code = "NO_HOOKS_FOUND",
                message = "'$baseline' has no calls into '$prefix' left to compare.",
                recovery = "Pass the patched baseline APK first and check --hook-prefix and --exclude-hook.",
                retryable = false,
            )
        }

        val sites = (before.calls.keys + after.calls.keys).map { call ->
            Site(
                hook = call.hook.toString(),
                method = call.caller.toString(),
                churnedMethod = map.toChurned(call.caller).toString(),
                baselineCalls = before.calls[call] ?: 0,
                churnedCalls = after.calls[call] ?: 0,
            )
        }.sortedWith(compareBy(Site::hook, Site::method))
        val missing = sites.filter { it.churnedCalls < it.baselineCalls }
        val remaining = after.calls.entries.groupingBy { it.key.hook.toString() }
            .fold(0) { total, entry -> total + entry.value }
        return Result(
            baselineApk = baseline.toString(),
            churnedApk = churned.toString(),
            hookPrefix = prefix,
            modes = map.modes,
            baselineCalls = before.calls.values.sum(),
            churnedCalls = after.calls.values.sum(),
            missing = missing,
            added = sites.filter { it.churnedCalls > it.baselineCalls },
            clobbered = after.clobbered.sortedWith(compareBy(ClobberedRead::method, ClobberedRead::instructionIndex)),
            remainingCalls = missing.associate { it.hook to (remaining[it.hook] ?: 0) },
            limit = request.limit,
            durationMillis = (System.nanoTime() - started) / 1_000_000,
        )
    }

    private data class Call(val caller: MethodId, val hook: MethodId)

    private class Scan(val calls: Map<Call, Int>, val clobbered: List<ClobberedRead>)

    private fun scan(
        apk: Path,
        prefix: String,
        counted: (String) -> Boolean,
        hoisted: ((String) -> Boolean)?,
        toOriginal: (MethodId) -> MethodId,
    ): Scan {
        val dexFiles = ChurnDexFiles.read(apk).values
        val index = ChurnClassIndex(dexFiles)
        val calls = ConcurrentHashMap<Call, Int>()
        val clobbered = ConcurrentLinkedQueue<ClobberedRead>()
        dexFiles.parallelStream().forEach { dex ->
            val hooks = dex.typeSection.any { it.startsWith(prefix) }
            if (!hooks && hoisted == null) return@forEach
            dex.classes.forEach { owner ->
                if (owner.type.startsWith(prefix) || !index.isLoaded(owner.type, dex)) return@forEach
                val checkReads = hoisted != null &&
                    hoisted(toOriginal(MethodId(owner.type, "", emptyList(), "V")).definingClass)
                owner.methods.forEach { method ->
                    if (hooks) {
                        method.implementation?.instructions?.forEach { instruction ->
                            val hook = hookTarget(instruction, prefix)?.let(MethodId::of) ?: return@forEach
                            if (!counted(hook.toString())) return@forEach
                            calls.merge(Call(toOriginal(MethodId.of(method)), toOriginal(hook)), 1, Int::plus)
                        }
                    }
                    if (checkReads) clobbered += clobberedReads(method, prefix, counted, toOriginal)
                }
            }
        }
        return Scan(calls, clobbered.toList())
    }

    private fun hookTarget(instruction: Instruction, prefix: String): MethodReference? {
        if (instruction.opcode.referenceType != ReferenceType.METHOD) return null
        return ((instruction as ReferenceInstruction).reference as MethodReference)
            .takeIf { it.definingClass.startsWith(prefix) }
    }

    /** The registers `hoist` cleared, and the instructions that cleared them. */
    private class Prologue(val firstRegister: Int, val clears: IntArray)

    private fun clobberedReads(
        method: Method,
        prefix: String,
        counted: (String) -> Boolean,
        toOriginal: (MethodId) -> MethodId,
    ): List<ClobberedRead> {
        val body = method.implementation ?: return emptyList()
        val incoming = incomingRegisters(method)
        if (incoming == 0) return emptyList()
        val instructions = body.instructions.toList()
        val prologue = findPrologue(method, instructions, incoming) ?: return emptyList()
        val cleared = prologue.firstRegister until prologue.firstRegister + incoming

        // The churned body never touches these registers again, so any later use came from a patch.
        val reads = LinkedHashMap<Int, List<Int>>()
        for (position in prologue.clears.last() + 1 until instructions.size) {
            val used = readRegisters(instructions[position]).filter { it in cleared }
            if (used.isNotEmpty()) reads[position] = used.distinct()
        }
        if (reads.isEmpty()) return emptyList()

        val stale = staleRegisters(SoundCfgMapper.toSoundInsns(body), prologue)
        val id = MethodId.of(method)
        return reads.flatMap { (position, registers) ->
            registers.filter { stale[position]?.get(it) == true }.mapNotNull { register ->
                // A hook call that follows in the same straight run is the likely consumer.
                val hook = instructions.asSequence().drop(position)
                    .takeWhile { it.opcode.canContinue() }
                    .firstNotNullOfOrNull { hookTarget(it, prefix) }
                    ?.let { MethodId.of(it).toString() }
                if (hook != null && !counted(hook)) return@mapNotNull null
                ClobberedRead(
                    method = toOriginal(id).toString(),
                    churnedMethod = id.toString(),
                    instructionIndex = position,
                    register = register,
                    argumentWord = register - prologue.firstRegister,
                    instruction = describe(instructions[position]),
                    hook = hook,
                )
            }
        }
    }

    /**
     * Finds the copy-then-clear prologue. Its registers are read from the code because the patcher
     * may add registers, which moves the arguments. Instructions a patch put in between are skipped.
     */
    private fun findPrologue(method: Method, instructions: List<Instruction>, incoming: Int): Prologue? {
        val arguments = ChurnCodeEdits.argumentTypes(method)
        val window = instructions.subList(0, minOf(instructions.size, PROLOGUE_SLACK + 4 * incoming))
        val sources = window.filter { it.opcode in ARGUMENT_MOVES }
            .mapTo(LinkedHashSet()) { (it as TwoRegisterInstruction).registerB }
        for (first in sources) {
            var position = 0
            var word = 0
            val copied = arguments.all { type ->
                val opcode = ChurnCodeEdits.moveFrom16(type)
                while (position < window.size) {
                    val candidate = window[position++]
                    if (candidate.opcode == opcode && (candidate as TwoRegisterInstruction).registerB == first + word) {
                        word += registerWidth(type)
                        return@all true
                    }
                }
                false
            }
            if (!copied) continue
            val clears = ArrayList<Int>(incoming)
            while (position < window.size && clears.size < incoming) {
                val candidate = window[position]
                if (candidate.opcode == Opcode.CONST_16 &&
                    (candidate as OneRegisterInstruction).registerA == first + clears.size &&
                    (candidate as NarrowLiteralInstruction).narrowLiteral == 0
                ) clears += position
                position++
            }
            if (clears.size == incoming) return Prologue(first, clears.toIntArray())
        }
        return null
    }

    /** Registers that may still hold the cleared value on entry to each reachable instruction. */
    private fun staleRegisters(code: List<SoundInsn>, prologue: Prologue): Array<BitSet?> {
        val entry = arrayOfNulls<BitSet>(code.size)
        val pending = ArrayDeque(listOf(0))
        entry[0] = BitSet()
        while (pending.isNotEmpty()) {
            val position = pending.removeFirst()
            val state = entry[position]!!.clone() as BitSet
            code[position].def.forEach(state::clear)
            val cleared = prologue.clears.indexOf(position)
            if (cleared >= 0) state.set(prologue.firstRegister + cleared)
            code[position].successors.forEach { next ->
                val known = entry[next]
                if (known == null) {
                    entry[next] = state.clone() as BitSet
                    pending += next
                } else {
                    val size = known.cardinality()
                    known.or(state)
                    if (known.cardinality() != size) pending += next
                }
            }
        }
        return entry
    }

    /** [SoundInsn.use] leaves out a source that is also the destination, which matters here. */
    private fun readRegisters(instruction: Instruction): List<Int> {
        val registers = SoundCfgMapper.registersOf(instruction)
        val opcode = instruction.opcode
        val overwrites = opcode.setsRegister() && opcode != Opcode.CHECK_CAST && !opcode.name.endsWith("/2addr")
        return (if (overwrites) registers.drop(1) else registers) +
            SoundCfgMapper.wideValueStarts(instruction).map { it + 1 }
    }

    private fun describe(instruction: Instruction): String {
        val target = (instruction as? ReferenceInstruction)?.reference
        return when (target) {
            null -> instruction.opcode.name
            is MethodReference -> "${instruction.opcode.name} ${MethodId.of(target)}"
            else -> "${instruction.opcode.name} $target"
        }
    }

    companion object {
        const val DEFAULT_LIMIT = 100
        private const val PROLOGUE_SLACK = 64
        private val ARGUMENT_MOVES = setOf(
            Opcode.MOVE_FROM16,
            Opcode.MOVE_WIDE_FROM16,
            Opcode.MOVE_OBJECT_FROM16,
        )
    }
}
