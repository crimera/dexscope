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
 * churned copy, and where the arguments of each call came from. A patch that reports success but
 * hooks nothing, or passes the wrong value, shows up here and nowhere in the patcher's own report.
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

    /** An argument whose value comes from somewhere else in the churned APK. Origins use input names. */
    data class ArgumentMismatch(
        val hook: String,
        val method: String,
        val churnedMethod: String,
        val argument: String,
        val baselineInstructionIndex: Int,
        val churnedInstructionIndex: Int,
        val baselineOrigin: String,
        val churnedOrigin: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hook" to hook,
            "method" to method,
            "churned_method" to churnedMethod,
            "argument" to argument,
            "baseline_instruction_index" to baselineInstructionIndex,
            "churned_instruction_index" to churnedInstructionIndex,
            "baseline_origin" to baselineOrigin,
            "churned_origin" to churnedOrigin,
        )
    }

    /** Missing calls into one extension class. A patch that failed loudly usually loses all of them. */
    data class MissingClass(
        val extensionClass: String,
        val baselineCalls: Int,
        val churnedCalls: Int,
        val missingCalls: Int,
        val sites: List<Site>,
    ) {
        val allLost: Boolean get() = churnedCalls == 0

        fun toMap(): Map<String, Any?> = linkedMapOf(
            "extension_class" to extensionClass,
            "baseline_calls" to baselineCalls,
            "churned_calls" to churnedCalls,
            "missing_calls" to missingCalls,
            "all_lost" to allLost,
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
        val mismatched: List<ArgumentMismatch>,
        /** [missing] by extension class. */
        val missingClasses: List<MissingClass>,
        /** Calls left in the churned APK for every hook in [missing]. */
        val remainingCalls: Map<String, Int>,
        val limit: Int,
        val durationMillis: Long,
    ) {
        val missingCalls: Int get() = missing.sumOf { it.baselineCalls - it.churnedCalls }
        val passed: Boolean get() = missing.isEmpty() && clobbered.isEmpty() && mismatched.isEmpty()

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
            "argument_mismatch_count" to mismatched.size,
            "added_count" to added.size,
            "missing_by_class" to missingClasses.map(MissingClass::toMap),
            "missing" to missing.take(limit).map {
                it.toMap() + ("hook_calls_remaining" to remainingCalls.getValue(it.hook))
            },
            "clobbered" to clobbered.take(limit).map(ClobberedRead::toMap),
            "argument_mismatches" to mismatched.take(limit).map(ArgumentMismatch::toMap),
            "added" to added.take(limit).map(Site::toMap),
            "truncated" to listOf(missing, clobbered, mismatched, added).any { it.size > limit },
            "duration_ms" to durationMillis,
        )

        fun toCompact(): String = buildString {
            append(if (passed) "OK: " else "FAILED: ")
            append(missingCalls).append(" missing hook call(s) in ")
                .append(missing.distinctBy(Site::method).size).append(" method(s), ")
                .append(clobbered.size).append(" clobbered register read(s), ")
                .append(mismatched.size).append(" argument-origin mismatch(es), ")
                .append(added.size).append(" new hook site(s); ")
                .append(baselineCalls).append(" baseline and ").append(churnedCalls).append(" churned call(s)\n")
            var room = limit
            missingClasses.forEach { group ->
                val shown = group.sites.take(room)
                room -= shown.size
                if (shown.isEmpty()) return@forEach
                append("MISSING ").append(group.extensionClass).append(" lost ")
                if (group.allLost) {
                    append("all ").append(group.baselineCalls)
                        .append(" call(s); check whether its patch failed on the churned APK\n")
                } else {
                    append(group.missingCalls).append(" of ").append(group.baselineCalls)
                        .append(" call(s); the rest applied, so this is likely a silent drop\n")
                }
                shown.groupBy(Site::hook).forEach { (hook, sites) ->
                    append("  ").append(hook.substringAfter("->")).append(" (")
                        .append(remainingCalls.getValue(hook)).append(" call(s) remain in the churned APK)\n")
                    sites.forEach { site ->
                        append("    ").append(site.method).append(": ").append(site.baselineCalls).append(" -> ")
                            .append(site.churnedCalls)
                        appendChurnedName(site.method, site.churnedMethod)
                    }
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
            mismatched.take(limit).forEach { mismatch ->
                append("ARGUMENT ").append(mismatch.argument).append(" of ").append(mismatch.hook).append(" in ")
                    .append(mismatch.method).append(" @").append(mismatch.churnedInstructionIndex)
                appendChurnedName(mismatch.method, mismatch.churnedMethod)
                append("  baseline: ").append(shorten(mismatch.baselineOrigin)).append('\n')
                append("  churned:  ").append(shorten(mismatch.churnedOrigin)).append('\n')
            }
            more(mismatched.size)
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

        /** The JSON output keeps the full text. */
        private fun shorten(origin: String): String =
            if (origin.length <= MAX_ORIGIN_CHARS) origin else origin.take(MAX_ORIGIN_CHARS) + "..."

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
        val hoisted = map.scope.takeIf { ChurnApk.Mode.HOIST.option in map.modes }
        val before = scan(baseline, prefix, counted, hoisted = null, map = ChurnMap(0, emptyList(), emptyList()))
        val after = scan(churned, prefix, counted, hoisted, map)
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
                baselineCalls = before.calls[call]?.size ?: 0,
                churnedCalls = after.calls[call]?.size ?: 0,
            )
        }.sortedWith(compareBy(Site::hook, Site::method))
        val missing = sites.filter { it.churnedCalls < it.baselineCalls }
        val remaining = after.calls.entries.groupingBy { it.key.hook.toString() }
            .fold(0) { total, entry -> total + entry.value.size }
        return Result(
            baselineApk = baseline.toString(),
            churnedApk = churned.toString(),
            hookPrefix = prefix,
            modes = map.modes,
            baselineCalls = before.calls.values.sumOf(List<HookCall>::size),
            churnedCalls = after.calls.values.sumOf(List<HookCall>::size),
            missing = missing,
            added = sites.filter { it.churnedCalls > it.baselineCalls },
            clobbered = after.clobbered.sortedWith(compareBy(ClobberedRead::method, ClobberedRead::instructionIndex)),
            mismatched = mismatches(before, after, map),
            missingClasses = missing.groupBy { it.hook.substringBefore("->") }.map { (type, group) ->
                MissingClass(
                    extensionClass = type,
                    baselineCalls = callsInto(type, before),
                    churnedCalls = callsInto(type, after),
                    missingCalls = group.sumOf { it.baselineCalls - it.churnedCalls },
                    sites = group,
                )
            },
            remainingCalls = missing.associate { it.hook to (remaining[it.hook] ?: 0) },
            limit = request.limit,
            durationMillis = (System.nanoTime() - started) / 1_000_000,
        )
    }

    private data class Call(val caller: MethodId, val hook: MethodId)

    private class HookCall(val instructionIndex: Int, val arguments: List<ValueOrigins.Origin>)

    /** [calls] lists the calls of each method in instruction order. */
    private class Scan(val calls: Map<Call, List<HookCall>>, val clobbered: List<ClobberedRead>)

    private fun callsInto(type: String, scan: Scan): Int =
        scan.calls.entries.sumOf { (call, found) -> if (call.hook.definingClass == type) found.size else 0 }

    /**
     * Pairs the calls of each method that agree on every argument, then the rest in code order. The
     * rest differ somewhere, unless one side has fewer calls and the surplus is reported as missing.
     */
    private fun mismatches(before: Scan, after: Scan, map: ChurnMap): List<ArgumentMismatch> {
        val clobbered = after.clobbered.mapTo(HashSet(), ClobberedRead::churnedMethod)
        return before.calls.entries.sortedWith(compareBy({ it.key.hook.toString() }, { it.key.caller.toString() }))
            .flatMap { (call, expected) ->
                val churnedMethod = map.toChurned(call.caller).toString()
                val rest = after.calls[call].orEmpty().toMutableList()
                val unmatched = expected.filter { wanted ->
                    val match = rest.indexOfFirst { it.arguments == wanted.arguments }
                    if (match >= 0) rest.removeAt(match)
                    match < 0
                }
                unmatched.zip(rest).flatMap { (wanted, actual) ->
                    val receiver = actual.arguments.size - call.hook.parameters.size
                    wanted.arguments.indices.filter {
                        val origin = actual.arguments[it]
                        origin != wanted.arguments[it] &&
                            // The clobbered read that caused this is already listed.
                            !(origin.cleared && churnedMethod in clobbered)
                    }.map { index ->
                        ArgumentMismatch(
                            hook = call.hook.toString(),
                            method = call.caller.toString(),
                            churnedMethod = churnedMethod,
                            argument = if (index < receiver) "receiver" else "${index - receiver}",
                            baselineInstructionIndex = wanted.instructionIndex,
                            churnedInstructionIndex = actual.instructionIndex,
                            baselineOrigin = wanted.arguments[index].text,
                            churnedOrigin = actual.arguments[index].text,
                        )
                    }
                }
            }
    }

    private fun scan(
        apk: Path,
        prefix: String,
        counted: (String) -> Boolean,
        hoisted: ChurnScope?,
        map: ChurnMap,
    ): Scan {
        val dexFiles = ChurnDexFiles.read(apk).values
        val index = ChurnClassIndex(dexFiles)
        val calls = ConcurrentHashMap<Call, List<HookCall>>()
        val clobbered = ConcurrentLinkedQueue<ClobberedRead>()
        dexFiles.parallelStream().forEach { dex ->
            val hooks = dex.typeSection.any { it.startsWith(prefix) }
            if (!hooks && hoisted == null) return@forEach
            dex.classes.forEach { owner ->
                if (owner.type.startsWith(prefix) || !index.isLoaded(owner.type, dex)) return@forEach
                val checkOwner = hoisted != null && hoisted.includes(map.toOriginal(owner.type))
                if (!hooks && !checkOwner) return@forEach
                owner.methods.forEach { method ->
                    val body = method.implementation ?: return@forEach
                    val instructions = body.instructions.toList()
                    val prologue = if (checkOwner && hoisted!!.includes(map.toOriginal(MethodId.of(method)))) {
                        findPrologue(method, instructions)
                    } else null
                    if (hooks) hookCalls(method, instructions, prologue, prefix, counted, map).forEach { (call, found) ->
                        calls[call] = found
                    }
                    if (prologue != null) {
                        clobbered += clobberedReads(method, instructions, prologue, prefix, counted, map::toOriginal)
                    }
                }
            }
        }
        return Scan(calls, clobbered.toList())
    }

    private fun hookCalls(
        method: Method,
        instructions: List<Instruction>,
        prologue: Prologue?,
        prefix: String,
        counted: (String) -> Boolean,
        map: ChurnMap,
    ): Map<Call, List<HookCall>> {
        val hooks = instructions.withIndex().mapNotNull { (position, instruction) ->
            hookTarget(instruction, prefix)?.let(MethodId::of)?.takeIf { counted(it.toString()) }?.let { position to it }
        }
        if (hooks.isEmpty()) return emptyMap()
        val cleared = prologue?.clears?.withIndex()?.associate { (word, position) -> position to word }.orEmpty()
        val origins = ValueOrigins(
            method, instructions, SoundCfgMapper.toSoundInsns(method.implementation!!), map, cleared,
        )
        val caller = map.toOriginal(MethodId.of(method))
        return hooks.groupBy({ (_, hook) -> Call(caller, map.toOriginal(hook)) }) { (position, _) ->
            HookCall(position, origins.arguments(position))
        }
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
        instructions: List<Instruction>,
        prologue: Prologue,
        prefix: String,
        counted: (String) -> Boolean,
        toOriginal: (MethodId) -> MethodId,
    ): List<ClobberedRead> {
        val cleared = prologue.firstRegister until prologue.firstRegister + prologue.clears.size

        // The churned body never touches these registers again, so any later use came from a patch.
        val reads = LinkedHashMap<Int, List<Int>>()
        for (position in prologue.clears.last() + 1 until instructions.size) {
            val used = readRegisters(instructions[position]).filter { it in cleared }
            if (used.isNotEmpty()) reads[position] = used.distinct()
        }
        if (reads.isEmpty()) return emptyList()

        val stale = staleRegisters(SoundCfgMapper.toSoundInsns(method.implementation!!), prologue)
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
    private fun findPrologue(method: Method, instructions: List<Instruction>): Prologue? {
        val incoming = incomingRegisters(method)
        if (incoming == 0) return null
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
        private const val MAX_ORIGIN_CHARS = 300
        private val ARGUMENT_MOVES = setOf(
            Opcode.MOVE_FROM16,
            Opcode.MOVE_WIDE_FROM16,
            Opcode.MOVE_OBJECT_FROM16,
        )
    }
}
