package app.dexscope.analysis

import java.util.Locale

/**
 * The small, dexlib2-free instruction view consumed by [SoundLiveness].
 *
 * Register numbers in [def] and [use] are semantic register words. A wide
 * operand can be described in [widePairs] so that, when either word is
 * present in a definition or use, both words participate in liveness.
 */
data class SoundInsn(
    val def: Set<Int> = emptySet(),
    val use: Set<Int> = emptySet(),
    val successors: List<Int> = emptyList(),
    val widePairs: List<Pair<Int, Int>> = emptyList(),
)

/** The format classification recorded for one insertion edge. */
data class SoundFormatCheck(
    val index: Int,
    val format: String,
    val bitClass: String,
) {
    val formatClass: String
        get() = bitClass

    val registerBits: Int?
        get() = when (bitClass) {
            "4bit" -> 4
            "8bit" -> 8
            else -> null
        }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "index" to index,
        "format" to format,
        "bit_class" to bitClass,
    )
}

/**
 * Safety information at one insertion edge, immediately before [index].
 */
data class SoundSafeAt(
    val index: Int,
    val liveIn: Set<Int>,
    val liveOut: Set<Int>,
    val safeRegisters4bit: Set<Int>,
    val safeRegisters8bit: Set<Int>,
    val safeWidePairs: Set<Pair<Int, Int>>,
    val formatCheck: SoundFormatCheck,
) {
    val format: String
        get() = formatCheck.format

    val formatClass: String
        get() = formatCheck.bitClass

    val live_in: Set<Int>
        get() = liveIn

    val live_out: Set<Int>
        get() = liveOut

    val safe_registers_4bit: Set<Int>
        get() = safeRegisters4bit

    val safe_registers_8bit: Set<Int>
        get() = safeRegisters8bit

    val safe_wide_pairs: Set<Pair<Int, Int>>
        get() = safeWidePairs
}

/**
 * The converged sound liveness result. Lists are indexed by instruction
 * index; [SoundResult.safeAt] additionally supports the method-end edge at
 * index == the instruction count.
 */
data class SoundResult(
    val registerCount: Int,
    val liveIn: List<Set<Int>>,
    val liveOut: List<Set<Int>>,
    val safeRegisters4bit: List<Set<Int>>,
    val safeRegisters8bit: List<Set<Int>>,
    val safeWidePairs: List<Set<Pair<Int, Int>>>,
    val formatChecks: List<SoundFormatCheck>,
    internal val excludedRegisters: Set<Int> = emptySet(),
) {
    val live_in: List<Set<Int>>
        get() = liveIn

    val live_out: List<Set<Int>>
        get() = liveOut

    val safe_registers_4bit: List<Set<Int>>
        get() = safeRegisters4bit

    val safe_registers_8bit: List<Set<Int>>
        get() = safeRegisters8bit

    val safe_wide_pairs: List<Set<Pair<Int, Int>>>
        get() = safeWidePairs

    val format_checks: List<SoundFormatCheck>
        get() = formatChecks

    /**
     * Returns safety data for insertion before [index]. The method-end edge
     * is accepted as a useful empty-method and append-injection case.
     */
    fun safeAt(index: Int): SoundSafeAt {
        require(index in 0..liveIn.size) {
            "Insertion index $index is outside 0..${liveIn.size}"
        }

        if (index < liveIn.size) {
            return SoundSafeAt(
                index = index,
                liveIn = liveIn[index],
                liveOut = liveOut[index],
                safeRegisters4bit = safeRegisters4bit[index],
                safeRegisters8bit = safeRegisters8bit[index],
                safeWidePairs = safeWidePairs[index],
                formatCheck = formatChecks[index],
            )
        }

        val emptyLive = emptySet<Int>()
        return SoundSafeAt(
            index = index,
            liveIn = emptyLive,
            liveOut = emptyLive,
            safeRegisters4bit = safeRegisters(registerCount, FOUR_BIT_MAX, emptyLive, excludedRegisters),
            safeRegisters8bit = safeRegisters(registerCount, EIGHT_BIT_MAX, emptyLive, excludedRegisters),
            safeWidePairs = safeWidePairs(registerCount, emptyLive, excludedRegisters),
            formatCheck = SoundFormatCheck(index, DEFAULT_FORMAT, "unknown"),
        )
    }

    /**
     * Serializes only the sound-analysis keys. Sets are sorted so the output
     * is deterministic and wide pairs are represented as two-word arrays.
     */
    fun toMap(): Map<String, Any?> = linkedMapOf(
        "live_in" to indexedMap(liveIn),
        "live_out" to indexedMap(liveOut),
        "safe_registers_4bit" to safeRegisters4bit.map { it.sorted() },
        "safe_registers_8bit" to safeRegisters8bit.map { it.sorted() },
        "safe_wide_pairs" to safeWidePairs.map { pairs ->
            pairs.sortedWith(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
                .map { listOf(it.first, it.second) }
        },
        "format_checks" to formatChecks.map { it.toMap() },
    )

    private companion object {
        const val FOUR_BIT_MAX = 15
        const val EIGHT_BIT_MAX = 255
        const val DEFAULT_FORMAT = "noirrelevant"

        fun safeRegisters(
            registerCount: Int,
            maximum: Int,
            liveIn: Set<Int>,
            excludedRegisters: Set<Int>,
        ): Set<Int> = (0 until minOf(registerCount, maximum + 1))
            .filterNot { it in liveIn || it in excludedRegisters }
            .toSet()

        fun safeWidePairs(
            registerCount: Int,
            liveIn: Set<Int>,
            excludedRegisters: Set<Int>,
        ): Set<Pair<Int, Int>> {
            if (registerCount < 2) return emptySet()
            return (0 until registerCount - 1)
                .asSequence()
                .map { it to (it + 1) }
                .filterNot { (first, second) ->
                    first in liveIn || second in liveIn ||
                        first in excludedRegisters || second in excludedRegisters
                }
                .toSet()
        }

        fun indexedMap(sets: List<Set<Int>>): Map<String, List<Int>> =
            sets.mapIndexed { index, registers -> index.toString() to registers.sorted() }.toMap()
    }
}

/**
 * Computes semantic backwards liveness and format-specific scratch safety.
 * No APK or dexlib2 types are involved; callers provide all CFG edges.
 */
object SoundLiveness {
    private const val FOUR_BIT_MAX = 15
    private const val EIGHT_BIT_MAX = 255
    private const val FOUR_BIT = "4bit"
    private const val EIGHT_BIT = "8bit"
    private const val RANGE = "range"
    private const val UNKNOWN = "unknown"
    private const val DEFAULT_FORMAT = "noirrelevant"

    private val fourBitFormats = setOf("12x", "22c", "22s", "22t", "35c")
    private val eightBitFormats = setOf("21c", "11x", "21t")

    fun analyze(
        registerCount: Int,
        insns: List<SoundInsn>,
        formatOf: (Int) -> String = { DEFAULT_FORMAT },
        excludeRegisters: List<Int> = emptyList(),
    ): SoundResult {
        require(registerCount >= 0) { "registerCount must be non-negative" }

        val excludedRegisters = excludeRegisters.toSet()

        val instructionCount = insns.size
        insns.forEachIndexed { index, insn ->
            insn.successors.forEach { successor ->
                require(successor in 0..instructionCount) {
                    "Successor $successor from instruction $index is outside 0..$instructionCount"
                }
            }
        }

        val semanticDefs = insns.map { semanticRegisters(it.def, it.widePairs) }
        val semanticUses = insns.map { semanticRegisters(it.use, it.widePairs) }
        val liveIn = Array(instructionCount) { emptySet<Int>() }
        val liveOut = Array(instructionCount) { emptySet<Int>() }

        // This is deliberately a converging fixpoint, rather than a
        // visit-once traversal: a back edge can add liveness to an earlier
        // instruction after that instruction has already been visited.
        var changed: Boolean
        do {
            changed = false
            for (index in instructionCount - 1 downTo 0) {
                val nextLiveOut = insns[index].successors
                    .asSequence()
                    .filter { it < instructionCount }
                    .flatMap { liveIn[it].asSequence() }
                    .toSet()
                val nextLiveIn = (semanticUses[index] +
                    (nextLiveOut - semanticDefs[index])).toSet()

                if (nextLiveOut != liveOut[index]) {
                    liveOut[index] = nextLiveOut
                    changed = true
                }
                if (nextLiveIn != liveIn[index]) {
                    liveIn[index] = nextLiveIn
                    changed = true
                }
            }
        } while (changed)

        val formatChecks = (0 until instructionCount).map { index ->
            val format = formatOf(index)
            SoundFormatCheck(index, format, classifyFormat(format))
        }
        val safeRegisters4bit = liveIn.map {
            safeRegisters(registerCount, FOUR_BIT_MAX, it, excludedRegisters)
        }
        val safeRegisters8bit = liveIn.map {
            safeRegisters(registerCount, EIGHT_BIT_MAX, it, excludedRegisters)
        }
        val safeWidePairs = liveIn.map {
            safeWidePairs(registerCount, it, excludedRegisters)
        }

        return SoundResult(
            registerCount = registerCount,
            liveIn = liveIn.map { it.toSet() },
            liveOut = liveOut.map { it.toSet() },
            safeRegisters4bit = safeRegisters4bit,
            safeRegisters8bit = safeRegisters8bit,
            safeWidePairs = safeWidePairs,
            formatChecks = formatChecks,
            excludedRegisters = excludedRegisters,
        )
    }

    private fun semanticRegisters(
        registers: Set<Int>,
        widePairs: List<Pair<Int, Int>>,
    ): Set<Int> {
        if (registers.isEmpty() || widePairs.isEmpty()) return registers.toSet()

        val result = registers.toMutableSet()
        widePairs.forEach { (first, second) ->
            if (first in registers || second in registers) {
                result += first
                result += second
            }
        }
        return result
    }

    private fun safeRegisters(
        registerCount: Int,
        maximum: Int,
        liveIn: Set<Int>,
        excludedRegisters: Set<Int>,
    ): Set<Int> = (0 until minOf(registerCount, maximum + 1))
        .filterNot { it in liveIn || it in excludedRegisters }
        .toSet()

    private fun safeWidePairs(
        registerCount: Int,
        liveIn: Set<Int>,
        excludedRegisters: Set<Int>,
    ): Set<Pair<Int, Int>> {
        if (registerCount < 2) return emptySet()
        return (0 until registerCount - 1)
            .asSequence()
            .map { it to (it + 1) }
            .filterNot { (first, second) ->
                first in liveIn || second in liveIn ||
                    first in excludedRegisters || second in excludedRegisters
            }
            .toSet()
    }

    private fun classifyFormat(format: String): String {
        val normalized = format.trim().lowercase(Locale.ROOT).removePrefix("format")
        return when {
            normalized in fourBitFormats -> FOUR_BIT
            normalized in eightBitFormats -> EIGHT_BIT
            normalized.contains("/range") || normalized.endsWith("rc") ||
                normalized.endsWith("range") -> RANGE
            else -> UNKNOWN
        }
    }
}
