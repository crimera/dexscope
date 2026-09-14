package app.dexscope.analysis

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

class SoundLivenessTest {
    @Test
    fun propagatesLivenessThroughStraightLineCode() {
        val result = SoundLiveness.analyze(
            registerCount = 4,
            insns = listOf(
                SoundInsn(def = setOf(0), successors = listOf(1)),
                SoundInsn(use = setOf(1), successors = listOf(2)),
                SoundInsn(use = setOf(2)),
            ),
        )

        assertEquals(listOf(setOf(1, 2), setOf(1, 2), setOf(2)), result.liveIn)
        assertEquals(listOf(setOf(1, 2), setOf(2), emptySet()), result.liveOut)
    }

    @Test
    fun revisitsAUsableBackEdgeUntilTheLoopConverges() {
        val result = SoundLiveness.analyze(
            registerCount = 4,
            insns = listOf(
                SoundInsn(def = setOf(0), successors = listOf(1)),
                SoundInsn(use = setOf(1), successors = listOf(2)),
                SoundInsn(use = setOf(0), successors = listOf(1, 3)),
                SoundInsn(),
            ),
        )

        assertEquals(setOf(0, 1), result.liveIn[1])
        assertEquals(setOf(0, 1), result.liveOut[0])
        assertEquals(setOf(0, 1), result.liveIn[2])
    }

    @Test
    fun unionsBothBranchesAtADiamondJoin() {
        val result = SoundLiveness.analyze(
            registerCount = 4,
            insns = listOf(
                SoundInsn(successors = listOf(1, 2)),
                SoundInsn(use = setOf(1), successors = listOf(3)),
                SoundInsn(use = setOf(2), successors = listOf(3)),
                SoundInsn(),
            ),
        )

        assertEquals(setOf(1, 2), result.liveOut[0])
        assertEquals(setOf(1, 2), result.liveIn[0])
    }

    @Test
    fun unionsAllSwitchSuccessors() {
        val result = SoundLiveness.analyze(
            registerCount = 8,
            insns = listOf(
                SoundInsn(successors = listOf(1, 2, 3, 4)),
                SoundInsn(use = setOf(1)),
                SoundInsn(use = setOf(2)),
                SoundInsn(use = setOf(3)),
                SoundInsn(use = setOf(4)),
            ),
        )

        assertEquals(setOf(1, 2, 3, 4), result.liveOut[0])
    }

    @Test
    fun preservesNestedCatchEdgesSuppliedByTheCaller() {
        val result = SoundLiveness.analyze(
            registerCount = 8,
            insns = listOf(
                SoundInsn(successors = listOf(1, 2)),
                SoundInsn(use = setOf(1), successors = listOf(3)),
                SoundInsn(use = setOf(2), successors = listOf(3)),
                SoundInsn(successors = listOf(4)),
                SoundInsn(use = setOf(4)),
            ),
        )

        assertEquals(setOf(1, 2, 4), result.liveOut[0])
        assertEquals(setOf(4), result.liveIn[3])
        assertEquals(setOf(1, 2, 4), result.liveIn[0])
    }

    @Test
    fun requiresBothWordsOfAWidePairToBeFree() {
        val result = SoundLiveness.analyze(
            registerCount = 4,
            insns = listOf(
                SoundInsn(use = setOf(1), widePairs = listOf(0 to 1)),
            ),
        )

        assertFalse((0 to 1) in result.safeAt(0).safeWidePairs)
        assertFalse((1 to 2) in result.safeAt(0).safeWidePairs)
        assertTrue((2 to 3) in result.safeAt(0).safeWidePairs)
    }

    @Test
    fun emptyMethodsHaveAnEmptyFixpointAndAnEmptyInsertionEdgeIsSafe() {
        val result = SoundLiveness.analyze(registerCount = 3, insns = emptyList())

        assertTrue(result.liveIn.isEmpty())
        assertTrue(result.liveOut.isEmpty())
        assertTrue(result.safeAt(0).safeRegisters4bit.containsAll(setOf(0, 1, 2)))
        assertTrue(result.safeAt(0).safeWidePairs.contains(0 to 1))
    }

    @Test
    fun excludesRequestedRegistersFromOneWordAndWideSafetySets() {
        val result = SoundLiveness.analyze(
            registerCount = 20,
            insns = listOf(SoundInsn()),
            excludeRegisters = listOf(0, 15, 16),
        )

        val safe = result.safeAt(0)
        assertFalse(0 in safe.safeRegisters4bit)
        assertFalse(15 in safe.safeRegisters4bit)
        assertTrue(14 in safe.safeRegisters4bit)
        assertFalse(16 in safe.safeRegisters8bit)
        assertTrue(17 in safe.safeRegisters8bit)
        assertFalse((0 to 1) in safe.safeWidePairs)
        assertFalse((15 to 16) in safe.safeWidePairs)
        assertTrue((17 to 18) in safe.safeWidePairs)
    }

    @Test
    fun recordsFormatClassesAlongsidePerEdgeSafeSets() {
        val formats = listOf("12x", "11x", "invoke-virtual/range", "noirrelevant")
        val result = SoundLiveness.analyze(
            registerCount = 300,
            insns = listOf(
                SoundInsn(successors = listOf(1)),
                SoundInsn(use = setOf(7)),
                SoundInsn(),
                SoundInsn(),
            ),
            formatOf = formats::get,
        )

        assertEquals(listOf("4bit", "8bit", "range", "unknown"), result.formatChecks.map { it.bitClass })
        assertEquals((0..15).toSet() - 7, result.safeAt(0).safeRegisters4bit)
        assertEquals((0..255).toSet() - 7, result.safeAt(1).safeRegisters8bit)
        assertEquals(
            linkedMapOf<String, Any?>(
                "0" to listOf(7),
                "1" to listOf(7),
                "2" to emptyList<Int>(),
                "3" to emptyList<Int>(),
            ),
            result.toMap()["live_in"],
        )
        assertEquals(
            linkedMapOf<String, Any?>(
                "0" to listOf(7),
                "1" to emptyList<Int>(),
                "2" to emptyList<Int>(),
                "3" to emptyList<Int>(),
            ),
            result.toMap()["live_out"],
        )
        assertEquals(
            setOf("live_in", "live_out", "safe_registers_4bit", "safe_registers_8bit", "safe_wide_pairs", "format_checks"),
            result.toMap().keys,
        )
    }
}
