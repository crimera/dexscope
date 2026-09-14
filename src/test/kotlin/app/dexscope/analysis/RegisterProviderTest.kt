package app.dexscope.analysis

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

class RegisterProviderTest {
    @Test
    fun straightLineFindsFirstRecognizedWritesBeforeMarkingOperands() {
        val result = RegisterProvider.emulate(
            registerCount = 4,
            insns = listOf(
                ProviderInsn(registersUsed = listOf(0), writeRegister = 0),
                ProviderInsn(registersUsed = listOf(1, 1), writeRegister = 1),
                ProviderInsn(registersUsed = listOf(2), writeRegister = 2),
                ProviderInsn(isReturnOrThrow = true),
            ),
            startIndex = 0,
            requestedCount = 2,
            excludeRegisters = emptyList(),
        )

        assertEquals(listOf(0, 2), result.candidateQueue)
        assertEquals(listOf(0, 2), result.allocatedRegisters)
        assertEquals(RegisterProviderResult.CONSTRUCTOR_SUCCESS, result.constructorStatus)
        assertEquals(RegisterProviderResult.STATUS_SUCCESS, result.status)
        assertEquals(null, result.directException)
    }

    @Test
    fun conditionalKeepsOnlyRegistersFreeOnBothPaths() {
        val result = RegisterProvider.emulate(
            registerCount = 6,
            insns = listOf(
                ProviderInsn(registersUsed = listOf(4)),
                ProviderInsn(isConditional = true, branchOffsetCodeUnits = 2),
                ProviderInsn(registersUsed = listOf(0), writeRegister = 0),
                ProviderInsn(registersUsed = listOf(0), writeRegister = 0),
                ProviderInsn(isReturnOrThrow = true),
            ),
            startIndex = 0,
            requestedCount = 1,
            excludeRegisters = emptyList(),
        )

        assertEquals(listOf(0, 1, 2, 3, 5), result.candidateQueue)
        assertTrue(result.pops.single().accepted)
    }

    @Test
    fun switchStopsWithoutFollowingLaterInstructions() {
        val result = RegisterProvider.emulate(
            registerCount = 2,
            insns = listOf(
                ProviderInsn(isSwitch = true),
                ProviderInsn(registersUsed = listOf(0), writeRegister = 0),
                ProviderInsn(isReturnOrThrow = true),
            ),
            startIndex = 0,
            requestedCount = 1,
            excludeRegisters = emptyList(),
        )

        assertEquals(RegisterProviderResult.CONSTRUCTOR_FAILED, result.constructorStatus)
        assertEquals("IllegalArgumentException", result.directException?.type)
    }

    @Test
    fun highRegisterFourBitFailureRecordsTheConsumedRegister() {
        val result = RegisterProvider.emulate(
            registerCount = 17,
            insns = listOf(
                ProviderInsn(registersUsed = (0..16).toList(), writeRegister = 16),
                ProviderInsn(isReturnOrThrow = true),
            ),
            startIndex = 0,
            requestedCount = 1,
            excludeRegisters = emptyList(),
        )

        assertEquals(listOf(16), result.candidateQueue)
        assertEquals(listOf(16), result.allocatedRegisters)
        assertEquals(16, result.pops.single().register)
        assertFalse(result.pops.single().accepted)
        assertEquals("Lowest free register is: 16", result.pops.single().exception?.message)
        assertEquals(RegisterProviderResult.STATUS_ALLOCATION_FAILED, result.status)
    }

    @Test
    fun mapUsesTheRegisterProviderSchemaKeys() {
        val result = RegisterProvider.emulate(
            registerCount = 2,
            insns = listOf(
                ProviderInsn(registersUsed = listOf(1), writeRegister = 1),
                ProviderInsn(isReturnOrThrow = true),
            ),
            startIndex = 0,
            requestedCount = 1,
            excludeRegisters = emptyList(),
        )

        val map = result.toMap()
        assertEquals(
            listOf(
                "requested_count",
                "threshold_4bit_count",
                "constructor",
                "pops",
                "allocated_registers",
                "status",
            ),
            map.keys.toList(),
        )
        val constructor = map["constructor"] as Map<*, *>
        val firstPop = (map["pops"] as List<*>).single() as Map<*, *>
        assertEquals(listOf(1), constructor["candidate_queue"])
        assertEquals("getFreeRegister4Bit", firstPop["api"])
    }
}
