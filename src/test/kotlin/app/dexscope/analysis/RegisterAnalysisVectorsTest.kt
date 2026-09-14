@file:Suppress("DEPRECATION")

package app.dexscope.analysis

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class RegisterAnalysisVectorsTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun decodedRegisterAnalysisVectorsExerciseBothModes() {
        val dex = assembleFixtures()
        val dexFile = DexFileFactory.loadDexFile(dex.toFile(), Opcodes.getDefault())
        val classDefinition = dexFile.classes.single { it.type == CLASS_DESCRIPTOR }

        vectors().forEach { vector ->
            val method = classDefinition.methods.single { it.name == vector.methodName }
            val implementation = requireNotNull(method.implementation) { vector.name }
            assertVector(vector, method, implementation)
        }
    }

    private fun assertVector(
        vector: RegisterAnalysisVector,
        method: Method,
        implementation: MethodImplementation,
    ) {
        val decoded = implementation.instructions.toList()
        assertEquals(vector.decodedInstructions, describe(decoded), vector.name)
        assertEquals(implementation.registerCount, vector.frame["registers_size"], vector.name)
        assertTrue(vector.focusIndex in decoded.indices, vector.name)
        assertEquals(vector.focusOffsetCodeUnits, vector.decodedInstructions[vector.focusIndex].offsetCodeUnits, vector.name)
        assertEquals(
            vector.frame["ins_size"],
            com.android.tools.smali.dexlib2.util.MethodUtil.getParameterRegisterCount(method),
            vector.name,
        )

        val providerInsns = RegisterInsnMapper.toProviderInsns(implementation)
        val provider = RegisterProvider.emulate(
            registerCount = implementation.registerCount,
            insns = providerInsns,
            startIndex = vector.focusIndex,
            requestedCount = vector.requestedCount,
            excludeRegisters = vector.exclusions,
        )
        assertEquals(vector.expectedProvider.toMap(), provider.toMap(), vector.name)
        assertEquals(vector.expectedExceptionClass, provider.directException?.type, vector.name)
        assertEquals(
            vector.expectedExceptionMessage,
            provider.directException?.message,
            vector.name,
        )

        val soundInsns = SoundCfgMapper.toSoundInsns(implementation)
        assertEquals(
            vector.expectedSound.successors.map { it.toSet() },
            soundInsns.map { it.successors.toSet() },
            vector.name,
        )
        val sound = SoundLiveness.analyze(
            registerCount = implementation.registerCount,
            insns = soundInsns,
            excludeRegisters = vector.exclusions,
        )
        assertEquals(vector.expectedSound.liveIn, sound.liveIn, vector.name)
        assertEquals(vector.expectedSound.liveOut, sound.liveOut, vector.name)
        assertEquals(vector.expectedSound.toMap(implementation.registerCount, vector.exclusions), sound.toMap(), vector.name)

        val methodName = "$CLASS_DESCRIPTOR->${vector.methodSignature}"
        val providerResponse = buildRegisterAnalysisResponse(
            method = methodName,
            mode = "register_provider",
            registers = vector.frame,
            focus = vector.focus,
            excludeRegisters = vector.exclusions,
            registerProvider = provider.toMap(),
            sound = null,
        )
        assertResponseShape(vector, providerResponse, provider.toMap(), null)

        val soundResponse = buildRegisterAnalysisResponse(
            method = methodName,
            mode = "sound",
            registers = vector.frame,
            focus = vector.focus,
            excludeRegisters = vector.exclusions,
            registerProvider = null,
            sound = sound.toMap(),
        )
        assertResponseShape(vector, soundResponse, null, sound.toMap())
    }

    private fun assertResponseShape(
        vector: RegisterAnalysisVector,
        response: Map<String, Any?>,
        expectedProvider: Map<String, Any?>?,
        expectedSound: Map<String, Any?>?,
    ) {
        assertEquals(vector.expectedJsonKeys.root, response.keys, vector.name)
        assertEquals(if (expectedProvider != null) "register_provider" else "sound", response["mode"], vector.name)
        assertEquals(vector.methodSignature, (response["method"] as String).substringAfter("->"), vector.name)
        val registers = response["registers"] as Map<*, *>
        assertEquals(vector.expectedJsonKeys.registers, registers.keys, vector.name)
        assertEquals(vector.frame, registers, vector.name)
        val focus = response["focus"] as Map<*, *>
        assertEquals(vector.expectedJsonKeys.focus, focus.keys, vector.name)
        assertEquals(vector.focus, focus, vector.name)
        assertEquals(vector.exclusions, response["exclude_registers"], vector.name)

        val provider = response["register_provider"]
        val sound = response["sound"]
        if (expectedProvider != null) {
            assertEquals(expectedProvider, provider, vector.name)
            assertEquals(null, sound, vector.name)
            assertProviderJsonKeys(vector, provider)
        } else {
            assertEquals(null, provider, vector.name)
        }
        if (expectedSound != null) {
            assertEquals(expectedSound, sound, vector.name)
            assertSoundJsonKeys(vector, sound)
        } else {
            assertEquals(null, sound, vector.name)
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun assertProviderJsonKeys(vector: RegisterAnalysisVector, value: Any?) {
        val provider = value as Map<String, Any?>
        assertEquals(vector.expectedJsonKeys.provider, provider.keys, vector.name)
        val constructor = provider["constructor"] as Map<String, Any?>
        assertEquals(vector.expectedJsonKeys.constructor, constructor.keys, vector.name)
        if ("exception" in constructor) {
            assertEquals(
                setOf("type", "message"),
                (constructor["exception"] as Map<*, *>).keys,
                vector.name,
            )
        }
        val pops = provider["pops"] as List<Map<String, Any?>>
        pops.forEach { pop ->
            val expectedPopKeys = if ("exception" in pop) {
                vector.expectedJsonKeys.popWithException
            } else {
                vector.expectedJsonKeys.pop
            }
            assertEquals(expectedPopKeys, pop.keys, vector.name)
            if ("exception" in pop) {
                assertEquals(setOf("type", "message"), (pop["exception"] as Map<*, *>).keys, vector.name)
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun assertSoundJsonKeys(vector: RegisterAnalysisVector, value: Any?) {
        val sound = value as Map<String, Any?>
        assertEquals(vector.expectedJsonKeys.sound, sound.keys, vector.name)
        val formatChecks = sound["format_checks"] as List<Map<String, Any?>>
        formatChecks.forEach { check ->
            assertEquals(setOf("index", "format", "bit_class"), check.keys, vector.name)
        }
    }

    private fun describe(instructions: List<Instruction>): List<DecodedInstruction> {
        var offset = 0
        return instructions.mapIndexed { index, instruction ->
            val payload = instruction.opcode.format.isPayloadFormat
            val described = DecodedInstruction(
                index = index,
                opcode = instruction.opcode.name,
                offsetCodeUnits = if (payload) -1 else offset,
                codeUnits = instruction.codeUnits,
                isPayload = payload,
                branchOffsetCodeUnits = (instruction as? OffsetInstruction)?.codeOffset,
                payloadEntries = payloadEntries(instruction),
            )
            if (!payload) offset += instruction.codeUnits
            described
        }
    }

    private fun payloadEntries(instruction: Instruction): List<PayloadEntry> = when (instruction) {
        is PackedSwitchPayload -> instruction.switchElements.map { PayloadEntry(it.key, it.offset) }
        is SparseSwitchPayload -> instruction.switchElements.map { PayloadEntry(it.key, it.offset) }
        else -> emptyList()
    }

    private fun assembleFixtures(): Path {
        val smaliDirectory = Files.createDirectories(temporaryRoot.resolve("decoded-vectors-smali"))
        Files.writeString(smaliDirectory.resolve("Fixture.smali"), FIXTURE)
        val dex = temporaryRoot.resolve("decoded-vectors.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        return dex
    }

    private companion object {
        const val CLASS_DESCRIPTOR = "Lregistervectors/Fixture;"

        val ROOT_JSON_KEYS = setOf(
            "method",
            "mode",
            "registers",
            "focus",
            "exclude_registers",
            "register_provider",
            "sound",
        )
        val REGISTER_JSON_KEYS = setOf(
            "registers_size",
            "ins_size",
            "outs_size",
            "locals",
            "p_to_v",
            "wide_spans",
        )
        val FOCUS_JSON_KEYS = setOf("at_index", "at_offset_code_units", "edge")
        val PROVIDER_JSON_KEYS = setOf(
            "requested_count",
            "threshold_4bit_count",
            "constructor",
            "pops",
            "allocated_registers",
            "status",
        )
        val CONSTRUCTOR_JSON_KEYS = setOf("status", "candidate_queue")
        val CONSTRUCTOR_EXCEPTION_JSON_KEYS = CONSTRUCTOR_JSON_KEYS + "exception"
        val POP_JSON_KEYS = setOf("api", "register", "accepted")
        val POP_EXCEPTION_JSON_KEYS = POP_JSON_KEYS + "exception"
        val SOUND_JSON_KEYS = setOf(
            "live_in",
            "live_out",
            "safe_registers_4bit",
            "safe_registers_8bit",
            "safe_wide_pairs",
            "format_checks",
        )

        fun frame(
            registersSize: Int,
            insSize: Int,
            locals: Int,
            pToV: Map<String, Any?> = emptyMap(),
            wideSpans: List<List<Int>> = emptyList(),
        ): Map<String, Any?> = linkedMapOf(
            "registers_size" to registersSize,
            "ins_size" to insSize,
            "outs_size" to 0,
            "locals" to locals,
            "p_to_v" to pToV,
            "wide_spans" to wideSpans,
        )

        fun focus(index: Int, offset: Int): Map<String, Any?> = linkedMapOf(
            "at_index" to index,
            "at_offset_code_units" to offset,
            "edge" to "before_instruction",
        )

        fun jsonKeys(constructorException: Boolean = false): ExpectedJsonKeys = ExpectedJsonKeys(
            root = ROOT_JSON_KEYS,
            registers = REGISTER_JSON_KEYS,
            focus = FOCUS_JSON_KEYS,
            provider = PROVIDER_JSON_KEYS,
            constructor = if (constructorException) CONSTRUCTOR_EXCEPTION_JSON_KEYS else CONSTRUCTOR_JSON_KEYS,
            pop = POP_JSON_KEYS,
            popWithException = POP_EXCEPTION_JSON_KEYS,
            sound = SOUND_JSON_KEYS,
        )

        fun noPayload(
            index: Int,
            opcode: String,
            offset: Int,
            codeUnits: Int = 1,
            branchOffset: Int? = null,
        ): DecodedInstruction = DecodedInstruction(
            index = index,
            opcode = opcode,
            offsetCodeUnits = offset,
            codeUnits = codeUnits,
            isPayload = false,
            branchOffsetCodeUnits = branchOffset,
        )

        fun payload(
            index: Int,
            opcode: String,
            codeUnits: Int,
            entries: List<PayloadEntry>,
        ): DecodedInstruction = DecodedInstruction(
            index = index,
            opcode = opcode,
            offsetCodeUnits = -1,
            codeUnits = codeUnits,
            isPayload = true,
            payloadEntries = entries,
        )

        val VECTORS = listOf(
            RegisterAnalysisVector(
                name = "loop",
                methodName = "backwardLoop",
                methodSignature = "backwardLoop(I)I",
                decodedInstructions = listOf(
                    noPayload(0, "const/4", 0),
                    noPayload(1, "if-eqz", 1, codeUnits = 2, branchOffset = 4),
                    noPayload(2, "const/4", 3),
                    noPayload(3, "goto", 4, branchOffset = -3),
                    noPayload(4, "const/4", 5),
                    noPayload(5, "return", 6),
                ),
                frame = frame(
                    registersSize = 6,
                    insSize = 1,
                    locals = 5,
                    pToV = linkedMapOf("p0" to listOf(5)),
                ),
                focusIndex = 1,
                focusOffsetCodeUnits = 1,
                exclusions = listOf(0, 5),
                requestedCount = 2,
                expectedJsonKeys = jsonKeys(),
                expectedExceptionClass = "IllegalStateException",
                expectedExceptionMessage = "No free registers available",
                expectedProvider = ProviderExpectation(
                    requestedCount = 2,
                    threshold4bitCount = 1,
                    constructorStatus = "SUCCESS",
                    candidateQueue = listOf(1),
                    pops = listOf(
                        PopExpectation("getFreeRegister4Bit", 1, true),
                        PopExpectation(
                            api = "getFreeRegister4Bit",
                            register = null,
                            accepted = false,
                            exception = ExceptionExpectation("IllegalStateException", "No free registers available"),
                        ),
                    ),
                    allocatedRegisters = listOf(1),
                    status = "ALLOCATION_FAILED",
                ),
                expectedSound = SoundExpectation(
                    successors = listOf(
                        setOf(1),
                        setOf(2, 4),
                        setOf(3),
                        setOf(1),
                        setOf(5),
                        emptySet(),
                    ),
                    liveIn = listOf(
                        setOf(5),
                        setOf(5),
                        setOf(5),
                        setOf(5),
                        emptySet(),
                        setOf(2),
                    ),
                    liveOut = listOf(
                        setOf(5),
                        setOf(5),
                        setOf(5),
                        setOf(5),
                        setOf(2),
                        emptySet(),
                    ),
                ),
            ),
            RegisterAnalysisVector(
                name = "nested-catch",
                methodName = "nestedCatch",
                methodSignature = "nestedCatch()I",
                decodedInstructions = listOf(
                    noPayload(0, "const/4", 0),
                    noPayload(1, "invoke-static", 1, codeUnits = 3),
                    noPayload(2, "goto", 4, branchOffset = 1),
                    noPayload(3, "const/4", 5),
                    noPayload(4, "return", 6),
                    noPayload(5, "move-exception", 7),
                    noPayload(6, "add-int", 8, codeUnits = 2),
                    noPayload(7, "return", 10),
                    noPayload(8, "move-exception", 11),
                    noPayload(9, "add-int", 12, codeUnits = 2),
                    noPayload(10, "return", 14),
                    noPayload(11, "move-exception", 15),
                    noPayload(12, "add-int", 16, codeUnits = 2),
                    noPayload(13, "return", 18),
                ),
                frame = frame(
                    registersSize = 6,
                    insSize = 0,
                    locals = 6,
                ),
                focusIndex = 1,
                focusOffsetCodeUnits = 1,
                exclusions = listOf(0, 4),
                requestedCount = 4,
                expectedJsonKeys = jsonKeys(),
                expectedExceptionClass = null,
                expectedExceptionMessage = null,
                expectedProvider = ProviderExpectation(
                    requestedCount = 4,
                    threshold4bitCount = 4,
                    constructorStatus = "SUCCESS",
                    candidateQueue = listOf(1, 2, 3, 5),
                    pops = listOf(
                        PopExpectation("getFreeRegister4Bit", 1, true),
                        PopExpectation("getFreeRegister4Bit", 2, true),
                        PopExpectation("getFreeRegister4Bit", 3, true),
                        PopExpectation("getFreeRegister4Bit", 5, true),
                    ),
                    allocatedRegisters = listOf(1, 2, 3, 5),
                    status = "SUCCESS",
                ),
                expectedSound = SoundExpectation(
                    successors = listOf(
                        setOf(1, 11),
                        setOf(2, 5, 8, 11),
                        setOf(3, 11),
                        setOf(4, 11),
                        emptySet(),
                        setOf(6),
                        setOf(7),
                        emptySet(),
                        setOf(9),
                        setOf(10),
                        emptySet(),
                        setOf(12),
                        setOf(13),
                        emptySet(),
                    ),
                    liveIn = listOf(
                        setOf(1, 2),
                        setOf(0, 1, 2),
                        setOf(2),
                        setOf(2),
                        setOf(1),
                        setOf(0),
                        setOf(0),
                        setOf(2),
                        setOf(1),
                        setOf(1),
                        setOf(3),
                        setOf(2),
                        setOf(2),
                        setOf(4),
                    ),
                    liveOut = listOf(
                        setOf(0, 1, 2),
                        setOf(0, 1, 2),
                        setOf(2),
                        setOf(1, 2),
                        emptySet(),
                        setOf(0),
                        setOf(2),
                        emptySet(),
                        setOf(1),
                        setOf(3),
                        emptySet(),
                        setOf(2),
                        setOf(4),
                        emptySet(),
                    ),
                ),
            ),
            RegisterAnalysisVector(
                name = "multi-switch",
                methodName = "multiSwitch",
                methodSignature = "multiSwitch(I)I",
                decodedInstructions = listOf(
                    noPayload(0, "packed-switch", 0, codeUnits = 3, branchOffset = 24),
                    noPayload(1, "goto", 3, branchOffset = 7),
                    noPayload(2, "const/4", 4),
                    noPayload(3, "goto", 5, branchOffset = 5),
                    noPayload(4, "const/4", 6),
                    noPayload(5, "goto", 7, branchOffset = 3),
                    noPayload(6, "const/4", 8),
                    noPayload(7, "goto", 9, branchOffset = 1),
                    noPayload(8, "sparse-switch", 10, codeUnits = 3, branchOffset = 24),
                    noPayload(9, "const/4", 13),
                    noPayload(10, "goto", 14, branchOffset = 7),
                    noPayload(11, "const/4", 15),
                    noPayload(12, "goto", 16, branchOffset = 5),
                    noPayload(13, "const/4", 17),
                    noPayload(14, "goto", 18, branchOffset = 3),
                    noPayload(15, "const/4", 19),
                    noPayload(16, "goto", 20, branchOffset = 1),
                    noPayload(17, "add-int", 21, codeUnits = 2),
                    noPayload(18, "return", 23),
                    payload(
                        index = 19,
                        opcode = "packed-switch-payload",
                        codeUnits = 10,
                        entries = listOf(
                            PayloadEntry(0, 4),
                            PayloadEntry(1, 6),
                            PayloadEntry(2, 8),
                        ),
                    ),
                    payload(
                        index = 20,
                        opcode = "sparse-switch-payload",
                        codeUnits = 14,
                        entries = listOf(
                            PayloadEntry(7, 5),
                            PayloadEntry(9, 7),
                            PayloadEntry(15, 9),
                        ),
                    ),
                ),
                frame = frame(
                    registersSize = 5,
                    insSize = 1,
                    locals = 4,
                    pToV = linkedMapOf("p0" to listOf(4)),
                ),
                focusIndex = 0,
                focusOffsetCodeUnits = 0,
                exclusions = listOf(0, 4),
                requestedCount = 1,
                expectedJsonKeys = jsonKeys(constructorException = true),
                expectedExceptionClass = "IllegalArgumentException",
                expectedExceptionMessage = "Could not find a free register from startIndex: 0 excluding: [0, 4]",
                expectedProvider = ProviderExpectation(
                    requestedCount = 1,
                    threshold4bitCount = 0,
                    constructorStatus = "FAILED",
                    candidateQueue = emptyList(),
                    constructorException = ExceptionExpectation(
                        "IllegalArgumentException",
                        "Could not find a free register from startIndex: 0 excluding: [0, 4]",
                    ),
                    pops = emptyList(),
                    allocatedRegisters = emptyList(),
                    status = "CONSTRUCTOR_FAILED",
                ),
                expectedSound = SoundExpectation(
                    successors = listOf(
                        setOf(1, 2, 4, 6),
                        setOf(8),
                        setOf(3),
                        setOf(8),
                        setOf(5),
                        setOf(8),
                        setOf(7),
                        setOf(8),
                        setOf(9, 11, 13, 15),
                        setOf(10),
                        setOf(17),
                        setOf(12),
                        setOf(17),
                        setOf(14),
                        setOf(17),
                        setOf(16),
                        setOf(17),
                        setOf(18),
                        emptySet(),
                        emptySet(),
                        emptySet(),
                    ),
                    liveIn = listOf(
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(4),
                        setOf(0, 4),
                        setOf(4),
                        setOf(0, 4),
                        setOf(4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0),
                        setOf(0, 1),
                        setOf(0),
                        setOf(0, 1),
                        setOf(0),
                        setOf(0, 1),
                        setOf(0),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(2),
                        emptySet(),
                        emptySet(),
                    ),
                    liveOut = listOf(
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0, 4),
                        setOf(0),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(0, 1),
                        setOf(2),
                        emptySet(),
                        emptySet(),
                        emptySet(),
                    ),
                ),
            ),
        )

        fun vectors(): List<RegisterAnalysisVector> = VECTORS

        val FIXTURE = """
            .class public Lregistervectors/Fixture;
            .super Ljava/lang/Object;

            .method public static leaf()V
                .registers 1
                return-void
            .end method

            .method public static backwardLoop(I)I
                .registers 6
                const/4 v0, 0x0
            :loop
                if-eqz p0, :exit
                const/4 v1, 0x1
                goto :loop
            :exit
                const/4 v2, 0x2
                return v2
            .end method

            .method public static nestedCatch()I
                .registers 6
            :outer_start
                const/4 v0, 0x0
            :inner_start
                invoke-static {}, Lregistervectors/Fixture;->leaf()V
            :inner_end
                goto :after_inner
            :after_inner
                const/4 v1, 0x1
            :outer_end
                return v1
            :inner_typed
                move-exception v2
                add-int v2, v2, v0
                return v2
            :inner_catchall
                move-exception v3
                add-int v3, v3, v1
                return v3
            :outer_typed
                move-exception v4
                add-int v4, v4, v2
                return v4
                .catch Ljava/lang/IllegalArgumentException; {:inner_start .. :inner_end} :inner_typed
                .catchall {:inner_start .. :inner_end} :inner_catchall
                .catch Ljava/lang/RuntimeException; {:outer_start .. :outer_end} :outer_typed
            .end method

            .method public static multiSwitch(I)I
                .registers 5
                packed-switch p0, :packed_data
            :packed_default
                goto :sparse_dispatch
            :packed_case0
                const/4 v0, 0x0
                goto :sparse_dispatch
            :packed_case1
                const/4 v0, 0x1
                goto :sparse_dispatch
            :packed_case2
                const/4 v0, 0x2
                goto :sparse_dispatch
            :sparse_dispatch
                sparse-switch p0, :sparse_data
            :sparse_default
                const/4 v1, 0x0
                goto :done
            :sparse_case7
                const/4 v1, 0x7
                goto :done
            :sparse_case9
                const/4 v1, 0x1
                goto :done
            :sparse_case15
                const/4 v1, 0x2
                goto :done
            :done
                add-int v2, v0, v1
                return v2
            :packed_data
                .packed-switch 0x0
                    :packed_case0
                    :packed_case1
                    :packed_case2
                .end packed-switch
            :sparse_data
                .sparse-switch
                    0x7 -> :sparse_case7
                    0x9 -> :sparse_case9
                    0xf -> :sparse_case15
                .end sparse-switch
            .end method
        """.trimIndent()
    }
}

private data class RegisterAnalysisVector(
    val name: String,
    val methodName: String,
    val methodSignature: String,
    val decodedInstructions: List<DecodedInstruction>,
    val frame: Map<String, Any?>,
    val focusIndex: Int,
    val focusOffsetCodeUnits: Int,
    val exclusions: List<Int>,
    val requestedCount: Int,
    val expectedJsonKeys: ExpectedJsonKeys,
    val expectedExceptionClass: String?,
    val expectedExceptionMessage: String?,
    val expectedProvider: ProviderExpectation,
    val expectedSound: SoundExpectation,
) {
    val focus: Map<String, Any?>
        get() = linkedMapOf(
            "at_index" to focusIndex,
            "at_offset_code_units" to focusOffsetCodeUnits,
            "edge" to "before_instruction",
        )
}

private data class DecodedInstruction(
    val index: Int,
    val opcode: String,
    val offsetCodeUnits: Int,
    val codeUnits: Int,
    val isPayload: Boolean,
    val branchOffsetCodeUnits: Int? = null,
    val payloadEntries: List<PayloadEntry> = emptyList(),
)

private data class PayloadEntry(
    val key: Int,
    val offset: Int,
)

private data class ExpectedJsonKeys(
    val root: Set<String>,
    val registers: Set<String>,
    val focus: Set<String>,
    val provider: Set<String>,
    val constructor: Set<String>,
    val pop: Set<String>,
    val popWithException: Set<String>,
    val sound: Set<String>,
)

private data class ExceptionExpectation(
    val type: String,
    val message: String,
) {
    fun toMap(): Map<String, Any?> = linkedMapOf(
        "type" to type,
        "message" to message,
    )
}

private data class PopExpectation(
    val api: String,
    val register: Int?,
    val accepted: Boolean,
    val exception: ExceptionExpectation? = null,
) {
    fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
        "api" to api,
        "register" to register,
        "accepted" to accepted,
    ).also { map -> exception?.let { map["exception"] = it.toMap() } }
}

private data class ProviderExpectation(
    val requestedCount: Int,
    val threshold4bitCount: Int,
    val constructorStatus: String,
    val candidateQueue: List<Int>,
    val constructorException: ExceptionExpectation? = null,
    val pops: List<PopExpectation>,
    val allocatedRegisters: List<Int>,
    val status: String,
) {
    fun toMap(): Map<String, Any?> {
        val constructor = linkedMapOf<String, Any?>(
            "status" to constructorStatus,
            "candidate_queue" to candidateQueue,
        ).also { map -> constructorException?.let { map["exception"] = it.toMap() } }
        return linkedMapOf(
            "requested_count" to requestedCount,
            "threshold_4bit_count" to threshold4bitCount,
            "constructor" to constructor,
            "pops" to pops.map { it.toMap() },
            "allocated_registers" to allocatedRegisters,
            "status" to status,
        )
    }
}

private data class SoundExpectation(
    val successors: List<Set<Int>>,
    val liveIn: List<Set<Int>>,
    val liveOut: List<Set<Int>>,
) {
    fun toMap(registerCount: Int, exclusions: List<Int>): Map<String, Any?> {
        val excluded = exclusions.toSet()
        fun safeRegisters(maximum: Int, live: Set<Int>): List<Int> =
            (0 until minOf(registerCount, maximum + 1))
                .filterNot { it in live || it in excluded }
        fun safeWidePairs(live: Set<Int>): List<List<Int>> =
            (0 until (registerCount - 1).coerceAtLeast(0))
                .filterNot { first ->
                    val second = first + 1
                    first in live || second in live || first in excluded || second in excluded
                }
                .map { first -> listOf(first, first + 1) }
        fun indexed(sets: List<Set<Int>>): Map<String, List<Int>> =
            sets.mapIndexed { index, registers -> index.toString() to registers.sorted() }.toMap()

        return linkedMapOf(
            "live_in" to indexed(liveIn),
            "live_out" to indexed(liveOut),
            "safe_registers_4bit" to liveIn.map { safeRegisters(15, it) },
            "safe_registers_8bit" to liveIn.map { safeRegisters(255, it) },
            "safe_wide_pairs" to liveIn.map(::safeWidePairs),
            "format_checks" to liveIn.indices.map { index ->
                linkedMapOf<String, Any?>(
                    "index" to index,
                    "format" to "noirrelevant",
                    "bit_class" to "unknown",
                )
            },
        )
    }
}
