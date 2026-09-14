package app.dexscope.analysis

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class MapperTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun registerMapperKeepsShapeOrderAndWidths() {
        val implementation = implementation("straight")
        val source = implementation.instructions.toList()
        val mapped = RegisterInsnMapper.toProviderInsns(implementation)

        assertEquals(source.size, mapped.size)
        assertEquals(listOf(0, 1), mapped.take(2).map { it.registersUsed.single() })
        assertEquals(listOf(0, 1), mapped.take(2).map { it.writeRegister })
        assertTrue(mapped.last().isReturnOrThrow)
        assertEquals(source[0].opcode.format.size / 2, mapped[0].codeUnits)
    }

    @Test
    fun branchMapperUsesCodeUnitOffsetsForGotoAndIf() {
        val implementation = implementation("branches")
        val source = implementation.instructions.toList()
        val mapped = RegisterInsnMapper.toProviderInsns(implementation)

        source.forEachIndexed { index, instruction ->
            if (instruction.opcode.toString().startsWith("IF_") || instruction.opcode.toString().startsWith("GOTO")) {
                assertEquals(
                    (instruction as com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction).codeOffset,
                    mapped[index].branchOffsetCodeUnits,
                )
            }
        }
        val ifIndex = source.indexOfFirst { it.opcode.toString() == "IF_EQZ" }
        val gotoIndex = source.indexOfFirst { it.opcode.toString() == "GOTO" }
        assertTrue(mapped[ifIndex].isConditional)
        assertTrue(mapped[gotoIndex].isGoto)
    }

    @Test
    fun soundMapperResolvesPackedSwitchCasesAndDefaultWithoutPayloadSuccessors() {
        val implementation = implementation("packed")
        val source = implementation.instructions.toList()
        val mapped = SoundCfgMapper.toSoundInsns(implementation)
        val switchIndex = source.indexOfFirst { it.opcode.toString() == "PACKED_SWITCH" }
        val payloadIndex = source.indexOfFirst { it.opcode.toString() == "PACKED_SWITCH_PAYLOAD" }

        assertTrue(payloadIndex >= 0)
        assertEquals(3, mapped[switchIndex].successors.size)
        assertFalse(payloadIndex in mapped[switchIndex].successors)
        assertTrue(mapped[payloadIndex].successors.isEmpty())
    }

    @Test
    fun soundMapperAddsConservativeCatchAllEdgesForEveryProtectedInstruction() {
        val implementation = implementation("catchAll")
        val source = implementation.instructions.toList()
        val mapped = SoundCfgMapper.toSoundInsns(implementation)
        val handlerIndex = source.indexOfFirst { it.opcode.toString() == "MOVE_EXCEPTION" }
        val protectedIndices = source.indices.filter { index ->
            source[index].opcode.toString() == "CONST_4" || source[index].opcode.toString().startsWith("INVOKE_")
        }

        assertTrue(handlerIndex >= 0)
        assertTrue(protectedIndices.isNotEmpty())
        protectedIndices.forEach { index -> assertTrue(handlerIndex in mapped[index].successors) }
    }

    @Test
    fun soundMapperExpandsWideDefinitionsUsesAndPairs() {
        val implementation = implementation("wide")
        val source = implementation.instructions.toList()
        val mapped = SoundCfgMapper.toSoundInsns(implementation)
        val constIndex = source.indexOfFirst { it.opcode.toString() == "CONST_WIDE_16" }
        val returnIndex = source.indexOfFirst { it.opcode.toString() == "RETURN_WIDE" }

        assertEquals(setOf(0, 1), mapped[constIndex].def)
        assertEquals(setOf(0, 1), mapped[returnIndex].use)
        assertTrue((0 to 1) in mapped[constIndex].widePairs)
        assertTrue((0 to 1) in mapped[returnIndex].widePairs)

        val result = SoundLiveness.analyze(implementation.registerCount, mapped)
        assertFalse((0 to 1) in result.safeAt(returnIndex).safeWidePairs)
    }

    @Test
    fun payloadEntriesRemainInTheMappedList() {
        val implementation = implementation("packed")
        val mapped = RegisterInsnMapper.toProviderInsns(implementation)

        assertEquals(implementation.instructions.count(), mapped.size)
        assertTrue(mapped.any { it.isPayload })
        assertEquals(
            implementation.instructions.map { it.opcode.format.isPayloadFormat },
            mapped.map { it.isPayload },
        )
    }

    @Test
    fun registerMapperPreservesSwitchStopShapeAndPayloadPosition() {
        val implementation = implementation("packed")
        val source = implementation.instructions.toList()
        val mapped = RegisterInsnMapper.toProviderInsns(implementation)
        val switchIndex = source.indexOfFirst { it.opcode.toString() == "PACKED_SWITCH" }
        val payloadIndex = source.indexOfFirst { it.opcode.toString() == "PACKED_SWITCH_PAYLOAD" }

        assertTrue(mapped[switchIndex].isSwitch)
        assertFalse(mapped[switchIndex].isGoto)
        assertTrue(mapped[payloadIndex].isPayload)
        assertEquals(0, mapped[payloadIndex].registersUsed.size)
    }

    private fun implementation(name: String): com.android.tools.smali.dexlib2.iface.MethodImplementation {
        val smaliDirectory = Files.createDirectories(temporaryRoot.resolve("smali-$name"))
        val source = smaliDirectory.resolve("Fixture.smali")
        Files.writeString(source, FIXTURE)
        val dex = temporaryRoot.resolve("$name.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        val dexFile = DexFileFactory.loadDexFile(dex.toFile(), Opcodes.getDefault())
        return dexFile.classes.single().methods
            .single { it.name == name }
            .implementation
            ?: error("fixture method $name has no implementation")
    }

    private companion object {
        val FIXTURE = """
            .class public Lmapper/Fixture;
            .super Ljava/lang/Object;

            .method public static straight()V
                .registers 2
                const/4 v0, 0x0
                const/4 v1, 0x1
                return-void
            .end method

            .method public static branches(I)I
                .registers 3
                if-eqz p0, :zero
                const/4 v1, 0x1
                goto :done
            :zero
                const/4 v1, 0x0
            :done
                return v1
            .end method

            .method public static packed(I)V
                .registers 1
                packed-switch p0, :packed_data
            :default
                goto :packed_end
            :packed_zero
                goto :packed_end
            :packed_one
                goto :packed_end
            :packed_end
                return-void
            :packed_data
                .packed-switch 0x0
                    :packed_zero
                    :packed_one
                .end packed-switch
            .end method

            .method public static catchAll()V
                .registers 2
            :try_start
                const/4 v0, 0x0
                invoke-static {}, Lmapper/Fixture;->straight()V
            :try_end
                .catchall {:try_start .. :try_end} :catch
                goto :after
            :catch
                move-exception v1
                return-void
            :after
                return-void
            .end method

            .method public static wide()J
                .registers 4
                const-wide/16 v0, 0x1
                return-wide v0
            .end method
        """.trimIndent()
    }
}
