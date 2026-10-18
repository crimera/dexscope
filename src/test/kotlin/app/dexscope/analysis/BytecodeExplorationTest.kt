package app.dexscope.analysis

import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class BytecodeExplorationTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun enumReadsNamesAndOrdinalsFromClinitEvenWhenFieldsAreRenamed() {
        withFixture { apk, repository ->
            val result = EnumInspection(repository).inspect(
                EnumInspection.Request(apk.toString(), "Lfixture/Color;"),
            )

            assertEquals(
                listOf("0:AccentColor:A", "1:BannerBackground:B", "2:FullCardBackground:C"),
                result.constants.map { "${it.ordinal}:${it.name}:${it.field}" },
            )
        }
    }

    @Test
    fun enumReadsNamesAndOrdinalsReturnedByAStaticFactory() {
        withFixture { apk, repository ->
            val result = EnumInspection(repository).inspect(
                EnumInspection.Request(apk.toString(), "Lfixture/FactoryColor;"),
            )

            assertEquals(listOf("4:FactoryName:RENAMED"), result.constants.map { "${it.ordinal}:${it.name}:${it.field}" })
        }
    }

    @Test
    fun inspectMethodAnnotatesOrdinalCasesThroughAStaticHelper() {
        withFixture { apk, repository ->
            val result = InspectMethod(repository).inspect(
                InspectMethod.Request(
                    apk = apk.toString(),
                    classDescriptor = "Lfixture/ColorSwitch;",
                    methodSignature = "switchOn(Ljava/lang/Enum;)I",
                    enumCases = true,
                ),
            ) as InspectMethod.CompactInspection

            val payload = result.instructions.single { it.contains("packed-switch-payload") }
            assertTrue(payload.contains("0 (AccentColor)"), payload)
            assertTrue(payload.contains("1 (BannerBackground)"), payload)
            assertTrue(payload.contains("2 (FullCardBackground)"), payload)
        }
    }

    @Test
    fun inspectMethodAnnotatesSparseSwitchOrdinalCases() {
        withFixture { apk, repository ->
            val result = InspectMethod(repository).inspect(
                InspectMethod.Request(
                    apk = apk.toString(),
                    classDescriptor = "Lfixture/ColorSparseSwitch;",
                    methodSignature = "sparseSwitch(Lfixture/Color;)I",
                    enumCases = true,
                ),
            ) as InspectMethod.CompactInspection

            val payload = result.instructions.single { it.contains("sparse-switch-payload") }
            assertTrue(payload.contains("0x1 (BannerBackground)"), payload)
            assertTrue(payload.contains("0x2 (FullCardBackground)"), payload)
        }
    }

    @Test
    fun inspectMethodAnnotatesCasesThroughAJavaSwitchMap() {
        withFixture { apk, repository ->
            val result = InspectMethod(repository).inspect(
                InspectMethod.Request(
                    apk = apk.toString(),
                    classDescriptor = "Lfixture/ColorSwitchMap;",
                    methodSignature = "switchMapped(Lfixture/Color;)I",
                    enumCases = true,
                ),
            ) as InspectMethod.CompactInspection

            val payload = result.instructions.single { it.contains("packed-switch-payload") }
            assertTrue(payload.contains("1 (BannerBackground)"), payload)
            assertTrue(!payload.contains("2 ("), payload)
        }
    }

    @Test
    fun inspectMethodShowsAnnotatedCasesBeyondTheOrdinaryPayloadLimit() {
        withFixture { apk, repository ->
            val result = InspectMethod(repository).inspect(
                InspectMethod.Request(
                    apk = apk.toString(),
                    classDescriptor = "Lfixture/LargeColorSwitch;",
                    methodSignature = "switchAfterTruncation(Lfixture/LargeColor;)I",
                    limit = InspectMethod.MAX_LIMIT,
                    enumCases = true,
                ),
            ) as InspectMethod.CompactInspection

            val payload = result.instructions.single { it.contains("packed-switch-payload") }
            assertTrue(payload.contains("35 (Color35)"), payload)
        }
    }

    @Test
    fun traceArgumentReportsDefinitionsFromBothControlFlowBranchesAndKeepsWidePair() {
        withFixture { apk, repository ->
            val loaded = repository.load(apk.toString())
            val method = loaded.findClasses("Lfixture/Flow;").single().methods.single { it.name == "trace" }
            val targetIndex = method.implementation!!.instructions.withIndex().single { (_, instruction) ->
                (instruction as? com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction)
                    ?.reference?.toString()?.contains("take") == true
            }.index

            val result = TraceArgument(repository).trace(
                TraceArgument.Request(
                    apk = apk.toString(),
                    classDescriptor = "Lfixture/Flow;",
                    methodSignature = "trace(Z)V",
                    atIndex = targetIndex,
                    register = 0,
                ),
            )

            assertEquals(2, result.width)
            assertEquals(
                setOf("Lfixture/Sources;->left()J", "Lfixture/Sources;->right()J"),
                result.definitions.map { it.source.substringAfter("invoke result ") }.toSet(),
            )
        }
    }

    @Test
    fun constructorMapsWideParameterAliasesToFields() {
        withFixture { apk, repository ->
            val result = ConstructorFields(repository, TraceArgument(repository)).inspect(
                ConstructorFields.Request(apk.toString(), "Lfixture/Model;"),
            )
            val parameters = result.constructors.single().parameters

            assertEquals("p1..p2", parameters[0].alias)
            assertEquals("J", parameters[0].descriptor)
            assertEquals(listOf("A0v:J"), parameters[0].fields)
            assertEquals(listOf("name:Ljava/lang/String;"), parameters[1].fields)
        }
    }

    @Test
    fun grepInsnsUsesInspectMethodFormattingAndRejectsBroadPrefixes() {
        withFixture { apk, repository ->
            val inspector = InspectMethod(repository)
            val search = GrepInstructions(repository, inspector)
            val result = search.search(
                GrepInstructions.Request(
                    apk = apk.toString(),
                    packagePrefix = "fixture/theme",
                    methodName = "<clinit>",
                    pattern = "ff0c1014",
                ),
            )

            assertEquals(1, result.matches.size)
            assertTrue(result.matches.single().instruction.contains("0x00000000ff0c1014L"))
            val failure = assertFailsWith<DexAnalysisFailure> {
                search.search(
                    GrepInstructions.Request(
                        apk = apk.toString(),
                        packagePrefix = "LX/",
                        pattern = "needle",
                    ),
                )
            }
            assertEquals("BROAD_PACKAGE_PREFIX", failure.code)
        }
    }

    private fun withFixture(block: (Path, DexRepository) -> Unit) {
        val fixtureRoot = Files.createDirectories(temporaryRoot.resolve("fixture"))
        val smaliDirectory = Files.createDirectories(fixtureRoot.resolve("smali"))
        FIXTURES.forEach { (name, source) -> Files.writeString(smaliDirectory.resolve(name), source.trimIndent()) }
        val dex = fixtureRoot.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        val apk = fixtureRoot.resolve("fixture.apk")
        ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            Files.copy(dex, zip)
            zip.closeEntry()
        }
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("index"), configuredMaxBytes = 1L)
        try {
            block(apk, DexRepository(resolver, maxCachedApks = 1, persistentIndex = store))
        } finally {
            store.close()
        }
    }

    private companion object {
        val FIXTURES = mapOf(
            "Color.smali" to """
                .class public final enum Lfixture/Color;
                .super Ljava/lang/Enum;

                .field public static final enum A:Lfixture/Color;
                .field public static final enum B:Lfixture/Color;
                .field public static final enum C:Lfixture/Color;

                .method private constructor <init>(Ljava/lang/String;I)V
                    .registers 3
                    invoke-direct {p0, p1, p2}, Ljava/lang/Enum;-><init>(Ljava/lang/String;I)V
                    return-void
                .end method

                .method static constructor <clinit>()V
                    .registers 3
                    new-instance v0, Lfixture/Color;
                    const-string v1, "AccentColor"
                    const/4 v2, 0x0
                    invoke-direct {v0, v1, v2}, Lfixture/Color;-><init>(Ljava/lang/String;I)V
                    sput-object v0, Lfixture/Color;->A:Lfixture/Color;
                    new-instance v0, Lfixture/Color;
                    const-string v1, "BannerBackground"
                    const/4 v2, 0x1
                    invoke-direct {v0, v1, v2}, Lfixture/Color;-><init>(Ljava/lang/String;I)V
                    sput-object v0, Lfixture/Color;->B:Lfixture/Color;
                    new-instance v0, Lfixture/Color;
                    const-string v1, "FullCardBackground"
                    const/4 v2, 0x2
                    invoke-direct {v0, v1, v2}, Lfixture/Color;-><init>(Ljava/lang/String;I)V
                    sput-object v0, Lfixture/Color;->C:Lfixture/Color;
                    return-void
                .end method
            """,
            "FactoryColor.smali" to """
                .class public final enum Lfixture/FactoryColor;
                .super Ljava/lang/Enum;

                .field public static final enum RENAMED:Lfixture/FactoryColor;

                .method private constructor <init>(Ljava/lang/String;I)V
                    .registers 3
                    invoke-direct {p0, p1, p2}, Ljava/lang/Enum;-><init>(Ljava/lang/String;I)V
                    return-void
                .end method

                .method private static make(Ljava/lang/String;I)Lfixture/FactoryColor;
                    .registers 3
                    new-instance v0, Lfixture/FactoryColor;
                    invoke-direct {v0, p0, p1}, Lfixture/FactoryColor;-><init>(Ljava/lang/String;I)V
                    return-object v0
                .end method

                .method static constructor <clinit>()V
                    .registers 3
                    const-string v0, "FactoryName"
                    const/16 v1, 0x4
                    invoke-static {v0, v1}, Lfixture/FactoryColor;->make(Ljava/lang/String;I)Lfixture/FactoryColor;
                    move-result-object v2
                    sput-object v2, Lfixture/FactoryColor;->RENAMED:Lfixture/FactoryColor;
                    return-void
                .end method
            """,
            "ColorSwitch.smali" to """
                .class public Lfixture/ColorSwitch;
                .super Ljava/lang/Object;

                .method public static ordinal(Ljava/lang/Enum;)I
                    .registers 2
                    check-cast p0, Lfixture/Color;
                    invoke-virtual {p0}, Ljava/lang/Enum;->ordinal()I
                    move-result v0
                    return v0
                .end method

                .method public static switchOn(Ljava/lang/Enum;)I
                    .registers 3
                    invoke-static {p0}, Lfixture/ColorSwitch;->ordinal(Ljava/lang/Enum;)I
                    move-result v0
                    packed-switch v0, :pswitch_data
                    const/4 v1, -0x1
                    return v1
                :case_zero
                    const/4 v1, 0x0
                    return v1
                :case_one
                    const/4 v1, 0x1
                    return v1
                :case_two
                    const/4 v1, 0x2
                    return v1
                :pswitch_data
                    .packed-switch 0x0
                        :case_zero
                        :case_one
                        :case_two
                    .end packed-switch
                .end method
            """,
            "ColorSwitchMap.smali" to """
                .class public Lfixture/ColorSwitchMap;
                .super Ljava/lang/Object;

                .field public static final ${'$'}SwitchMap${'$'}fixture${'$'}Color:[I

                .method static constructor <clinit>()V
                    .registers 4
                    const/4 v0, 0x3
                    new-array v0, v0, [I
                    sput-object v0, Lfixture/ColorSwitchMap;->${'$'}SwitchMap${'$'}fixture${'$'}Color:[I
                    sget-object v1, Lfixture/ColorSwitchMap;->${'$'}SwitchMap${'$'}fixture${'$'}Color:[I
                    sget-object v2, Lfixture/Color;->B:Lfixture/Color;
                    invoke-virtual {v2}, Ljava/lang/Enum;->ordinal()I
                    move-result v2
                    const/4 v3, 0x1
                    aput v3, v1, v2
                    return-void
                .end method

                .method public static switchMapped(Lfixture/Color;)I
                    .registers 2
                    sget-object v0, Lfixture/ColorSwitchMap;->${'$'}SwitchMap${'$'}fixture${'$'}Color:[I
                    invoke-virtual {p0}, Ljava/lang/Enum;->ordinal()I
                    move-result v1
                    aget v0, v0, v1
                    packed-switch v0, :pswitch_data_0
                    const/4 v0, -0x1
                    return v0
                :pswitch_0
                    const/4 v0, 0x1
                    return v0
                :pswitch_1
                    const/4 v0, 0x2
                    return v0
                :pswitch_data_0
                    .packed-switch 0x1
                        :pswitch_0
                        :pswitch_1
                    .end packed-switch
                .end method
            """,
            "ColorSparseSwitch.smali" to """
                .class public Lfixture/ColorSparseSwitch;
                .super Ljava/lang/Object;

                .method public static sparseSwitch(Lfixture/Color;)I
                    .registers 2
                    invoke-virtual {p0}, Ljava/lang/Enum;->ordinal()I
                    move-result v0
                    sparse-switch v0, :sswitch_data_0
                    const/4 v0, -0x1
                    return v0
                :case_one
                    const/4 v0, 0x1
                    return v0
                :case_two
                    const/4 v0, 0x2
                    return v0
                :sswitch_data_0
                    .sparse-switch
                        0x1 -> :case_one
                        0x2 -> :case_two
                    .end sparse-switch
                .end method
            """,
            "Flow.smali" to """
                .class public Lfixture/Flow;
                .super Ljava/lang/Object;

                .method public static trace(Z)V
                    .registers 5
                    if-eqz p0, :otherwise
                    invoke-static {}, Lfixture/Sources;->left()J
                    move-result-wide v0
                    goto :join
                :otherwise
                    invoke-static {}, Lfixture/Sources;->right()J
                    move-result-wide v0
                :join
                    invoke-static {v0, v1}, Lfixture/Sink;->take(J)V
                    return-void
                .end method
            """,
            "Sources.smali" to """
                .class public Lfixture/Sources;
                .super Ljava/lang/Object;

                .method public static left()J
                    .registers 2
                    const-wide/16 v0, 0x1
                    return-wide v0
                .end method

                .method public static right()J
                    .registers 2
                    const-wide/16 v0, 0x2
                    return-wide v0
                .end method
            """,
            "Sink.smali" to """
                .class public Lfixture/Sink;
                .super Ljava/lang/Object;

                .method public static take(J)V
                    .registers 2
                    return-void
                .end method
            """,
            "Model.smali" to """
                .class public Lfixture/Model;
                .super Ljava/lang/Object;

                .field public A0v:J
                .field public name:Ljava/lang/String;

                .method public constructor <init>(JLjava/lang/String;)V
                    .registers 5
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    iput-wide p1, p0, Lfixture/Model;->A0v:J
                    iput-object p3, p0, Lfixture/Model;->name:Ljava/lang/String;
                    return-void
                .end method
            """,
            "BasePrismColors.smali" to """
                .class public Lfixture/theme/BasePrismColors;
                .super Ljava/lang/Object;

                .field public static BLACK:J

                .method static constructor <clinit>()V
                    .registers 2
                    const-wide v0, 0x00000000ff0c1014L
                    sput-wide v0, Lfixture/theme/BasePrismColors;->BLACK:J
                    return-void
                .end method
            """,
        ) + mapOf(
            "LargeColor.smali" to largeEnumSmali(),
            "LargeColorSwitch.smali" to largeEnumSwitchSmali(),
        )

        private fun largeEnumSmali(): String = buildString {
            appendLine(".class public final enum Lfixture/LargeColor;")
            appendLine(".super Ljava/lang/Enum;")
            repeat(40) { index -> appendLine(".field public static final enum C$index:Lfixture/LargeColor;") }
            appendLine(".method private constructor <init>(Ljava/lang/String;I)V")
            appendLine("    .registers 3")
            appendLine("    invoke-direct {p0, p1, p2}, Ljava/lang/Enum;-><init>(Ljava/lang/String;I)V")
            appendLine("    return-void")
            appendLine(".end method")
            appendLine(".method static constructor <clinit>()V")
            appendLine("    .registers 3")
            repeat(40) { index ->
                appendLine("    new-instance v0, Lfixture/LargeColor;")
                appendLine("    const-string v1, \"Color$index\"")
                appendLine("    const v2, $index")
                appendLine("    invoke-direct {v0, v1, v2}, Lfixture/LargeColor;-><init>(Ljava/lang/String;I)V")
                appendLine("    sput-object v0, Lfixture/LargeColor;->C$index:Lfixture/LargeColor;")
            }
            appendLine("    return-void")
            appendLine(".end method")
        }

        private fun largeEnumSwitchSmali(): String = buildString {
            appendLine(".class public Lfixture/LargeColorSwitch;")
            appendLine(".super Ljava/lang/Object;")
            appendLine(".method public static switchAfterTruncation(Lfixture/LargeColor;)I")
            appendLine("    .registers 2")
            appendLine("    invoke-virtual {p0}, Ljava/lang/Enum;->ordinal()I")
            appendLine("    move-result v0")
            appendLine("    packed-switch v0, :pswitch_data_0")
            appendLine("    const/4 v0, -0x1")
            appendLine("    return v0")
            repeat(40) { index ->
                appendLine(":case_$index")
                appendLine("    const v0, $index")
                appendLine("    return v0")
            }
            appendLine(":pswitch_data_0")
            appendLine("    .packed-switch 0x0")
            repeat(40) { index -> appendLine("        :case_$index") }
            appendLine("    .end packed-switch")
            appendLine(".end method")
        }
    }
}
