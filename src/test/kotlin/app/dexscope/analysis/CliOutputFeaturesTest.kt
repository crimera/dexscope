package app.dexscope.analysis

import com.android.tools.smali.smali.Main as SmaliMain
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class CliOutputFeaturesTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun allOverridesPaginationAndSwitchPayloadHasCompleteJsonLabels() {
        val apk = createFixtureApk(
            "Target.smali" to targetClass(),
            "Switches.smali" to switchClass(40),
        )
        val (repository, index) = repository()
        try {
            val inspector = InspectMethod(repository)
            val smallPage = inspector.inspect(
                InspectMethod.Request(apk.toString(), "Loutput/Target;", "trace()V", limit = 1),
            ) as InspectMethod.CompactInspection
            assertEquals(1, smallPage.instructions.count { it != "---" })
            assertNotNull(smallPage.nextCursor)

            val complete = inspector.inspect(
                InspectMethod.Request(apk.toString(), "Loutput/Switches;", "choose(I)V", limit = 1, all = true),
            ) as InspectMethod.CompactInspection
            assertEquals(null, complete.nextCursor)
            assertTrue(complete.instructions.any { it.contains("39 -> :") }, complete.instructions.joinToString("\n"))

            val payload = complete.instructionDetails
                .first { it.opcode == "PACKED_SWITCH_PAYLOAD" }
                .operands["payload"] as Map<*, *>
            assertEquals(40, payload["element_count"])
            assertEquals(40, (payload["elements"] as List<*>).size)
            val keyToLabel = payload["key_to_label"] as Map<*, *>
            assertEquals(40, keyToLabel.size)
            assertTrue(keyToLabel["39"].toString().startsWith(":"))
            assertTrue(complete.toStructuredContent().containsKey("instruction_details"))
        } finally {
            index.close()
        }
    }

    @Test
    fun verifyHookReportsMatchesAndFailsWhenIndexDoesNotMatch() {
        val apk = createFixtureApk("Target.smali" to targetClass())
        val (repository, index) = repository()
        try {
            val hook = VerifyHook(InspectMethod(repository))
            val passing = hook.verify(
                VerifyHook.Request(
                    apk.toString(),
                    "Loutput/Target;",
                    "trace()V",
                    listOf("invoke-static.*Loutput/Target;->call\\(\\)V", "return-void"),
                ),
            )
            assertTrue(passing.passed)
            assertEquals(0, passing.expectations.first().matches.single().index)
            assertTrue(passing.toCompactString().startsWith("PASS "))

            val failing = hook.verify(
                VerifyHook.Request(apk.toString(), "Loutput/Target;", "trace()V", listOf("invoke-static"), atIndex = 1),
            )
            assertFalse(failing.passed)
            assertTrue(failing.toCompactString().startsWith("FAIL "))
        } finally {
            index.close()
        }
    }

    @Test
    fun stackFramesUseDebugLineNumbersAndReportOverloadsWithoutChangingOtherLines() {
        val apk = createFixtureApk("Target.smali" to targetClass())
        val (repository, index) = repository()
        try {
            val trace = DeobfuscateStackTrace(repository).deobfuscate(
                DeobfuscateStackTrace.Request(
                    apk.toString(),
                    "header\nat output.Target.trace(Unknown Source:302)\nat output.Target.over(Unknown Source:0)\nfooter",
                ),
            )
            assertEquals(2, trace.frames.size)
            assertEquals("Loutput/Target;->trace()V", trace.frames[0].candidates.single().signature)
            assertEquals("dex_debug_line_number", trace.frames[0].interpretation)
            assertTrue(trace.frames[0].candidates.single().locations.any { it.instruction.contains("invoke-static") })
            assertEquals(2, trace.frames[1].candidates.size)
            assertTrue(trace.output.startsWith("header\n"))
            assertTrue(trace.output.endsWith("footer"))
            assertTrue(trace.output.contains("ambiguous: 2 candidate methods"))
            assertTrue(trace.output.contains("interpreted as DEX pc 0"))
        } finally {
            index.close()
        }
    }

    @Test
    fun cliParsesHexOffsetsRejectsGarbageAndBuildsNewCommandRequests() {
        val apk = temporaryRoot.resolve("fixture.apk").toString()
        val inspect = buildRequest(
            "inspect-method",
            listOf(apk, "Loutput/Target;->trace()V", "--around-offset", "0x85", "--all"),
        )
        val inspectArgs = inspect["args"] as Map<*, *>
        assertEquals(133, inspectArgs["around_offset"])
        assertEquals(true, inspectArgs["all"])

        val registers = buildRequest(
            "registers",
            listOf(apk, "Loutput/Target;->trace()V", "--at-offset", "002e"),
        )["args"] as Map<*, *>
        assertEquals(46, registers["at_offset_code_units"])
        val decimalRegisterOffset = buildRequest(
            "registers",
            listOf(apk, "Loutput/Target;->trace()V", "--at-offset", "46"),
        )["args"] as Map<*, *>
        assertEquals(46, decimalRegisterOffset["at_offset_code_units"])
        val prefixedRegisterOffset = buildRequest(
            "registers",
            listOf(apk, "Loutput/Target;->trace()V", "--at-offset", "0x2e"),
        )["args"] as Map<*, *>
        assertEquals(46, prefixedRegisterOffset["at_offset_code_units"])

        val xref = buildRequest("xref", listOf(apk, "Loutput/Target;->trace()V", "--offset", "0x10"))
        assertEquals(16, (xref["args"] as Map<*, *>)["offset"])

        val hook = buildRequest(
            "verify-hook",
            listOf(apk, "Loutput/Target;->trace()V", "--expect", "invoke-static", "--expect", "return-void", "--at-index", "1"),
        )
        val hookArgs = hook["args"] as Map<*, *>
        assertEquals(listOf("invoke-static", "return-void"), hookArgs["expect"])
        assertEquals(1, hookArgs["at_index"])

        val stackFile = temporaryRoot.resolve("trace.log")
        Files.writeString(stackFile, "at output.Target.trace(Unknown Source:302)\n")
        val stack = buildRequest("stack", listOf(apk, stackFile.toString()))
        assertEquals("at output.Target.trace(Unknown Source:302)\n", (stack["args"] as Map<*, *>)["stack_trace"])

        val jadx = buildRequest("jadx", listOf(apk, "Loutput/Target;", "--limit", "5000"))
        assertEquals(5000, (jadx["args"] as Map<*, *>)["limit"])

        val (remaining, outputFile) = extractOutputFile(
            listOf(apk, "Loutput/Target;->trace()V", "--out", temporaryRoot.resolve("listing.txt").toString()),
        )
        assertEquals(listOf(apk, "Loutput/Target;->trace()V"), remaining)
        assertEquals(temporaryRoot.resolve("listing.txt").toAbsolutePath().normalize(), outputFile)
        assertEquals(true, (buildRequest("inspect-method", remaining + "--all")["args"] as Map<*, *>)["all"])

        val invalid = assertFailsWith<InvocationTargetException> {
            buildRequest("inspect-method", listOf(apk, "Loutput/Target;->trace()V", "--around-offset", "garbage"))
        }
        assertTrue(invalid.targetException.message.orEmpty().contains("decimal or hexadecimal offset"))
    }

    @Test
    fun emptySearchesAreExplicitOnlyInHumanNonTableOutput() {
        assertEquals("0 matches", compactNoMatches("", table = false))
        assertEquals("", compactNoMatches("", table = true))
        assertEquals("match", compactNoMatches("match", table = false))
    }

    private fun repository(): Pair<DexRepository, SqliteIndexStore> {
        val resolver = ApkPathResolver(temporaryRoot)
        val index = SqliteIndexStore(resolver, temporaryRoot.resolve("index"), configuredMaxBytes = 1L)
        return DexRepository(resolver, maxCachedApks = 1, persistentIndex = index) to index
    }

    private fun createFixtureApk(vararg classes: Pair<String, String>): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("fixture-${UUID.randomUUID()}"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        classes.forEach { (name, source) -> Files.writeString(smaliDirectory.resolve(name), source) }
        val dex = directory.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        val apk = directory.resolve("fixture.apk")
        ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            Files.newInputStream(dex).use { input -> input.copyTo(zip) }
            zip.closeEntry()
        }
        return apk
    }

    private fun targetClass(): String = """
        .class public Loutput/Target;
        .super Ljava/lang/Object;

        .method public constructor <init>()V
            .registers 1
            invoke-direct {p0}, Ljava/lang/Object;-><init>()V
            return-void
        .end method

        .method public static trace()V
            .registers 0
            .line 302
            invoke-static {}, Loutput/Target;->call()V
            return-void
        .end method

        .method public static call()V
            .registers 0
            return-void
        .end method

        .method public static over(I)V
            .registers 1
            return-void
        .end method

        .method public static over(Ljava/lang/String;)V
            .registers 1
            return-void
        .end method
    """.trimIndent()

    private fun switchClass(caseCount: Int): String = buildString {
        append("""
            .class public Loutput/Switches;
            .super Ljava/lang/Object;

            .method public static choose(I)V
                .registers 1
                packed-switch p0, :switch_data
                return-void
        """.trimIndent())
        repeat(caseCount) { index ->
            append("\n    :case_").append(index).append("\n    return-void")
        }
        append("\n    :switch_data\n    .packed-switch 0x0")
        repeat(caseCount) { index -> append("\n        :case_").append(index) }
        append("\n    .end packed-switch\n.end method")
    }

    private fun buildRequest(command: String, tokens: List<String>, json: Boolean = false): Map<String, Any?> {
        val method = DexscopeClient::class.java.getDeclaredMethod(
            "buildAnalysisRequest",
            String::class.java,
            List::class.java,
            Boolean::class.javaPrimitiveType,
        )
        method.isAccessible = true
        @Suppress("UNCHECKED_CAST")
        return method.invoke(DexscopeClient, command, tokens, json) as Map<String, Any?>
    }

    @Suppress("UNCHECKED_CAST")
    private fun extractOutputFile(tokens: List<String>): Pair<List<String>, Path?> {
        val method = DexscopeClient::class.java.getDeclaredMethod("extractOutputFile", List::class.java)
        method.isAccessible = true
        return method.invoke(DexscopeClient, tokens) as Pair<List<String>, Path?>
    }
}
