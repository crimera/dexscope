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

class DryRunFingerprintTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun backendEvaluatesAllDryRunFieldsAndOrderedInstructionFilters() {
        val apk = createFixtureApk()
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("index"), configuredMaxBytes = 1L)
        val evaluator = DryRunFingerprint(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store))
        try {
            val result = evaluator.evaluate(
                DryRunFingerprint.Request(
                    apks = listOf(apk.toString()),
                    definingClass = "Lfingerprint/Target;",
                    name = "matchMe",
                    accessFlags = listOf("public", "static"),
                    returnType = "L",
                    parameters = listOf("I", "L"),
                    strings = listOf("need"),
                    filters = listOf(
                        DryRunFingerprint.Filter("const-string", string = "needle", location = "first"),
                        DryRunFingerprint.Filter(fieldAccess = "Lfingerprint/Target;->count:I", location = "within:3"),
                        DryRunFingerprint.Filter(methodCall = "Lfingerprint/Helper;->consume(I)V", location = "within:3"),
                        DryRunFingerprint.Filter(literal = "0x2a", location = "within:3"),
                    ),
                ),
            ).single()

            assertEquals("MATCH_UNIQUE", result.cardinality)
            assertEquals(1, result.matchCount)
            assertEquals("matchMe(ILjava/lang/Object;)Ljava/lang/Object;", result.matches.single().methodSignature)
            assertEquals(4, result.matches.single().matchedFilters.size)
        } finally {
            store.close()
        }
    }

    @Test
    fun dryRunRejectsInvalidLimitsBeforeLoadingAnApk() {
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("invalid-limit-index"), configuredMaxBytes = 1L)
        val failure = try {
            assertFailsWith<DexAnalysisFailure> {
                DryRunFingerprint(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store)).evaluate(
                    DryRunFingerprint.Request(
                        apks = listOf(temporaryRoot.resolve("does-not-exist.apk").toString()),
                        name = "matchMe",
                        limit = 0,
                    ),
                )
            }
        } finally {
            store.close()
        }
        assertEquals("INVALID_ARGUMENT", failure.code)
    }

    @Test
    fun anchorPruningDoesNotInventCandidateRejectionCounts() {
        val apk = createFixtureApk()
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("anchor-count-index"), configuredMaxBytes = 1L)
        try {
            val result = DryRunFingerprint(
                DexRepository(resolver, maxCachedApks = 1, persistentIndex = store),
            ).evaluate(
                DryRunFingerprint.Request(
                    apks = listOf(apk.toString()),
                    strings = listOf("not-present"),
                ),
            ).single()

            assertEquals("NO_MATCH", result.cardinality)
            assertEquals(0, result.matchCount)
            assertEquals(0, result.diagnostics?.candidateCount)
            assertTrue(result.diagnostics?.candidatePruned == true)
            assertTrue(result.diagnostics?.rejectionSummary.orEmpty().isEmpty())
        } finally {
            store.close()
        }
    }

    private fun createFixtureApk(): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("fixture"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        Files.writeString(
            smaliDirectory.resolve("Target.smali"),
            """
                .class public Lfingerprint/Target;
                .super Ljava/lang/Object;

                .field public static count:I = 0x2a

                .method public static matchMe(ILjava/lang/Object;)Ljava/lang/Object;
                    .registers 4
                    const-string v0, "needle"
                    sget v1, Lfingerprint/Target;->count:I
                    invoke-static {v1}, Lfingerprint/Helper;->consume(I)V
                    const/16 v1, 0x2a
                    return-object v0
                .end method
            """.trimIndent(),
        )
        Files.writeString(
            smaliDirectory.resolve("Helper.smali"),
            """
                .class public Lfingerprint/Helper;
                .super Ljava/lang/Object;

                .method public static consume(I)V
                    .registers 1
                    return-void
                .end method
            """.trimIndent(),
        )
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
}
