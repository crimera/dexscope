package app.dexscope.analysis

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class AnalyzeRegistersTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun largeGeneratedMethodStopsAtTheBoundedAnalysisDeadline() {
        val apk = createLargeMethodApk()
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("registers-timeout-index"))
        try {
            val repository = DexRepository(resolver, maxCachedApks = 1, persistentIndex = store)
            val failure = assertFailsWith<DexAnalysisFailure> {
                AnalyzeRegisters(repository).analyze(
                    AnalyzeRegisters.Request(
                        apk = apk.toString(),
                        classDescriptor = "Lregisters/Slow;",
                        methodSignature = "scan()V",
                        timeoutMillis = 1L,
                    ),
                )
            }
            assertEquals("REGISTER_ANALYSIS_TIMEOUT", failure.code)
        } finally {
            store.close()
        }
    }

    @Test
    fun timeoutDuringContainerLoadIsRetryableAndDoesNotCreateAWorkerThread() {
        val apk = createSmallApk()
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("container-load-timeout-index"))
        val loadStarted = AtomicBoolean(false)
        val loaderThread = AtomicLong(-1L)
        val loader = DexContainerLoader { path ->
            loadStarted.set(true)
            loaderThread.set(Thread.currentThread().id)
            Thread.sleep(40L)
            DexFileFactory.loadDexContainer(path.toFile(), Opcodes.getDefault())
        }
        try {
            val repository = DexRepository(
                resolver,
                maxCachedApks = 1,
                persistentIndex = store,
                containerLoader = loader,
            )
            val callerThread = Thread.currentThread().id
            val failure = assertFailsWith<DexAnalysisFailure> {
                AnalyzeRegisters(repository).analyze(
                    AnalyzeRegisters.Request(
                        apk = apk.toString(),
                        classDescriptor = "Lregisters/Small;",
                        methodSignature = "scan()V",
                        timeoutMillis = 5L,
                    ),
                )
            }
            assertEquals("REGISTER_ANALYSIS_TIMEOUT", failure.code)
            assertTrue(failure.retryable)
            assertTrue(loadStarted.get())
            assertEquals(callerThread, loaderThread.get(), "bounded loading must stay on the caller thread")
        } finally {
            store.close()
        }
    }

    private fun createLargeMethodApk(): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("large-register-fixture"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        val smali = buildString {
            appendLine(".class public Lregisters/Slow;")
            appendLine(".super Ljava/lang/Object;")
            appendLine()
            appendLine(".method public static scan()V")
            appendLine("    .registers 1")
            repeat(20_000) { appendLine("    nop") }
            appendLine("    return-void")
            appendLine(".end method")
        }
        Files.writeString(smaliDirectory.resolve("Slow.smali"), smali)
        val dex = directory.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        return directory.resolve("large-registers.apk").also { apk ->
            ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                Files.newInputStream(dex).use { input -> input.copyTo(zip) }
                zip.closeEntry()
            }
        }
    }

    private fun createSmallApk(): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("small-register-fixture"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        Files.writeString(
            smaliDirectory.resolve("Small.smali"),
            """
                .class public Lregisters/Small;
                .super Ljava/lang/Object;

                .method public static scan()V
                    .registers 1
                    return-void
                .end method
            """.trimIndent(),
        )
        val dex = directory.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        return directory.resolve("small-registers.apk").also { apk ->
            ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                Files.newInputStream(dex).use { input -> input.copyTo(zip) }
                zip.closeEntry()
            }
        }
    }
}
