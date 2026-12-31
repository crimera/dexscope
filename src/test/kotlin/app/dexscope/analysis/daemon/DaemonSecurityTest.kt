package app.dexscope.analysis.daemon

import ch.qos.logback.classic.LoggerContext
import ch.qos.logback.classic.joran.JoranConfigurator
import com.fasterxml.jackson.databind.ObjectMapper
import com.android.tools.smali.smali.Main as SmaliMain
import java.io.ByteArrayOutputStream
import java.io.BufferedWriter
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.io.StringWriter
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class DaemonSecurityTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun socketRequestsKeepValidPingAndRejectBoundedAbuseShapes() {
        val socket = temporaryRoot.resolve("daemon.sock")
        val indexHome = temporaryRoot.resolve("isolated-index")
        val started = CountDownLatch(1)
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = indexHome,
            onStarted = { started.countDown() },
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS), "daemon did not bind its isolated socket")
            assertTrue(send(socket, "{\"cmd\":\"ping\",\"args\":{}}\n").contains("RUNNING"))

            val deep = "[".repeat(40) + "0" + "]".repeat(40)
            assertTrue(send(socket, "{\"cmd\":\"ping\",\"args\":$deep}\n").contains("REQUEST_TOO_DEEP"))

            val tooMany = (0..256).joinToString(",")
            assertRejected(send(socket, "{\"cmd\":\"ping\",\"args\":{\"items\":[$tooMany]}}\n"))

            val tooLong = "x".repeat(16 * 1024 + 1)
            assertRejected(send(socket, "{\"cmd\":\"ping\",\"args\":{\"text\":\"$tooLong\"}}\n"))

            val overlong = "{\"cmd\":\"ping\",\"args\":{\"text\":\"${"x".repeat(256 * 1024)}\"}}\n"
            assertTrue(send(socket, overlong).contains("REQUEST_TOO_LARGE"))
            assertTrue(Files.exists(indexHome, LinkOption.NOFOLLOW_LINKS))
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun daemonLogConfigurationRollsAtBoundedSizeWithoutTraceAppender() {
        val log = temporaryRoot.resolve("daemon.log")
        val context = LoggerContext()
        try {
            context.putProperty("DEXSCOPE_DAEMON_LOG", log.toString())
            JoranConfigurator().apply {
                this.context = context
                doConfigure(requireNotNull(javaClass.classLoader.getResource("logback-daemon.xml")))
            }
            val logger = context.getLogger("isolated-daemon-test")
            repeat(300) { logger.info("controlled-text-{}", "x".repeat(4096)) }
        } finally {
            context.stop()
        }

        val files = Files.list(temporaryRoot).use { stream ->
            stream.filter { it.fileName.toString().startsWith("daemon.log") }.toList()
        }
        assertTrue(files.isNotEmpty(), "bounded daemon appender wrote no log")
        assertTrue(files.none { it.fileName.toString().endsWith(".2") })
        assertTrue(files.all { Files.size(it) <= 600L * 1024L }, files.toString())
        assertTrue(files.sumOf { Files.size(it) } <= 1_300_000L, files.toString())
    }

    @Test
    fun testPatchReturnsStructuredUnsupportedResponseAfterPathValidation() {
        val socket = temporaryRoot.resolve("patch-daemon.sock")
        val indexHome = temporaryRoot.resolve("patch-index")
        val patch = Files.writeString(temporaryRoot.resolve("patch.json"), "{}")
        val apk = Files.writeString(temporaryRoot.resolve("target.apk"), "not a real APK")
        val started = CountDownLatch(1)
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = indexHome,
            onStarted = { started.countDown() },
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS), "daemon did not bind its isolated socket")
            val request = ObjectMapper().writeValueAsString(
                mapOf(
                    "id" to "patch-test",
                    "cmd" to "test_patch",
                    "format" to "json",
                    "args" to mapOf("patch" to patch.toString(), "apk" to apk.toString()),
                ),
            )
            val response = send(socket, "$request\n")
            val envelope = ObjectMapper().readTree(response.trim())
            assertEquals(false, envelope["ok"].booleanValue(), response)
            assertEquals(501, envelope["status"].intValue(), response)
            assertEquals("PATCH_ENGINE_UNSUPPORTED", envelope["error"]["code"].textValue(), response)
            assertEquals("unavailable", envelope["error"]["diagnostics"]["patch_engine"].textValue(), response)
            assertEquals(true, envelope["error"]["diagnostics"]["patch_path_validated"].booleanValue(), response)
            assertEquals(true, envelope["error"]["diagnostics"]["apk_path_validated"].booleanValue(), response)
            assertEquals(false, envelope["error"]["diagnostics"]["patch_applied"].booleanValue(), response)
            assertFalse(response.contains(patch.toString()), response)
            assertFalse(response.contains(apk.toString()), response)
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun duplicateEnvelopeFieldsAreRejectedBeforeDispatch() {
        val socket = temporaryRoot.resolve("duplicate-daemon.sock")
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = temporaryRoot.resolve("duplicate-index"),
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(waitForSocket(socket), "daemon did not bind its isolated socket")
            val response = send(socket, "{\"cmd\":\"ping\",\"cmd\":\"shutdown\",\"args\":{}}\n")
            assertTrue(response.contains("ERR 400 INVALID_JSON"), response)
            assertFalse(response.contains("SHUTTING DOWN"), response)
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun trailingJsonValuesAreRejectedWithoutDispatchingTheSecondCommand() {
        val socket = temporaryRoot.resolve("trailing-daemon.sock")
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = temporaryRoot.resolve("trailing-index"),
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(waitForSocket(socket), "daemon did not bind its isolated socket")
            val response = send(socket, "{\"cmd\":\"ping\",\"args\":{}}{\"cmd\":\"shutdown\",\"args\":{}}\n")
            assertTrue(response.contains("ERR 400 INVALID_JSON"), response)
            assertFalse(response.contains("SHUTTING DOWN"), response)
            assertTrue(send(socket, "{\"cmd\":\"ping\",\"args\":{}}\n").contains("RUNNING"))
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun structuredBatchKeepsOneResultAndFailureCountPerApk() {
        val socket = temporaryRoot.resolve("batch-daemon.sock")
        val goodApk = createRegistersApk()
        val missingApk = temporaryRoot.resolve("missing.apk")
        val started = CountDownLatch(1)
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = temporaryRoot.resolve("batch-index"),
            onStarted = { started.countDown() },
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS), "daemon did not bind its isolated socket")
            val request = ObjectMapper().writeValueAsString(
                mapOf(
                    "id" to "batch-test",
                    "cmd" to "search_classes",
                    "format" to "json",
                    "args" to mapOf(
                        "apks" to listOf(goodApk.toString(), missingApk.toString()),
                        "query" to "Target",
                    ),
                ),
            )
            val envelope = ObjectMapper().readTree(send(socket, "$request\n").trim())
            val results = envelope["result"]
            assertEquals(2, results.size(), envelope.toString())
            assertEquals(true, results[0]["ok"].booleanValue(), envelope.toString())
            assertEquals(false, results[1]["ok"].booleanValue(), envelope.toString())
            assertEquals("APK_NOT_FOUND", results[1]["error"]["code"].textValue(), envelope.toString())
            assertEquals(400, results[1]["error"]["status"].intValue(), envelope.toString())
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun registersCompactOutputIncludesActionableAnalyzeRegistersFields() {
        val socket = temporaryRoot.resolve("registers-daemon.sock")
        val indexHome = temporaryRoot.resolve("registers-index")
        val apk = createRegistersApk()
        val started = CountDownLatch(1)
        val server = DaemonServer(
            socketPath = socket,
            idleTimeout = Duration.ofMinutes(5),
            indexHome = indexHome,
            onStarted = { started.countDown() },
        )
        val executor = Executors.newSingleThreadExecutor()
        val future = executor.submit { server.run() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS), "daemon did not bind its isolated socket")
            val request = ObjectMapper().writeValueAsString(
                mapOf(
                    "id" to "registers-test",
                    "cmd" to "analyze_registers",
                    "args" to mapOf(
                        "apk" to apk.toString(),
                        "method" to "Lregisters/Target;->render(I)V",
                        "target_param_index" to 0,
                        "override_value" to "0x2a",
                    ),
                ),
            )
            val response = send(socket, "$request\n")
            assertTrue(response.contains("# method Lregisters/Target;->render(I)V"), response)
            assertTrue(response.contains("# param: p0 = v1 (I"), response)
            assertTrue(response.contains("# safe_scratch: v0"), response)
            assertTrue(response.contains("# target_param=0 register=v1 descriptor=I"), response)
            assertTrue(response.contains("# additional_registers=0"), response)
            assertTrue(response.contains("# injection_recipe:"), response)
            assertTrue(response.contains("const/16 v1, 0x2a"), response)

            val structuredRequest = ObjectMapper().writeValueAsString(
                mapOf(
                    "id" to "registers-json-test",
                    "cmd" to "analyze_registers",
                    "format" to "json",
                    "args" to mapOf(
                        "apk" to apk.toString(),
                        "method" to "Lregisters/Target;->render(I)V",
                        "target_param_index" to 0,
                        "override_value" to "0x2a",
                    ),
                ),
            )
            val structuredResponse = send(socket, "$structuredRequest\n")
            assertTrue(structuredResponse.contains("\"parameters\":"), structuredResponse)
            assertTrue(structuredResponse.contains("\"safe_scratch_registers\":"), structuredResponse)
            assertTrue(structuredResponse.contains("\"injection_recipe\":"), structuredResponse)
            assertTrue(structuredResponse.contains("\"suggested_smali\":\"const/16 v1, 0x2a\""), structuredResponse)
        } finally {
            server.close()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
            future.get(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun registersCompactOutputCapsRepeatedSectionsAt64Entries() {
        val server = DaemonServer(
            socketPath = temporaryRoot.resolve("compact-output.sock"),
            indexHome = temporaryRoot.resolve("compact-output-index"),
        )
        try {
            val compactMethod = DaemonServer::class.java.getDeclaredMethod(
                "compactRegisterAnalysis",
                Map::class.java,
            ).also { it.isAccessible = true }
            val parameters = (0..64).map { index ->
                mapOf(
                    "name" to "p$index",
                    "register" to index,
                    "descriptor" to "I",
                    "is_wide" to false,
                    "is_4bit" to (index <= 15),
                    "is_8bit" to (index <= 255),
                )
            }
            val warnings = (0..64).map { "warning-$it" }
            val recipe = (0..64).joinToString("\n") { "const/4 v0, 0x0 # recipe-$it" }
            val structured = mapOf<String, Any?>(
                "method" to mapOf(
                    "class" to "Lcompact/Target;",
                    "signature" to "render()V",
                    "total_registers" to 65,
                    "parameter_registers" to 65,
                    "local_registers" to 0,
                    "parameters" to parameters,
                ),
                "diagnostics" to mapOf(
                    "safe_scratch_registers" to (0..64).toList(),
                    "safety_warnings" to warnings,
                ),
                "target_param_analysis" to mapOf(
                    "index" to 0,
                    "register" to 0,
                    "descriptor" to "I",
                    "injection_recipe" to mapOf(
                        "recommended_register_expansion" to 1,
                        "suggested_smali" to recipe,
                    ),
                ),
            )

            val output = compactMethod.invoke(server, structured) as String
            assertTrue(output.contains("# param: p63 = v63"), output)
            assertFalse(output.contains("# param: p64"), output)
            assertTrue(output.contains("# params: ... (1 more omitted)"), output)
            assertTrue(output.contains("# safe_scratch: v0") && output.contains("v63"), output)
            assertFalse(output.contains("v64"), output)
            assertTrue(output.contains("WARNING: warning-63"), output)
            assertFalse(output.contains("WARNING: warning-64"), output)
            assertTrue(output.contains("WARNING: ... (1 more warnings omitted)"), output)
            assertTrue(output.contains("recipe-63"), output)
            assertFalse(output.contains("recipe-64"), output)
            assertTrue(output.contains("1 more recipe lines omitted"), output)
        } finally {
            server.close()
        }
    }

    @Test
    fun oversizedServerResponseIsReplacedBeforeWriting() {
        val server = DaemonServer(
            socketPath = temporaryRoot.resolve("response-cap.sock"),
            indexHome = temporaryRoot.resolve("response-cap-index"),
        )
        try {
            val responseClass = Class.forName("app.dexscope.analysis.daemon.DaemonServer\$WireResponse")
            val response = responseClass.getDeclaredConstructor(String::class.java, Boolean::class.javaPrimitiveType)
                .also { it.isAccessible = true }
                .newInstance("x".repeat(16 * 1024 * 1024), false)
            val writeResponse = DaemonServer::class.java.getDeclaredMethod(
                "writeResponse",
                BufferedWriter::class.java,
                responseClass,
            ).also { it.isAccessible = true }
            val sink = StringWriter()
            writeResponse.invoke(server, BufferedWriter(sink), response)
            val output = sink.toString()
            assertTrue(output.contains("ERR 413 RESPONSE_TOO_LARGE"), output.take(4096))
            assertTrue(output.length < 4096, "oversized payload escaped the server cap")
        } finally {
            server.close()
        }
    }

    private fun assertRejected(response: String) {
        assertTrue(response.contains("ERR 400") || response.contains("ERR 413") || response.contains("INVALID_JSON"), response)
        assertFalse(response.contains("RUNNING"), response)
    }

    private fun waitForSocket(socket: Path): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            if (Files.exists(socket, LinkOption.NOFOLLOW_LINKS)) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun send(socket: Path, request: String): String {
        val payload = request.toByteArray(Charsets.UTF_8)
        val output = ByteArrayOutputStream()
        SocketChannel.open(StandardProtocolFamily.UNIX).use { channel ->
            channel.connect(UnixDomainSocketAddress.of(socket))
            val input = ByteBuffer.wrap(payload)
            while (input.hasRemaining()) channel.write(input)
            channel.shutdownOutput()
            val buffer = ByteBuffer.allocate(8192)
            while (true) {
                buffer.clear()
                val count = channel.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                output.write(buffer.array(), 0, count)
            }
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private fun createRegistersApk(): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("registers-fixture"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        Files.writeString(
            smaliDirectory.resolve("Target.smali"),
            """
                .class public Lregisters/Target;
                .super Ljava/lang/Object;

                .method public static render(I)V
                    .registers 2
                    const/4 v0, 0x0
                    return-void
                .end method
            """.trimIndent(),
        )
        val dex = directory.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        val apk = directory.resolve("registers.apk")
        ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            Files.newInputStream(dex).use { input -> input.copyTo(zip) }
            zip.closeEntry()
        }
        return apk
    }
}
