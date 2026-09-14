package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutablePackedSwitchPayload
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableSwitchElement
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableUnknownInstruction
import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VerifyBytecodeTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun validArithmeticComparisonAndConversionDoNotUsePlaceholderDiagnostics() {
        val apk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static arithmetic(I)I
                .registers 2
                add-int v0, p0, p0
                return v0
            .end method

            .method public static comparison(J)I
                .registers 3
                cmp-long v0, p0, p0
                return v0
            .end method

            .method public static conversion(J)I
                .registers 3
                long-to-int v0, p0
                return v0
            .end method
        """.trimIndent())
        val (verifier, store) = verifier()

        try {
            listOf("arithmetic(I)I", "comparison(J)I", "conversion(J)I").forEach { signature ->
                val result = verifier.verifyMethod(
                    VerifyBytecode.Request(apk.toString(), "Lverify/Target;", signature),
                )
                assertEquals(VerifyBytecode.Status.VALID, result.status, result.diagnostics.toString())
                assertTrue(result.valid)
            }
        } finally {
            store.close()
        }
    }

    @Test
    fun registerTypeViolationIsInvalidAndClassVerificationAggregatesIt() {
        val apk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static badMove(I)V
                .registers 2
                move-object v0, p0
                return-void
            .end method

            .method public static badIndex()V
                .registers 1
                const/4 v1, 0x0
                return-void
            .end method
        """.trimIndent())
        val (verifier, store) = verifier()

        try {
            val method = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "badMove(I)V"),
            )
            assertEquals(VerifyBytecode.Status.INVALID, method.status)
            assertTrue(method.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" }, method.diagnostics.toString())

            val index = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "badIndex()V"),
            )
            assertEquals(VerifyBytecode.Status.INVALID, index.status)
            assertTrue(index.diagnostics.any { it.code == "REGISTER_OUT_OF_RANGE" }, index.diagnostics.toString())

            val clazz = verifier.verifyClass(
                VerifyBytecode.ClassRequest(apk.toString(), "Lverify/Target;"),
            )
            assertEquals(VerifyBytecode.Status.INVALID, clazz.status)
            assertEquals(1, clazz.methods.count { it.methodSignature == "badMove(I)V" })
            assertTrue(clazz.methods.first { it.methodSignature == "badMove(I)V" }.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" })
            assertTrue(clazz.methods.first { it.methodSignature == "badIndex()V" }.diagnostics.any { it.code == "REGISTER_OUT_OF_RANGE" })
        } finally {
            store.close()
        }
    }

    @Test
    fun plainMoveRejectsReferencesAndIfEqAndIfNeRejectMixedOperandKinds() {
        val apk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static plainMoveReference(Ljava/lang/Object;)V
                .registers 2
                move v0, p0
                return-void
            .end method

            .method public static mixedIfEq(Ljava/lang/Object;I)V
                .registers 2
                if-eq p0, p1, :done
                :done
                return-void
            .end method

            .method public static mixedIfNe(Ljava/lang/Object;I)V
                .registers 2
                if-ne p0, p1, :done
                :done
                return-void
            .end method
        """.trimIndent())
        val (verifier, store) = verifier()

        try {
            listOf(
                "plainMoveReference(Ljava/lang/Object;)V",
                "mixedIfEq(Ljava/lang/Object;I)V",
                "mixedIfNe(Ljava/lang/Object;I)V",
            ).forEach { signature ->
                val result = verifier.verifyMethod(
                    VerifyBytecode.Request(apk.toString(), "Lverify/Target;", signature),
                )
                assertEquals(VerifyBytecode.Status.INVALID, result.status, "$signature: ${result.diagnostics}")
                assertFalse(result.valid)
                assertTrue(result.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" }, result.diagnostics.toString())
            }
        } finally {
            store.close()
        }
    }

    @Test
    fun unknownOpcodeIsInconclusiveRatherThanInvalid() {
        val (verifier, store) = verifier()
        try {
            val implementation = ImmutableMethodImplementation(
                0,
                listOf(ImmutableUnknownInstruction(0xff)),
                emptyList(),
                emptyList(),
            )
            val method = ImmutableMethod(
                "Lverify/Target;",
                "unknown",
                emptyList(),
                "V",
                AccessFlags.STATIC.value,
                emptySet(),
                emptySet(),
                implementation,
            )
            val classDef = ImmutableClassDef(
                "Lverify/Target;",
                0,
                "Ljava/lang/Object;",
                emptyList(),
                null,
                emptySet(),
                emptyList(),
                emptyList(),
                listOf(method),
                emptyList(),
            )
            val deadlineType = Class.forName("app.dexscope.analysis.VerifyBytecode\$Deadline")
            val deadline = deadlineType.getDeclaredConstructor(Long::class.javaPrimitiveType).also { it.isAccessible = true }
                .newInstance(30_000L)
            val verifyMethodBody = VerifyBytecode::class.java.getDeclaredMethod(
                "verifyMethodBody",
                String::class.java,
                ClassDef::class.java,
                Method::class.java,
                deadlineType,
            ).also { it.isAccessible = true }

            val result = verifyMethodBody.invoke(verifier, "fixture.apk", classDef, method, deadline) as VerifyBytecode.MethodResult
            assertEquals(VerifyBytecode.Status.INCONCLUSIVE, result.status, result.diagnostics.toString())
            assertFalse(result.valid)
            assertTrue(result.diagnostics.any { it.code == "UNKNOWN_OPCODE" }, result.diagnostics.toString())
        } finally {
            store.close()
        }
    }

    @Test
    fun referenceInvokeAssignabilityIsInconclusiveRatherThanFalseValid() {
        val apk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static passesObject(Ljava/lang/Object;)V
                .registers 1
                invoke-virtual {p0}, Ljava/lang/String;->length()I
                move-result p0
                return-void
            .end method
        """.trimIndent())
        val (verifier, store) = verifier()

        try {
            val result = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "passesObject(Ljava/lang/Object;)V"),
            )
            assertEquals(VerifyBytecode.Status.INCONCLUSIVE, result.status, result.diagnostics.toString())
            assertFalse(result.valid)
            assertTrue(result.diagnostics.any { it.code == "REFERENCE_ASSIGNABILITY_UNMODELED" }, result.diagnostics.toString())
        } finally {
            store.close()
        }
    }

    @Test
    fun switchCaseTargetingPayloadIsInvalidRatherThanExecutable() {
        val (verifier, store) = verifier()
        try {
            val implementation = ImmutableMethodImplementation(
                1,
                listOf(
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                    // The packed-switch payload begins at code offset 4; the
                    // case offset below deliberately targets that data.
                    ImmutableInstruction31t(Opcode.PACKED_SWITCH, 0, 3),
                    ImmutablePackedSwitchPayload(listOf(ImmutableSwitchElement(0, 3))),
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                ),
                emptyList(),
                emptyList(),
            )
            val method = ImmutableMethod(
                "Lverify/Target;",
                "switchIntoPayload",
                emptyList(),
                "V",
                AccessFlags.STATIC.value,
                emptySet(),
                emptySet(),
                implementation,
            )
            val classDef = ImmutableClassDef(
                "Lverify/Target;",
                0,
                "Ljava/lang/Object;",
                emptyList(),
                null,
                emptySet(),
                emptyList(),
                emptyList(),
                listOf(method),
                emptyList(),
            )
            val deadlineType = Class.forName("app.dexscope.analysis.VerifyBytecode\$Deadline")
            val deadline = deadlineType.getDeclaredConstructor(Long::class.javaPrimitiveType).also { it.isAccessible = true }
                .newInstance(30_000L)
            val verifyMethodBody = VerifyBytecode::class.java.getDeclaredMethod(
                "verifyMethodBody",
                String::class.java,
                ClassDef::class.java,
                Method::class.java,
                deadlineType,
            ).also { it.isAccessible = true }

            val result = verifyMethodBody.invoke(verifier, "fixture.apk", classDef, method, deadline) as VerifyBytecode.MethodResult
            assertEquals(VerifyBytecode.Status.INVALID, result.status, result.diagnostics.toString())
            assertTrue(result.diagnostics.any { it.code == "BRANCH_TARGET_PAYLOAD" }, result.diagnostics.toString())
        } finally {
            store.close()
        }
    }

    @Test
    fun timeoutDuringContainerLoadIsRetryableAndDoesNotCreateAWorkerThread() {
        val apk = createFixtureApk(
            """
                .class public Lverify/Target;
                .super Ljava/lang/Object;

                .method public static scan()V
                    .registers 1
                    return-void
                .end method
            """.trimIndent(),
        )
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("verifier-container-load-timeout-index"), configuredMaxBytes = 1L)
        val loaderThread = AtomicLong(-1L)
        try {
            val loader = DexContainerLoader { path ->
                loaderThread.set(Thread.currentThread().id)
                Thread.sleep(40L)
                DexFileFactory.loadDexContainer(path.toFile(), Opcodes.getDefault())
            }
            val repository = DexRepository(
                resolver,
                maxCachedApks = 1,
                persistentIndex = store,
                containerLoader = loader,
            )
            val callerThread = Thread.currentThread().id
            val failure = assertFailsWith<DexAnalysisFailure> {
                VerifyBytecode(repository).verifyMethod(
                    VerifyBytecode.Request(
                        apk = apk.toString(),
                        classDescriptor = "Lverify/Target;",
                        methodSignature = "scan()V",
                        timeoutMillis = 5L,
                    ),
                )
            }
            assertEquals("VERIFIER_TIMEOUT", failure.code)
            assertTrue(failure.retryable)
            assertEquals(callerThread, loaderThread.get(), "bounded loading must stay on the caller thread")
        } finally {
            store.close()
        }
    }

    @Test
    fun zeroLiteralCanBeUsedAsNullReferenceOrPrimitive() {
        val apk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static returnNull()Ljava/lang/Object;
                .registers 1
                const/4 v0, 0x0
                return-object v0
            .end method

            .method public static returnZero()I
                .registers 1
                const/4 v0, 0x0
                return v0
            .end method

            .method public static nonZeroIntRejectedAsReference()Ljava/lang/Object;
                .registers 1
                const/4 v0, 0x1
                return-object v0
            .end method
        """.trimIndent())
        val (verifier, store) = verifier()

        try {
            val nullRes = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "returnNull()Ljava/lang/Object;"),
            )
            assertFalse(nullRes.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" }, nullRes.diagnostics.toString())

            val zeroRes = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "returnZero()I"),
            )
            assertEquals(VerifyBytecode.Status.VALID, zeroRes.status, zeroRes.diagnostics.toString())

            val nonZero = verifier.verifyMethod(
                VerifyBytecode.Request(apk.toString(), "Lverify/Target;", "nonZeroIntRejectedAsReference()Ljava/lang/Object;"),
            )
            assertEquals(VerifyBytecode.Status.INVALID, nonZero.status)
            assertTrue(nonZero.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" }, nonZero.diagnostics.toString())
        } finally {
            store.close()
        }
    }

    @Test
    fun verifyDiffDetectsModifiedMethodBytecodeAndFlagsInvalid() {
        val sourceApk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static calculate(I)I
                .registers 2
                add-int v0, p0, p0
                return v0
            .end method
        """.trimIndent())

        val targetApk = createFixtureApk("""
            .class public Lverify/Target;
            .super Ljava/lang/Object;

            .method public static calculate(I)I
                .registers 2
                move-object v0, p0
                return v0
            .end method
        """.trimIndent())

        val (verifier, store) = verifier()
        try {
            val diff = verifier.verifyDiff(
                VerifyBytecode.DiffRequest(sourceApk.toString(), targetApk.toString()),
            )
            assertEquals(VerifyBytecode.Status.INVALID, diff.status)
            assertEquals(1, diff.modifiedMethodsCount)
            assertEquals(1, diff.invalidMethodsCount)
            val badMethod = diff.invalidMethods.single()
            assertTrue(badMethod.diagnostics.any { it.code == "REGISTER_TYPE_MISMATCH" })
        } finally {
            store.close()
        }
    }

    private fun verifier(): Pair<VerifyBytecode, SqliteIndexStore> {
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("index"), configuredMaxBytes = 1L)
        return VerifyBytecode(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store)) to store
    }

    private fun createFixtureApk(smali: String): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("fixture-${Files.list(temporaryRoot).use { it.count() }}"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        Files.writeString(smaliDirectory.resolve("Target.smali"), smali)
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
