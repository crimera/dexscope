package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ChurnApkTest {
    private lateinit var root: Path
    private lateinit var resolver: ApkPathResolver
    private lateinit var input: Path

    @BeforeTest
    fun setUp() {
        root = Files.createTempDirectory("dexscope-churn-").toRealPath()
        resolver = ApkPathResolver(root)
        input = apk("input.apk", assemble(FIXTURE))
    }

    @AfterTest
    fun tearDown() {
        root.toFile().deleteRecursively()
    }

    @Test
    fun namesModeRenamesEveryMinifiedClassInScopeAndResolvesAllReferences() {
        val (result, map) = churn(ChurnApk.Mode.NAMES)

        assertTrue(result.valid, result.toCompact())
        assertEquals(setOf("Lcom/x/a;", "Lcom/x/b;", "Lcom/x/c;"), map.classes.keys)
        map.classes.forEach { (from, to) -> assertNotEquals(from, to) }
        assertEquals(map.classes.keys, map.classes.values.toSet(), "names must be permuted, not invented")
        // The class outside the scope keeps its name but follows its callee.
        val outside = classes(result.output).getValue("Lorg/other/a;")
        assertTrue(invoked(outside.methods.single()).any { it.definingClass == map.classes["Lcom/x/a;"] })
        // Unminified names are never touched.
        assertTrue("Lcom/x/Screen;" in classes(result.output))
    }

    @Test
    fun sameSeedIsDeterministicAndTheInputIsUntouched() {
        val before = Files.readAllBytes(input)
        val repository = DexRepository(resolver, maxCachedApks = 1)
        val cached = repository.load(input.toString())
        val modes = ChurnApk.Mode.entries.toTypedArray()

        val first = Files.readAllBytes(Path.of(churn(*modes, output = "one.apk").first.output))
        val second = Files.readAllBytes(Path.of(churn(*modes, output = "two.apk").first.output))

        assertContentEquals(dexBytes(root.resolve("one.apk")), dexBytes(root.resolve("two.apk")))
        assertEquals(first.size, second.size)
        assertContentEquals(before, Files.readAllBytes(input))
        assertTrue(repository.load(input.toString()) === cached)
        assertEquals("Lcom/x/a;", cached.findClasses("Lcom/x/a;").single().type)
    }

    @Test
    fun swapReordersTheCalleeAndEveryCaller() {
        val (result, map) = churn(ChurnApk.Mode.SWAP)

        assertTrue(result.valid, result.toCompact())
        val edit = map.prototypes.getValue(TARGET)
        assertEquals(listOf("I", "Ljava/lang/Object;", "Ljava/lang/String;"), edit.parameters)
        assertEquals(listOf(0, 2, 1), edit.order)
        assertFalse(edit.appended)
        assertValid(result.output, "Lcom/x/a;", "Lcom/x/Screen;", "Lorg/other/a;")

        // Screen.draw passes (int v0, String v1, Object v2); the swapped call passes v0, v2, v1.
        val call = body(result.output, "Lcom/x/Screen;", "draw").first { it.opcode == Opcode.INVOKE_STATIC }
        assertEquals(listOf(0, 2, 1), SoundCfgMapper.registersOf(call))
    }

    @Test
    fun appendIntPassesAnExtraIntAndGrowsFullCallsIntoRangeCalls() {
        val (result, map) = churn(ChurnApk.Mode.APPEND_I)

        assertTrue(result.valid, result.toCompact())
        assertTrue(map.prototypes.getValue(TARGET).appended)
        assertValid(result.output, "Lcom/x/a;", "Lcom/x/b;", "Lcom/x/Screen;")
        val wide = body(result.output, "Lcom/x/Screen;", "wide")
        val call = wide.single { it.opcode == Opcode.INVOKE_STATIC_RANGE } as ReferenceInstruction
        assertEquals(
            listOf("I", "J", "Ljava/lang/String;", "Ljava/lang/Object;", "I"),
            (call.reference as MethodReference).parameterTypes.map(CharSequence::toString),
        )
        assertEquals(6, SoundCfgMapper.registersOf(call as Instruction).size)
    }

    @Test
    fun aMethodCalledThroughItsSubclassKeepsItsPrototype() {
        val (result, map) = churn(ChurnApk.Mode.SWAP)
        assertTrue(result.valid, result.toCompact())
        assertFalse(map.prototypes.keys.any { "->i(" in it }, map.prototypes.keys.toString())
    }

    @Test
    fun hoistCopiesArgumentsThenClearsTheirRegistersAndMovesTheTryTable() {
        val before = classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" }.implementation!!
        val (result, _) = churn(ChurnApk.Mode.HOIST)

        assertTrue(result.valid, result.toCompact())
        assertEquals(result.mutatedMethods, result.counts["hoisted_methods"])
        assertValid(result.output, "Lcom/x/a;", "Lcom/x/b;", "Lcom/x/Screen;")
        val after = classes(result.output).getValue("Lcom/x/a;").methods.first { it.name == "a" }.implementation!!
        assertEquals(before.registerCount + 3, after.registerCount)
        val code = after.instructions.toList()
        assertEquals(listOf(Opcode.MOVE_FROM16, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_FROM16), code.take(3).map { it.opcode })
        assertEquals(List(3) { Opcode.CONST_16 }, code.subList(3, 6).map { it.opcode })
        assertEquals(before.registerCount, (code[0] as TwoRegisterInstruction).registerB)
        assertEquals(before.tryBlocks.single().startCodeAddress + 12, after.tryBlocks.single().startCodeAddress)
    }

    @Test
    fun repackOnlyMovesClassesWhosePackageAccessSurvives() {
        val (result, map) = churn(ChurnApk.Mode.REPACK)

        assertTrue(result.valid, result.toCompact())
        // Lcom/x/c; is package-private and used by Lcom/x/Screen;, which keeps its name and package.
        assertFalse("Lcom/x/c;" in map.classes)
        assertEquals(1, result.counts["skipped_illegal_moves"])
        assertTrue(map.classes.getValue("Lcom/x/a;").startsWith("Lcom/x/r8repacked/"))
    }

    @Test
    fun decoyAddsASiblingWithTheSameShape() {
        val (result, map) = churn(ChurnApk.Mode.DECOY)

        assertTrue(result.valid, result.toCompact())
        val (decoy, model) = map.decoys.entries.single { it.value == "Lcom/x/b;" }
        val output = classes(result.output)
        assertEquals(output.getValue(model).interfaces, output.getValue(decoy).interfaces)
        assertEquals(
            output.getValue(model).instanceFields.map { it.name to it.type },
            output.getValue(decoy).instanceFields.map { it.name to it.type },
        )
        assertValid(result.output, decoy)
    }

    @Test
    fun allModesComposeAndTheMapInvertsThem() {
        val (result, map) = churn(*ChurnApk.Mode.entries.toTypedArray())

        assertTrue(result.valid, result.toCompact())
        val output = classes(result.output)
        val churned = output.values.flatMap { owner -> owner.methods.map(MethodId::of) }.toSet()
        classes(input.toString()).values.flatMap { owner -> owner.methods.map(MethodId::of) }.forEach { method ->
            val renamed = map.toChurned(method)
            assertTrue(renamed in churned, "$method became $renamed, which is not in the output")
            assertEquals(method, map.toOriginal(renamed))
        }
        assertValid(result.output, *output.keys.toTypedArray())
    }

    @Test
    fun danglingReferencesInTheInputAreNotBlamedOnTheChurn() {
        val dangling = FIXTURE + ("Broken" to """
            .class public Lcom/x/Broken;
            .super Ljava/lang/Object;
            .method public static run()V
                .registers 0
                invoke-static {}, Lcom/x/a;->absent()V
                return-void
            .end method
        """)
        val source = apk("dangling.apk", assemble(dangling))
        val result = ChurnApk(resolver).churn(
            ChurnApk.Request(source.toString(), root.resolve("o.apk").toString(), setOf(ChurnApk.Mode.NAMES)),
        )
        assertEquals(0, result.unresolvedReferences)
    }

    @Test
    fun invalidRequestsAreRejectedBeforeAnythingIsWritten() {
        fun request(output: String, map: String? = null, repackTo: String? = null) = ChurnApk.Request(
            input.toString(), output, setOf(ChurnApk.Mode.NAMES), map = map, repackTo = repackTo,
        )
        val before = Files.readAllBytes(input)
        assertFailsWith<IllegalArgumentException> { ChurnApk(resolver).churn(request(input.toString())) }
        assertFailsWith<IllegalArgumentException> {
            ChurnApk(resolver).churn(request(root.resolve("o.apk").toString(), map = input.toString()))
        }
        assertFailsWith<IllegalArgumentException> {
            ChurnApk(resolver).churn(request(root.resolve("o.apk").toString(), repackTo = "com.y"))
        }
        assertFailsWith<IllegalArgumentException> { ChurnApk.Mode.parse("rename") }
        assertContentEquals(before, Files.readAllBytes(input))
        assertFalse(Files.exists(root.resolve("o.apk")))
    }

    @Test
    fun hookDiffPassesWhenHooksFollowTheirMethodsThroughEveryRename() {
        val (result, map) = churn(ChurnApk.Mode.NAMES, ChurnApk.Mode.SWAP)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val baseline = patch(input, "base-patched.apk") { it == target }
        val churned = patch(Path.of(result.output), "churn-patched.apk") { it == map.toChurned(target) }

        val diff = hookDiff(baseline, churned)
        assertTrue(diff.passed, diff.toCompact())
        assertEquals(1, diff.baselineCalls)
        assertEquals(1, diff.churnedCalls)
    }

    @Test
    fun hookDiffReportsADroppedHookUnderItsOriginalName() {
        val (result, map) = churn(ChurnApk.Mode.NAMES)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val screen = MethodId.of(classes(input.toString()).getValue("Lcom/x/Screen;").methods.first { it.name == "draw" })
        val baseline = patch(input, "base-patched.apk") { it == target || it == screen }
        // The hook on Screen survives, and a stray one lands on another method.
        val churned = patch(Path.of(result.output), "churn-patched.apk") { it == map.toChurned(screen) || it.name == "wide" }

        val diff = hookDiff(baseline, churned)
        assertFalse(diff.passed)
        val missing = diff.missing.single()
        assertEquals(TARGET, missing.method)
        assertEquals(map.toChurned(target).toString(), missing.churnedMethod)
        assertEquals(2, diff.remainingCalls[missing.hook])
        assertEquals("wide", diff.added.single().method.substringAfter("->").substringBefore('('))
        assertTrue(diff.toCompact().startsWith("FAILED: 1 missing hook call(s) in 1 method(s)"))
        assertEquals("REGRESSED", diff.toStructuredContent()["status"])

        assertEquals(1, hookDiff(baseline, churned, excluded = listOf("Lapp/ext/Unrelated;")).missing.size)
        // Excluding everything must not turn into a passing gate.
        val nothingLeft = assertFailsWith<DexAnalysisFailure> {
            hookDiff(baseline, churned, excluded = listOf("Lapp/ext/Hook;"))
        }
        assertEquals("NO_HOOKS_FOUND", nothingLeft.code)
    }

    @Test
    fun hookDiffFlagsReadsOfClearedArgumentsButNotOfLiveCopies() {
        val (result, _) = churn(ChurnApk.Mode.HOIST)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val arrival = 5 // `a` declares five registers, so its hoisted arguments arrive in v5..v7.
        val baseline = patch(input, "base-patched.apk") { it == target }

        val stale = patch(Path.of(result.output), "stale.apk", at = 6, register = arrival + 1) { it == target }
        val clobbered = hookDiff(baseline, stale)
        assertFalse(clobbered.passed)
        val read = clobbered.clobbered.single()
        assertEquals(TARGET, read.method)
        assertEquals(6, read.instructionIndex)
        assertEquals(1, read.argumentWord)
        assertEquals(HOOK.toString(), read.hook)

        val live = patch(Path.of(result.output), "live.apk", at = 6, register = 3) { it == target }
        assertTrue(hookDiff(baseline, live).passed)
        // Before the prologue clears it, the argument register is still good.
        val early = patch(Path.of(result.output), "early.apk", at = 0, register = arrival + 1) { it == target }
        assertTrue(hookDiff(baseline, early).passed)
    }

    @Test
    fun codeOutsideTheScopeThatResemblesTheHoistedPrologueIsIgnored() {
        val lookalike = """
            .super Ljava/lang/Object;
            .method public static run(Ljava/lang/Object;)Ljava/lang/Object;
                .registers 20
                move-object/from16 v0, p0
                const/16 p0, 0x0
                return-object p0
            .end method
        """
        input = apk("lookalike.apk", assemble(FIXTURE + ("Look" to ".class public Lorg/other/Look;$lookalike")))
        val (result, map) = churn(ChurnApk.Mode.HOIST)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val baseline = patch(input, "base-patched.apk") { it == target }
        val churned = patch(Path.of(result.output), "churn-patched.apk") { it == map.toChurned(target) }

        val diff = hookDiff(baseline, churned)
        assertTrue(diff.passed, diff.toCompact())
    }

    @Test
    fun hookDiffRejectsAnUnpatchedBaselineAndAForeignMap() {
        churn(ChurnApk.Mode.NAMES)
        assertEquals("NO_HOOKS_FOUND", assertFailsWith<DexAnalysisFailure> { hookDiff(input, input) }.code)
        Files.writeString(root.resolve("map.json"), "{\"format\":\"other\"}")
        assertEquals("INVALID_CHURN_MAP", assertFailsWith<DexAnalysisFailure> { hookDiff(input, input) }.code)
    }

    private fun churn(vararg modes: ChurnApk.Mode, output: String = "churned.apk"): Pair<ChurnApk.Result, ChurnMap> {
        val map = root.resolve("map.json")
        val result = ChurnApk(resolver).churn(
            ChurnApk.Request(
                apk = input.toString(),
                output = root.resolve(output).toString(),
                modes = modes.toSet(),
                scopes = listOf("com.x."),
                seed = 7,
                map = map.toString(),
            ),
        )
        return result to ChurnMap.read(map)
    }

    private fun hookDiff(baseline: Path, churned: Path, excluded: List<String> = emptyList()): HookDiff.Result =
        HookDiff(resolver).diff(
            HookDiff.Request(
                baseline.toString(), churned.toString(), root.resolve("map.json").toString(), "Lapp/ext/", excluded,
            ),
        )

    /** Inserts `Hook.on(register)` into the selected methods, as a patcher would. */
    private fun patch(
        source: Path,
        name: String,
        at: Int = 0,
        register: Int? = null,
        select: (MethodId) -> Boolean,
    ): Path {
        val dex = ChurnDexFiles.read(source).values.single()
        val classes = dex.classes.mapTo(LinkedHashSet<ClassDef>()) { owner ->
            EditedClass(owner, owner.methods.map { if (select(MethodId.of(it))) hooked(it, at, register) else it })
        }
        val store = MemoryDataStore()
        DexPool.writeTo(store, EditedDexFile(dex.opcodes, classes))
        return apk(name, store.data)
    }

    private fun hooked(method: Method, at: Int, register: Int?): Method {
        val body = MutableMethodImplementation(method.implementation!!)
        val argument = register ?: (body.registerCount - 1)
        body.addInstruction(
            at,
            if (argument < 16) BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, argument, 0, 0, 0, 0, HOOK_REFERENCE)
            else BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, argument, 1, HOOK_REFERENCE),
        )
        return EditedMethod(method, method.parameters, body)
    }

    private fun assertValid(apk: String, vararg types: String) {
        val store = SqliteIndexStore(resolver, root.resolve("index"), configuredMaxBytes = 1L)
        try {
            val verifier = VerifyBytecode(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store))
            types.forEach { type ->
                val result = verifier.verifyClass(VerifyBytecode.ClassRequest(apk, type))
                assertNotEquals(VerifyBytecode.Status.INVALID, result.status, "$type: $result")
            }
        } finally {
            store.close()
        }
    }

    private fun classes(apk: String): Map<String, ClassDef> =
        ChurnClassIndex(ChurnDexFiles.read(Path.of(apk)).values).classes

    private fun body(apk: String, type: String, name: String): List<Instruction> =
        classes(apk).getValue(type).methods.first { it.name == name }.implementation!!.instructions.toList()

    private fun invoked(method: Method): List<MethodReference> = method.implementation!!.instructions
        .mapNotNull { (it as? ReferenceInstruction)?.reference as? MethodReference }

    private fun dexBytes(apk: Path): ByteArray =
        ChurnDexFiles.read(apk).values.map { it.raw }.reduce(ByteArray::plus)

    private fun assemble(sources: Map<String, String>): ByteArray {
        val directory = Files.createTempDirectory(root, "smali")
        sources.forEach { (name, text) -> Files.writeString(directory.resolve("$name.smali"), text.trimIndent()) }
        val dex = root.resolve("${directory.fileName}.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), directory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        return Files.readAllBytes(dex)
    }

    private fun apk(name: String, dex: ByteArray): Path = root.resolve(name).also { path ->
        ZipOutputStream(Files.newOutputStream(path)).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(byteArrayOf(1, 2, 3))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(dex)
            zip.closeEntry()
        }
    }

    private companion object {
        const val TARGET = "Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V"
        val HOOK = MethodId("Lapp/ext/Hook;", "on", listOf("Ljava/lang/Object;"), "V")
        val HOOK_REFERENCE = ImmutableMethodReference(HOOK.definingClass, HOOK.name, HOOK.parameters, HOOK.returnType)

        val FIXTURE = mapOf(
            "a" to """
                .class public Lcom/x/a;
                .super Ljava/lang/Object;
                .field public static a:I
                .field public static b:I
                .method public static a(ILjava/lang/String;Ljava/lang/Object;)V
                    .registers 5
                    :start
                    invoke-virtual {p1}, Ljava/lang/String;->length()I
                    move-result v0
                    sput v0, Lcom/x/a;->a:I
                    invoke-virtual {p2}, Ljava/lang/Object;->hashCode()I
                    :end
                    .catch Ljava/lang/RuntimeException; {:start .. :end} :handler
                    return-void
                    :handler
                    move-exception v1
                    sput p0, Lcom/x/a;->b:I
                    return-void
                .end method
                .method public static b(IJLjava/lang/String;Ljava/lang/Object;)J
                    .registers 7
                    long-to-int v0, p1
                    add-int/2addr v0, p0
                    invoke-static {v0, p3, p4}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
                    return-wide p1
                .end method
            """,
            "b" to """
                .class public Lcom/x/b;
                .super Ljava/lang/Object;
                .implements Ljava/lang/Runnable;
                .field public final a:Ljava/lang/String;
                .field public final b:J
                .method public constructor <init>(Ljava/lang/String;J)V
                    .registers 4
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    iput-object p1, p0, Lcom/x/b;->a:Ljava/lang/String;
                    iput-wide p2, p0, Lcom/x/b;->b:J
                    return-void
                .end method
                .method public run()V
                    .registers 3
                    const/4 v0, 0x1
                    iget-object v1, p0, Lcom/x/b;->a:Ljava/lang/String;
                    invoke-static {v0, v1, p0}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
                    return-void
                .end method
            """,
            "c" to """
                .class Lcom/x/c;
                .super Ljava/lang/Object;
                .method static c()V
                    .registers 0
                    return-void
                .end method
            """,
            "Base" to """
                .class public Lcom/x/Base;
                .super Ljava/lang/Object;
                .method public static i(Ljava/lang/String;Ljava/lang/Object;)V
                    .registers 2
                    return-void
                .end method
            """,
            "Derived" to """
                .class public Lcom/x/Derived;
                .super Lcom/x/Base;
                .method public static call(Ljava/lang/String;Ljava/lang/Object;)V
                    .registers 2
                    invoke-static {p0, p1}, Lcom/x/Derived;->i(Ljava/lang/String;Ljava/lang/Object;)V
                    return-void
                .end method
            """,
            "Screen" to """
                .class public Lcom/x/Screen;
                .super Ljava/lang/Object;
                .method public static draw()V
                    .registers 3
                    const/4 v0, 0x2
                    const-string v1, "text"
                    new-instance v2, Ljava/lang/Object;
                    invoke-direct {v2}, Ljava/lang/Object;-><init>()V
                    invoke-static {v0, v1, v2}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
                    invoke-static {}, Lcom/x/c;->c()V
                    return-void
                .end method
                .method public static wide(IJLjava/lang/String;Ljava/lang/Object;)V
                    .registers 5
                    invoke-static {p0, p1, p2, p3, p4}, Lcom/x/a;->b(IJLjava/lang/String;Ljava/lang/Object;)J
                    return-void
                .end method
            """,
            "Other" to """
                .class public Lorg/other/a;
                .super Ljava/lang/Object;
                .method public static go(Ljava/lang/String;)V
                    .registers 3
                    const/4 v0, 0x0
                    const/4 v1, 0x0
                    invoke-static {v0, p0, v1}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
                    return-void
                .end method
            """,
        )
    }
}
