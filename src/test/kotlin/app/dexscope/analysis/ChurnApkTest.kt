package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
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
    fun prependParamShiftsStaticHelpersAndPassesFalse() {
        val before = body(input.toString(), "Lcom/x/a;", "a")
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM)

        assertTrue(result.valid, result.toCompact())
        val edit = map.prototypes.getValue(TARGET)
        assertEquals(listOf("Z", "I", "Ljava/lang/String;", "Ljava/lang/Object;"), edit.parameters)
        assertTrue(edit.prepended)
        assertFalse(edit.appended)
        assertValid(result.output, "Lcom/x/a;", "Lcom/x/b;", "Lcom/x/Screen;", "Lorg/other/a;")

        // The String parameter was v3 and is now v4.
        val length = body(result.output, "Lcom/x/a;", "a").first()
        assertEquals(listOf(3), SoundCfgMapper.registersOf(before.first()))
        assertEquals(listOf(4), SoundCfgMapper.registersOf(length))

        val draw = body(result.output, "Lcom/x/Screen;", "draw")
        val position = draw.indexOfFirst { it.opcode == Opcode.INVOKE_STATIC }
        assertEquals(listOf(3, 0, 1, 2), SoundCfgMapper.registersOf(draw[position]))
        assertPassesFalse(draw[position - 1], register = 3)

        // Five argument words become six, so the call turns into a range call.
        val wide = body(result.output, "Lcom/x/Screen;", "wide")
        val call = wide.single { it.opcode == Opcode.INVOKE_STATIC_RANGE }
        assertEquals((0..5).toList(), SoundCfgMapper.registersOf(call))
        assertPassesFalse(wide.first(), register = 0)
        // Kept names are a contract with code outside the DEX.
        assertFalse(map.prototypes.keys.any { "->draw(" in it || "->wide(" in it })
    }

    @Test
    fun prependParamShiftsLambdaConstructorsAfterTheReceiver() {
        input = apk("lambda.apk", assemble(FIXTURE + LAMBDAS))
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM)

        assertTrue(result.valid, result.toCompact())
        assertValid(result.output, "Lcom/x/l;", "Lcom/x/m;", "Lcom/x/n;", "Lcom/x/Maker;")
        assertEquals(
            setOf(LAMBDA, "Lcom/x/m;-><init>(JJ)V"),
            map.prototypes.keys.filterTo(HashSet()) { "<init>" in it },
            "only single constructors of lambdas and synthetic classes change",
        )
        assertEquals(2, result.counts["prepended_constructors"])
        assertEquals(listOf("Z", "Lkotlin/jvm/functions/Function3;", "J"), map.prototypes.getValue(LAMBDA).parameters)

        val constructor = body(result.output, "Lcom/x/l;", "<init>")
        assertEquals(listOf(0), SoundCfgMapper.registersOf(constructor[0]), "the receiver stays in p0")
        assertEquals(listOf(2, 0), SoundCfgMapper.registersOf(constructor[1]))
        assertEquals(listOf(3, 0), SoundCfgMapper.registersOf(constructor[2]).take(2))

        val short = body(result.output, "Lcom/x/Maker;", "make")
        val direct = short.indexOfFirst { it.opcode == Opcode.INVOKE_DIRECT }
        assertEquals(listOf(0, 1, 2, 3, 4), SoundCfgMapper.registersOf(short[direct]))
        assertPassesFalse(short[direct - 1], register = 1)

        // Six words, and a caller whose locals are out of reach of the short form.
        listOf("grow" to 1, "high" to 20).forEach { (name, scratch) ->
            val code = body(result.output, "Lcom/x/Maker;", name)
            val call = code.single { it.opcode == Opcode.INVOKE_DIRECT_RANGE }
            assertEquals(scratch, SoundCfgMapper.registersOf(call).first(), name)
            // The receiver is copied first, then `false`, then the two values after it.
            assertPassesFalse(code[code.indexOf(call) - 3], register = scratch + 1)
        }
    }

    @Test
    fun prependParamSkipsSignaturesThatAreTakenAndBodiesThatCannotShift() {
        input = apk("skips.apk", assemble(FIXTURE + SKIPS))
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM)

        assertTrue(result.valid, result.toCompact())
        assertValid(result.output, "Lcom/x/s;")
        val edited = map.prototypes.keys.filterTo(HashSet()) { it.startsWith("Lcom/x/s;") }
        // k() would become k(Z), which exists. f needs v16 in an instruction limited to v15.
        assertEquals(setOf("Lcom/x/s;->k(Z)V"), edited)
        assertTrue(result.counts.getValue("skipped_prototypes") >= 2)
    }

    @Test
    fun wideningAnInstructionBeforeASwitchPayloadKeepsThePayloadAligned() {
        input = apk("switch.apk", assemble(FIXTURE + SWITCH))
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM)

        assertTrue(result.valid, result.toCompact())
        assertTrue("Lcom/x/w;->g(I)V" in map.prototypes)
        assertValid(result.output, "Lcom/x/w;")
        val code = body(result.output, "Lcom/x/w;", "g")
        assertEquals(Opcode.CONST_16, code[1].opcode, "v15 moves to v16, which const/4 cannot name")
        val payload = code.indexOfFirst { it.opcode == Opcode.PACKED_SWITCH_PAYLOAD }
        assertEquals(0, code.take(payload).sumOf { it.codeUnits } % 2)
    }

    @Test
    fun hookDiffFollowsPrependedParameters() {
        input = apk("lambda.apk", assemble(FIXTURE + LAMBDAS))
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM, ChurnApk.Mode.NAMES)
        val originals = classes(input.toString())
        val targets = setOf(
            MethodId.of(originals.getValue("Lcom/x/a;").methods.first { it.name == "a" }),
            MethodId.of(originals.getValue("Lcom/x/l;").methods.first { it.name == "<init>" }),
        )
        targets.forEach { assertEquals("Z", map.toChurned(it).parameters.first()) }
        // Hooks go after the super call, where the receiver of a constructor is usable.
        val baseline = patch(input, "base-patched.apk", at = 1) { it in targets }
        val churnedTargets = targets.map(map::toChurned)
        val churned = patch(Path.of(result.output), "churn-patched.apk", at = 1) { it in churnedTargets }

        val diff = hookDiff(baseline, churned)
        assertTrue(diff.passed, diff.toCompact())
        assertEquals(2, diff.churnedCalls)
        assertTrue(diff.added.isEmpty(), diff.toCompact())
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
        val churned = patch(Path.of(result.output), "churn-patched.apk", register = 3) { it == map.toChurned(target) }

        // The swap moved the Object from v4 to v3.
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
        val baseline = patch(input, "base-patched.apk", register = 3) { it == target }

        val stale = patch(Path.of(result.output), "stale.apk", at = 6, register = arrival + 1) { it == target }
        val clobbered = hookDiff(baseline, stale)
        assertFalse(clobbered.passed)
        val read = clobbered.clobbered.single()
        assertEquals(TARGET, read.method)
        assertEquals(6, read.instructionIndex)
        assertEquals(1, read.argumentWord)
        assertEquals(HOOK.toString(), read.hook)
        assertTrue(clobbered.mismatched.isEmpty(), "a clobbered read is not reported twice")

        val live = patch(Path.of(result.output), "live.apk", at = 6, register = 3) { it == target }
        assertTrue(hookDiff(baseline, live).passed)
        // Before the prologue clears it, the argument register is still good.
        val early = patch(Path.of(result.output), "early.apk", at = 0, register = arrival + 1) { it == target }
        assertTrue(hookDiff(baseline, early).passed)
    }

    @Test
    fun hookDiffReportsArgumentsThatComeFromAnotherParameter() {
        val (result, map) = churn(ChurnApk.Mode.NAMES, ChurnApk.Mode.SWAP)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val baseline = patch(input, "base-patched.apk", register = 4) { it == target }
        // A patch that reads the third parameter by index now gets the String.
        val churned = patch(Path.of(result.output), "churn-patched.apk", register = 4) { it == map.toChurned(target) }

        val diff = hookDiff(baseline, churned)
        assertFalse(diff.passed)
        assertTrue(diff.missing.isEmpty() && diff.clobbered.isEmpty(), diff.toCompact())
        val mismatch = diff.mismatched.single()
        assertEquals(TARGET, mismatch.method)
        assertEquals("0", mismatch.argument)
        assertEquals("parameter 2 (Ljava/lang/Object;)", mismatch.baselineOrigin)
        assertEquals("parameter 1 (Ljava/lang/String;)", mismatch.churnedOrigin)
        assertEquals(1, diff.toStructuredContent()["argument_mismatch_count"])
        assertTrue("ARGUMENT 0 of $HOOK in $TARGET @0" in diff.toCompact(), diff.toCompact())
    }

    @Test
    fun hookDiffTracesFieldsConstantsAndCallsThroughEveryMode() {
        input = apk("origins.apk", assemble(FIXTURE + ORIGINS))
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/o;").methods.first { it.name == "run" })
        // Decoys only add a second DEX, which the patch helper does not read.
        val (result, map) = churn(*(ChurnApk.Mode.entries - ChurnApk.Mode.DECOY).toTypedArray())
        assertTrue(result.valid, result.toCompact())

        // Each hook reads the register an instruction of `run` just wrote.
        fun hookAfter(source: Path, name: String, method: MethodId, writer: (Instruction) -> Boolean): Path {
            val code = classes(source.toString()).getValue(method.definingClass).methods
                .first { MethodId.of(it) == method }.implementation!!.instructions.toList()
            val at = code.indexOfFirst(writer)
            return patch(source, name, at = at + 1, register = SoundCfgMapper.registersOf(code[at]).first()) { it == method }
        }
        val output = Path.of(result.output)
        val writers = listOf(
            "iget" to { it: Instruction -> it.opcode == Opcode.IGET_OBJECT },
            "string" to { it: Instruction -> it.opcode == Opcode.CONST_STRING },
            "result" to { it: Instruction -> it.opcode == Opcode.MOVE_RESULT_OBJECT },
        )
        val baselines = writers.map { (name, writer) -> hookAfter(input, "base-$name.apk", target, writer) }
        writers.forEachIndexed { index, (name, writer) ->
            val churned = hookAfter(output, "churn-$name.apk", map.toChurned(target), writer)
            baselines.forEachIndexed { other, baseline ->
                val diff = hookDiff(baseline, churned)
                assertEquals(index == other, diff.passed, "$name against ${writers[other].first}: ${diff.toCompact()}")
                if (index != other) assertEquals(1, diff.mismatched.size)
            }
        }
        val origins = hookDiff(baselines[0], hookAfter(output, "churn-call.apk", map.toChurned(target), writers[2].second))
            .mismatched.single()
        assertEquals("field Lcom/x/b;->a:Ljava/lang/String; of parameter 0 (Lcom/x/b;)", origins.baselineOrigin)
        assertEquals(
            "result of Lcom/x/o;->f(ILjava/lang/String;Ljava/lang/Object;)Ljava/lang/String; with " +
                "(constant 3, field Lcom/x/b;->a:Ljava/lang/String; of parameter 0 (Lcom/x/b;), parameter 0 (Lcom/x/b;))",
            origins.churnedOrigin,
        )
    }

    @Test
    fun hookDiffGroupsMissingCallsByExtensionClass() {
        val (result, map) = churn(ChurnApk.Mode.NAMES)
        val target = MethodId.of(classes(input.toString()).getValue("Lcom/x/a;").methods.first { it.name == "a" })
        val baseline = patch(input, "base-patched.apk") { it == target || it.name == "draw" }
        val partial = patch(Path.of(result.output), "partial.apk") { it.name == "draw" }
        val group = hookDiff(baseline, partial).missingClasses.single()
        assertEquals(listOf("Lapp/ext/Hook;", 2, 1, 1), listOf(group.extensionClass, group.baselineCalls, group.churnedCalls, group.missingCalls))
        assertFalse(group.allLost)
        assertTrue("silent drop" in hookDiff(baseline, partial).toCompact())

        val failed = hookDiff(baseline, Path.of(result.output))
        assertTrue(failed.missingClasses.single().allLost)
        assertTrue("lost all 2 call(s)" in failed.toCompact(), failed.toCompact())
        assertTrue(map.classes.isNotEmpty())
    }

    @Test
    fun presetsExpandAndCombineWithModes() {
        val strict = setOf(ChurnApk.Mode.NAMES, ChurnApk.Mode.APPEND_I, ChurnApk.Mode.HOIST, ChurnApk.Mode.DECOY)
        assertEquals(strict, ChurnApk.Mode.parseAll(listOf("strict")))
        assertEquals(strict + ChurnApk.Mode.SWAP + ChurnApk.Mode.PREPEND_PARAM, ChurnApk.Mode.parseAll(listOf(" Stress ")))
        assertEquals(strict + ChurnApk.Mode.NOP, ChurnApk.Mode.parseAll(listOf("strict", "nop", "names")))
        assertFailsWith<IllegalArgumentException> { ChurnApk.Mode.parseAll(listOf("strict", "lenient")) }
    }

    @Test
    fun prependParamLeavesMergedClassDispatchersAlone() {
        input = apk("merged.apk", assemble(FIXTURE + DISPATCHERS))
        val (result, map) = churn(ChurnApk.Mode.PREPEND_PARAM)
        assertTrue(result.valid, result.toCompact())
        assertEquals(setOf("Lcom/x/r;-><init>(II)V"), map.prototypes.keys.filterTo(HashSet()) { "<init>" in it })
    }

    @Test
    fun appendIntGoesBeforeTheDefaultMaskOfAComposable() {
        input = apk("compose.apk", assemble(FIXTURE + COMPOSE))
        val (result, map) = churn(ChurnApk.Mode.APPEND_I)
        assertTrue(result.valid, result.toCompact())
        assertValid(result.output, "Lcom/x/e;", "Lcom/x/Host;")
        val composer = "Landroidx/compose/runtime/Composer;"
        val both = map.prototypes.getValue("Lcom/x/e;->a(Ljava/lang/String;${composer}II)I")
        assertEquals(listOf(0, 1, 2, null, 3), both.sources)
        assertEquals(3, both.appendedIndex)
        // With one mask there is no `$default` to stay in front of.
        val single = map.prototypes.getValue("Lcom/x/e;->b(Ljava/lang/String;${composer}I)V")
        assertEquals(listOf(0, 1, 2, null), single.sources)

        // `$default` was v3 and is still the last parameter, now v4.
        assertEquals(listOf(4), SoundCfgMapper.registersOf(body(result.output, "Lcom/x/e;", "a").first()))
        val short = body(result.output, "Lcom/x/Host;", "draw").first { it.opcode == Opcode.INVOKE_STATIC }
        assertEquals(listOf(0, 1, 2, 2, 3), SoundCfgMapper.registersOf(short), "\$changed is passed twice")
        // Five words become six, and the call copies `\$default` after the new mask.
        val wide = body(result.output, "Lcom/x/Host;", "wide")
        val call = wide.indexOfFirst { it.opcode == Opcode.INVOKE_STATIC_RANGE }
        assertPassesFalse(wide[call - 2], register = 4)
        assertEquals(5, SoundCfgMapper.registersOf(wide[call - 1]).first())
    }

    @Test
    fun touchedFromLimitsTheChurnToModifiedMethodsAndTheirCallees() {
        val go = MethodId("Lorg/other/a;", "go", listOf("Ljava/lang/String;"), "V")
        val baseline = patch(input, "base-patched.apk") { it == go }

        val (hoisted, map) = churn(ChurnApk.Mode.HOIST, scopes = emptyList(), touchedFrom = baseline)
        assertTrue(hoisted.valid, hoisted.toCompact())
        assertEquals(setOf(go.toString(), TARGET), map.touched!!.methods.mapTo(HashSet(), MethodId::toString))
        assertEquals(setOf("Lorg/other/a;", "Lcom/x/a;"), map.touched.classes)
        assertEquals(listOf(1, 1, 1, 2), listOf("modified_classes", "modified_methods", "direct_callees", "hoisted_methods").map(hoisted.counts::get))
        // `b` shares a class with the callee but is not called.
        assertNotEquals(Opcode.MOVE_FROM16, body(hoisted.output, "Lcom/x/a;", "b").first().opcode)

        val (renamed, names) = churn(ChurnApk.Mode.NAMES, scopes = emptyList(), touchedFrom = baseline)
        assertTrue(renamed.valid, renamed.toCompact())
        assertTrue(names.classes.keys.containsAll(listOf("Lorg/other/a;", "Lcom/x/a;")), "a class alone in its package is renamed too")
        val churned = patch(Path.of(renamed.output), "churn-patched.apk") { it == names.toChurned(go) }
        assertTrue(hookDiff(baseline, churned).passed)

        // --scope narrows what was touched.
        val (_, narrowed) = churn(ChurnApk.Mode.HOIST, touchedFrom = baseline)
        assertEquals(listOf("Lcom/x/"), narrowed.scopes)
        assertFalse(narrowed.scope.includes("Lorg/other/a;"))
        assertTrue(narrowed.scope.includes("Lcom/x/a;"))
        val copy = Files.copy(input, root.resolve("copy.apk"))
        assertEquals("NOTHING_TOUCHED", assertFailsWith<DexAnalysisFailure> { churn(ChurnApk.Mode.HOIST, touchedFrom = copy) }.code)
        assertFailsWith<IllegalArgumentException> { churn(ChurnApk.Mode.HOIST, output = "base-patched.apk", touchedFrom = baseline) }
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

    private fun churn(
        vararg modes: ChurnApk.Mode,
        output: String = "churned.apk",
        scopes: List<String> = listOf("com.x."),
        touchedFrom: Path? = null,
    ): Pair<ChurnApk.Result, ChurnMap> {
        val map = root.resolve("map.json")
        val result = ChurnApk(resolver).churn(
            ChurnApk.Request(
                apk = input.toString(),
                output = root.resolve(output).toString(),
                modes = modes.toSet(),
                scopes = scopes,
                seed = 7,
                map = map.toString(),
                touchedFrom = touchedFrom?.toString(),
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

    private fun assertPassesFalse(instruction: Instruction, register: Int) {
        assertEquals(0, (instruction as NarrowLiteralInstruction).narrowLiteral)
        assertEquals(listOf(register), SoundCfgMapper.registersOf(instruction))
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

        const val LAMBDA = "Lcom/x/l;-><init>(Lkotlin/jvm/functions/Function3;J)V"

        /** `l` is a Kotlin lambda, `m` is synthetic, and `n` is a lambda with two constructors. */
        val LAMBDAS = mapOf(
            "l" to """
                .class public final Lcom/x/l;
                .super Ljava/lang/Object;
                .implements Lkotlin/jvm/functions/Function1;
                .field public final a:Lkotlin/jvm/functions/Function3;
                .field public final b:J
                .method public constructor <init>(Lkotlin/jvm/functions/Function3;J)V
                    .registers 4
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    iput-object p1, p0, Lcom/x/l;->a:Lkotlin/jvm/functions/Function3;
                    iput-wide p2, p0, Lcom/x/l;->b:J
                    return-void
                .end method
            """,
            "m" to """
                .class public final synthetic Lcom/x/m;
                .super Ljava/lang/Object;
                .method public constructor <init>(JJ)V
                    .registers 5
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
            """,
            "n" to """
                .class public final Lcom/x/n;
                .super Ljava/lang/Object;
                .implements Lkotlin/jvm/functions/Function0;
                .method public constructor <init>()V
                    .registers 1
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
                .method public constructor <init>(I)V
                    .registers 2
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
            """,
            "Maker" to """
                .class public Lcom/x/Maker;
                .super Ljava/lang/Object;
                .method public static make(Lkotlin/jvm/functions/Function3;J)Ljava/lang/Object;
                    .registers 4
                    new-instance v0, Lcom/x/l;
                    invoke-direct {v0, p0, p1, p2}, Lcom/x/l;-><init>(Lkotlin/jvm/functions/Function3;J)V
                    return-object v0
                .end method
                .method public static grow(JJ)Ljava/lang/Object;
                    .registers 5
                    new-instance v0, Lcom/x/m;
                    invoke-direct {v0, p0, p1, p2, p3}, Lcom/x/m;-><init>(JJ)V
                    return-object v0
                .end method
                .method public static high()Ljava/lang/Object;
                    .registers 20
                    const/4 v1, 0x0
                    const-wide/16 v2, 0x0
                    new-instance v0, Lcom/x/l;
                    invoke-direct {v0, v1, v2, v3}, Lcom/x/l;-><init>(Lkotlin/jvm/functions/Function3;J)V
                    return-object v0
                .end method
            """,
        )

        /** R8 class merging leaves synthetic classes whose constructor only takes a switch id. */
        val DISPATCHERS = mapOf(
            "p" to """
                .class public final synthetic Lcom/x/p;
                .super Ljava/lang/Object;
                .method public constructor <init>(I)V
                    .registers 2
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
            """,
            "q" to """
                .class public final synthetic Lcom/x/q;
                .super Ljava/lang/Object;
                .method public constructor <init>(B)V
                    .registers 2
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
            """,
            "r" to """
                .class public final synthetic Lcom/x/r;
                .super Ljava/lang/Object;
                .method public constructor <init>(II)V
                    .registers 3
                    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
            """,
        )

        val COMPOSE = mapOf(
            "Composer" to """
                .class public interface abstract Landroidx/compose/runtime/Composer;
                .super Ljava/lang/Object;
            """,
            "e" to """
                .class public Lcom/x/e;
                .super Ljava/lang/Object;
                .method public static a(Ljava/lang/String;Landroidx/compose/runtime/Composer;II)I
                    .registers 4
                    return p3
                .end method
                .method public static b(Ljava/lang/String;Landroidx/compose/runtime/Composer;I)V
                    .registers 3
                    return-void
                .end method
                .method public static c(Ljava/lang/String;Ljava/lang/Object;Landroidx/compose/runtime/Composer;II)I
                    .registers 5
                    return p4
                .end method
            """,
            "Host" to """
                .class public Lcom/x/Host;
                .super Ljava/lang/Object;
                .method public static draw(Ljava/lang/String;Landroidx/compose/runtime/Composer;II)V
                    .registers 4
                    invoke-static {p0, p1, p2, p3}, Lcom/x/e;->a(Ljava/lang/String;Landroidx/compose/runtime/Composer;II)I
                    return-void
                .end method
                .method public static wide(Ljava/lang/String;Ljava/lang/Object;Landroidx/compose/runtime/Composer;II)V
                    .registers 5
                    invoke-static {p0, p1, p2, p3, p4}, Lcom/x/e;->c(Ljava/lang/String;Ljava/lang/Object;Landroidx/compose/runtime/Composer;II)I
                    return-void
                .end method
            """,
        )

        val ORIGINS = mapOf(
            "o" to """
                .class public Lcom/x/o;
                .super Ljava/lang/Object;
                .method public static f(ILjava/lang/String;Ljava/lang/Object;)Ljava/lang/String;
                    .registers 3
                    return-object p1
                .end method
                .method public static run(Lcom/x/b;)Ljava/lang/String;
                    .registers 5
                    iget-object v0, p0, Lcom/x/b;->a:Ljava/lang/String;
                    const-string v1, "label"
                    const/4 v2, 0x3
                    invoke-static {v2, v0, p0}, Lcom/x/o;->f(ILjava/lang/String;Ljava/lang/Object;)Ljava/lang/String;
                    move-result-object v3
                    return-object v3
                .end method
            """,
        )

        /** The payload needs an alignment `nop` until `const/4 p0` grows by one code unit. */
        val SWITCH = mapOf(
            "w" to """
                .class public Lcom/x/w;
                .super Ljava/lang/Object;
                .method public static g(I)V
                    .registers 16
                    packed-switch p0, :table
                    const/4 p0, 0x0
                    :zero
                    return-void
                    nop
                    :table
                    .packed-switch 0x0
                        :zero
                    .end packed-switch
                .end method
            """,
        )

        val SKIPS = mapOf(
            "s" to """
                .class public Lcom/x/s;
                .super Ljava/lang/Object;
                .method public static k()V
                    .registers 0
                    return-void
                .end method
                .method public static k(Z)V
                    .registers 1
                    return-void
                .end method
                .method public static f(Ljava/lang/String;)I
                    .registers 16
                    invoke-virtual {p0}, Ljava/lang/String;->length()I
                    move-result v0
                    return v0
                .end method
            """,
        )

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
