package app.dexscope.analysis

import com.fasterxml.jackson.databind.ObjectMapper
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class DexscopeClientTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun colorCommandMapsColorLimitAndTableToSearchRequest() {
        val apk = temporaryRoot.resolve("colors.apk").toString()
        val request = buildRequest(
            "color",
            listOf(apk, "#0C1014", "--limit", "12", "--table"),
            json = true,
        )
        assertEquals("search_color", request["cmd"])
        assertEquals("json", request["format"])
        assertEquals(Path.of(apk).toAbsolutePath().normalize().toString(), request["apk"])
        val args = request["args"] as Map<*, *>
        assertEquals("#0C1014", args["color"])
        assertEquals(12, args["limit"])
        assertEquals(true, args["table"])
    }

    @Test
    fun dryRunMapsRepeatableCommaSeparatedFingerprintFieldsToBackendNames() {
        val request = buildRequest(
            "dry-run",
            listOf(
                "--class", "com.example.Target",
                "--name", "invoke",
                "--return", "L",
                "--param", "I,L,*",
                "--param", "?",
                "--string", "needle",
                "--string", "other",
                "--access", "public,static",
                "--opcode", "const-string,invoke-static",
                "--call", "Lhelper/Util;->call(I)V",
                "--field", "Lexample/Target;->value:I",
                "--literal", "0x2a",
                "--filter", "opcode=move-result,location=within:2",
                "--limit", "200",
                "--apk", temporaryRoot.resolve("one.apk").toString(),
            ),
            json = true,
        )
        assertEquals("dry_run_fingerprint", request["cmd"])
        assertEquals("json", request["format"])
        val args = request["args"] as Map<*, *>
        assertEquals("Lcom/example/Target;", args["defining_class"])
        assertEquals("invoke", args["name"])
        assertEquals("L", args["return_type"])
        assertEquals(listOf("I", "L", "*", "?"), args["parameters"])
        assertEquals(listOf("needle", "other"), args["strings"])
        assertEquals(listOf("public", "static"), args["access_flags"])
        assertEquals(100, args["limit"])
        assertEquals(listOf(temporaryRoot.resolve("one.apk").toAbsolutePath().normalize().toString()), args["apks"])
        assertTrue(!request.containsKey("apk"))

        val filters = args["filters"] as List<*>
        assertEquals(6, filters.size)
        assertEquals(mapOf("opcode" to "const-string"), filters[0])
        assertEquals(mapOf("opcode" to "invoke-static"), filters[1])
        assertEquals(mapOf("method_call" to "Lhelper/Util;->call(I)V"), filters[2])
        assertEquals(mapOf("field_access" to "Lexample/Target;->value:I"), filters[3])
        assertEquals(mapOf("literal" to "0x2a"), filters[4])
        assertEquals(mapOf("opcode" to "move-result", "location" to "within:2"), filters[5])
    }

    @Test
    fun dryRunRetainsRepeatedParameterDescriptorsAndNegativeLiteralFilters() {
        val request = buildRequest(
            "dry-run",
            listOf(
                "--param", "I,I",
                "--param", "I",
                "--literal", "-1",
                temporaryRoot.resolve("one.apk").toString(),
            ),
        )
        val args = request["args"] as Map<*, *>
        assertEquals(listOf("I", "I", "I"), args["parameters"])
        assertEquals(listOf(mapOf("literal" to "-1")), args["filters"])
    }

    @Test
    fun xrefStringPreservesLiteralTextAndUsesSearchAnchorsWireRequest() {
        val request = buildRequest(
            "xref",
            listOf(
                temporaryRoot.resolve("one.apk").toString(),
                "needle.with.dots",
                "--kind", "string",
                "--limit", "200",
            ),
        )
        assertEquals("search_anchors", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals("string", args["kind"])
        assertEquals("needle.with.dots", args["anchor"])
        assertEquals(100, args["limit"])
        assertEquals(0, args["cursor"])
    }

    @Test
    fun dryRunTableRequestKeepsAllExplicitApks() {
        val first = temporaryRoot.resolve("one.apk").toString()
        val second = temporaryRoot.resolve("two.apk").toString()
        val request = buildRequest(
            "dry-run",
            listOf(
                "--apk", first,
                "--apk", second,
                "--name", "invoke",
                "--table",
            ),
        )
        val args = request["args"] as Map<*, *>
        assertEquals(
            listOf(
                Path.of(first).toAbsolutePath().normalize().toString(),
                Path.of(second).toAbsolutePath().normalize().toString(),
            ),
            args["apks"],
        )
        assertEquals(true, args["table"])
    }

    @Test
    fun fingerprintJsonFileIsNormalizedAndCliFieldsCanOverrideIt() {
        val fingerprint = temporaryRoot.resolve("fingerprint.json")
        Files.writeString(
            fingerprint,
            ObjectMapper().writeValueAsString(
                mapOf(
                    "class" to "Lold/Owner;",
                    "name" to "oldName",
                    "returnType" to "Ljava.lang.Object;",
                    "parameters" to listOf("I", "*"),
                    "accessFlags" to listOf("public"),
                    "strings" to listOf("needle"),
                    "filters" to listOf(mapOf("opcode" to "const-string", "location" to "first")),
                ),
            ),
        )
        val request = buildRequest(
            "dry-run",
            listOf(
                "--fingerprint", fingerprint.toString(),
                "--name", "newName",
                "--apk", temporaryRoot.resolve("one.apk").toString(),
            ),
        )
        val args = request["args"] as Map<*, *>
        assertEquals("Lold/Owner;", args["defining_class"])
        assertEquals("newName", args["name"])
        assertEquals("Ljava/lang/Object;", args["return_type"])
        assertEquals(listOf("I", "*"), args["parameters"])
        assertEquals(listOf("public"), args["access_flags"])
        assertEquals(listOf("needle"), args["strings"])
        assertEquals(listOf(mapOf("opcode" to "const-string", "location" to "first")), args["filters"])
    }

    @Test
    fun fingerprintFileValidationRejectsMalformedJsonAndUnknownProperties() {
        val malformed = temporaryRoot.resolve("malformed-fingerprint.json")
        Files.writeString(malformed, "{\"name\":")
        val malformedFailure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf("--fingerprint", malformed.toString(), temporaryRoot.resolve("one.apk").toString()),
            )
        }
        assertTrue(malformedFailure.targetException.message.orEmpty().contains("not valid JSON"))

        val unknown = temporaryRoot.resolve("unknown-fingerprint.json")
        Files.writeString(unknown, "{\"unknown\":true}")
        val unknownFailure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf("--fingerprint", unknown.toString(), temporaryRoot.resolve("one.apk").toString()),
            )
        }
        assertTrue(unknownFailure.targetException.message.orEmpty().contains("unsupported --fingerprint property"))
    }

    @Test
    fun registersUsesAnalyzeRegistersFieldNamesAndPreservesOverrideText() {
        val request = buildRequest(
            "registers",
            listOf(
                temporaryRoot.resolve("one.apk").toString(),
                "Lexample/Target;->invoke(I)V",
                "--param", "0",
                "--value", "-0x1",
            ),
        )
        assertEquals("analyze_registers", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals("Lexample/Target;->invoke(I)V", args["method"])
        assertEquals(0, args["target_param_index"])
        assertEquals("-0x1", args["override_value"])
        assertNotNull(request["apk"])
        assertTrue(!args.containsKey("apk"))
        assertTrue(!args.containsKey("target_param") && !args.containsKey("value"))
    }

    @Test
    fun inspectMethodRegisterAnalysisOptionsUseAnalyzeRegistersPayload() {
        val request = buildRequest(
            "inspect-method",
            listOf(
                temporaryRoot.resolve("one.apk").toString(),
                "Lexample/Target;->invoke()V",
                "--mode", "register_provider",
                "--at-index", "3",
                "--at-offset", "002e",
                "--exclude-registers", "v1,v4",
                "--exclude-registers", "v7, v8",
                "--simulate-alloc", "2",
                "--liveness",
            ),
        )
        assertEquals("analyze_registers", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals("register_provider", args["mode"])
        assertEquals(3, args["at_index"])
        assertEquals(0x2e, args["at_offset_code_units"])
        assertEquals(listOf(1, 4, 7, 8), args["exclude_registers"])
        assertEquals(listOf("v1", "v4", "v7", "v8"), args["exclude_registers_raw"])
        assertEquals(2, args["simulate_alloc"])
        assertEquals(true, args["liveness"])
    }

    @Test
    fun registersAliasKeepsLegacyOptionsByteIdentical() {
        val request = buildRequest(
            "registers",
            listOf(
                temporaryRoot.resolve("one.apk").toString(),
                "Lexample/Target;->invoke(I)V",
                "--param", "0",
            ),
        )
        assertEquals("analyze_registers", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals(0, args["target_param_index"])
        assertTrue(!args.containsKey("mode"))
        assertTrue(!args.containsKey("liveness"))
        assertTrue(!args.containsKey("at_index"))
        assertTrue(!args.containsKey("at_offset_code_units"))
        assertTrue(!args.containsKey("exclude_registers"))
        assertTrue(!args.containsKey("exclude_registers_raw"))
        assertTrue(!args.containsKey("simulate_alloc"))
    }

    @Test
    fun inspectMethodWithoutRegisterOptionsKeepsOrdinaryInspectionRequest() {
        val request = buildRequest(
            "inspect-method",
            listOf(
                temporaryRoot.resolve("one.apk").toString(),
                "Lexample/Target;->invoke()V",
                "--around-offset", "0x10",
                "--limit", "24",
                "--table",
            ),
        )
        assertEquals("inspect_method", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals(16, args["around_offset"])
        assertEquals(24, args["limit"])
        assertEquals(true, args["table"])
        assertTrue(!args.containsKey("mode"))
    }

    @Test
    fun registerAnalysisRejectsInvalidModeAndSimulationWithoutProviderMode() {
        val invalidMode = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "inspect-method",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "--mode", "other",
                ),
            )
        }
        assertTrue(invalidMode.targetException.message.orEmpty().contains("--mode"))

        val missingProvider = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "registers",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "--simulate-alloc", "1",
                ),
            )
        }
        assertTrue(missingProvider.targetException.message.orEmpty().contains("register_provider"))
    }

    @Test
    fun registerAnalysisRejectsMalformedOffsetAndExclusion() {
        val invalidOffset = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "inspect-method",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "--at-offset", "0x2g",
                ),
            )
        }
        assertTrue(invalidOffset.targetException.message.orEmpty().contains("--at-offset"))

        val invalidRegister = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "registers",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "--exclude-registers", "p0",
                ),
            )
        }
        assertTrue(invalidRegister.targetException.message.orEmpty().contains("--exclude-registers"))
    }

    @Test
    fun limitsClampAtBothSupportedBoundariesAndMalformedFingerprintIsRejected() {
        val search = buildRequest(
            "search-classes",
            listOf(temporaryRoot.resolve("one.apk").toString(), "--limit", "200"),
        )
        assertEquals(100, (search["args"] as Map<*, *>)["limit"])

        val jadx = buildRequest(
            "jadx",
            listOf(temporaryRoot.resolve("one.apk").toString(), "Lexample/Target;", "--limit", "5"),
        )
        assertEquals(10, (jadx["args"] as Map<*, *>)["limit"])

        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf(
                    "--param", "I,",
                    temporaryRoot.resolve("one.apk").toString(),
                ),
            )
        }
        assertTrue(failure.targetException.message.orEmpty().contains("empty comma-separated value"))
    }

    @Test
    fun singularCliOptionsAndMixedApkFormsAreRejected() {
        val duplicate = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf(
                    "--name", "first",
                    "--name", "second",
                    temporaryRoot.resolve("one.apk").toString(),
                ),
            )
        }
        assertTrue(duplicate.targetException.message.orEmpty().contains("may only be provided once"))

        val mixed = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "registers",
                listOf(
                    "--apk", temporaryRoot.resolve("one.apk").toString(),
                    "--apks", temporaryRoot.resolve("two.apk").toString(),
                    "Lexample/Target;->invoke(I)V",
                ),
            )
        }
        assertTrue(mixed.targetException.message.orEmpty().contains("--apk or --apks"))
    }

    @Test
    fun duplicateCliFlagsAreRejected() {
        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf("--table", "--table", temporaryRoot.resolve("one.apk").toString()),
            )
        }
        assertTrue(failure.targetException.message.orEmpty().contains("--table"))
    }

    @Test
    fun deeplyNestedFingerprintJsonIsRejectedBeforeBackendDispatch() {
        val nested = "[".repeat(40) + "0" + "]".repeat(40)
        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf("--fingerprint", "{\"filters\":[{\"literal\":$nested}]}", temporaryRoot.resolve("one.apk").toString()),
            )
        }
        assertFalse(failure.targetException.message.orEmpty().contains("StackOverflowError"))
        assertTrue(failure.targetException.message.orEmpty().contains("fingerprint"))
    }

    @Test
    fun aliasedCliOptionsAreNotSilentlyDiscarded() {
        val patternFailure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "inspect-method",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "-p", "first",
                    "--filter", "second",
                ),
            )
        }
        assertTrue(patternFailure.targetException.message.orEmpty().contains("pattern"))

        val packageFailure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "xref",
                listOf(
                    temporaryRoot.resolve("one.apk").toString(),
                    "Lexample/Target;->invoke()V",
                    "--package", "com.example",
                    "--package-filter", "com.other",
                ),
            )
        }
        assertTrue(packageFailure.targetException.message.orEmpty().contains("package filter"))
    }

    @Test
    fun fingerprintJsonRejectsDuplicateProperties() {
        val fingerprint = temporaryRoot.resolve("duplicate-fingerprint.json")
        Files.writeString(fingerprint, "{\"name\":\"first\",\"name\":\"second\"}")
        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest(
                "dry-run",
                listOf("--fingerprint", fingerprint.toString(), temporaryRoot.resolve("one.apk").toString()),
            )
        }
        assertTrue(failure.targetException.message.orEmpty().contains("Duplicate field"), failure.targetException.message)
    }

    @Test
    fun churnAndHookDiffBuildExpectedPayloads() {
        val apk = temporaryRoot.resolve("source.apk")
        val output = temporaryRoot.resolve("out.apk")
        val map = temporaryRoot.resolve("map.json")

        val churn = buildRequest(
            "churn",
            listOf(
                apk.toString(), "-o", output.toString(), "--mode", "names,swap", "--mode", "hoist",
                "--scope", "Lcom/x/", "--seed", "-7", "--map", map.toString(),
                "--touched-from", output.toString(),
            ),
        )
        assertEquals("churn", churn["cmd"])
        assertEquals(apk.toString(), churn["apk"])
        val churnArgs = churn["args"] as Map<*, *>
        assertEquals(output.toString(), churnArgs["output"])
        assertEquals(listOf("names", "swap", "hoist"), churnArgs["modes"])
        assertEquals(listOf("Lcom/x/"), churnArgs["scopes"])
        assertEquals(-7L, churnArgs["seed"])
        assertEquals(output.toString(), churnArgs["touched_from"])

        val diff = buildRequest("hook-diff", listOf(apk.toString(), output.toString(), "--map", map.toString()))
        assertEquals("hook_diff", diff["cmd"])
        val diffArgs = diff["args"] as Map<*, *>
        assertEquals(apk.toString(), diffArgs["baseline_apk"])
        assertEquals(output.toString(), diffArgs["churned_apk"])
        assertEquals("Lapp/morphe/extension/", diffArgs["hook_prefix"])

        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest("churn", listOf(apk.toString(), "-o", output.toString()))
        }
        assertTrue(failure.targetException.message.orEmpty().contains("--mode"))
    }

    @Test
    fun verifyDiffRequiresTwoApksAndBuildsExpectedPayload() {
        val apk1 = temporaryRoot.resolve("source.apk")
        val apk2 = temporaryRoot.resolve("target.apk")
        Files.writeString(apk1, "dummy1")
        Files.writeString(apk2, "dummy2")

        val request = buildRequest("verify-diff", listOf(apk1.toString(), apk2.toString()))
        assertEquals("verify_diff", request["cmd"])
        val args = request["args"] as Map<*, *>
        assertEquals(apk1.toAbsolutePath().normalize().toString(), args["source_apk"])
        assertEquals(apk2.toAbsolutePath().normalize().toString(), args["target_apk"])

        val failure = assertFailsWith<InvocationTargetException> {
            buildRequest("verify-diff", listOf(apk1.toString()))
        }
        assertTrue(failure.targetException.message.orEmpty().contains("verify-diff requires source APK and target APK"))
    }

    @Test
    fun resourceSubcommandsUseDetailedOperationsAndLegacyBatchStaysUnchanged() {
        val apk = temporaryRoot.resolve("sample.apk").toString()

        val values = buildRequest("res", listOf("values", apk, "style/Theme", "--flatten"))
        val valuesArgs = values["args"] as Map<*, *>
        assertEquals("resolve_resource", values["cmd"])
        assertEquals("values", valuesArgs["operation"])
        assertEquals("style/Theme", valuesArgs["target"])
        assertEquals(true, valuesArgs["flatten"])

        val references = buildRequest("res", listOf("refs", "--apk", apk, "color/black"))
        val referenceArgs = references["args"] as Map<*, *>
        assertEquals("references", referenceArgs["operation"])
        assertEquals("color/black", referenceArgs["target"])

        val search = buildRequest("res", listOf("search", apk, "#ff0c1014", "--type", "color"))
        val searchArgs = search["args"] as Map<*, *>
        assertEquals("search", searchArgs["operation"])
        assertEquals("#ff0c1014", searchArgs["value"])
        assertEquals("color", searchArgs["type"])

        val legacy = buildRequest("res", listOf(apk, "0x7f060001", "0x7f060002"))
        val legacyArgs = legacy["args"] as Map<*, *>
        assertEquals(listOf("0x7f060001", "0x7f060002"), legacyArgs["queries"])
        assertFalse(legacyArgs.containsKey("operation"))
    }

    @Test
    fun bytecodeExplorationCommandsBuildExpectedDaemonRequests() {
        val apk = temporaryRoot.resolve("one.apk").toString()
        val enumRequest = buildRequest("enum", listOf(apk, "LX/Mode;"))
        assertEquals("enum", enumRequest["cmd"])
        assertEquals("LX/Mode;", (enumRequest["args"] as Map<*, *>) ["class"])

        val traceRequest = buildRequest(
            "trace-arg",
            listOf(apk, "LX/Flow;->run()V", "--at-offset", "0x2a", "--reg", "v7"),
        )
        assertEquals("trace_arg", traceRequest["cmd"])
        val traceArgs = traceRequest["args"] as Map<*, *>
        assertEquals(42, traceArgs["at_offset_code_units"])
        assertEquals(7, traceArgs["register"])

        val ctorRequest = buildRequest("ctor-fields", listOf(apk, "LX/Model;"))
        assertEquals("ctor_fields", ctorRequest["cmd"])

        val grepRequest = buildRequest(
            "grep-insns",
            listOf(apk, "--package", "Lcom/example/", "--pattern", "needle", "--allow-broad", "--method-name", "<clinit>"),
        )
        assertEquals("grep_insns", grepRequest["cmd"])
        val grepArgs = grepRequest["args"] as Map<*, *>
        assertEquals("com/example", grepArgs["package_prefix"])
        assertEquals(true, grepArgs["allow_broad"])
        assertEquals("<clinit>", grepArgs["method_name"])

        val switchRequest = buildRequest(
            "inspect-method",
            listOf(apk, "LX/Flow;->run()V", "--enum-cases"),
        )
        assertEquals(true, (switchRequest["args"] as Map<*, *>) ["enum_cases"])
    }

    @Test
    fun traceArgRequiresExactlyOneLocationAndAPhysicalRegister() {
        val apk = temporaryRoot.resolve("one.apk").toString()
        val missingLocation = assertFailsWith<InvocationTargetException> {
            buildRequest("trace-arg", listOf(apk, "LX/Flow;->run()V", "--reg", "v1"))
        }
        assertTrue(missingLocation.targetException.message.orEmpty().contains("exactly one"))

        val invalidRegister = assertFailsWith<InvocationTargetException> {
            buildRequest("trace-arg", listOf(apk, "LX/Flow;->run()V", "--at-index", "0", "--reg", "p1"))
        }
        assertTrue(invalidRegister.targetException.message.orEmpty().contains("physical registers"))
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
}
