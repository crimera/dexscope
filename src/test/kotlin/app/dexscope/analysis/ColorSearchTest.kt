package app.dexscope.analysis

import com.android.tools.smali.smali.Main as SmaliMain
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class ColorSearchTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun integerAnchorsMatchBoth32BitExtensionsThroughMemoryAndPersistentIndexes() {
        val apk = createFixtureApk(
            "integer-anchors",
            """
                .class public Lliteral/Target;
                .super Ljava/lang/Object;

                .method public static colors()V
                    .registers 2
                    const-wide v0, 0x00000000ff0c1014L
                    const v0, -0xf3efec
                    const-wide v0, 0x0000000100000000L
                    return-void
                .end method
            """.trimIndent(),
        )

        for (maxIndexBytes in listOf(1L, 64L * 1024L * 1024L)) {
            val resolver = ApkPathResolver(temporaryRoot)
            val store = SqliteIndexStore(
                resolver,
                temporaryRoot.resolve("index-$maxIndexBytes"),
                configuredMaxBytes = maxIndexBytes,
            )
            try {
                val search = SearchAnchors(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store))
                for (query in listOf("0xff0c1014", "4278980628", "-15986668")) {
                    val matches = search.search(
                        SearchAnchors.Request(
                            apk = apk.toString(),
                            kind = SearchAnchors.Kind.INTEGER,
                            anchor = query,
                            packageFilter = null,
                            limit = 10,
                            cursor = 0,
                        ),
                    ).matches
                    assertEquals(2, matches.size, "query $query")
                    assertEquals(setOf("0xff0c1014", "0xffffffffff0c1014"), matches.mapNotNull { it.literal }.toSet())
                    assertEquals(setOf(32, 64), matches.mapNotNull { it.literalWidthBits }.toSet())

                    val stability = CheckAnchorStability(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store)).check(
                        CheckAnchorStability.Request(listOf(apk.toString()), CheckAnchorStability.Kind.INTEGER, query),
                    )
                    assertEquals("ALL_STABLE", stability.summary["overall_status"])
                }
                assertEquals(
                    listOf("0x0000000100000000"),
                    search.search(
                        SearchAnchors.Request(apk.toString(), SearchAnchors.Kind.INTEGER, "0x100000000", null, 10, 0),
                    ).matches.mapNotNull { it.literal },
                )
            } finally {
                store.close()
            }
        }
    }

    @Test
    fun dryRunLiteralFilterMatchesNarrowFormOfUnsignedColorLiteral() {
        val apk = createFixtureApk(
            "dry-run-literal",
            """
                .class public Lliteral/Target;
                .super Ljava/lang/Object;

                .method public static colors()V
                    .registers 2
                    const-wide v0, 0x00000000ff0c1014L
                    const v0, -0xf3efec
                    return-void
                .end method
            """.trimIndent(),
        )
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("dry-run-index"), configuredMaxBytes = 1)
        try {
            val result = DryRunFingerprint(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store)).evaluate(
                DryRunFingerprint.Request(
                    apks = listOf(apk.toString()),
                    definingClass = "Lliteral/Target;",
                    name = "colors",
                    filters = listOf(DryRunFingerprint.Filter(opcode = "const", literal = "4278980628")),
                ),
            ).single()
            assertEquals("MATCH_UNIQUE", result.cardinality)
            assertEquals("CONST", result.matches.single().matchedFilters.single().opcode)
        } finally {
            store.close()
        }
    }

    @Test
    fun colorSearchGroupsDexFormsAndFindsComposeStoreTarget() {
        val apk = createFixtureApk(
            "color-forms",
            """
                .class public Lcolor/Target;
                .super Ljava/lang/Object;
                .field public static shade:J

                .method public static colors()V
                    .registers 5
                    const-wide v0, 0x00000000ff0c1014L
                    const/16 v4, 0x20
                    shl-long/2addr v0, v4
                    sput-wide v0, Lcolor/Target;->shade:J
                    const/4 v1, 0x1
                    new-array v3, v1, [I
                    fill-array-data v3, :color_values
                    const v1, -0xf3efec
                    const-string v2, "#ff0c1014"
                    return-void
                    :color_values
                    .array-data 4
                        0xff0c1014
                    .end array-data
                .end method

                .method public static packed()V
                    .registers 2
                    const-wide v0, -0x00f3efec00000000L
                    return-void
                .end method

                .method public static splitBlock()V
                    .registers 5
                    const-wide v0, 0x00000000ff0c1014L
                    const/16 v4, 0x20
                    if-eqz v1, :shift_color
                    :shift_color
                    shl-long/2addr v0, v4
                    return-void
                .end method

                .method public static overwrittenShift()V
                    .registers 5
                    const-wide v0, 0x00000000ff0c1014L
                    const/16 v4, 0x20
                    add-int v4, v1, v2
                    shl-long/2addr v0, v4
                    return-void
                .end method
            """.trimIndent(),
        )
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("color-index"), configuredMaxBytes = 1)
        try {
            val search = ColorSearch(DexRepository(resolver, maxCachedApks = 1, persistentIndex = store), ResolveResource())
            val result = search.search(ColorSearch.Request(apk.toString(), "#0C1014"))
            assertEquals("#FF0C1014", result.argb)
            assertEquals(1, result.occurrences.getValue("narrow_int").size)
            assertEquals(3, result.occurrences.getValue("wide_raw").size)
            assertEquals(1, result.occurrences.getValue("compose_packed_srgb").size)
            assertEquals(1, result.occurrences.getValue("compose_build_pattern").size)
            assertEquals(1, result.occurrences.getValue("const_string").size)
            assertEquals(1, result.occurrences.getValue("array_payload").size)
            val pattern = result.occurrences.getValue("compose_build_pattern").single()
            assertEquals("CONST_WIDE", pattern.opcode)
            assertEquals("SHL_LONG/2ADDR", pattern.relatedOpcode)
            assertEquals("Lcolor/Target;->shade:J", pattern.storeTarget)
            assertTrue(result.occurrences.values.all { it.none { hit -> hit.classDescriptor.isEmpty() } })
            assertFalse(result.resourcesTruncated.values.any { it })
        } finally {
            store.close()
        }
    }

    @Test
    fun colorParserAcceptsRgbArgbAndArgbHexForms() {
        assertEquals(0xff0c1014.toInt(), ColorSearch.parseColor("#0C1014"))
        assertEquals(0xff0c1014.toInt(), ColorSearch.parseColor("#FF0C1014"))
        assertEquals(0xff0c1014.toInt(), ColorSearch.parseColor("0xff0c1014"))
    }

    @Test
    fun realInstagramResourceTableContainsExpectedColorAndConfigRecordsWhenAvailable() {
        val apk = Path.of("/Volumes/realme/Dev/piko-ig-lite/apks/449.0.0.52.84.apk")
        if (!Files.isRegularFile(apk)) return

        val resources = ResolveResource()
        try {
            val matches = resources.searchResolvedValues(apk.toString(), "#FF0C1014", type = "color")
            assertTrue(matches.any { it.name == "igds_prism_black" && it.configuration == "()" })
        } finally {
            resources.clearCache()
        }
    }

    @Test
    fun resourceColorLookupResolvesAliasesAndStyleItemReferences() {
        val apk = Path.of("/Volumes/realme/Dev/piko-ig-lite/apks/449.0.0.52.84.apk")
        if (!Files.isRegularFile(apk)) return
        val module = com.reandroid.apk.ApkModule.loadApkFile(apk.toFile())
        val resources = ResolveResource()
        try {
            val table = module.tableBlock!!
            val aliasedColor = table.resources.asSequence()
                .filter { it.type == "color" }
                .flatMap { resource ->
                    resource.iterator().asSequence().mapNotNull { entry ->
                        if (entry.valueType?.isReference != true) return@mapNotNull null
                        val resolved = entry.valueAsReference?.resolveReference()?.get()?.valueAsColor ?: return@mapNotNull null
                        Triple(resource.name, entry.resConfig.qualifiers.takeIf(String::isNotEmpty) ?: "default", resolved.intValue())
                    }
                }
                .firstOrNull()
            assertNotNull(aliasedColor, "Instagram fixture should contain a color resource alias")
            val aliasMatches = resources.searchResolvedValues(
                apk.toString(),
                ColorSearch.formatColor(aliasedColor.third),
                type = "color",
            )
            assertTrue(aliasMatches.any { it.name == aliasedColor.first && it.configuration == "(${aliasedColor.second.takeIf { it != "default" }.orEmpty()})" })

            val rawTargetColor = table.getResource(2131099676)?.get()?.valueAsColor?.intValue()
            assertNotNull(rawTargetColor, "the known style reference should point to a color resource")
            val targetColor = 0xff000000.toInt() or (rawTargetColor and 0x00ffffff)
            val styleMatches = resources.searchResolvedValues(
                apk.toString(),
                ColorSearch.formatColor(targetColor),
                type = "style",
                includeStyleItems = true,
            )
            assertTrue(
                styleMatches.any { it.name == "ActionBarButtonIndigoText" && it.attribute == "textColor" },
                "style matches=$styleMatches target=#${targetColor.toUInt().toString(16)}",
            )
        } finally {
            resources.clearCache()
            module.close()
        }
    }

    private fun createFixtureApk(name: String, smali: String): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve(name))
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
