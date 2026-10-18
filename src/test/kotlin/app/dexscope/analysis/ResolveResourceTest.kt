package app.dexscope.analysis

import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

class ResolveResourceTest {
    @Test
    fun parsesPackedLayoutXmlReferencesIntoBundleLocation() {
        val info = ResolveResource().parseLayoutBundleReference("L|B9210|5C4|B7A6")

        assertEquals("assets/layouts.bin.xz", info?.bundleAsset)
        assertEquals("Android binary XML", info?.payloadFormat)
        assertEquals("0xB9210", info?.offset)
        assertEquals("0x5C4", info?.size)
        assertEquals("0xB7A6", info?.crc16)
        assertNull(ResolveResource().parseLayoutBundleReference("res/layout/example.xml"))
    }

    @Test
    fun instagram449ResourceAcceptanceChecksWhenApkIsProvided() {
        val apk = System.getenv("DEXSCOPE_TEST_APK")
            ?: System.getProperty("dexscope.test.apk")
        assumeTrue(!apk.isNullOrBlank(), "Set DEXSCOPE_TEST_APK to run the real-APK resource checks")

        val resolver = ResolveResource()
        try {
            val color = resolver.inspectValues(ResolveResource.ValuesRequest(apk!!, "color/igds_prism_black"))
                .resources.single()
            assertEquals("#ff0c1014", color.configurations.single().value)

            val alias = resolver.inspectValues(ResolveResource.ValuesRequest(apk, "color/checkbox_checked_enabled"))
                .resources.single().configurations.first { it.configuration == "()" }
            assertEquals("@color/igds_prism_black", alias.reference)
            assertEquals("#ff0c1014", alias.resolvedValue)

            val style = resolver.inspectValues(
                ResolveResource.ValuesRequest(apk, "style/IgdsPrismGrayOverrides"),
            ).resources.single()
            assertEquals(
                mapOf("()" to "IgdsPrismGrayOverridesLight", "(night)" to "IgdsPrismGrayOverridesDark"),
                style.configurations.associate { it.configuration to it.parent },
            )

            val flattened = resolver.inspectValues(
                ResolveResource.ValuesRequest(apk, "style/IgdsPrismGrayOverrides", flattenStyle = true),
            ).resources.single()
            assertTrue(flattened.configurations.flatMap { it.items }.any { it.name == "igds_color_primary_background" })

            val references = resolver.findReferences(apk, "color/igds_prism_black")
            assertTrue(references.references.any { it.sourceName == "color/checkbox_checked_enabled" })
            assertTrue(references.references.any { it.sourceName == "color/material_selected_track" })
            assertTrue(
                references.references.any {
                    it.sourceName == "style/IgdsPrismSemanticColorsExperimentDark" &&
                        it.location.contains("igds_color_primary_background")
                },
            )

            val matches = resolver.searchResolvedValues(apk, "#ff0c1014")
            assertTrue(matches.any { it.name == "igds_prism_black" && it.configuration == "()" })
            assertTrue(matches.any { it.name == "sticker_tray_refresh_text" && it.configuration == "()" })
            assertTrue(matches.any { it.name == "meta_ai_fullscreen_primary_background" && it.configuration == "(night)" })

            val layout = resolver.inspectValues(
                ResolveResource.ValuesRequest(apk, "layout/ac_transition_second_level_top_banner"),
            ).resources.single().configurations.single()
            val fileEncoding = assertNotNull(layout.fileEncoding)
            assertEquals("assets/layouts.bin.xz", fileEncoding.bundleAsset)
            assertEquals("0xB9210", fileEncoding.offset)
            assertEquals("0x5C4", fileEncoding.size)
        } finally {
            resolver.clearCache()
        }
    }
}
