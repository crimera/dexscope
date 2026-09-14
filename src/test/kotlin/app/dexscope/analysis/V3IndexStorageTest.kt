package app.dexscope.analysis

import com.android.tools.smali.smali.Main as SmaliMain
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Comparator
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class V3IndexStorageTest {
    @TempDir
    lateinit var temporaryRoot: Path

    @Test
    fun integerPoolUsesSigned64BitCanonicalValues() {
        val wide = 0x1_0000_0000L
        val negative = -0x1_0000_0001L

        assertEquals(wide, V3PoolCodec.integerValue(V3PoolCodec.integer(wide).bytes))
        assertEquals(negative, V3PoolCodec.integerValue(V3PoolCodec.integer(negative).bytes))
        assertEquals(wide, V3PoolCodec.canonicalInteger("0x100000000"))
        assertEquals(-1L, V3PoolCodec.canonicalInteger("0xffffffff"))
        assertEquals(-1L, V3PoolCodec.canonicalInteger("0xffffffffffffffff"))
        assertEquals("0x0000000100000000", V3PoolCodec.canonicalIntegerText(wide))
    }

    @Test
    fun tempDirectoryAliasIsResolvedWithoutRejectingNormalSystemTempPaths() {
        val tempParent = Path.of(System.getProperty("java.io.tmpdir")).toAbsolutePath().normalize()
        val aliasedRoot = Files.createTempDirectory(tempParent, "dexscope-v3-root-")
        var store: SqliteIndexStore? = null
        try {
            store = SqliteIndexStore(ApkPathResolver(temporaryRoot), aliasedRoot, configuredMaxBytes = 8L * 1024L * 1024L)
            store.stats()
            assertTrue(Files.isRegularFile(aliasedRoot.resolve("v3/usage.sqlite"), LinkOption.NOFOLLOW_LINKS))
        } finally {
            store?.close()
            Files.walk(aliasedRoot).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }

    @Test
    fun cacheInventoryRejectsMoreThanTheBoundedEntryLimit() {
        val indexHome = temporaryRoot.resolve("entry-limit-index")
        val store = SqliteIndexStore(ApkPathResolver(temporaryRoot), indexHome, configuredMaxBytes = 32L * 1024L * 1024L)
        try {
            store.stats()
            val hostileDirectory = indexHome.resolve("v3/hostile")
            Files.createDirectory(hostileDirectory)
            repeat(MAX_CACHE_ENTRIES + 1) { index ->
                Files.createFile(hostileDirectory.resolve("tiny-$index"))
            }

            listOf(
                { store.stats() },
                { store.gc(dryRun = true, legacy = false, staleTemp = false) },
            ).forEach { operation ->
                val failure = assertFailsWith<DexAnalysisFailure> { operation() }
                assertEquals("INDEX_CACHE_TOO_MANY_ENTRIES", failure.code)
                assertTrue((failure.message ?: "").length <= 200)
                assertTrue((failure.recovery).length <= 200)
            }
            assertTrue(Files.isRegularFile(hostileDirectory.resolve("tiny-$MAX_CACHE_ENTRIES"), LinkOption.NOFOLLOW_LINKS))
        } finally {
            store.close()
        }
    }

    @Test
    fun symlinkedV3DirectoryComponentIsRejectedWithoutWritingThroughIt() {
        val indexHome = temporaryRoot.resolve("symlink-parent-index")
        val v3Root = Files.createDirectories(indexHome.resolve("v3"))
        val outside = Files.createDirectories(temporaryRoot.resolve("outside-v3"))
        val staging = v3Root.resolve("staging")
        try {
            Files.createSymbolicLink(staging, outside)
        } catch (_: UnsupportedOperationException) {
            return
        } catch (_: java.nio.file.FileSystemException) {
            return
        }

        val store = SqliteIndexStore(ApkPathResolver(temporaryRoot), indexHome, configuredMaxBytes = 8L * 1024L * 1024L)
        try {
            val failure = assertFailsWith<java.io.IOException> { store.stats() }
            assertTrue(failure.message.orEmpty().contains("symlink", ignoreCase = true))
            assertFalse(Files.exists(outside.resolve("usage.sqlite"), LinkOption.NOFOLLOW_LINKS))
        } finally {
            store.close()
        }
    }

    @Test
    fun legacyGcDoesNotDeleteHashNamedNonLegacyFiles() {
        val indexHome = temporaryRoot.resolve("legacy-name-index")
        val store = SqliteIndexStore(ApkPathResolver(temporaryRoot), indexHome, configuredMaxBytes = 8L * 1024L * 1024L)
        val path = indexHome.resolve("v3/${"a".repeat(64)}-v2-class_headers.db")
        try {
            store.stats()
            Files.writeString(path, "not a legacy SQLite database")
            store.gc(dryRun = false, legacy = true, staleTemp = true)
            assertTrue(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        } finally {
            store.close()
        }
    }

    @Test
    fun v3SqliteUsesDeleteJournalAndMemoryTempStore() {
        val database = temporaryRoot.resolve("journal-mode.sqlite")
        V3Sqlite.open(database, false).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeUpdate("CREATE TABLE sample(value TEXT)")
                statement.executeUpdate("INSERT INTO sample(value) VALUES ('bounded')")
                statement.executeQuery("PRAGMA journal_mode").use { rows ->
                    assertTrue(rows.next())
                    assertTrue(rows.getString(1).equals("delete", ignoreCase = true))
                }
                statement.executeQuery("PRAGMA temp_store").use { rows ->
                    assertTrue(rows.next())
                    assertEquals(2, rows.getInt(1))
                }
            }
        }
        V3Sqlite.open(database, true).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeQuery("PRAGMA journal_mode").use { rows ->
                    assertTrue(rows.next())
                    assertTrue(rows.getString(1).equals("delete", ignoreCase = true))
                }
            }
        }
        listOf("-journal", "-wal", "-shm", ".sqlite-journal", ".sqlite-wal", ".sqlite-shm").forEach { suffix ->
            assertFalse(Files.exists(database.resolveSibling(database.fileName.toString() + suffix), LinkOption.NOFOLLOW_LINKS))
        }
    }

    @Test
    fun apkSymlinksAreRejectedBeforeColdOrWarmResolution() {
        val target = Files.writeString(temporaryRoot.resolve("target.apk"), "not-an-apk")
        val link = temporaryRoot.resolve("link.apk")
        try {
            Files.createSymbolicLink(link, target.fileName)
        } catch (_: UnsupportedOperationException) {
            return
        } catch (_: java.nio.file.FileSystemException) {
            return
        }

        val failure = assertFailsWith<DexAnalysisFailure> {
            ApkPathResolver(temporaryRoot).resolve(link.toString())
        }
        assertEquals("APK_NOT_FOUND", failure.code)
    }

    @Test
    fun bundleSymlinksAreRejectedBeforeWarmReads() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-bundle-link"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("bundle-link-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            val identity = store.scopeIdentity(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS)
            val bundles = Files.createDirectories(indexHome.resolve("v3/bundles"))
            val outside = Files.createDirectories(temporaryRoot.resolve("outside-bundle"))
            try {
                Files.createSymbolicLink(bundles.resolve(identity.sha256), outside)
            } catch (_: UnsupportedOperationException) {
                return
            } catch (_: java.nio.file.FileSystemException) {
                return
            }
            assertEquals(null, store.tryOpenCompletedScope(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS) { "warm" })
        } finally {
            store.close()
        }
    }

    @Test
    fun gcRemovesReservationOwnedByDeadProcessIdentity() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-reservation"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("reservation-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            store.stats()
            V3Sqlite.open(indexHome.resolve("v3/usage.sqlite"), false).use { connection ->
                connection.prepareStatement(
                    "INSERT INTO reservations(build_id, content_sha256, phase, owner_identity, estimated_bytes, actual_bytes, heartbeat_epoch_ms, expires_epoch_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ).use { statement ->
                    statement.setString(1, "dead-build")
                    statement.setString(2, "0".repeat(64))
                    statement.setString(3, "pool")
                    statement.setString(4, "${ProcessHandle.current().pid()}@1")
                    statement.setLong(5, 16L * 1024L * 1024L)
                    statement.setLong(6, 512L)
                    statement.setLong(7, System.currentTimeMillis())
                    statement.setLong(8, Long.MAX_VALUE)
                    statement.executeUpdate()
                }
            }

            val before = store.stats()
            assertEquals(16L * 1024L * 1024L, (before["reserved_bytes"] as Number).toLong())
            assertEquals(1, (before["active_builds"] as Number).toInt())

            store.gc(dryRun = false, legacy = false, staleTemp = true)

            val after = store.stats()
            assertEquals(0L, (after["reserved_bytes"] as Number).toLong(), after.toString())
            assertEquals(0, (after["active_builds"] as Number).toInt(), after.toString())
            assertTrue((after["reservations"] as List<*>).isEmpty(), after.toString())
        } finally {
            store.close()
        }
    }

    @Test
    fun explicitPrewarmRefusesAQuotaThatCannotHoldItsReservation() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-quota-refusal"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("quota-refusal-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 1L)
        try {
            val failure = assertFailsWith<DexAnalysisFailure> {
                store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            }
            assertEquals("INDEX_QUOTA_EXCEEDED", failure.code)
            assertTrue(Files.isDirectory(indexHome.resolve("v3/staging"), LinkOption.NOFOLLOW_LINKS))
            assertTrue(
                Files.list(indexHome.resolve("v3/bundles")).use { stream -> stream.noneMatch { Files.isDirectory(it) } },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun generatedOversizedDexFixtureFailsClosedBeforePublishingACompleteIndex() {
        val apk = createOversizedFixtureApk()
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("oversized-input-index")
        val limits = V3InputLimits(
            maxDexEntries = 1,
            maxClasses = 2,
            maxMethods = 32,
            maxFields = 32,
            maxMethodsPerClass = 8,
            maxFieldsPerClass = 8,
            maxInterfacesPerClass = 8,
            maxInstructionsPerMethod = 128,
            maxDebugItemsPerMethod = 128,
            maxArrayElements = 128,
            maxRunFiles = 8,
            maxPostingFacts = 1_000L,
            maxPoolValues = 1_000L,
        )
        val store = SqliteIndexStore(
            resolver,
            indexHome,
            configuredMaxBytes = 128L * 1024L * 1024L,
            inputLimits = limits,
        )
        try {
            val failure = assertFailsWith<DexAnalysisFailure> {
                store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            }
            assertEquals("INDEX_INPUT_TOO_LARGE", failure.code)
            assertFalse(failure.retryable)
            assertEquals("classes", failure.diagnostics?.get("limit"))
            assertTrue(
                Files.list(indexHome.resolve("v3/bundles")).use { stream ->
                    stream.noneMatch { Files.isDirectory(it, LinkOption.NOFOLLOW_LINKS) }
                },
            )
            assertTrue(
                Files.list(indexHome.resolve("v3/staging")).use { stream ->
                    stream.noneMatch { Files.isDirectory(it, LinkOption.NOFOLLOW_LINKS) }
                },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun gcUnlinksSymlinkEntriesWhenRemovingInvalidBundle() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-gc-link"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("gc-link-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            val bundle = Files.list(indexHome.resolve("v3/bundles")).use { stream ->
                stream.filter { Files.isDirectory(it) }.findFirst().orElseThrow()
            }
            val pool = bundle.resolve("pool.bin")
            val target = temporaryRoot.resolve("gc-link-pool-copy.bin")
            Files.copy(pool, target)
            try {
                Files.delete(pool)
                Files.createSymbolicLink(pool, target)
            } catch (_: UnsupportedOperationException) {
                return
            } catch (_: java.nio.file.FileSystemException) {
                return
            }

            val result = store.gc(dryRun = false, legacy = false, staleTemp = true)
            assertTrue((result["actions"] as List<*>).isNotEmpty(), result.toString())
            assertFalse(Files.exists(bundle, LinkOption.NOFOLLOW_LINKS))
            assertFalse(Files.exists(pool, LinkOption.NOFOLLOW_LINKS))
            assertTrue(Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS))
        } finally {
            store.close()
        }
    }

    @Test
    fun poolSortsDeduplicatesSupportsPrefixAndVerifiesContent() {
        val runsDirectory = Files.createDirectories(temporaryRoot.resolve("runs"))
        val writer = V3ValueRunWriter(runsDirectory, 128)
        repeat(80) { index ->
            writer.add(V3PoolCodec.text(V3ValueKind.STRING_ANCHOR, "value-${index.toString().padStart(3, '0')}"))
            if (index % 5 == 0) writer.add(V3PoolCodec.text(V3ValueKind.STRING_ANCHOR, "value-${index.toString().padStart(3, '0')}"))
        }
        writer.add(V3PoolCodec.text(V3ValueKind.TYPE_ANCHOR, "Lfixture/Type;"))
        val runs = try {
            writer.finish()
        } finally {
            writer.close()
        }

        val poolPath = temporaryRoot.resolve("pool.bin")
        val indexPath = temporaryRoot.resolve("pool.idx")
        val ngramPath = temporaryRoot.resolve("pool.ngram")
        val count = V3PoolWriter.write(runs, poolPath, indexPath, ngramPath)
        runs.forEach { Files.deleteIfExists(it) }
        Files.deleteIfExists(runsDirectory)

        V3PoolReader(poolPath, indexPath).use { pool ->
            assertEquals(81L, count)
            assertEquals(count, pool.valueCount)
            assertTrue(pool.verifyContentHash())
            val valueId = pool.findExact(V3PoolCodec.text(V3ValueKind.STRING_ANCHOR, "value-007"))
            assertNotNull(valueId)
            assertEquals("value-007", pool.text(valueId))
            val prefixIds = pool.prefixValues(V3ValueKind.STRING_ANCHOR, "value-07".toByteArray())
            assertEquals(10, prefixIds.size)
            assertTrue(prefixIds.all { pool.text(it).startsWith("value-07") })
            assertTrue(pool.values(V3ValueKind.STRING_ANCHOR) { it.contentEquals("value-079".toByteArray()) }.size == 1)
            assertFalse(pool.values(V3ValueKind.STRING_ANCHOR) { it.contentEquals("value-999".toByteArray()) }.isNotEmpty())
        }
    }

    @Test
    fun tinyApkBuildsV3ScopesAndWarmReadersMatchColdResults() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture"))
        val resolver = ApkPathResolver(temporaryRoot)

        val coldHome = temporaryRoot.resolve("cold-index")
        val coldStore = SqliteIndexStore(resolver, coldHome, configuredMaxBytes = 1L)
        val coldRepository = DexRepository(resolver, 1, coldStore)
        val coldClasses: SearchClasses.Response
        val coldAnchors: SearchAnchors.Page
        val coldIntegerAnchors: SearchAnchors.Page
        val coldReferences: FindReferences.Response
        try {
            coldClasses = SearchClasses(coldRepository).search(
                SearchClasses.Request(apk.toString(), query = "fixture.Target", matchMode = SearchClasses.MatchMode.EXACT, limit = 10),
            )
            coldAnchors = SearchAnchors(coldRepository).search(
                SearchAnchors.Request(apk.toString(), SearchAnchors.Kind.STRING, "needle", null, 10, 0),
            )
            coldIntegerAnchors = SearchAnchors(coldRepository).search(
                SearchAnchors.Request(apk.toString(), SearchAnchors.Kind.INTEGER, "42", null, 10, 0),
            )
            coldReferences = FindReferences(coldRepository).find(
                FindReferences.Request(
                    apk = apk.toString(),
                    target = "Lfixture/Helper;->consume(I)V",
                    direction = FindReferences.Direction.INCOMING,
                    kind = FindReferences.Kind.METHOD,
                    limit = 10,
                ),
            )
        } finally {
            coldRepository.persistentIndex.close()
        }

        val warmHome = temporaryRoot.resolve("warm-index")
        val warmStore = SqliteIndexStore(resolver, warmHome, configuredMaxBytes = 128L * 1024L * 1024L)
        val remainingScopes = listOf(
            SqliteIndexStore.Scope.ANCHORS_STRING,
            SqliteIndexStore.Scope.ANCHORS_TYPE,
            SqliteIndexStore.Scope.ANCHORS_METHOD,
            SqliteIndexStore.Scope.ANCHORS_INTEGER,
            SqliteIndexStore.Scope.REFERENCES_ALL,
        )
        try {
            val classHeaderBuilds = warmStore.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            assertTrue(classHeaderBuilds.all { it.status == "published" || it.status == "duplicate" })
            val headerBeforeExtension = warmStore.verify(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS)
            assertEquals(true, headerBeforeExtension["ok"], headerBeforeExtension.toString())

            val classMemberBuilds = warmStore.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_MEMBERS))
            assertTrue(classMemberBuilds.all { it.status == "published" || it.status == "duplicate" })
            val headerAfterExtension = warmStore.verify(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS)
            assertEquals(true, headerAfterExtension["ok"], headerAfterExtension.toString())
            val memberAfterExtension = warmStore.verify(apk.toString(), SqliteIndexStore.Scope.CLASS_MEMBERS)
            assertEquals(true, memberAfterExtension["ok"], memberAfterExtension.toString())

            val builds = warmStore.prewarm(apk.toString(), remainingScopes)
            assertTrue(builds.all { it.status == "published" || it.status == "duplicate" })
            assertTrue(Files.isDirectory(warmHome.resolve("v3/bundles")))
            val verification = warmStore.verify(apk.toString(), SqliteIndexStore.Scope.REFERENCES_ALL)
            assertEquals(true, verification["ok"], verification.toString())

            val warmRepository = DexRepository(resolver, 1, warmStore)
            val warmClasses = SearchClasses(warmRepository).search(
                SearchClasses.Request(apk.toString(), query = "fixture.Target", matchMode = SearchClasses.MatchMode.EXACT, limit = 10),
            )
            val warmAnchors = SearchAnchors(warmRepository).search(
                SearchAnchors.Request(apk.toString(), SearchAnchors.Kind.STRING, "needle", null, 10, 0),
            )
            val warmIntegerAnchors = SearchAnchors(warmRepository).search(
                SearchAnchors.Request(apk.toString(), SearchAnchors.Kind.INTEGER, "42", null, 10, 0),
            )
            val warmReferences = FindReferences(warmRepository).find(
                FindReferences.Request(
                    apk = apk.toString(),
                    target = "Lfixture/Helper;->consume(I)V",
                    direction = FindReferences.Direction.INCOMING,
                    kind = FindReferences.Kind.METHOD,
                    limit = 10,
                ),
            )
            assertEquals(coldClasses.classes, warmClasses.classes)
            assertEquals(coldClasses.pagination, warmClasses.pagination)
            assertEquals(coldAnchors, warmAnchors)
            assertEquals(coldIntegerAnchors.matches.map(::compactAnchor), warmIntegerAnchors.matches.map(::compactAnchor))
            assertEquals(coldReferences.references.map { it.toCompact() }, warmReferences.references.map { it.toCompact() })
            assertEquals(coldReferences.pagination, warmReferences.pagination)
        } finally {
            warmStore.close()
        }
    }

    @Test
    fun referenceKindsFiltersAndOutgoingReaderAreWired() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-kinds"))
        val resolver = ApkPathResolver(temporaryRoot)
        val store = SqliteIndexStore(resolver, temporaryRoot.resolve("index-kinds"), configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.REFERENCES_ALL))
            val repository = DexRepository(resolver, 1, store)
            val find = FindReferences(repository)

            val field = find.find(
                FindReferences.Request(apk.toString(), "Lfixture/Target;->count:I", kind = FindReferences.Kind.FIELD, limit = 10),
            )
            assertTrue(field.references.isNotEmpty())
            assertTrue(field.references.all { it.referenceKind == ReferenceKind.FIELD })

            val type = find.find(
                FindReferences.Request(apk.toString(), "Lfixture/Helper;", kind = FindReferences.Kind.TYPE, limit = 10),
            )
            assertTrue(type.references.isNotEmpty())
            assertTrue(type.references.all { it.referenceKind == ReferenceKind.TYPE })

            val all = find.find(
                FindReferences.Request(apk.toString(), "Lfixture/Helper;", kind = FindReferences.Kind.ALL, limit = 10),
            )
            assertTrue(all.references.any { it.referenceKind == ReferenceKind.TYPE })
            assertTrue(all.references.any { it.referenceKind == ReferenceKind.METHOD })

            val outgoing = find.find(
                FindReferences.Request(
                    apk = apk.toString(),
                    target = "Lfixture/Target;->target()Ljava/lang/Object;",
                    direction = FindReferences.Direction.OUTGOING,
                    kind = FindReferences.Kind.AUTO,
                    limit = 10,
                ),
            )
            assertTrue(outgoing.references.any { it.referenceKind == ReferenceKind.FIELD })
            assertTrue(outgoing.references.any { it.referenceKind == ReferenceKind.METHOD })
            assertTrue(outgoing.references.any { it.referenceKind == ReferenceKind.TYPE })
            assertTrue(outgoing.references.zipWithNext().all { (left, right) -> left.codeOffset <= right.codeOffset })

            val outgoingMethodPrefix = find.find(
                FindReferences.Request(
                    apk = apk.toString(),
                    target = "Lfixture/Target;->target",
                    direction = FindReferences.Direction.OUTGOING,
                    kind = FindReferences.Kind.AUTO,
                    limit = 10,
                ),
            )
            assertEquals(outgoing.references.map { it.toCompact() }, outgoingMethodPrefix.references.map { it.toCompact() })
            assertEquals(outgoing.pagination, outgoingMethodPrefix.pagination)
        } finally {
            store.close()
        }
    }

    @Test
    fun warmReferenceOrderAndFiltersMatchColdForAllAndOutgoingScopes() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-order"))
        val resolver = ApkPathResolver(temporaryRoot)
        val warmStore = SqliteIndexStore(resolver, temporaryRoot.resolve("order-warm"), configuredMaxBytes = 128L * 1024L * 1024L)
        val coldStore = SqliteIndexStore(resolver, temporaryRoot.resolve("order-cold"), configuredMaxBytes = 1L)
        try {
            warmStore.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.REFERENCES_ALL))
            val incoming = FindReferences.Request(
                apk = apk.toString(),
                target = "Lfixture/Helper;",
                direction = FindReferences.Direction.INCOMING,
                kind = FindReferences.Kind.ALL,
                opcodeFilter = listOf("invoke", "const_class"),
                packageFilter = "fixture",
                offset = 0,
                limit = 10,
            )
            val outgoing = FindReferences.Request(
                apk = apk.toString(),
                target = "Lfixture/Target;",
                direction = FindReferences.Direction.OUTGOING,
                kind = FindReferences.Kind.AUTO,
                packageFilter = "fixture",
                offset = 0,
                limit = 10,
            )
            val coldRepository = DexRepository(resolver, 1, coldStore)
            val warmRepository = DexRepository(resolver, 1, warmStore)
            val coldFind = FindReferences(coldRepository)
            val warmFind = FindReferences(warmRepository)
            val coldIncoming = coldFind.find(incoming)
            val warmIncoming = warmFind.find(incoming)
            val coldOutgoing = coldFind.find(outgoing)
            val warmOutgoing = warmFind.find(outgoing)
            assertEquals(coldIncoming.references.map { it.toCompact() }, warmIncoming.references.map { it.toCompact() })
            assertEquals(coldIncoming.pagination, warmIncoming.pagination)
            assertEquals(coldOutgoing.references.map { it.toCompact() }, warmOutgoing.references.map { it.toCompact() })
            assertEquals(coldOutgoing.pagination, warmOutgoing.pagination)
        } finally {
            coldStore.close()
            warmStore.close()
        }
    }

    @Test
    fun malformedWarmPostingFallsBackToColdAfterManifestChecksumIsUpdated() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-corrupt"))
        val resolver = ApkPathResolver(temporaryRoot)
        val warmHome = temporaryRoot.resolve("corrupt-index")
        val warmStore = SqliteIndexStore(resolver, warmHome, configuredMaxBytes = 128L * 1024L * 1024L)
        val coldStore = SqliteIndexStore(resolver, temporaryRoot.resolve("corrupt-cold-index"), configuredMaxBytes = 1L)
        try {
            warmStore.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.REFERENCES_ALL))
            val bundle = Files.list(warmHome.resolve("v3/bundles")).use { stream ->
                stream.filter { Files.isDirectory(it) }.findFirst().orElseThrow()
            }
            val shard = bundle.resolve("shards/references_method.sqlite")
            V3Sqlite.open(shard, false).use { connection ->
                connection.prepareStatement("SELECT rowid FROM posting_blocks WHERE row_count > 0 LIMIT 1").use { select ->
                    select.executeQuery().use { rows ->
                        assertTrue(rows.next(), "fixture must contain a method posting")
                        val rowId = rows.getLong(1)
                        connection.prepareStatement("UPDATE posting_blocks SET payload = ? WHERE rowid = ?").use { update ->
                            update.setBytes(1, byteArrayOf(0x80.toByte()))
                            update.setLong(2, rowId)
                            assertEquals(1, update.executeUpdate())
                        }
                    }
                }
            }

            // Keep the manifest internally consistent so the test exercises
            // the reader's packed-payload failure path, not only checksum
            // rejection.
            val mapper = ObjectMapper()
            val manifestPath = bundle.resolve("manifest.json")
            val manifest = mapper.readTree(Files.readAllBytes(manifestPath))
            val file = manifest["files"]["shards/references_method.sqlite"] as ObjectNode
            file.put("bytes", Files.size(shard))
            file.put("sha256", v3Sha256(shard))
            Files.write(manifestPath, mapper.writeValueAsBytes(manifest))

            val request = FindReferences.Request(
                apk = apk.toString(),
                target = "Lfixture/Helper;->consume(I)V",
                direction = FindReferences.Direction.INCOMING,
                kind = FindReferences.Kind.METHOD,
                limit = 10,
            )
            val coldRepository = DexRepository(resolver, 1, coldStore)
            val expected = FindReferences(coldRepository).find(request)
            val warmRepository = DexRepository(resolver, 1, warmStore)
            val actual = FindReferences(warmRepository).find(request)
            assertEquals(expected.references.map { it.toCompact() }, actual.references.map { it.toCompact() })
            assertEquals(expected.pagination, actual.pagination)
        } finally {
            coldStore.close()
            warmStore.close()
        }
    }

    @Test
    fun duplicateManifestKeysAreRejectedAsCorruptCacheMetadata() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-duplicate-manifest"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("duplicate-manifest-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            val bundle = Files.list(indexHome.resolve("v3/bundles")).use { stream ->
                stream.filter { Files.isDirectory(it) }.findFirst().orElseThrow()
            }
            val manifestPath = bundle.resolve("manifest.json")
            val manifest = Files.readString(manifestPath)
            assertTrue(manifest.endsWith("}"), "fixture manifest must be a JSON object")
            Files.writeString(manifestPath, manifest.removeSuffix("}") + ",\"state\":\"COMPLETE\"}")

            assertEquals(
                null,
                store.tryOpenCompletedScope(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS) { "warm" },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun immutableBundleMutationIsRejectedAfterAnEarlierWarmValidation() {
        val apk = createFixtureApk(temporaryRoot.resolve("fixture-mutated-bundle"))
        val resolver = ApkPathResolver(temporaryRoot)
        val indexHome = temporaryRoot.resolve("mutated-bundle-index")
        val store = SqliteIndexStore(resolver, indexHome, configuredMaxBytes = 128L * 1024L * 1024L)
        try {
            store.prewarm(apk.toString(), listOf(SqliteIndexStore.Scope.CLASS_HEADERS))
            assertEquals(
                "warm",
                store.tryOpenCompletedScope(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS) { "warm" },
            )

            val bundle = Files.list(indexHome.resolve("v3/bundles")).use { stream ->
                stream.filter { Files.isDirectory(it) }.findFirst().orElseThrow()
            }
            val pool = bundle.resolve("pool.bin")
            val bytes = Files.readAllBytes(pool)
            assertTrue(bytes.size > V3PoolCodec.HEADER_BYTES, "fixture pool must contain records")
            bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 1).toByte()
            Files.write(pool, bytes)

            assertEquals(
                null,
                store.tryOpenCompletedScope(apk.toString(), SqliteIndexStore.Scope.CLASS_HEADERS) { "warm" },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun gcRemovesOnlyRecognizedStaleArtifactsAndReportsBytes(@TempDir isolated: Path) {
        val resolver = ApkPathResolver(isolated)
        val store = SqliteIndexStore(resolver, isolated.resolve("index"), configuredMaxBytes = 32L * 1024L * 1024L)
        try {
            val staging = isolated.resolve("index/v3/staging/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-old.tmp")
            Files.createDirectories(staging)
            Files.writeString(staging.resolve("values-0.run"), "stale")
            val unknown = isolated.resolve("index/v3/unknown.bin")
            Files.writeString(unknown, "keep")
            val dryRun = store.gc(dryRun = true, legacy = false, staleTemp = true)
            assertTrue((dryRun["actions"] as List<*>).isNotEmpty())
            assertTrue(Files.exists(staging))
            val result = store.gc(dryRun = false, legacy = false, staleTemp = true)
            assertFalse(Files.exists(staging))
            assertTrue((result["reclaimed_bytes"] as Number).toLong() >= 5L)
            assertTrue((result["unknown_files"] as List<*>).contains(unknown.toString()))
            assertTrue(Files.exists(unknown))
        } finally {
            store.close()
        }
    }

    private fun createFixtureApk(directory: Path): Path {
        Files.createDirectories(directory)
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        Files.writeString(smaliDirectory.resolve("Target.smali"), TARGET_SMALI)
        Files.writeString(smaliDirectory.resolve("Helper.smali"), HELPER_SMALI)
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

    private fun createOversizedFixtureApk(): Path {
        val directory = Files.createDirectories(temporaryRoot.resolve("oversized-fixture"))
        val smaliDirectory = Files.createDirectories(directory.resolve("smali"))
        repeat(3) { index ->
            Files.writeString(
                smaliDirectory.resolve("Class$index.smali"),
                """
                    .class public Loversized/Class$index;
                    .super Ljava/lang/Object;

                    .method public static value()I
                        .registers 1
                        const/4 v0, 0x1
                        return v0
                    .end method
                """.trimIndent(),
            )
        }
        val dex = directory.resolve("classes.dex")
        SmaliMain.main(arrayOf("assemble", "-o", dex.toString(), smaliDirectory.toString()))
        assertTrue(Files.isRegularFile(dex), "smali did not create a DEX fixture")
        val apk = directory.resolve("oversized.apk")
        ZipOutputStream(Files.newOutputStream(apk)).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            Files.newInputStream(dex).use { input -> input.copyTo(zip) }
            zip.closeEntry()
        }
        return apk
    }

    private fun compactAnchor(match: SearchAnchors.Match): String =
        "${match.classDescriptor}->${match.method} @ 0x${match.codeOffset.toString(16)} ${match.opcode}"

    private companion object {
        val TARGET_SMALI = """
.class public Lfixture/Target;
.super Ljava/lang/Object;
.source "Target.smali"
.implements Ljava/io/Serializable;

.field public static count:I = 0x2a
.field public name:Ljava/lang/String;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static target()Ljava/lang/Object;
    .registers 2
    .line 10
    const-string v0, "needle"
    .line 11
    const/16 v1, 0x2a
    .line 12
    sget v1, Lfixture/Target;->count:I
    .line 13
    invoke-static {v1}, Lfixture/Helper;->consume(I)V
    .line 14
    const-class v0, Lfixture/Helper;
    .line 15
    return-object v0
.end method
""".trimIndent()

        val HELPER_SMALI = """
.class public Lfixture/Helper;
.super Ljava/lang/Object;
.source "Helper.smali"

.method public static consume(I)V
    .registers 1
    return-void
.end method
""".trimIndent()
    }
}
