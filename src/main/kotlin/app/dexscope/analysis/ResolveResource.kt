package app.dexscope.analysis

import com.reandroid.apk.ApkModule
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.ResXmlAttribute
import com.reandroid.arsc.model.ResourceEntry
import com.reandroid.arsc.value.Entry
import com.reandroid.arsc.value.ResConfig
import com.reandroid.arsc.value.ValueItem
import com.reandroid.arsc.value.ValueType
import com.reandroid.arsc.value.style.StyleBag
import com.reandroid.arsc.value.style.StyleBagItem
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.Path
import java.util.LinkedHashMap
import java.util.Locale
import java.util.regex.PatternSyntaxException

internal data class ColorResourceValue(
    val id: String,
    val packageName: String,
    val name: String,
    val config: String,
    val value: String,
)

internal data class ColorStyleValue(
    val packageName: String,
    val style: String,
    val attribute: String,
    val config: String,
    val value: String,
)

internal data class ColorResourceMatches(
    val colors: List<ColorResourceValue>,
    val styles: List<ColorStyleValue>,
)

/**
 * Resolves Android resources from the binary resources.arsc table in an APK.
 *
 * ARSCLib keeps resource values and configurations behind [ResourceEntry], so
 * this class can resolve names, IDs, and visible text without extracting the
 * APK or consulting decompiled resource files.
 */
class ResolveResource(
    private val apkPathResolver: ApkPathResolver = ApkPathResolver(),
    private val maxCachedApks: Int = configuredMaxCachedApks(),
) {
    /** Compatibility for callers that already share a [DexRepository] resolver. */
    constructor(
        dexRepository: DexRepository,
        maxCachedApks: Int = configuredMaxCachedApks(),
    ) : this(dexRepository.apkPathResolver, maxCachedApks)

    companion object {
        const val DEFAULT_LIMIT = 25
        const val MAX_LIMIT = 100
        const val DEFAULT_BY = "auto"
        const val DEFAULT_MATCH_MODE = "contains"
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val UINT32_MAX = 0xffff_ffffL
        private val AUTO_ID_PATTERN = Regex("(?i)^(?:0x[0-9a-f]{1,8}|[0-9a-f]{8})$")
        private val AUTO_NAME_PATTERN = Regex("^[a-zA-Z0-9_.]+$")
        private val LAYOUT_BUNDLE_REFERENCE = Regex("(?i)^L\\|([0-9a-f]+)\\|([0-9a-f]+)\\|([0-9a-f]+)$")
    }

    enum class By(val wireName: String) {
        AUTO("auto"),
        VALUE("value"),
        NAME("name"),
        ID("id"),
    }

    enum class MatchMode(val wireName: String) {
        CONTAINS("contains"),
        EXACT("exact"),
        PREFIX("prefix"),
        REGEX("regex"),
    }

    data class Request(
        val apk: String,
        val query: String,
        val by: By = By.AUTO,
        val matchMode: MatchMode = MatchMode.CONTAINS,
        val type: String? = null,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class BatchRequest(
        val apk: String,
        val queries: List<String>,
        val by: By = By.AUTO,
        val matchMode: MatchMode = MatchMode.EXACT,
        val type: String? = null,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class Resource(
        val hexId: String,
        val id: Int,
        val type: String,
        val name: String,
        val packageName: String,
        val values: List<String>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hex_id" to hexId,
            "id" to id,
            "type" to type,
            "name" to name,
            "package" to packageName,
            "values" to values,
        )
    }

    data class Result(
        val query: String,
        val by: By,
        val matchMode: MatchMode,
        val resources: List<Resource>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "query" to query,
            "by" to by.wireName,
            "match_mode" to matchMode.wireName,
            "resources" to resources.map { it.toMap() },
        )
    }

    data class BatchResult(
        val apk: String,
        val results: List<Resource>,
        val unmapped: List<String>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "results" to results.map { it.toMap() },
            "unmapped" to unmapped,
        )
    }

    data class ValuesRequest(
        val apk: String,
        val query: String,
        val flattenStyle: Boolean = false,
    )

    data class ResourceConfiguration(
        val configuration: String,
        val value: String,
        val reference: String? = null,
        val resolvedValue: String? = null,
        val resolutionStatus: String = "literal",
        val parent: String? = null,
        val items: List<StyleItem> = emptyList(),
        val fileEncoding: LayoutBundleInfo? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "configuration" to configuration,
            "value" to value,
            "reference" to reference,
            "resolved_value" to resolvedValue,
            "resolution_status" to resolutionStatus,
            "parent" to parent,
            "items" to items.map(StyleItem::toMap),
            "file_encoding" to fileEncoding?.toMap(),
        )
    }

    data class StyleItem(
        val name: String,
        val id: String,
        val value: String,
        val reference: String? = null,
        val resolvedValue: String? = null,
        val resolutionStatus: String = "literal",
        val inherited: Boolean = false,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "attribute" to name,
            "id" to id,
            "value" to value,
            "reference" to reference,
            "resolved_value" to resolvedValue,
            "resolution_status" to resolutionStatus,
            "inherited" to inherited,
        )
    }

    data class LayoutBundleInfo(
        val bundleAsset: String,
        val payloadFormat: String,
        val offset: String,
        val size: String,
        val crc16: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "bundle_asset" to bundleAsset,
            "compression" to "xz",
            "payload_format" to payloadFormat,
            "offset" to offset,
            "size" to size,
            "crc16" to crc16,
        )
    }

    data class DetailedResource(
        val hexId: String,
        val id: Int,
        val type: String,
        val name: String,
        val packageName: String,
        val configurations: List<ResourceConfiguration>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hex_id" to hexId,
            "id" to id,
            "type" to type,
            "name" to name,
            "package" to packageName,
            "configurations" to configurations.map(ResourceConfiguration::toMap),
        )
    }

    data class ValuesResult(
        val apk: String,
        val query: String,
        val flattenStyle: Boolean,
        val resources: List<DetailedResource>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "operation" to "values",
            "apk" to apk,
            "query" to query,
            "flatten_style" to flattenStyle,
            "resources" to resources.map(DetailedResource::toMap),
        )
    }

    data class ReferenceHit(
        val configuration: String,
        val sourceType: String,
        val sourceName: String,
        val sourceId: String? = null,
        val location: String,
        val reference: String,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "configuration" to configuration,
            "source_type" to sourceType,
            "source_name" to sourceName,
            "source_id" to sourceId,
            "location" to location,
            "reference" to reference,
        )
    }

    data class ReferencesResult(
        val apk: String,
        val query: String,
        val references: List<ReferenceHit>,
        val xmlFilesScanned: Int,
        val xmlFilesSkipped: Int,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "operation" to "references",
            "apk" to apk,
            "query" to query,
            "references" to references.map(ReferenceHit::toMap),
            "xml_files_scanned" to xmlFilesScanned,
            "xml_files_skipped" to xmlFilesSkipped,
        )
    }

    data class ValueMatch(
        val hexId: String,
        val id: Int,
        val type: String,
        val name: String,
        val packageName: String,
        val configuration: String,
        val value: String,
        val reference: String? = null,
        val resolvedValue: String? = null,
        val attribute: String? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "hex_id" to hexId,
            "id" to id,
            "type" to type,
            "name" to name,
            "package" to packageName,
            "configuration" to configuration,
            "value" to value,
            "reference" to reference,
            "resolved_value" to resolvedValue,
        ).apply { attribute?.let { put("attribute", it) } }
    }

    data class ValueSearchResult(
        val apk: String,
        val query: String,
        val matches: List<ValueMatch>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "operation" to "search",
            "apk" to apk,
            "query" to query,
            "matches" to matches.map(ValueMatch::toMap),
        )
    }

    private data class CachedTable(
        val module: ApkModule,
        val tableBlock: TableBlock,
    )

    private data class RenderedValue(
        val value: String,
        val reference: String? = null,
        val resolvedValue: String? = null,
        val resolutionStatus: String = "literal",
    )

    private data class FlattenedStyleItem(
        val id: Int,
        val item: StyleBagItem,
        val inherited: Boolean,
    )

    private val logger = LoggerFactory.getLogger(ResolveResource::class.java)

    private val cache = object : LinkedHashMap<Path, CachedTable>(maxCachedApks, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Path, CachedTable>?): Boolean {
            if (size <= maxCachedApks) return false
            eldest?.value?.module?.let(::closeQuietly)
            return true
        }
    }

    init {
        require(maxCachedApks > 0) { "maxCachedApks must be positive" }
    }

    fun resolve(request: Request): Result {
        validateRequest(request)
        return synchronized(arscLock) {
            val tableBlock = loadTableBlock(request.apk)
            val resources = resolveQuery(
                tableBlock = tableBlock,
                apk = request.apk,
                query = request.query,
                by = request.by,
                matchMode = request.matchMode,
                type = request.type,
                limit = request.limit,
            )

            Result(
                query = request.query,
                by = request.by,
                matchMode = request.matchMode,
                resources = resources,
            )
        }
    }

    fun resolve(request: BatchRequest): BatchResult = resolveBatch(request)

    /** Lists every stored configuration and resolves aliases without changing legacy `res` output. */
    fun inspectValues(request: ValuesRequest): ValuesResult {
        validateDetailQuery(request.apk, request.query)
        val resources = synchronized(arscLock) {
            val cached = loadCachedTable(request.apk)
            val targets = findTargetResources(cached.tableBlock, request.query, request.apk)
            targets.map { resource ->
                toDetailedResource(cached.tableBlock, resource, request.flattenStyle)
            }
        }
        return ValuesResult(request.apk, request.query, request.flattenStyle, resources)
    }

    /** Finds direct resource and XML references, preserving each source configuration. */
    fun findReferences(apk: String, query: String): ReferencesResult {
        validateDetailQuery(apk, query)
        return synchronized(arscLock) {
            val cached = loadCachedTable(apk)
            val tableBlock = cached.tableBlock
            val targets = findTargetResources(tableBlock, query, apk)
            val targetIds = targets.mapTo(linkedSetOf()) { it.resourceId }
            val references = ArrayList<ReferenceHit>()

            scanTableReferences(tableBlock, targetIds, references)
            val xmlScan = scanXmlReferences(cached.module, tableBlock, targetIds, references)

            ReferencesResult(
                apk = apk,
                query = query,
                references = references.distinctBy {
                    listOf(it.configuration, it.sourceType, it.sourceName, it.sourceId, it.location, it.reference)
                }.sortedWith(compareBy(ReferenceHit::sourceName, ReferenceHit::configuration, ReferenceHit::location)),
                xmlFilesScanned = xmlScan.first,
                xmlFilesSkipped = xmlScan.second,
            )
        }
    }

    fun searchValues(apk: String, value: String, type: String? = null): ValueSearchResult {
        return ValueSearchResult(apk, value, searchResolvedValues(apk, value, type))
    }

    /**
     * Reusable exact-value API for other dexscope analyses. It searches each
     * resource configuration after following reference aliases.
     */
    fun searchResolvedValues(apk: String, value: String, type: String? = null): List<ValueMatch> =
        searchResolvedValues(apk, value, type, includeStyleItems = false)

    /** Includes style bag items, preserving the existing resource-only default. */
    fun searchResolvedValues(
        apk: String,
        value: String,
        type: String?,
        includeStyleItems: Boolean,
    ): List<ValueMatch> {
        validateDetailQuery(apk, value)
        if (type != null && type.isBlank()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "type must be a non-empty string when provided.",
                recovery = "Omit type or provide a resource type such as color, drawable, or string.",
            )
        }
        val expected = normalizeComparableValue(value)
        return synchronized(arscLock) {
            val cached = loadCachedTable(apk)
            val matches = ArrayList<ValueMatch>()
            val resources = cached.tableBlock.getResources()
            while (resources.hasNext()) {
                val resource = resources.next()
                if (type != null && !type.equals(resource.type, ignoreCase = true)) continue
                val name = resource.name ?: continue
                val configurationEntries = resource.iterator()
                while (configurationEntries.hasNext()) {
                    val entry = configurationEntries.next()
                    if (entry.isComplex) {
                        if (!includeStyleItems || !isStyleEntry(entry)) continue
                        val style = StyleBag.create(entry)
                        style.forEach { (attributeId, item) ->
                            val rendered = renderValue(item.bagItem, cached.tableBlock, entry.resConfig)
                            val resolvedValue = rendered.resolvedValue ?: rendered.value
                            if (normalizeComparableValue(resolvedValue) != expected) return@forEach
                            val attribute = cached.tableBlock.getResource(attributeId)?.name
                                ?: item.name
                                ?: formatHexId(attributeId)
                            matches += ValueMatch(
                                hexId = formatHexId(resource.resourceId),
                                id = resource.resourceId,
                                type = resource.type ?: "",
                                name = name,
                                packageName = resource.packageName ?: "",
                                configuration = configLabel(entry.resConfig),
                                value = rendered.value,
                                reference = rendered.reference,
                                resolvedValue = rendered.resolvedValue,
                                attribute = attribute,
                            )
                        }
                        continue
                    }
                    val valueItem = entry.resValue ?: continue
                    val rendered = renderValue(valueItem, cached.tableBlock, entry.resConfig)
                    val resolvedValue = rendered.resolvedValue ?: rendered.value
                    if (normalizeComparableValue(resolvedValue) != expected) continue
                    matches += ValueMatch(
                        hexId = formatHexId(resource.resourceId),
                        id = resource.resourceId,
                        type = resource.type ?: "",
                        name = name,
                        packageName = resource.packageName ?: "",
                        configuration = configLabel(entry.resConfig),
                        value = rendered.value,
                        reference = rendered.reference,
                        resolvedValue = rendered.resolvedValue,
                    )
                }
            }
            matches.sortedWith(compareBy(ValueMatch::id, ValueMatch::configuration).thenBy(ValueMatch::attribute))
        }
    }

    /**
     * Resolves every query against one loaded resources.arsc table. In
     * particular, this method deliberately loads the table before iterating
     * so a batch never reparses the APK for each query.
     */
    fun resolveBatch(request: BatchRequest): BatchResult {
        validateBatchRequest(request)
        return synchronized(arscLock) {
            val tableBlock = loadTableBlock(request.apk)
            val results = ArrayList<Resource>()
            val unmapped = ArrayList<String>()

            request.queries.forEach { query ->
                val resources = try {
                    resolveQuery(
                        tableBlock = tableBlock,
                        apk = request.apk,
                        query = query,
                        by = request.by,
                        matchMode = request.matchMode,
                        type = request.type,
                        limit = request.limit,
                    )
                } catch (error: DexAnalysisFailure) {
                    if (error.code == "INVALID_RESOURCE_ID") {
                        emptyList()
                    } else {
                        throw error
                    }
                }

                if (resources.isEmpty()) {
                    unmapped += query
                } else {
                    results += resources
                }
            }

            BatchResult(
                apk = request.apk,
                results = results,
                unmapped = unmapped,
            )
        }
    }

    private val arscLock = Any()

    private fun toDetailedResource(
        tableBlock: TableBlock,
        resource: ResourceEntry,
        flattenStyle: Boolean,
    ): DetailedResource {
        val name = resource.name ?: "<unnamed>"
        val type = resource.type ?: "<unknown>"
        val configurations = resource.iterator().asSequence().map { entry ->
            val config = entry.resConfig
            val style = isStyleEntry(entry)
            val styleBag = if (style) StyleBag.create(entry) else null
            val parentId = styleBag?.parentId ?: 0
            val parent = parentId.takeIf { it != 0 }
                ?.let { tableBlock.getResource(it)?.name ?: formatHexId(it) }
            val rendered = entry.resValue?.let { renderValue(it, tableBlock, config) }
            val value = when {
                style -> "(style)"
                rendered != null -> rendered.value
                entry.isComplex -> "(complex)"
                else -> "(empty)"
            }
            val fileEncoding = if (type.equals("layout", ignoreCase = true)) {
                parseLayoutBundleReference(rendered?.value.orEmpty())
            } else {
                null
            }

            ResourceConfiguration(
                configuration = configLabel(config),
                value = value,
                reference = rendered?.reference,
                resolvedValue = rendered?.resolvedValue,
                resolutionStatus = rendered?.resolutionStatus ?: if (style) "style" else "complex",
                parent = parent,
                items = if (style) styleItems(tableBlock, entry, config, flattenStyle) else emptyList(),
                fileEncoding = fileEncoding,
            )
        }.sortedBy(ResourceConfiguration::configuration).toList()

        return DetailedResource(
            hexId = formatHexId(resource.resourceId),
            id = resource.resourceId,
            type = type,
            name = name,
            packageName = resource.packageName ?: "",
            configurations = configurations,
        )
    }

    private fun styleItems(
        tableBlock: TableBlock,
        styleEntry: Entry,
        config: ResConfig?,
        flatten: Boolean,
    ): List<StyleItem> {
        val items = LinkedHashMap<Int, FlattenedStyleItem>()
        val visited = mutableSetOf<Int>()

        fun collect(current: Entry, inherited: Boolean) {
            if (!visited.add(current.resourceId)) return
            val bag = StyleBag.create(current)
            if (flatten && bag.parentId != 0) {
                val parent = tableBlock.getResource(bag.parentId)
                val parentEntry = parent?.let { matchingEntry(it, config) }
                if (parentEntry != null && isStyleEntry(parentEntry)) collect(parentEntry, true)
            }
            bag.forEach { (attributeId, item) ->
                items[attributeId] = FlattenedStyleItem(attributeId, item, inherited)
            }
        }

        collect(styleEntry, inherited = false)
        return items.values.map { item ->
            val attribute = tableBlock.getResource(item.id)
            val attributeName = attribute?.name ?: item.item.name ?: formatHexId(item.id)
            val rendered = renderValue(item.item.bagItem, tableBlock, config)
            StyleItem(
                name = attributeName,
                id = formatHexId(item.id),
                value = rendered.value,
                reference = rendered.reference,
                resolvedValue = rendered.resolvedValue,
                resolutionStatus = rendered.resolutionStatus,
                inherited = item.inherited,
            )
        }.sortedBy(StyleItem::name)
    }

    private fun findTargetResources(tableBlock: TableBlock, rawQuery: String, apk: String): List<ResourceEntry> {
        val query = rawQuery.trim().removePrefix("@").let { value ->
            val packageSeparator = value.indexOf(':')
            if (packageSeparator >= 0) value.substring(packageSeparator + 1) else value
        }
        if (query.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "resource query must not be empty.",
                recovery = "Provide a resource ID, name, or type/name such as color/igds_prism_black.",
            )
        }

        val looksLikeId = query.startsWith("0x", ignoreCase = true) ||
            query.matches(Regex("(?i)^[0-9a-f]{8}$")) || query.toLongOrNull() != null
        if (looksLikeId) {
            val id = parseResourceId(query, apk)
            return listOfNotNull(tableBlock.getResource(id)).ifEmpty {
                throw failure(
                    code = "INVALID_RESOURCE_ID",
                    message = "Resource ID '$rawQuery' is not present in APK '$apk'.",
                    recovery = "Verify the ID or search by a resource name such as color/igds_prism_black.",
                )
            }
        }

        val typeAndName = query.split('/', limit = 2)
        val requestedType = typeAndName.getOrNull(1)?.let { typeAndName[0] }
        val requestedName = typeAndName.last()
        val matches = ArrayList<ResourceEntry>()
        val entries = tableBlock.getResources()
        while (entries.hasNext()) {
            val entry = entries.next()
            if (!requestedName.equals(entry.name, ignoreCase = true)) continue
            if (requestedType != null && !requestedType.equals(entry.type, ignoreCase = true)) continue
            matches += entry
        }
        if (matches.isEmpty()) {
            throw failure(
                code = "RESOURCE_NOT_FOUND",
                message = "Resource '$rawQuery' was not found in APK '$apk'.",
                recovery = "Check the resource name or use its numeric ID.",
            )
        }
        return matches.sortedBy(ResourceEntry::getResourceId)
    }

    private fun matchingEntry(resource: ResourceEntry, config: ResConfig?): Entry? =
        (config?.let(resource::getMatchingOrAny) ?: resource.get()) ?: resource.any()

    private fun renderValue(item: ValueItem, tableBlock: TableBlock, config: ResConfig?): RenderedValue {
        val type = item.valueType ?: return RenderedValue("(unknown)")
        if (isResourceReference(type)) {
            val firstLabel = resourceLabel(tableBlock.getResource(item.data), item.data)
            return resolveReference(tableBlock, item.data, config, firstLabel)
        }
        if (type == ValueType.ATTRIBUTE || type == ValueType.DYNAMIC_ATTRIBUTE) {
            val attribute = tableBlock.getResource(item.data)
            return RenderedValue(
                value = resourceLabel(attribute, item.data, "?"),
                resolutionStatus = "attribute",
            )
        }
        return RenderedValue(renderLiteral(item, type))
    }

    private fun resolveReference(
        tableBlock: TableBlock,
        initialId: Int,
        config: ResConfig?,
        initialLabel: String,
    ): RenderedValue {
        val visited = mutableSetOf<Int>()
        var targetId = initialId
        while (true) {
            if (!visited.add(targetId)) {
                return RenderedValue(initialLabel, initialLabel, null, "cycle")
            }
            val target = tableBlock.getResource(targetId)
                ?: return RenderedValue(initialLabel, initialLabel, resourceLabel(null, targetId), "missing")
            val targetEntry = matchingEntry(target, config)
                ?: return RenderedValue(initialLabel, initialLabel, resourceLabel(target, targetId), "missing")
            if (targetEntry.isComplex) {
                return RenderedValue(initialLabel, initialLabel, resourceLabel(target, targetId), "complex")
            }
            val value = targetEntry.resValue
                ?: return RenderedValue(initialLabel, initialLabel, resourceLabel(target, targetId), "missing")
            val valueType = value.valueType
            if (valueType != null && isResourceReference(valueType)) {
                targetId = value.data
                continue
            }
            val rendered = renderValue(value, tableBlock, config)
            return RenderedValue(initialLabel, initialLabel, rendered.value, "resolved")
        }
    }

    private fun renderLiteral(item: ValueItem, type: ValueType): String = when {
        type.isColor -> formatColor(type, item.data)
        type == ValueType.NULL -> if (item.data == 1) "@empty" else "@null"
        else -> item.decodeValue(false) ?: "(unknown)"
    }

    private fun formatColor(type: ValueType, data: Int): String {
        val argb = when (type) {
            ValueType.COLOR_ARGB8 -> data
            ValueType.COLOR_RGB8 -> data or -0x1000000
            ValueType.COLOR_ARGB4 -> {
                val alpha = (data ushr 12 and 0xf) * 17
                val red = (data ushr 8 and 0xf) * 17
                val green = (data ushr 4 and 0xf) * 17
                val blue = (data and 0xf) * 17
                alpha shl 24 or (red shl 16) or (green shl 8) or blue
            }
            ValueType.COLOR_RGB4 -> {
                val red = (data ushr 8 and 0xf) * 17
                val green = (data ushr 4 and 0xf) * 17
                val blue = (data and 0xf) * 17
                -0x1000000 or (red shl 16) or (green shl 8) or blue
            }
            else -> data
        }
        return "#%08x".format(Locale.ROOT, argb.toLong() and UINT32_MAX)
    }

    private fun resourceLabel(resource: ResourceEntry?, id: Int, prefix: String = "@"): String {
        val type = resource?.type
        val name = resource?.name
        return if (type != null && name != null) "$prefix$type/$name" else "$prefix${formatHexId(id)}"
    }

    private fun configLabel(config: ResConfig?): String {
        val qualifiers = config?.qualifiers.orEmpty().trimStart('-')
        return if (qualifiers.isEmpty()) "()" else "($qualifiers)"
    }

    private fun normalizeComparableValue(value: String): String {
        val normalized = value.trim()
        return when {
            normalized.matches(Regex("(?i)^#[0-9a-f]{6}$")) -> "#ff${normalized.substring(1)}".lowercase(Locale.ROOT)
            normalized.matches(Regex("(?i)^#[0-9a-f]{8}$")) -> normalized.lowercase(Locale.ROOT)
            else -> value
        }
    }

    private fun validateDetailQuery(apk: String, query: String) {
        apkPathResolver.normalize(apk)
        if (query.isBlank()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "resource query must not be empty.",
                recovery = "Provide a resource ID, a name, or a value to search for.",
            )
        }
    }

    private fun scanTableReferences(
        tableBlock: TableBlock,
        targetIds: Set<Int>,
        references: MutableList<ReferenceHit>,
    ) {
        val resources = tableBlock.getResources()
        while (resources.hasNext()) {
            val resource = resources.next()
            val sourceName = "${resource.type}/${resource.name}"
            val configurations = resource.iterator()
            while (configurations.hasNext()) {
                val entry = configurations.next()
                val config = configLabel(entry.resConfig)
                if (entry.isComplex) {
                    if (isStyleEntry(entry)) {
                        val parentId = StyleBag.create(entry).parentId
                        if (parentId in targetIds) {
                            references += ReferenceHit(
                                configuration = config,
                                sourceType = "style",
                                sourceName = sourceName,
                                sourceId = formatHexId(resource.resourceId),
                                location = "parent",
                                reference = resourceLabel(tableBlock.getResource(parentId), parentId),
                            )
                        }
                    }
                    val maps = entry.resValueMapArray ?: continue
                    val mapItems = maps.iterator()
                    while (mapItems.hasNext()) {
                        val map = mapItems.next()
                        val type = map.valueType ?: continue
                        if (!isResourceReference(type) || map.data !in targetIds) continue
                        val styleItem = isStyleEntry(entry)
                        val member = if (styleItem) {
                            val attributeId = map.nameId
                            val attribute = tableBlock.getResource(attributeId)
                            attribute?.name ?: formatHexId(attributeId)
                        } else {
                            "item[${formatHexId(map.nameId)}]"
                        }
                        references += ReferenceHit(
                            configuration = config,
                            sourceType = if (styleItem) "style" else resource.type ?: "resource",
                            sourceName = sourceName,
                            sourceId = formatHexId(resource.resourceId),
                            location = if (styleItem) "item $member" else "bag $member",
                            reference = resourceLabel(tableBlock.getResource(map.data), map.data),
                        )
                    }
                    continue
                }
                val value = entry.resValue ?: continue
                val type = value.valueType ?: continue
                if (!isResourceReference(type) || value.data !in targetIds) continue
                references += ReferenceHit(
                    configuration = config,
                    sourceType = resource.type ?: "resource",
                    sourceName = sourceName,
                    sourceId = formatHexId(resource.resourceId),
                    location = "value",
                    reference = resourceLabel(tableBlock.getResource(value.data), value.data),
                )
            }
        }
    }

    private fun scanXmlReferences(
        module: ApkModule,
        tableBlock: TableBlock,
        targetIds: Set<Int>,
        references: MutableList<ReferenceHit>,
    ): Pair<Int, Int> {
        var scanned = 0
        var skipped = 0
        module.listResFiles().forEach { file ->
            if (!file.filePath.endsWith(".xml", ignoreCase = true)) return@forEach
            if (!file.isBinaryXml) {
                skipped++
                return@forEach
            }
            val document = try {
                file.readAsXmlDocument()
            } catch (_: IOException) {
                skipped++
                return@forEach
            } catch (_: RuntimeException) {
                skipped++
                return@forEach
            }
            scanned++
            val fileEntries = file.toList()
            val sourceResource = fileEntries.firstOrNull()?.resourceEntry
            val sourceName = file.filePath
            val sourceId = sourceResource?.let { formatHexId(it.resourceId) }
            val configurations = fileEntries.map { configLabel(it.resConfig) }.distinct().ifEmpty { listOf("()") }
            val attributes = document.recursiveAttributes()
            while (attributes.hasNext()) {
                val attribute: ResXmlAttribute = attributes.next()
                val type = attribute.valueType ?: continue
                if (!isResourceReference(type) || attribute.data !in targetIds) continue
                val elementName = attribute.parentElement?.name
                val attributeName = listOfNotNull(attribute.prefix?.takeIf { it.isNotEmpty() }, attribute.name)
                    .joinToString(":")
                val location = if (elementName.isNullOrEmpty()) "attribute $attributeName" else "$elementName/@$attributeName"
                configurations.forEach { config ->
                    references += ReferenceHit(
                        configuration = config,
                        sourceType = "xml",
                        sourceName = sourceName,
                        sourceId = sourceId,
                        location = location,
                        reference = resourceLabel(tableBlock.getResource(attribute.data), attribute.data),
                    )
                }
            }
        }
        return scanned to skipped
    }

    private fun isResourceReference(type: ValueType): Boolean =
        type == ValueType.REFERENCE || type == ValueType.DYNAMIC_REFERENCE

    private fun isStyleEntry(entry: Entry): Boolean =
        entry.typeName.equals("style", ignoreCase = true)

    internal fun parseLayoutBundleReference(value: String): LayoutBundleInfo? {
        val match = LAYOUT_BUNDLE_REFERENCE.matchEntire(value) ?: return null
        return LayoutBundleInfo(
            bundleAsset = "assets/layouts.bin.xz",
            payloadFormat = "Android binary XML",
            offset = "0x${match.groupValues[1].uppercase(Locale.ROOT)}",
            size = "0x${match.groupValues[2].uppercase(Locale.ROOT)}",
            crc16 = "0x${match.groupValues[3].uppercase(Locale.ROOT)}",
        )
    }

    private fun resolveQuery(
        tableBlock: TableBlock,
        apk: String,
        query: String,
        by: By,
        matchMode: MatchMode,
        type: String?,
        limit: Int,
    ): List<Resource> {
        val effectiveBy = when (by) {
            By.AUTO -> detectBy(query)
            else -> by
        }
        val matcher = buildMatcher(query, matchMode)
        val request = Request(
            apk = apk,
            query = query,
            by = by,
            matchMode = matchMode,
            type = type,
            limit = limit,
        )

        return when (effectiveBy) {
            By.ID -> resolveById(tableBlock, request)
            By.NAME -> resolveByName(tableBlock, request, matcher)
            By.VALUE -> resolveByValue(tableBlock, request, matcher)
            By.AUTO -> error("AUTO must be resolved before searching")
        }
    }

    private fun resolveById(tableBlock: TableBlock, request: Request): List<Resource> {
        val resourceId = parseResourceId(request.query, request.apk)
        val entry = tableBlock.getResource(resourceId)
            ?: throw failure(
                code = "INVALID_RESOURCE_ID",
                message = "Resource ID '${request.query}' is not a valid 32-bit resource identifier in APK '${request.apk}'.",
                recovery = "Verify the hex ID or search by resource name instead.",
            )

        if (!matchesType(entry, request.type)) return emptyList()
        return listOf(toResource(entry, request.apk))
    }

    private fun resolveByName(
        tableBlock: TableBlock,
        request: Request,
        matcher: (String) -> Boolean,
    ): List<Resource> {
        val results = ArrayList<Resource>(request.limit)
        val entries = tableBlock.getResources()
        while (entries.hasNext() && results.size < request.limit) {
            val entry = entries.next()
            if (!matchesType(entry, request.type)) continue
            val name = entry.getName() ?: continue
            if (matcher(name)) {
                results += toResource(entry, request.apk)
            }
        }
        return results
    }

    private fun resolveByValue(
        tableBlock: TableBlock,
        request: Request,
        matcher: (String) -> Boolean,
    ): List<Resource> {
        val results = ArrayList<Resource>(request.limit)
        val entries = tableBlock.getResources()
        while (entries.hasNext() && results.size < request.limit) {
            val entry = entries.next()
            if (!matchesType(entry, request.type)) continue

            val matchedValues = LinkedHashSet<String>()
            val values = entry.getStringValues()
            while (values.hasNext()) {
                val value = values.next()
                if (value != null && matcher(value)) {
                    matchedValues += value
                }
            }

            if (matchedValues.isNotEmpty() && entry.getName() != null) {
                results += toResource(entry, request.apk, matchedValues.toList())
            }
        }
        return results
    }

    private fun toResource(entry: ResourceEntry, apk: String, values: List<String>? = null): Resource {
        val name = entry.getName()
            ?: throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Resource entry in APK '$apk' does not have a defined name.",
                recovery = "Replace or re-obtain the APK with a complete resources.arsc table.",
            )
        val type = entry.getType()
            ?: throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Resource '$name' in APK '$apk' does not have a defined type.",
                recovery = "Replace or re-obtain the APK with a complete resources.arsc table.",
            )

        return Resource(
            hexId = formatHexId(entry.getResourceId()),
            id = entry.getResourceId(),
            type = type,
            name = name,
            packageName = entry.getPackageName() ?: "",
            values = values ?: allStringValues(entry),
        )
    }

    private fun allStringValues(entry: ResourceEntry): List<String> {
        val values = LinkedHashSet<String>()
        val iterator = entry.getStringValues()
        while (iterator.hasNext()) {
            val value = iterator.next()
            if (value != null) values += value
        }
        return values.toList()
    }

    private fun matchesType(entry: ResourceEntry, requestedType: String?): Boolean =
        requestedType == null || requestedType.equals(entry.getType(), ignoreCase = true)

    private fun buildMatcher(query: String, matchMode: MatchMode): (String) -> Boolean {
        return when (matchMode) {
            MatchMode.CONTAINS -> { candidate: String ->
                candidate.lowercase(Locale.ROOT).contains(query.lowercase(Locale.ROOT))
            }
            MatchMode.EXACT -> { candidate: String ->
                candidate.lowercase(Locale.ROOT) == query.lowercase(Locale.ROOT)
            }
            MatchMode.PREFIX -> { candidate: String ->
                candidate.lowercase(Locale.ROOT).startsWith(query.lowercase(Locale.ROOT))
            }
            MatchMode.REGEX -> {
                val regex = try {
                    Regex(query, setOf(RegexOption.IGNORE_CASE))
                } catch (error: PatternSyntaxException) {
                    throw failure(
                        code = "INVALID_ARGUMENT",
                        message = "query is not a valid regular expression: ${safeMessage(error)}",
                        recovery = "Correct the regular expression or use contains, exact, or prefix matching.",
                        cause = error,
                    )
                }
                { candidate: String -> regex.containsMatchIn(candidate) }
            }
        }
    }

    private fun detectBy(query: String): By = when {
        query.startsWith("0x", ignoreCase = true) ||
            AUTO_ID_PATTERN.matches(query) ||
            query.toLongOrNull()?.let { it in Int.MIN_VALUE.toLong()..UINT32_MAX } == true -> By.ID
        AUTO_NAME_PATTERN.matches(query) -> By.NAME
        else -> By.VALUE
    }

    private fun parseResourceId(query: String, apk: String): Int {
        val isHex = query.startsWith("0x", ignoreCase = true) || query.matches(Regex("(?i)^[0-9a-f]{8}$"))
        val parsed = if (isHex) {
            val digits = query.removePrefix("0x").removePrefix("0X")
            if (digits.isEmpty() || !digits.matches(Regex("(?i)^[0-9a-f]+$"))) {
                null
            } else {
                digits.toLongOrNull(16)
            }
        } else {
            query.toLongOrNull()
        }

        if (parsed == null || parsed < Int.MIN_VALUE.toLong() || parsed > UINT32_MAX) {
            throw failure(
                code = "INVALID_RESOURCE_ID",
                message = "Resource ID '$query' is not a valid 32-bit resource identifier in APK '$apk'.",
                recovery = "Verify the hex ID or search by resource name instead.",
            )
        }
        return parsed.toInt()
    }

    private fun loadTableBlock(apk: String): TableBlock = loadCachedTable(apk).tableBlock

    @Synchronized
    private fun loadCachedTable(apk: String): CachedTable {
        val apkPath = apkPathResolver.resolve(apk)

        cache[apkPath]?.let { return it }

        val module = try {
            ApkModule.loadApkFile(apkPath.toFile())
        } catch (error: IOException) {
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not load resources.arsc from APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        } catch (error: RuntimeException) {
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not load resources.arsc from APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        }

        try {
            val tableBlock = module.getTableBlock()
                ?: throw failure(
                    code = "NO_RESOURCES",
                    message = "APK '$apk' does not contain a resources.arsc table.",
                    recovery = "Use an APK with compiled Android resources.arsc.",
                )
            cache[apkPath] = CachedTable(module, tableBlock)
            return cache.getValue(apkPath)
        } catch (failure: DexAnalysisFailure) {
            closeQuietly(module)
            throw failure
        } catch (error: IOException) {
            closeQuietly(module)
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not decode resources.arsc in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        } catch (error: RuntimeException) {
            closeQuietly(module)
            throw failure(
                code = "RESOURCE_PARSE_FAILED",
                message = "Could not decode resources.arsc in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the resource lookup.",
                cause = error,
            )
        }
    }

    /** Closes retained resource tables so a long-lived daemon can trim memory. */
    fun clearCache() {
        synchronized(arscLock) {
            synchronized(this) {
                cache.values.forEach { cached -> closeQuietly(cached.module) }
                cache.clear()
            }
        }
    }

    private fun validateRequest(request: Request) {
        apkPathResolver.normalize(request.apk)
        validateQuery(request.query)
        validateCommonOptions(request.type, request.limit)
    }

    private fun validateBatchRequest(request: BatchRequest) {
        apkPathResolver.normalize(request.apk)
        if (request.queries.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "queries must contain at least one resource query.",
                recovery = "Provide one or more visible texts, resource names, or resource IDs.",
            )
        }
        request.queries.forEachIndexed { index, query ->
            if (query.isBlank()) {
                throw failure(
                    code = "INVALID_ARGUMENT",
                    message = "queries[$index] must be a non-empty string.",
                    recovery = "Provide visible text, a resource name, or a resource ID.",
                )
            }
        }
        validateCommonOptions(request.type, request.limit)
    }

    private fun validateQuery(query: String) {
        if (query.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "query must be a non-empty string.",
                recovery = "Provide visible text, a resource name, or a resource ID.",
            )
        }
    }

    private fun validateCommonOptions(type: String?, limit: Int) {
        if (type != null && type.isEmpty()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "type must be a non-empty string when provided.",
                recovery = "Omit type or provide an Android resource type such as string or drawable.",
            )
        }
        if (limit !in 1..MAX_LIMIT) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a limit within the documented range.",
            )
        }
    }

    private fun formatHexId(id: Int): String =
        "0x%08x".format(Locale.ROOT, id.toLong() and UINT32_MAX)

    private fun closeQuietly(module: ApkModule) {
        try {
            module.close()
        } catch (error: IOException) {
            logger.debug("Could not close evicted APK resource module", error)
        }
    }

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = recovery,
        retryable = false,
        cause = cause,
    )

}
