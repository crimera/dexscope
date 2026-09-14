package app.dexscope.analysis

import com.reandroid.apk.ApkModule
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlAttribute
import com.reandroid.arsc.chunk.xml.ResXmlElement
import java.io.IOException

/**
 * Reads the binary AndroidManifest.xml directly from an APK with ARSCLib.
 *
 * This intentionally does not load the APK through [DexRepository.load]: a
 * manifest request should not pay the cost of parsing every DEX entry first.
 */
class InspectManifest(
    private val apkPathResolver: ApkPathResolver,
) {
    /** Compatibility for callers that already share a [DexRepository] resolver. */
    constructor(dexRepository: DexRepository) : this(dexRepository.apkPathResolver)

    private val arscLock = Any()

    data class Request(
        val apk: String,
        val targetType: TargetType = TargetType.ALL,
        val actionFilter: String? = null,
        val schemeFilter: String? = null,
        val query: String? = null,
        val format: OutputFormat = OutputFormat.COMPACT,
    )

    enum class TargetType {
        ALL,
        ACTIVITIES,
        SERVICES,
        RECEIVERS,
        SCHEMES,
        PACKAGE,
        XML,
    }

    data class IntentFilterInfo(
        val actions: List<String>,
        val categories: List<String>,
        val schemes: List<String>,
        val hosts: List<String>,
        val pathPrefixes: List<String>,
        val mimeTypes: List<String>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "actions" to actions,
            "categories" to categories,
            "schemes" to schemes,
            "hosts" to hosts,
            "path_prefixes" to pathPrefixes,
            "mime_types" to mimeTypes,
        )

        fun queryValues(): Sequence<String> = sequence {
            yieldAll(actions)
            yieldAll(categories)
            yieldAll(schemes)
            yieldAll(hosts)
            yieldAll(pathPrefixes)
            yieldAll(mimeTypes)
        }
    }

    data class ComponentInfo(
        val type: String,
        val name: String,
        val exported: Boolean?,
        val permission: String?,
        val intentFilters: List<IntentFilterInfo>,
        val targetActivity: String? = null,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "type" to type,
            "name" to name,
            "exported" to exported,
            "permission" to permission,
            "intent_filters" to intentFilters.map { it.toStructuredContent() },
        ).also { result ->
            targetActivity?.let { result["target_activity"] = it }
        }

        fun queryValues(): Sequence<String> = sequence {
            yield(type)
            yield(name)
            permission?.let { yield(it) }
        }
    }

    data class Result(
        val apk: String,
        val packageName: String,
        val versionCode: Int?,
        val versionName: String?,
        val minSdkVersion: Int?,
        val targetSdkVersion: Int?,
        val components: List<ComponentInfo>,
        val xml: String? = null,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "package_name" to packageName,
            "version_code" to versionCode,
            "version_name" to versionName,
            "min_sdk_version" to minSdkVersion,
            "target_sdk_version" to targetSdkVersion,
            "components" to components.map { it.toStructuredContent() },
        ).also { result ->
            xml?.let { result["xml"] = it }
        }

        /** Compact output is deliberately stable and easy to grep. */
        fun toCompactString(): String {
            if (xml != null) return xml

            return buildString {
                append("package: ").append(packageName)
                    .append(" (versionCode=").append(versionCode)
                    .append(", versionName=").append(versionName)
                    .append(", minSdk=").append(minSdkVersion)
                    .append(", targetSdk=").append(targetSdkVersion)
                    .append(')')

                components.forEach { component ->
                    append('\n').append(component.type).append(' ').append(component.name)
                    component.targetActivity?.let { append(" -> ").append(it) }
                    append(" (exported=").append(component.exported ?: "null")
                    component.permission?.let { append(", permission=").append(it) }
                    append(')')

                    component.intentFilters.forEach { filter ->
                        append('\n').append("  intent-filter [")
                            .append(filter.actions.joinToString(", ", transform = ::compactActionName))
                            .append(']')
                        if (filter.categories.isNotEmpty()) {
                            append(" categories=[")
                                .append(filter.categories.joinToString(", ", transform = ::compactCategoryName))
                                .append(']')
                        }
                        appendCompactList(this, "schemes", filter.schemes)
                        appendCompactList(this, "hosts", filter.hosts)
                        appendCompactList(this, "paths", filter.pathPrefixes)
                        appendCompactList(this, "mimeTypes", filter.mimeTypes)
                    }
                }
            }
        }
    }

    fun inspect(request: Request): Result {
        validateRequest(request)
        return synchronized(arscLock) {
            inspectLocked(request)
        }
    }

    private data class CacheStamp(
        val size: Long,
        val modifiedTime: java.nio.file.attribute.FileTime,
        val fileKey: Any?,
    )

    private data class ParsedManifestData(
        val stamp: CacheStamp,
        val packageName: String,
        val versionCode: Int?,
        val versionName: String?,
        val minSdkVersion: Int?,
        val targetSdkVersion: Int?,
        val allComponents: List<ComponentInfo>,
        val xml: String?,
    )

    private val manifestCache = object : LinkedHashMap<String, ParsedManifestData>(8, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ParsedManifestData>?): Boolean =
            size > 8
    }

    private fun cacheStamp(path: java.nio.file.Path): CacheStamp = try {
        val attributes = java.nio.file.Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, java.nio.file.LinkOption.NOFOLLOW_LINKS)
        if (!attributes.isRegularFile || java.nio.file.Files.isSymbolicLink(path)) {
            throw IOException("APK is not a regular file")
        }
        CacheStamp(
            size = attributes.size(),
            modifiedTime = attributes.lastModifiedTime(),
            fileKey = attributes.fileKey(),
        )
    } catch (error: IOException) {
        throw DexAnalysisFailure(
            code = "APK_NOT_READABLE",
            message = "Could not read APK metadata for '$path': ${safeMessage(error)}",
            recovery = "Check the APK path and permissions, then retry.",
            retryable = false,
            cause = error,
        )
    }

    private fun inspectLocked(request: Request): Result {
        val apkPath = apkPathResolver.resolve(request.apk).toAbsolutePath().normalize()
        val cacheKey = apkPath.toString()
        val stamp = cacheStamp(apkPath)

        val parsed = manifestCache[cacheKey]?.takeIf { it.stamp == stamp }?.let { cached ->
            if (request.targetType == TargetType.XML && cached.xml == null) {
                null
            } else {
                cached
            }
        } ?: run {
            val apkFile = apkPath.toFile()
            val module = try {
                ApkModule.loadApkFile(apkFile)
            } catch (error: IOException) {
                throw manifestFailure(request.apk, error)
            } catch (error: RuntimeException) {
                throw manifestFailure(request.apk, error)
            }

            try {
                // ARSCLib needs the resource table linked before serializing XML
                // or resolving resource-backed manifest attributes.
                module.getTableBlock()
                val manifest = module.getAndroidManifest()
                    ?: throw manifestFailure(request.apk, "AndroidManifest.xml is missing from the APK.")
                val packageName = manifest.getPackageName()
                    ?: throw manifestFailure(request.apk, "AndroidManifest.xml does not declare a package name.")
                val application = manifest.getApplicationElement()
                val allComponents = application?.let { extractComponents(manifest, it) }.orEmpty()
                val xml = try {
                    manifest.serializeToXml()
                } catch (error: IOException) {
                    throw manifestFailure(request.apk, error)
                } catch (error: RuntimeException) {
                    throw manifestFailure(request.apk, error)
                }

                val data = ParsedManifestData(
                    stamp = stamp,
                    packageName = packageName,
                    versionCode = manifest.getVersionCode(),
                    versionName = manifest.getVersionName(),
                    minSdkVersion = manifest.getMinSdkVersion(),
                    targetSdkVersion = manifest.getTargetSdkVersion(),
                    allComponents = allComponents,
                    xml = xml,
                )
                manifestCache[cacheKey] = data
                data
            } catch (failure: DexAnalysisFailure) {
                throw failure
            } catch (error: RuntimeException) {
                throw manifestFailure(request.apk, error)
            } finally {
                try {
                    module.close()
                } catch (_: IOException) {
                    // The manifest has already been read; close is best effort.
                }
            }
        }

        val components = if (request.targetType == TargetType.PACKAGE || request.targetType == TargetType.XML) {
            emptyList()
        } else {
            selectComponents(parsed.allComponents, request)
        }

        return Result(
            apk = request.apk,
            packageName = parsed.packageName,
            versionCode = parsed.versionCode,
            versionName = parsed.versionName,
            minSdkVersion = parsed.minSdkVersion,
            targetSdkVersion = parsed.targetSdkVersion,
            components = components,
            xml = if (request.targetType == TargetType.XML) parsed.xml else null,
        )
    }

    private fun extractComponents(
        manifest: AndroidManifestBlock,
        application: ResXmlElement,
    ): List<ComponentInfo> {
        val components = mutableListOf<ComponentInfo>()
        for (element in childElements(application)) {
            val type = when (element.getName()) {
                "activity" -> "activity"
                "activity-alias" -> "activity-alias"
                "service" -> "service"
                "receiver" -> "receiver"
                else -> null
            } ?: continue

            val rawName = attributeValue(element, "name") ?: continue
            val name = manifest.fullClassName(rawName)
            val targetActivity = if (type == "activity-alias") {
                attributeValue(element, "targetActivity")?.let { manifest.fullClassName(it) }
            } else {
                null
            }

            components += ComponentInfo(
                type = type,
                name = name,
                exported = attribute(element, "exported")?.let(::booleanValue),
                permission = attributeValue(element, "permission"),
                intentFilters = childElements(element, "intent-filter").map(::extractIntentFilter),
                targetActivity = targetActivity,
            )
        }
        return components
    }

    private fun extractIntentFilter(element: ResXmlElement): IntentFilterInfo {
        val actions = mutableListOf<String>()
        val categories = mutableListOf<String>()
        val schemes = mutableListOf<String>()
        val hosts = mutableListOf<String>()
        val pathPrefixes = mutableListOf<String>()
        val mimeTypes = mutableListOf<String>()

        childElements(element, "action").forEach { child ->
            attributeValue(child, "name")?.let { actions.addUnique(it) }
        }
        childElements(element, "category").forEach { child ->
            attributeValue(child, "name")?.let { categories.addUnique(it) }
        }
        childElements(element, "data").forEach { child ->
            attributeValue(child, "scheme")?.let { schemes.addUnique(it) }
            attributeValue(child, "host")?.let { hosts.addUnique(it) }
            attributeValue(child, "pathPrefix")?.let { pathPrefixes.addUnique(it) }
            attributeValue(child, "mimeType")?.let { mimeTypes.addUnique(it) }
        }

        return IntentFilterInfo(
            actions = actions,
            categories = categories,
            schemes = schemes,
            hosts = hosts,
            pathPrefixes = pathPrefixes,
            mimeTypes = mimeTypes,
        )
    }

    private fun selectComponents(
        components: List<ComponentInfo>,
        request: Request,
    ): List<ComponentInfo> = components.mapNotNull { component ->
        val targetMatches = when (request.targetType) {
            TargetType.ALL -> true
            TargetType.ACTIVITIES -> component.type == "activity" || component.type == "activity-alias"
            TargetType.SERVICES -> component.type == "service"
            TargetType.RECEIVERS -> component.type == "receiver"
            TargetType.SCHEMES -> true
            TargetType.PACKAGE, TargetType.XML -> false
        }
        if (!targetMatches) return@mapNotNull null

        val componentQueryMatches = request.query == null || component.queryValues().any { it.containsQuery(request.query) }
        val matchingFilters = component.intentFilters.filter { filter ->
            val actionMatches = request.actionFilter == null || filter.actions.any { it == request.actionFilter }
            val schemeMatches = request.schemeFilter == null || filter.schemes.any {
                it.equals(request.schemeFilter, ignoreCase = true)
            }
            val schemeTargetMatches = request.targetType != TargetType.SCHEMES || filter.schemes.isNotEmpty()
            val queryMatches = request.query == null || componentQueryMatches ||
                filter.queryValues().any { it.containsQuery(request.query) }
            actionMatches && schemeMatches && schemeTargetMatches && queryMatches
        }

        val hasFilterCriteria = request.actionFilter != null ||
            request.schemeFilter != null ||
            request.targetType == TargetType.SCHEMES
        val keep = if (request.query == null) {
            !hasFilterCriteria || matchingFilters.isNotEmpty()
        } else if (componentQueryMatches) {
            !hasFilterCriteria || matchingFilters.isNotEmpty()
        } else {
            matchingFilters.isNotEmpty()
        }
        if (!keep) return@mapNotNull null

        component.copy(
            intentFilters = if (hasFilterCriteria || request.query != null) matchingFilters else component.intentFilters,
        )
    }

    private fun attributeValue(element: ResXmlElement, name: String): String? =
        attribute(element, name)?.let { attribute ->
            attribute.getValueString()?.takeIf { it.isNotBlank() }
                ?: attribute.decodeValue().takeIf { it.isNotBlank() }
        }

    private fun attribute(element: ResXmlElement, name: String): ResXmlAttribute? {
        element.searchAttribute(ANDROID_URI, name)?.let { return it }
        val attributes = element.getAttributes()
        while (attributes.hasNext()) {
            val candidate = attributes.next()
            if (candidate.getName() == name && (
                    candidate.getUri() == ANDROID_URI ||
                        candidate.getPrefix() == ANDROID_PREFIX ||
                        candidate.getPrefix().isNullOrEmpty()
                    )
            ) {
                return candidate
            }
        }
        return null
    }

    private fun booleanValue(attribute: ResXmlAttribute): Boolean? = try {
        attribute.getValueAsBoolean()
    } catch (_: RuntimeException) {
        when (attributeValue(attribute)) {
            "1", "true" -> true
            "0", "false" -> false
            else -> null
        }
    }

    private fun attributeValue(attribute: ResXmlAttribute): String? =
        attribute.getValueString()?.takeIf { it.isNotBlank() }
            ?: attribute.decodeValue().takeIf { it.isNotBlank() }

    private fun childElements(parent: ResXmlElement, name: String? = null): List<ResXmlElement> {
        val iterator = if (name == null) parent.getElements() else parent.getElements(name)
        val result = mutableListOf<ResXmlElement>()
        while (iterator.hasNext()) result += iterator.next()
        return result
    }

    private fun validateRequest(request: Request) {
        apkPathResolver.normalize(request.apk)
        require(request.actionFilter?.isNotBlank() != false) { "actionFilter must be non-empty when provided." }
        require(request.schemeFilter?.isNotBlank() != false) { "schemeFilter must be non-empty when provided." }
        require(request.query?.isNotBlank() != false) { "query must be non-empty when provided." }
    }

    private fun safeMessage(error: Throwable): String =
        error.message?.take(200)?.ifEmpty { error.javaClass.simpleName } ?: error.javaClass.simpleName

    private fun manifestFailure(apk: String, error: Throwable): DexAnalysisFailure =
        manifestFailure(apk, error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName)

    private fun manifestFailure(apk: String, detail: String): DexAnalysisFailure = DexAnalysisFailure(
        code = "MANIFEST_PARSE_FAILED",
        message = "Could not parse AndroidManifest.xml in APK '$apk': $detail",
        recovery = "Replace or re-obtain the APK, then retry the manifest inspection.",
        retryable = false,
    )

    private fun String.containsQuery(query: String): Boolean =
        contains(query, ignoreCase = true)

    private fun MutableList<String>.addUnique(value: String) {
        if (value !in this) add(value)
    }

    companion object {
        private const val ANDROID_URI = "http://schemas.android.com/apk/res/android"
        private const val ANDROID_PREFIX = "android"

        private fun compactActionName(value: String): String =
            value.removePrefix("android.intent.action.")

        private fun compactCategoryName(value: String): String =
            value.removePrefix("android.intent.category.")

        private fun appendCompactList(builder: StringBuilder, label: String, values: List<String>) {
            if (values.isEmpty()) return
            builder.append(' ').append(label).append("=[")
                .append(values.joinToString(", "))
                .append(']')
        }
    }
}
