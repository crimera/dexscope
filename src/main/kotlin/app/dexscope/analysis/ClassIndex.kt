package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef

/**
 * In-memory index of class definitions for fast sub-millisecond searching,
 * prefix lookups, exact matching, and pagination.
 *
 * This cache avoids SQLite table scans and repeated on-disk string decoding on
 * warm queries.
 */
internal class ClassIndex(
    val apk: String,
    val classes: List<ClassSummary>,
) {
    data class ClassSummary(
        val descriptor: String,
        val dexEntry: String,
        val accessFlags: Int,
        val superclass: String?,
        val interfaces: List<String>,
        val fieldCount: Int,
        val methodCount: Int,
    ) {
        val isInnerClass: Boolean = descriptor.contains('$')
    }

    private val byDescriptor: Map<String, ClassSummary> by lazy {
        classes.associateBy { it.descriptor }
    }

    fun findExact(descriptor: String): ClassSummary? = byDescriptor[descriptor]

    fun search(
        request: SearchClasses.Request,
        matcher: ((String) -> Boolean)?,
        superclassFilter: SearchClasses.ClassFilter?,
        interfaceFilter: SearchClasses.ClassFilter?,
        normalizedPackage: String?,
    ): SearchClasses.Response {
        val candidates: Sequence<ClassSummary> = selectCandidates(request, normalizedPackage)

        val pagedClasses = ArrayList<String>(minOf(request.limit, 100))
        var totalMatches = 0

        for (classSummary in candidates) {
            if (!request.includeInnerClasses && classSummary.isInnerClass) continue
            if (normalizedPackage != null) {
                val rawPath = classSummary.descriptor.removePrefix("L").removeSuffix(";")
                if (!rawPath.startsWith(normalizedPackage)) continue
            }
            if (superclassFilter != null && !matchesClassFilter(classSummary.superclass, superclassFilter)) continue
            if (interfaceFilter != null && classSummary.interfaces.none { matchesClassFilter(it, interfaceFilter) }) continue
            if (matcher?.invoke(classSummary.descriptor) == false) continue

            val resultIndex = totalMatches
            totalMatches = Math.addExact(totalMatches, 1)
            if (resultIndex >= request.offset && pagedClasses.size < request.limit) {
                pagedClasses += formatClass(classSummary)
            }
        }

        val pageStart = minOf(request.offset, totalMatches)
        val pageEnd = minOf(totalMatches, pageStart + pagedClasses.size)
        val hasMore = pageEnd < totalMatches
        return SearchClasses.Response(
            format = OutputFormat.COMPACT,
            classes = pagedClasses,
            pagination = SearchClasses.Pagination(
                totalMatches = totalMatches,
                offset = request.offset,
                limit = request.limit,
                hasMore = hasMore,
                nextOffset = pageEnd.takeIf { hasMore },
            ),
        )
    }

    private fun selectCandidates(
        request: SearchClasses.Request,
        normalizedPackage: String?,
    ): Sequence<ClassSummary> {
        if (request.matchMode == SearchClasses.MatchMode.EXACT && request.query != null) {
            val q = request.query
            val internal = q.removePrefix("L").removeSuffix(";").replace('.', '/')
            val exact = byDescriptor[q]
                ?: byDescriptor["L$internal;"]
                ?: byDescriptor["L${internal.replace('/', '.')};"]
            return if (exact != null) sequenceOf(exact) else emptySequence()
        }

        if (request.matchMode == SearchClasses.MatchMode.PREFIX && request.query != null) {
            val query = request.query
            if (query.startsWith('L')) {
                val start = binarySearchLowerBound(query)
                val end = binarySearchUpperBound(query)
                if (start < end) {
                    return classes.subList(start, end).asSequence()
                }
            }
        }

        if (normalizedPackage != null && request.query == null) {
            val pkgPrefix = "L$normalizedPackage"
            val start = binarySearchLowerBound(pkgPrefix)
            val end = binarySearchUpperBound(pkgPrefix)
            if (start < end) {
                return classes.subList(start, end).asSequence()
            }
        }

        return classes.asSequence()
    }

    private fun binarySearchLowerBound(prefix: String): Int {
        var low = 0
        var high = classes.size
        while (low < high) {
            val mid = (low + high) ushr 1
            if (V3Collation.compareText(classes[mid].descriptor, prefix) < 0) {
                low = mid + 1
            } else {
                high = mid
            }
        }
        return low
    }

    private fun binarySearchUpperBound(prefix: String): Int {
        val next = nextPrefix(prefix) ?: return classes.size
        var low = 0
        var high = classes.size
        while (low < high) {
            val mid = (low + high) ushr 1
            if (V3Collation.compareText(classes[mid].descriptor, next) < 0) {
                low = mid + 1
            } else {
                high = mid
            }
        }
        return low
    }

    private fun nextPrefix(prefix: String): String? {
        val bytes = prefix.toByteArray(Charsets.UTF_8)
        var i = bytes.size - 1
        while (i >= 0 && (bytes[i].toInt() and 0xff) == 0xff) {
            i--
        }
        if (i < 0) return null
        val copy = bytes.copyOf(i + 1)
        copy[i] = (copy[i] + 1).toByte()
        return copy.toString(Charsets.UTF_8)
    }

    private fun matchesClassFilter(candidate: String?, filter: SearchClasses.ClassFilter): Boolean {
        if (candidate == null) return false
        var body = candidate.trim()
        if (body.startsWith('L') && (body.endsWith(';') || body.contains('/') || body.contains('.'))) {
            body = body.substring(1)
        }
        body = body.removeSuffix(";").replace('.', '/')
        if (filter.simpleName != null) {
            return body == filter.simpleName || body.endsWith("/${filter.simpleName}")
        }
        return "L$body;" == filter.descriptor
    }

    private fun formatClass(classRecord: ClassSummary): String {
        val isInterface = AccessFlags.INTERFACE.isSet(classRecord.accessFlags)
        val accessPrefix = AccessFlags.formatAccessFlagsForClass(classRecord.accessFlags).trim()
        val declaration = if (isInterface) {
            listOf(accessPrefix, classRecord.descriptor).filter(String::isNotEmpty).joinToString(" ")
        } else {
            listOf(accessPrefix, "class", classRecord.descriptor).filter(String::isNotEmpty).joinToString(" ")
        }
        val superclass = classRecord.superclass.takeUnless { isInterface }
        val interfaces = classRecord.interfaces.sortedWith(Comparator { left, right -> V3Collation.compareText(left, right) })

        return buildString {
            append(declaration)
            superclass?.let { append(" extends ").append(it) }
            if (interfaces.isNotEmpty()) {
                append(" implements ").append(interfaces.joinToString(", "))
            }
            append(" [dex: ")
                .append(classRecord.dexEntry)
                .append(", fields: ")
                .append(classRecord.fieldCount)
                .append(", methods: ")
                .append(classRecord.methodCount)
                .append(']')
        }
    }

    companion object {
        fun fromLoadedClasses(
            apk: String,
            classes: List<ClassDef>,
            dexEntryByDescriptor: Map<String, String>,
            dexEntryByClass: Map<ClassDef, String> = emptyMap(),
        ): ClassIndex {
            val summaries = classes.map { classDef ->
                val dexEntry = dexEntryByDescriptor[classDef.type]
                    ?: dexEntryByClass[classDef]
                    ?: "unknown.dex"
                ClassSummary(
                    descriptor = classDef.type,
                    dexEntry = dexEntry,
                    accessFlags = classDef.accessFlags,
                    superclass = classDef.superclass,
                    interfaces = classDef.interfaces.map { it.toString() },
                    fieldCount = classDef.fields.count(),
                    methodCount = classDef.methods.count(),
                )
            }.sortedWith(Comparator { left, right -> V3Collation.compareText(left.descriptor, right.descriptor) })
            return ClassIndex(apk, summaries)
        }

        fun fromIndexReader(apk: String, index: SqliteIndexStore.IndexReader): ClassIndex {
            val list = ArrayList<ClassSummary>()
            index.forEachClass { record ->
                list += ClassSummary(
                    descriptor = record.descriptor,
                    dexEntry = record.dexEntry,
                    accessFlags = record.accessFlags,
                    superclass = record.superclass,
                    interfaces = record.interfaces,
                    fieldCount = record.fieldCount,
                    methodCount = record.methodCount,
                )
            }
            list.sortWith(Comparator { left, right -> V3Collation.compareText(left.descriptor, right.descriptor) })
            return ClassIndex(apk, list)
        }
    }
}
