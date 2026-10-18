package app.dexscope.analysis

class SearchAnchors(private val dexRepository: DexRepository) {
    companion object {
        const val DEFAULT_LIMIT = 25
        const val MAX_LIMIT = 100
        private const val MAX_DIAGNOSTIC_LENGTH = 500
    }

    data class Request(
        val apk: String,
        val kind: Kind,
        val anchor: String,
        val packageFilter: String?,
        val limit: Int,
        val cursor: Int,
    )

    enum class Kind {
        STRING,
        TYPE,
        METHOD,
        INTEGER,
    }

    data class Match(
        val classDescriptor: String,
        val method: String,
        val codeOffset: Int,
        val opcode: String,
        val literal: String? = null,
        val literalWidthBits: Int? = null,
    )

    data class Page(
        val matches: List<Match>,
        val nextCursor: String?,
    )

    /**
     * Applies pagination to the deterministic sequence returned by
     * [AnchorIndex]. This keeps exact and method-prefix searches on the same
     * cursor contract: a cursor is the number of matching instructions
     * consumed from the ordered result sequence.
     */
    fun search(request: Request): Page {
        validateRequest(request)
        val anchorKind = request.kind.toAnchorKind()
        val scope = SqliteIndexStore.Scope.forAnchor(anchorKind)
        return try {
            dexRepository.persistentIndex.withCompletedScopeOrElse(
                apk = request.apk,
                scope = scope,
                indexed = { index -> pageFromRows(request, index) },
                fallback = { searchInMemory(request, anchorKind) },
            )
        } catch (error: DexAnalysisFailure) {
            throw error
        } catch (error: RuntimeException) {
            throw DexAnalysisFailure(
                code = "SEARCH_FAILED",
                message = "Anchor search failed for APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Retry once; if it persists, replace or re-obtain the APK.",
                retryable = true,
                cause = error,
            )
        }
    }

    private fun searchInMemory(
        request: Request,
        anchorKind: AnchorKind,
    ): Page {
        val loadedApk = dexRepository.load(request.apk)
        val matches = loadedApk.anchorIndex.matches(
            kind = anchorKind,
            anchor = request.anchor,
            packagePrefix = request.packageFilter?.removePrefix("L"),
        )
        val pageMatches = ArrayList<Match>(request.limit)
        val iterator = matches.iterator()
        var consumed = 0
        while (iterator.hasNext()) {
            val match = iterator.next().toMatch()
            if (consumed >= request.cursor && pageMatches.size < request.limit) pageMatches += match
            consumed = try {
                Math.addExact(consumed, 1)
            } catch (error: ArithmeticException) {
                throw DexAnalysisFailure(
                    code = "SEARCH_FAILED",
                    message = "Search result count overflowed while scanning APK '${request.apk}'.",
                    recovery = "Narrow the search with package_filter, then retry.",
                    retryable = false,
                    cause = error,
                )
            }
            if (pageMatches.size == request.limit && iterator.hasNext()) {
                return Page(pageMatches, consumed.toString())
            }
        }
        if (request.cursor > consumed) {
            throw DexAnalysisFailure(
                code = "INVALID_CURSOR",
                message = "cursor is past the end of the search results.",
                recovery = "Restart pagination from the first page by omitting cursor.",
                retryable = false,
            )
        }
        return Page(pageMatches, null)
    }

    private fun pageFromRows(request: Request, index: SqliteIndexStore.IndexReader): Page {
        val page = index.anchorPage(
            kind = request.kind.toAnchorKind(),
            anchor = request.anchor,
            packagePrefix = request.packageFilter?.removePrefix("L"),
            cursor = request.cursor,
            limit = request.limit,
        )
        if (!page.cursorValid) {
            throw DexAnalysisFailure(
                code = "INVALID_CURSOR",
                message = "cursor is past the end of the search results.",
                recovery = "Restart pagination from the first page by omitting cursor.",
                retryable = false,
            )
        }
        val nextCursor = if (page.hasMore) {
            try {
                Math.addExact(request.cursor, request.limit).toString()
            } catch (error: ArithmeticException) {
                throw DexAnalysisFailure(
                    code = "SEARCH_FAILED",
                    message = "Search result cursor overflowed for APK '${request.apk}'.",
                    recovery = "Narrow the search with package_filter, then retry.",
                    retryable = false,
                    cause = error,
                )
            }
        } else null
        return Page(page.matches.map { it.toMatch() }, nextCursor)
    }

    private fun validateRequest(request: Request) {
        if (request.limit !in 1..MAX_LIMIT) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a positive limit no greater than $MAX_LIMIT.",
                retryable = false,
            )
        }
        if (request.cursor < 0) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "cursor must not be negative.",
                recovery = "Use zero for the first page or the returned next_cursor.",
                retryable = false,
            )
        }
    }

    private fun Kind.toAnchorKind(): AnchorKind = when (this) {
        Kind.STRING -> AnchorKind.STRING
        Kind.TYPE -> AnchorKind.TYPE
        Kind.METHOD -> AnchorKind.METHOD
        Kind.INTEGER -> AnchorKind.INTEGER
    }

    private fun SqliteIndexStore.AnchorRecord.toMatch(): Match = Match(
        classDescriptor = classDescriptor,
        method = method,
        codeOffset = codeOffset,
        opcode = opcode,
        literal = value.takeIf { kind == AnchorKind.INTEGER },
        literalWidthBits = when {
            kind != AnchorKind.INTEGER -> null
            opcode.startsWith("CONST_WIDE") -> Long.SIZE_BITS
            opcode == "ARRAY_PAYLOAD" -> null
            else -> Int.SIZE_BITS
        },
    )

    private fun IndexedAnchorMatch.toMatch(): Match = Match(
        classDescriptor = classDescriptor,
        method = method,
        codeOffset = codeOffset,
        opcode = opcode,
        literal = literal,
        literalWidthBits = literalWidthBits,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName
}
