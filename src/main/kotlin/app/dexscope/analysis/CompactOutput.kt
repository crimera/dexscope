package app.dexscope.analysis

/** Keeps empty human searches visible without changing table or JSON results. */
internal fun compactNoMatches(compact: String, table: Boolean): String =
    compact.ifEmpty { if (table) "" else "0 matches" }
