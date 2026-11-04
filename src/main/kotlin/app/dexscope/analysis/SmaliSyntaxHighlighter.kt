package app.dexscope.analysis

internal enum class SmaliColorMode {
    AUTO,
    ALWAYS,
    NEVER,
}

/** Adds terminal styles without changing any smali characters or line endings. */
internal object SmaliSyntaxHighlighter {
    private const val RESET = "\u001B[0m"
    private const val DIRECTIVE = "\u001B[36m"
    private const val OPCODE = "\u001B[32m"
    private const val STRING = "\u001B[33m"
    private const val DESCRIPTOR = "\u001B[35m"
    private const val REGISTER = "\u001B[34m"
    private const val LABEL = "\u001B[96m"
    private const val NUMBER = "\u001B[31m"
    private const val COMMENT = "\u001B[90m"

    fun shouldColor(mode: SmaliColorMode, stdoutIsTerminal: Boolean): Boolean = when (mode) {
        SmaliColorMode.AUTO -> stdoutIsTerminal
        SmaliColorMode.ALWAYS -> true
        SmaliColorMode.NEVER -> false
    }

    fun highlight(source: String): String {
        if (source.isEmpty()) return source
        val output = StringBuilder(source.length + source.length / 4)
        var inMethod = false
        var lineStart = 0
        while (lineStart < source.length) {
            val newline = source.indexOf('\n', lineStart)
            val lineEnd = if (newline < 0) source.length else newline
            var firstTokenStart = lineStart
            while (firstTokenStart < lineEnd && source[firstTokenStart].isWhitespace()) firstTokenStart++
            var firstTokenEnd = firstTokenStart
            while (firstTokenEnd < lineEnd && !source[firstTokenEnd].isWhitespace()) firstTokenEnd++
            val firstToken = source.substring(firstTokenStart, firstTokenEnd)
            val methodEnd = firstToken == ".end" && nextWord(source, firstTokenEnd, lineEnd) == "method"
            val opcodeRange = if (
                inMethod && firstTokenStart < firstTokenEnd &&
                !firstToken.startsWith('.') && !firstToken.startsWith(':') && !firstToken.startsWith('#')
            ) {
                firstTokenStart to firstTokenEnd
            } else {
                null
            }

            colorLine(source, lineStart, lineEnd, output, opcodeRange)
            if (newline >= 0) output.append('\n')
            if (firstToken == ".method") inMethod = true
            if (methodEnd) inMethod = false
            if (newline < 0) break
            lineStart = newline + 1
        }
        return output.toString()
    }

    private fun colorLine(
        source: String,
        start: Int,
        end: Int,
        output: StringBuilder,
        opcodeRange: Pair<Int, Int>?,
    ) {
        var index = start
        while (index < end) {
            val opcode = opcodeRange
            if (opcode != null && index == opcode.first) {
                appendColored(output, source, opcode.first, opcode.second, OPCODE)
                index = opcode.second
                continue
            }

            val character = source[index]
            when {
                character == '#' -> {
                    appendColored(output, source, index, end, COMMENT)
                    break
                }
                character == '"' || character == '\'' -> {
                    val tokenEnd = quotedEnd(source, index, end, character)
                    appendColored(output, source, index, tokenEnd, STRING)
                    index = tokenEnd
                }
                character == '.' && index + 1 < end && isIdentifierStart(source[index + 1]) -> {
                    val tokenEnd = identifierEnd(source, index + 1, end, allowHyphen = true)
                    appendColored(output, source, index, tokenEnd, DIRECTIVE)
                    index = tokenEnd
                }
                character == ':' && index + 1 < end && isLabelCharacter(source[index + 1]) -> {
                    val tokenEnd = labelEnd(source, index + 1, end)
                    appendColored(output, source, index, tokenEnd, LABEL)
                    index = tokenEnd
                }
                character == '[' || character == 'L' -> {
                    val tokenEnd = descriptorEnd(source, index, end)
                    if (tokenEnd != null) {
                        appendColored(output, source, index, tokenEnd, DESCRIPTOR)
                        index = tokenEnd
                    } else {
                        output.append(character)
                        index++
                    }
                }
                (character == 'v' || character == 'p') && isRegisterBoundaryBefore(source, index, start) -> {
                    val tokenEnd = registerEnd(source, index, end)
                    if (tokenEnd != null) {
                        appendColored(output, source, index, tokenEnd, REGISTER)
                        index = tokenEnd
                    } else {
                        output.append(character)
                        index++
                    }
                }
                character.isDigit() ||
                    ((character == '-' || character == '+') && index + 1 < end && source[index + 1].isDigit()) ||
                    (character == '.' && index + 1 < end && source[index + 1].isDigit()) -> {
                    val tokenEnd = numberEnd(source, index, end)
                    if (tokenEnd != null) {
                        appendColored(output, source, index, tokenEnd, NUMBER)
                        index = tokenEnd
                    } else {
                        output.append(character)
                        index++
                    }
                }
                else -> {
                    output.append(character)
                    index++
                }
            }
        }
    }

    private fun nextWord(source: String, start: Int, end: Int): String {
        var index = start
        while (index < end && source[index].isWhitespace()) index++
        val wordStart = index
        while (index < end && !source[index].isWhitespace()) index++
        return source.substring(wordStart, index)
    }

    private fun quotedEnd(source: String, start: Int, end: Int, quote: Char): Int {
        var index = start + 1
        var escaped = false
        while (index < end) {
            val character = source[index]
            if (!escaped && character == quote) return index + 1
            escaped = !escaped && character == '\\'
            if (character != '\\') escaped = false
            index++
        }
        return end
    }

    private fun descriptorEnd(source: String, start: Int, end: Int): Int? {
        var index = start
        while (index < end && source[index] == '[') index++
        if (index >= end) return null
        if (source[index] in "VZBSCIJFD") return index + 1
        if (source[index] != 'L') return null
        index++
        val typeStart = index
        while (index < end && source[index] != ';' && !source[index].isWhitespace()) index++
        return if (index > typeStart && index < end && source[index] == ';') index + 1 else null
    }

    private fun registerEnd(source: String, start: Int, end: Int): Int? {
        var index = start + 1
        if (index >= end || !source[index].isDigit()) return null
        while (index < end && source[index].isDigit()) index++
        if (index < end && isIdentifierCharacter(source[index])) return null
        return index
    }

    private fun numberEnd(source: String, start: Int, end: Int): Int? {
        var index = start
        if (source[index] == '-' || source[index] == '+') index++
        if (index + 1 < end && source[index] == '0' && (source[index + 1] == 'x' || source[index + 1] == 'X')) {
            index += 2
            val digitsStart = index
            while (index < end && source[index].digitToIntOrNull(16) != null) index++
            if (index == digitsStart) return null
            if (index < end && (source[index] == 'L' || source[index] == 'l')) index++
            return index.takeIf { it == end || !isIdentifierCharacter(source[it]) }
        }

        val integerStart = index
        while (index < end && source[index].isDigit()) index++
        var digits = index > integerStart
        if (index < end && source[index] == '.') {
            index++
            val fractionStart = index
            while (index < end && source[index].isDigit()) index++
            digits = digits || index > fractionStart
        }
        if (!digits) return null
        if (index < end && (source[index] == 'e' || source[index] == 'E')) {
            val exponent = index
            index++
            if (index < end && (source[index] == '-' || source[index] == '+')) index++
            val exponentStart = index
            while (index < end && source[index].isDigit()) index++
            if (index == exponentStart) index = exponent
        }
        if (index < end && source[index] in "fFdDlL") index++
        return index.takeIf { it == end || !isIdentifierCharacter(source[it]) }
    }

    private fun labelEnd(source: String, start: Int, end: Int): Int {
        var index = start
        while (index < end && isLabelCharacter(source[index])) index++
        return index
    }

    private fun identifierEnd(source: String, start: Int, end: Int, allowHyphen: Boolean): Int {
        var index = start
        while (index < end && (isIdentifierCharacter(source[index]) || (allowHyphen && source[index] == '-'))) index++
        return index
    }

    private fun isRegisterBoundaryBefore(source: String, index: Int, lineStart: Int): Boolean =
        index == lineStart || !isIdentifierCharacter(source[index - 1])

    private fun isIdentifierStart(character: Char): Boolean = character.isLetter() || character == '_'

    private fun isIdentifierCharacter(character: Char): Boolean =
        character.isLetterOrDigit() || character == '_' || character == '$'

    private fun isLabelCharacter(character: Char): Boolean =
        isIdentifierCharacter(character) || character == '-' || character == '.'

    private fun appendColored(output: StringBuilder, source: String, start: Int, end: Int, color: String) {
        output.append(color).append(source, start, end).append(RESET)
    }
}
