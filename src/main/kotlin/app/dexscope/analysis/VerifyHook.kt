package app.dexscope.analysis

import java.util.regex.PatternSyntaxException

/** Checks a patched method for expected rendered instructions. */
class VerifyHook(private val inspectMethod: InspectMethod) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
        val methodSignature: String,
        val expectations: List<String>,
        val atIndex: Int? = null,
    )

    data class InstructionMatch(
        val index: Int,
        val instruction: String,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "index" to index,
            "instruction" to instruction,
        )
    }

    data class ExpectationResult(
        val pattern: String,
        val matches: List<InstructionMatch>,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "pattern" to pattern,
            "matched" to matches.isNotEmpty(),
            "matches" to matches.map(InstructionMatch::toMap),
        )
    }

    data class Result(
        val classDescriptor: String,
        val methodSignature: String,
        val atIndex: Int?,
        val expectations: List<ExpectationResult>,
    ) {
        val passed: Boolean get() = expectations.all { it.matches.isNotEmpty() }
        val status: String get() = if (passed) "PASS" else "FAIL"

        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "class" to classDescriptor,
            "method" to "$classDescriptor->$methodSignature",
            "status" to status,
            "passed" to passed,
            "at_index" to atIndex,
            "expectations" to expectations.map(ExpectationResult::toMap),
        )

        fun toCompactString(): String = buildString {
            append(status).append(' ').append(classDescriptor).append("->").append(methodSignature)
            expectations.forEach { expectation ->
                append('\n').append("  expect /").append(expectation.pattern).append("/: ")
                    .append(if (expectation.matches.isEmpty()) "NO MATCH" else "${expectation.matches.size} match(es)")
                expectation.matches.forEach { match ->
                    append('\n').append("    [").append(match.index).append("] ").append(match.instruction)
                }
            }
        }
    }

    fun verify(request: Request): Result {
        if (request.expectations.isEmpty()) {
            throw invalid("At least one --expect pattern is required.")
        }
        if (request.expectations.any(String::isEmpty)) {
            throw invalid("--expect patterns must not be empty.")
        }
        if (request.atIndex != null && request.atIndex < 0) {
            throw invalid("at_index must be non-negative.")
        }

        val patterns = request.expectations.map { pattern ->
            try {
                pattern to Regex(pattern)
            } catch (error: PatternSyntaxException) {
                throw invalid("--expect '$pattern' is not a valid regular expression: ${safeMessage(error)}", error)
            } catch (error: IllegalArgumentException) {
                throw invalid("--expect '$pattern' is not a valid regular expression: ${safeMessage(error)}", error)
            }
        }
        val inspection = inspectMethod.inspect(
            InspectMethod.Request(
                apk = request.apk,
                classDescriptor = request.classDescriptor,
                methodSignature = request.methodSignature,
                all = true,
                includeInstructionDetails = false,
            ),
        ) as InspectMethod.CompactInspection
        val instructions = inspection.instructions
            .filterNot { it == "---" }
            .mapIndexed(::InstructionMatch)

        return Result(
            classDescriptor = inspection.method.classDescriptor,
            methodSignature = inspection.method.signature,
            atIndex = request.atIndex,
            expectations = patterns.map { (pattern, regex) ->
                ExpectationResult(
                    pattern = pattern,
                    matches = instructions.filter { instruction ->
                        (request.atIndex == null || instruction.index == request.atIndex) &&
                            regex.containsMatchIn(instruction.instruction)
                    },
                )
            },
        )
    }

    private fun invalid(message: String, cause: Throwable? = null): DexAnalysisFailure = DexAnalysisFailure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = "Correct the verify-hook arguments and retry.",
        retryable = false,
        cause = cause,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private companion object {
        const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}
