package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.debug.LineNumber
import com.android.tools.smali.dexlib2.util.ReferenceUtil

/** Resolves obfuscated Java stack frames against DEX methods and debug lines. */
class DeobfuscateStackTrace(
    private val dexRepository: DexRepository,
    private val inspectMethod: InspectMethod = InspectMethod(dexRepository),
) {
    data class Request(
        val apk: String,
        val text: String,
    )

    data class InstructionLocation(
        val codeOffset: Int,
        val instruction: String,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "code_offset" to codeOffset,
            "instruction" to instruction,
        )
    }

    data class MethodCandidate(
        val signature: String,
        val interpretation: String,
        val locations: List<InstructionLocation>,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "signature" to signature,
            "interpretation" to interpretation,
            "locations" to locations.map(InstructionLocation::toMap),
        )
    }

    data class Frame(
        val originalLine: String,
        val classDescriptor: String,
        val methodName: String,
        val location: String,
        val lineNumber: Int?,
        val interpretation: String,
        val candidates: List<MethodCandidate>,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf(
            "line" to originalLine,
            "class" to classDescriptor,
            "method" to methodName,
            "location" to location,
            "line_number" to lineNumber,
            "interpretation" to interpretation,
            "ambiguous" to (candidates.size > 1),
            "candidates" to candidates.map(MethodCandidate::toMap),
        )
    }

    data class Result(
        val apk: String,
        val frames: List<Frame>,
        val output: String,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "frame_count" to frames.size,
            "frames" to frames.map(Frame::toMap),
            "output" to output,
        )
    }

    private data class ParsedFrame(
        val classDescriptor: String,
        val methodName: String,
        val location: String,
        val lineNumber: Int?,
    )

    fun deobfuscate(request: Request): Result {
        if (request.text.length > MAX_STACK_TEXT_LENGTH) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "stack trace exceeds $MAX_STACK_TEXT_LENGTH characters.",
                recovery = "Provide a smaller stack trace or split it into multiple requests.",
                retryable = false,
            )
        }

        val loadedApk = dexRepository.load(request.apk)
        val frames = mutableListOf<Frame>()
        val output = request.text.split('\n').flatMap { line ->
            val parsed = parseFrame(line) ?: return@flatMap listOf(line)
            val resolved = resolveFrame(loadedApk, parsed, line, request.apk)
            frames += resolved
            renderFrame(resolved)
        }.joinToString("\n")

        return Result(request.apk, frames, output)
    }

    private fun resolveFrame(
        loadedApk: DexRepository.LoadedApk,
        parsed: ParsedFrame,
        originalLine: String,
        apk: String,
    ): Frame {
        val classMatches = loadedApk.findClasses(parsed.classDescriptor)
        val candidates = classMatches
            .flatMap { classDef -> classDef.methods }
            .filter { method -> method.name == parsed.methodName }
            .distinctBy(::fullMethodSignature)
            .sortedBy(::fullMethodSignature)
            .map { method ->
                val lineLocations = parsed.lineNumber?.let { lineNumber ->
                    findLineLocations(apk, parsed.classDescriptor, method, lineNumber)
                }.orEmpty()
                val dexPcLocations = if (
                    lineLocations.isEmpty() && parsed.lineNumber != null &&
                    parsed.location.startsWith("Unknown Source", ignoreCase = true)
                ) {
                    findPcLocation(apk, parsed.classDescriptor, method, parsed.lineNumber)
                } else {
                    emptyList()
                }
                MethodCandidate(
                    signature = fullMethodSignature(method),
                    interpretation = when {
                        lineLocations.isNotEmpty() -> "dex_debug_line_number"
                        dexPcLocations.isNotEmpty() -> "dex_pc"
                        parsed.lineNumber != null -> "unresolved_source_position"
                        else -> "no_line_number"
                    },
                    locations = lineLocations.ifEmpty { dexPcLocations },
                )
            }

        val interpretations = candidates.map { it.interpretation }.distinct()
        val interpretation = when {
            interpretations.isEmpty() -> "unresolved_method"
            interpretations.size == 1 -> interpretations.single()
            else -> "mixed_line_and_pc"
        }

        return Frame(
            originalLine = originalLine,
            classDescriptor = parsed.classDescriptor,
            methodName = parsed.methodName,
            location = parsed.location,
            lineNumber = parsed.lineNumber,
            interpretation = interpretation,
            candidates = candidates,
        )
    }

    private fun findLineLocations(
        apk: String,
        classDescriptor: String,
        method: Method,
        lineNumber: Int,
    ): List<InstructionLocation> {
        val implementation = method.implementation ?: return emptyList()
        val lineEvents = implementation.debugItems
            .filterIsInstance<LineNumber>()
            .sortedBy { it.codeAddress }
        if (lineEvents.isEmpty()) return emptyList()

        var eventIndex = 0
        var activeLine: Int? = null
        var codeOffset = 0
        val locations = mutableListOf<InstructionLocation>()
        implementation.instructions.forEach { instruction ->
            while (eventIndex < lineEvents.size && lineEvents[eventIndex].codeAddress <= codeOffset) {
                activeLine = lineEvents[eventIndex].lineNumber
                eventIndex++
            }
            if (activeLine == lineNumber) {
                instructionAt(apk, classDescriptor, method, codeOffset)?.let(locations::add)
            }
            codeOffset = Math.addExact(codeOffset, instruction.codeUnits)
        }
        return locations
    }

    private fun findPcLocation(
        apk: String,
        classDescriptor: String,
        method: Method,
        codeOffset: Int,
    ): List<InstructionLocation> {
        val implementation = method.implementation ?: return emptyList()
        var currentOffset = 0
        implementation.instructions.forEach { instruction ->
            if (currentOffset == codeOffset) {
                return listOfNotNull(instructionAt(apk, classDescriptor, method, codeOffset))
            }
            currentOffset = Math.addExact(currentOffset, instruction.codeUnits)
        }
        return emptyList()
    }

    private fun instructionAt(
        apk: String,
        classDescriptor: String,
        method: Method,
        codeOffset: Int,
    ): InstructionLocation? {
        val inspection = inspectMethod.inspect(
            InspectMethod.Request(
                apk = apk,
                classDescriptor = classDescriptor,
                methodSignature = ReferenceUtil.getMethodDescriptor(method, true),
                aroundOffset = codeOffset,
                limit = 1,
                includeInstructionDetails = false,
            ),
        ) as InspectMethod.CompactInspection
        val text = inspection.instructions.firstOrNull { rendered ->
            rendered.contains("[${codeOffset.toString(16).padStart(4, '0')}]")
        } ?: return null
        return InstructionLocation(codeOffset, text)
    }

    private fun parseFrame(line: String): ParsedFrame? {
        val match = FRAME_PATTERN.matchEntire(line) ?: return null
        val ownerAndMethod = match.groupValues[1]
        val separator = ownerAndMethod.lastIndexOf('.')
        if (separator <= 0 || separator == ownerAndMethod.lastIndex) return null

        val className = ownerAndMethod.substring(0, separator)
        val methodName = ownerAndMethod.substring(separator + 1)
        val location = match.groupValues[2]
        val lineNumber = LINE_NUMBER_PATTERN.find(location)?.groupValues?.get(1)?.toIntOrNull()
        val classDescriptor = "L${className.replace('.', '/')};"
        return ParsedFrame(classDescriptor, methodName, location, lineNumber)
    }

    private fun renderFrame(frame: Frame): List<String> = buildList {
        add(frame.originalLine)
        if (frame.candidates.isEmpty()) {
            add("  -> no method named ${frame.methodName} found in ${frame.classDescriptor}")
            return@buildList
        }

        if (frame.candidates.size > 1) {
            add("  -> ambiguous: ${frame.candidates.size} candidate methods")
        }
        frame.candidates.forEach { candidate ->
            add("  -> ${candidate.signature}")
            if (frame.lineNumber == null) {
                add("     ${frame.location}: no source line number to map")
            } else {
                when {
                    candidate.interpretation == "dex_debug_line_number" -> {
                        candidate.locations.forEach { location ->
                            add("     ${frame.location} interpreted as a DEX debug line number -> ${location.instruction}")
                        }
                    }
                    candidate.interpretation == "dex_pc" -> {
                        candidate.locations.forEach { location ->
                            add("     ${frame.location} interpreted as DEX pc ${frame.lineNumber} (code units) -> ${location.instruction}")
                        }
                    }
                    else -> add("     ${frame.location} matched neither a DEX debug line nor an instruction pc")
                }
            }
        }
    }

    private fun fullMethodSignature(method: Method): String =
        "${method.definingClass}->${ReferenceUtil.getMethodDescriptor(method, true)}"

    private companion object {
        const val MAX_STACK_TEXT_LENGTH = 16 * 1024
        val FRAME_PATTERN = Regex("^\\s*at\\s+(.+?)\\(([^()]*)\\)\\s*$")
        val LINE_NUMBER_PATTERN = Regex(":([0-9]+)$")
    }
}
