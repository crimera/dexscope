package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import java.util.Locale

/** Searches DEX bytecode and compiled resources for one ARGB color. */
internal class ColorSearch(
    private val dexRepository: DexRepository,
    private val resolveResource: ResolveResource,
) {
    companion object {
        const val DEFAULT_LIMIT = 100
        const val MAX_LIMIT = 500
        private const val UINT32_MASK = 0xffff_ffffL

        fun parseColor(raw: String): Int {
            val value = raw.trim()
            val argb = when {
                value.matches(Regex("(?i)^#[0-9a-f]{6}$")) ->
                    (0xff000000L or value.substring(1).toLong(16)).toInt()
                value.matches(Regex("(?i)^#[0-9a-f]{8}$")) ->
                    value.substring(1).toLong(16).toInt()
                value.matches(Regex("(?i)^0x[0-9a-f]{8}$")) ->
                    value.substring(2).toLong(16).toInt()
                else -> throw DexAnalysisFailure(
                    code = "INVALID_ARGUMENT",
                    message = "color '$raw' must be #RRGGBB, #AARRGGBB, or 0xAARRGGBB.",
                    recovery = "Provide a six- or eight-digit hexadecimal Android color.",
                    retryable = false,
                )
            }
            return argb
        }

        fun formatColor(argb: Int): String =
            "#%08X".format(Locale.ROOT, argb.toLong() and UINT32_MASK)

        private val CLASS_ORDER = Comparator<ClassDef> { left, right -> V3Collation.compareText(left.type, right.type) }
        private val METHOD_ORDER = Comparator<Pair<Method, String>> { left, right ->
            V3Collation.compareText(left.second, right.second)
        }
        private val OCCURRENCE_ORDER = Comparator<Occurrence> { left, right ->
            val classOrder = V3Collation.compareText(left.classDescriptor, right.classDescriptor)
            if (classOrder != 0) classOrder else {
                val methodOrder = V3Collation.compareText(left.method, right.method)
                if (methodOrder != 0) methodOrder else {
                    val offsetOrder = left.codeOffset.compareTo(right.codeOffset)
                    if (offsetOrder != 0) offsetOrder else (left.arrayIndex ?: -1).compareTo(right.arrayIndex ?: -1)
                }
            }
        }
        private val INT_MOVE_OPCODES = setOf("MOVE", "MOVE_FROM16", "MOVE_16")
        private val WIDE_MOVE_OPCODES = setOf("MOVE_WIDE", "MOVE_WIDE_FROM16", "MOVE_WIDE_16")
    }

    data class Request(
        val apk: String,
        val color: String,
        val limit: Int = DEFAULT_LIMIT,
    )

    data class Occurrence(
        val classDescriptor: String,
        val method: String,
        val codeOffset: Int,
        val opcode: String,
        val literal: String,
        val widthBits: Int?,
        val arrayIndex: Int? = null,
        val relatedOffset: Int? = null,
        val relatedOpcode: String? = null,
        val storeTarget: String? = null,
    ) {
        fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
            "class" to classDescriptor,
            "method" to method,
            "code_offset" to codeOffset,
            "opcode" to opcode,
            "literal" to literal,
            "width_bits" to widthBits,
        ).apply {
            arrayIndex?.let { put("array_index", it) }
            relatedOffset?.let { put("related_offset", it) }
            relatedOpcode?.let { put("related_opcode", it) }
            storeTarget?.let { put("store_target", it) }
        }
    }

    data class Result(
        val query: String,
        val argb: String,
        val occurrences: Map<String, List<Occurrence>>,
        val truncated: Map<String, Boolean>,
        val colors: List<ColorResourceValue>,
        val styles: List<ColorStyleValue>,
        val resourcesTruncated: Map<String, Boolean>,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "query" to query,
            "argb" to argb,
            "occurrences" to occurrences.mapValues { (_, matches) -> matches.map(Occurrence::toMap) },
            "truncated" to truncated,
            "resources" to linkedMapOf(
                "colors" to colors.map { color ->
                    linkedMapOf(
                        "id" to color.id,
                        "package" to color.packageName,
                        "name" to color.name,
                        "config" to color.config,
                        "value" to color.value,
                    )
                },
                "styles" to styles.map { style ->
                    linkedMapOf(
                        "package" to style.packageName,
                        "style" to style.style,
                        "attribute" to style.attribute,
                        "config" to style.config,
                        "value" to style.value,
                    )
                },
            ),
            "resources_truncated" to resourcesTruncated,
        )
    }

    private data class LocatedInstruction(
        val codeOffset: Int,
        val instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
    )

    private data class WideLiteralOrigin(
        val value: Long,
        val register: Int,
        val codeOffset: Int,
        val opcode: String,
    )

    private data class LongShift(
        val destinationRegister: Int,
        val sourceRegister: Int,
        val shiftRegister: Int,
    )

    fun search(request: Request): Result {
        if (request.limit !in 1..MAX_LIMIT) {
            throw DexAnalysisFailure(
                code = "INVALID_ARGUMENT",
                message = "limit must be between 1 and $MAX_LIMIT.",
                recovery = "Use a limit within the documented range.",
                retryable = false,
            )
        }
        val argb = parseColor(request.color)
        val loadedApk = dexRepository.load(request.apk)
        val groups = linkedMapOf(
            "narrow_int" to ArrayList<Occurrence>(),
            "wide_raw" to ArrayList<Occurrence>(),
            "compose_packed_srgb" to ArrayList<Occurrence>(),
            "compose_build_pattern" to ArrayList<Occurrence>(),
            "const_string" to ArrayList<Occurrence>(),
            "array_payload" to ArrayList<Occurrence>(),
        )

        loadedApk.classes.sortedWith(CLASS_ORDER).forEach { classDef ->
            classDef.methods
                .map { method -> method to methodSignature(method) }
                .sortedWith(METHOD_ORDER)
                .forEach methodLoop@{ (method, signature) ->
                    val implementation = method.implementation ?: return@methodLoop
                    scanMethod(classDef, signature, implementation.instructions.toList(), implementation.tryBlocks, argb, groups)
                }
        }

        val resourceMatches = try {
            findResourceOccurrences(request.apk, argb)
        } catch (error: DexAnalysisFailure) {
            if (error.code != "NO_RESOURCES") throw error
            ColorResourceMatches(emptyList(), emptyList())
        }

        val displayedGroups = linkedMapOf<String, List<Occurrence>>()
        val truncated = linkedMapOf<String, Boolean>()
        groups.forEach { (name, hits) ->
            val ordered = hits.sortedWith(OCCURRENCE_ORDER)
            displayedGroups[name] = ordered.take(request.limit)
            truncated[name] = ordered.size > request.limit
        }
        return Result(
            query = request.color,
            argb = formatColor(argb),
            occurrences = displayedGroups,
            truncated = truncated,
            colors = resourceMatches.colors.take(request.limit),
            styles = resourceMatches.styles.take(request.limit),
            resourcesTruncated = linkedMapOf(
                "colors" to (resourceMatches.colors.size > request.limit),
                "styles" to (resourceMatches.styles.size > request.limit),
            ),
        )
    }

    private fun findResourceOccurrences(apk: String, argb: Int): ColorResourceMatches {
        val matches = resolveResource.searchResolvedValues(
            apk = apk,
            value = formatColor(argb),
            type = null,
            includeStyleItems = true,
        )
        val colors = matches.asSequence()
            .filter { it.type == "color" }
            .map { match ->
                ColorResourceValue(
                    id = match.hexId,
                    packageName = match.packageName,
                    name = match.name,
                    config = colorConfiguration(match.configuration),
                    value = match.resolvedValue ?: match.value,
                )
            }
            .sortedWith(compareBy<ColorResourceValue> { it.packageName }.thenBy { it.name }.thenBy { it.config })
            .toList()
        val styles = matches.asSequence()
            .filter { it.type == "style" && it.attribute != null }
            .map { match ->
                ColorStyleValue(
                    packageName = match.packageName,
                    style = match.name,
                    attribute = requireNotNull(match.attribute),
                    config = colorConfiguration(match.configuration),
                    value = match.resolvedValue ?: match.value,
                )
            }
            .sortedWith(compareBy<ColorStyleValue> { it.packageName }.thenBy { it.style }.thenBy { it.attribute }.thenBy { it.config })
            .toList()
        return ColorResourceMatches(colors, styles)
    }

    private fun colorConfiguration(configuration: String): String =
        if (configuration == "()") "default" else configuration.removePrefix("(").removeSuffix(")")

    private fun scanMethod(
        classDef: ClassDef,
        method: String,
        instructions: List<com.android.tools.smali.dexlib2.iface.instruction.Instruction>,
        tryBlocks: List<com.android.tools.smali.dexlib2.iface.TryBlock<*>>,
        argb: Int,
        groups: Map<String, MutableList<Occurrence>>,
    ) {
        val located = ArrayList<LocatedInstruction>(instructions.size)
        var codeOffset = 0
        instructions.forEachIndexed { index, instruction ->
            located += LocatedInstruction(codeOffset, instruction)
            codeOffset = Math.addExact(codeOffset, instruction.codeUnits)
        }
        val blockStarts = basicBlockStarts(located, tryBlocks)
        val blockIds = IntArray(located.size)
        var blockId = 0
        val integerConstants = HashMap<Int, Long>()
        val wideConstants = HashMap<Int, WideLiteralOrigin>()

        located.forEachIndexed { index, location ->
            if (location.codeOffset in blockStarts && index > 0) {
                blockId++
                integerConstants.clear()
                wideConstants.clear()
            }
            blockIds[index] = blockId
            val instruction = location.instruction
            val opcode = instruction.opcode
            val opcodeName = opcode.name.uppercase(Locale.ROOT).replace('-', '_')

            when (instruction) {
                is NarrowLiteralInstruction -> {
                    val literal = instruction.narrowLiteral
                    if (opcodeName.startsWith("CONST") && !opcodeName.startsWith("CONST_WIDE") && literal == argb) {
                        groups.getValue("narrow_int") += occurrence(
                            classDef, method, location, opcodeName, literal.toLong(), Int.SIZE_BITS,
                        )
                    }
                }
            }

            when (instruction) {
                is WideLiteralInstruction -> {
                    if (opcodeName.startsWith("CONST_WIDE")) {
                        val literal = instruction.wideLiteral
                        if (isRawColor(literal, argb)) {
                            groups.getValue("wide_raw") += occurrence(
                                classDef, method, location, opcodeName, literal, Long.SIZE_BITS,
                            )
                        }
                        if (literal == packedColor(argb)) {
                            groups.getValue("compose_packed_srgb") += occurrence(
                                classDef, method, location, opcodeName, literal, Long.SIZE_BITS,
                            )
                        }
                    }
                }
            }

            val reference = (instruction as? ReferenceInstruction)?.reference
            val string = (reference as? StringReference)?.string
            if (string != null && matchesColorString(string, argb)) {
                groups.getValue("const_string") += Occurrence(
                    classDescriptor = classDef.type,
                    method = method,
                    codeOffset = location.codeOffset,
                    opcode = opcodeName,
                    literal = string,
                    widthBits = null,
                )
            }

            if (instruction is ArrayPayload) {
                instruction.arrayElements.forEachIndexed { arrayIndex, element ->
                    val literal = element.toLong()
                    if (isRawColor(literal, argb)) {
                        groups.getValue("array_payload") += occurrence(
                            classDef,
                            method,
                            location,
                            opcodeName,
                            literal,
                            instruction.elementWidth * Byte.SIZE_BITS,
                            arrayIndex,
                        )
                    }
                }
            }

            val shift = longShift(instruction)
            if (shift != null && integerConstants[shift.shiftRegister] == 32L) {
                val origin = wideConstants[shift.sourceRegister]
                if (origin != null && origin.register == shift.sourceRegister && isRawColor(origin.value, argb)) {
                    groups.getValue("compose_build_pattern") += Occurrence(
                        classDescriptor = classDef.type,
                        method = method,
                        codeOffset = origin.codeOffset,
                        opcode = origin.opcode,
                        literal = formatLiteral(origin.value, Long.SIZE_BITS),
                        widthBits = Long.SIZE_BITS,
                        relatedOffset = location.codeOffset,
                        relatedOpcode = opcodeName,
                        storeTarget = nextWideStore(located, blockIds, index, shift.destinationRegister),
                    )
                }
            }

            updateKnownRegisters(instruction, integerConstants, wideConstants, location)
        }
    }

    private fun basicBlockStarts(
        instructions: List<LocatedInstruction>,
        tryBlocks: List<com.android.tools.smali.dexlib2.iface.TryBlock<*>>,
    ): Set<Int> {
        val starts = HashSet<Int>()
        if (instructions.isNotEmpty()) starts += instructions.first().codeOffset
        val byOffset = instructions.associateBy(LocatedInstruction::codeOffset)

        instructions.forEach { location ->
            val instruction = location.instruction
            val opcodeName = instruction.opcode.name.uppercase(Locale.ROOT).replace('-', '_')
            if (instruction is OffsetInstruction) {
                val target = location.codeOffset + instruction.codeOffset
                starts += target
                if (opcodeName == "PACKED_SWITCH" || opcodeName == "SPARSE_SWITCH") {
                    val payload = byOffset[target]?.instruction as? SwitchPayload
                    payload?.switchElements?.forEach { element ->
                        starts += location.codeOffset + element.offset
                    }
                }
            }
            if (isControlFlowBoundary(opcodeName)) starts += location.codeOffset + instruction.codeUnits
        }
        tryBlocks.forEach { block ->
            starts += block.startCodeAddress
            starts += block.startCodeAddress + block.codeUnitCount
            block.exceptionHandlers.forEach { handler -> starts += handler.handlerCodeAddress }
        }
        return starts
    }

    private fun isControlFlowBoundary(opcode: String): Boolean =
        opcode.startsWith("IF_") ||
            opcode.startsWith("GOTO") ||
            opcode == "PACKED_SWITCH" ||
            opcode == "SPARSE_SWITCH" ||
            opcode.startsWith("RETURN") ||
            opcode == "THROW"

    private fun longShift(instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction): LongShift? =
        when (instruction.opcode) {
            Opcode.SHL_LONG -> (instruction as? ThreeRegisterInstruction)?.let {
                LongShift(it.registerA, it.registerB, it.registerC)
            }
            Opcode.SHL_LONG_2ADDR -> (instruction as? TwoRegisterInstruction)?.let {
                LongShift(it.registerA, it.registerA, it.registerB)
            }
            else -> null
        }

    private fun updateKnownRegisters(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
        integerConstants: MutableMap<Int, Long>,
        wideConstants: MutableMap<Int, WideLiteralOrigin>,
        location: LocatedInstruction,
    ) {
        val opcode = instruction.opcode
        val opcodeName = opcode.name.uppercase(Locale.ROOT).replace('-', '_')
        val registerInstruction = instruction as? OneRegisterInstruction

        if (opcodeName.startsWith("CONST_WIDE") && instruction is WideLiteralInstruction && registerInstruction != null) {
            val register = registerInstruction.registerA
            forgetRegister(register, integerConstants, wideConstants)
            forgetRegister(register + 1, integerConstants, wideConstants)
            wideConstants[register] = WideLiteralOrigin(
                value = instruction.wideLiteral,
                register = register,
                codeOffset = location.codeOffset,
                opcode = opcodeName,
            )
            return
        }

        if (opcodeName.startsWith("CONST") &&
            !opcodeName.startsWith("CONST_WIDE") &&
            instruction is NarrowLiteralInstruction &&
            registerInstruction != null
        ) {
            val register = registerInstruction.registerA
            forgetRegister(register, integerConstants, wideConstants)
            integerConstants[register] = instruction.narrowLiteral.toLong()
            return
        }

        val twoRegisters = instruction as? TwoRegisterInstruction
        if (twoRegisters != null && opcodeName in INT_MOVE_OPCODES) {
            val copied = integerConstants[twoRegisters.registerB]
            forgetRegister(twoRegisters.registerA, integerConstants, wideConstants)
            if (copied != null) integerConstants[twoRegisters.registerA] = copied
            return
        }
        if (twoRegisters != null && opcodeName in WIDE_MOVE_OPCODES) {
            val copied = wideConstants[twoRegisters.registerB]
            forgetRegister(twoRegisters.registerA, integerConstants, wideConstants)
            forgetRegister(twoRegisters.registerA + 1, integerConstants, wideConstants)
            if (copied != null) wideConstants[twoRegisters.registerA] = copied
            return
        }

        if (!opcode.setsRegister() && !opcode.setsWideRegister()) return
        val destination = when (instruction) {
            is ThreeRegisterInstruction -> instruction.registerA
            is TwoRegisterInstruction -> instruction.registerA
            is OneRegisterInstruction -> instruction.registerA
            else -> return
        }
        forgetRegister(destination, integerConstants, wideConstants)
        if (opcode.setsWideRegister()) {
            forgetRegister(destination + 1, integerConstants, wideConstants)
        }
    }

    private fun forgetRegister(
        register: Int,
        integerConstants: MutableMap<Int, Long>,
        wideConstants: MutableMap<Int, WideLiteralOrigin>,
    ) {
        integerConstants.remove(register)
        wideConstants.remove(register)
        wideConstants.remove(register - 1)
    }

    private fun nextWideStore(
        instructions: List<LocatedInstruction>,
        blockIds: IntArray,
        shiftIndex: Int,
        valueRegister: Int,
    ): String? {
        val blockId = blockIds[shiftIndex]
        for (index in shiftIndex + 1 until instructions.size) {
            if (blockIds[index] != blockId) return null
            val instruction = instructions[index].instruction
            val reference = (instruction as? ReferenceInstruction)?.reference as? FieldReference
            when (instruction.opcode) {
                Opcode.SPUT_WIDE -> {
                    if ((instruction as? OneRegisterInstruction)?.registerA == valueRegister) {
                        return fieldSignature(reference)
                    }
                }
                Opcode.IPUT_WIDE -> {
                    if ((instruction as? TwoRegisterInstruction)?.registerA == valueRegister) {
                        return fieldSignature(reference)
                    }
                }
                else -> Unit
            }
            if (touchesRegister(instruction, valueRegister) || touchesRegister(instruction, valueRegister + 1)) return null
        }
        return null
    }

    private fun touchesRegister(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
        register: Int,
    ): Boolean = when (instruction) {
        is RegisterRangeInstruction -> register in instruction.startRegister until (instruction.startRegister + instruction.registerCount)
        is FiveRegisterInstruction -> register in listOf(
            instruction.registerC,
            instruction.registerD,
            instruction.registerE,
            instruction.registerF,
            instruction.registerG,
        ).take(instruction.registerCount)
        is ThreeRegisterInstruction -> register == instruction.registerA || register == instruction.registerB || register == instruction.registerC
        is TwoRegisterInstruction -> register == instruction.registerA || register == instruction.registerB
        is OneRegisterInstruction -> register == instruction.registerA
        else -> false
    }

    private fun fieldSignature(reference: FieldReference?): String? = reference?.let {
        "${it.definingClass}->${it.name}:${it.type}"
    }

    private fun occurrence(
        classDef: ClassDef,
        method: String,
        location: LocatedInstruction,
        opcode: String,
        literal: Long,
        widthBits: Int,
        arrayIndex: Int? = null,
    ): Occurrence = Occurrence(
        classDescriptor = classDef.type,
        method = method,
        codeOffset = location.codeOffset,
        opcode = opcode,
        literal = formatLiteral(literal, widthBits),
        widthBits = widthBits,
        arrayIndex = arrayIndex,
    )

    private fun matchesColorString(value: String, argb: Int): Boolean {
        val color = when {
            value.matches(Regex("(?i)^#[0-9a-f]{6}$")) ->
                (0xff000000L or value.substring(1).toLong(16)).toInt()
            value.matches(Regex("(?i)^#[0-9a-f]{8}$")) ->
                value.substring(1).toLong(16).toInt()
            else -> return false
        }
        return color == argb
    }

    private fun isRawColor(value: Long, argb: Int): Boolean =
        value == argb.toLong() || value == (argb.toLong() and UINT32_MASK)

    private fun packedColor(argb: Int): Long = (argb.toLong() and UINT32_MASK) shl 32

    private fun formatLiteral(value: Long, widthBits: Int): String {
        val digits = widthBits / 4
        val encoded = value.toULong().toString(16).padStart(digits, '0')
        return "0x${encoded.takeLast(digits)}"
    }

    private fun methodSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString(separator = "")})${method.returnType}"

    private fun formatMethod(classDescriptor: String, method: String): String = "$classDescriptor->$method"

    private fun occurrenceText(occurrence: Occurrence): String =
        "${formatMethod(occurrence.classDescriptor, occurrence.method)} @ 0x${occurrence.codeOffset.toString(16)} " +
            "${occurrence.opcode} ${occurrence.literal}${occurrence.storeTarget?.let { " -> $it" }.orEmpty()}"

    fun compact(result: Result): String {
        val lines = ArrayList<String>()
        result.occurrences.forEach { (form, matches) ->
            matches.forEach { occurrence -> lines += "$form: ${occurrenceText(occurrence)}" }
            if (result.truncated[form] == true) lines += "$form: truncated"
        }
        result.colors.forEach { color ->
            lines += "resource: ${color.id} ${color.packageName}:color/${color.name} (${color.config}) = ${color.value}"
        }
        result.styles.forEach { style ->
            lines += "style: ${style.packageName}:style/${style.style} ${style.attribute} (${style.config}) = ${style.value}"
        }
        if (result.resourcesTruncated["colors"] == true) lines += "resource: color entries truncated"
        if (result.resourcesTruncated["styles"] == true) lines += "style: entries truncated"
        return lines.joinToString("\n").ifEmpty { "NO_MATCH" }
    }

}
