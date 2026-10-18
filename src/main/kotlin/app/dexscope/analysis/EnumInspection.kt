package app.dexscope.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import java.util.LinkedHashMap
import java.util.Locale

internal fun Instruction.normalizedOpcodeName(): String =
    opcode.name.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_')

class EnumInspection(private val dexRepository: DexRepository) {
    data class Request(val apk: String, val classDescriptor: String)

    data class Constant(val ordinal: Int, val name: String, val field: String) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "ordinal" to ordinal,
            "name" to name,
            "field" to field,
        )
    }

    data class Result(val classDescriptor: String, val constants: List<Constant>) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "class" to classDescriptor,
            "constants" to constants.map(Constant::toMap),
        )
    }

    fun inspect(request: Request): Result {
        if (request.apk.isBlank()) throw invalid("apk must be a non-empty path.")
        if (!isClassDescriptor(request.classDescriptor)) throw invalid("class must be a class descriptor.")

        val loadedApk = dexRepository.load(request.apk)
        val matches = loadedApk.findClasses(request.classDescriptor)
        val classDef = when {
            matches.isEmpty() -> throw failure(
                "CLASS_NOT_FOUND",
                "Class '${request.classDescriptor}' was not found in APK '${request.apk}'.",
                "Use search-classes to find the exact class descriptor.",
            )
            matches.size > 1 -> throw failure(
                "CLASS_AMBIGUOUS",
                "Class '${request.classDescriptor}' appears in multiple DEX entries.",
                "Use an APK with one definition for the requested class.",
            )
            else -> matches.single()
        }
        if (classDef.superclass != ENUM_DESCRIPTOR) {
            throw failure(
                "NOT_ENUM",
                "Class '${classDef.type}' does not directly extend java.lang.Enum.",
                "Provide an enum class descriptor.",
            )
        }

        val constants = EnumConstantIndex(loadedApk.classes).constants(classDef)
        if (constants.isEmpty()) {
            throw failure(
                "ENUM_CONSTANTS_NOT_FOUND",
                "No enum constants could be resolved from '${classDef.type}' initialization.",
                "Use an APK that retains enum names, ordinals, and static constant assignments in <clinit>.",
            )
        }
        return Result(classDef.type, constants.map { Constant(it.ordinal, it.name, it.field) })
    }

    private fun isClassDescriptor(value: String): Boolean =
        value.startsWith('L') && value.endsWith(';') && value.length > 2 && !value.any(Char::isWhitespace)

    private fun invalid(message: String): DexAnalysisFailure = failure(
        "INVALID_ARGUMENT",
        message,
        "Provide an APK path and class descriptor such as Lcom/example/Mode;.",
    )

    private fun failure(code: String, message: String, recovery: String): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = recovery,
        retryable = false,
    )

    companion object {
        private const val ENUM_DESCRIPTOR = "Ljava/lang/Enum;"
    }
}

internal data class EnumConstantValue(
    val ordinal: Int,
    val name: String,
    val field: String,
    val descriptor: String,
)

/** Resolves names from enum constructor arguments, not obfuscatable field names. */
internal class EnumConstantIndex(classes: List<ClassDef>) {
    private val classesByType = classes.groupBy { it.type }
    private val cached = HashMap<String, List<EnumConstantValue>>()

    fun constants(descriptor: String): List<EnumConstantValue> =
        classesByType[descriptor]?.singleOrNull()?.let(::constants).orEmpty()

    fun constants(classDef: ClassDef): List<EnumConstantValue> = cached.getOrPut(classDef.type) {
        if (classDef.superclass != "Ljava/lang/Enum;") return@getOrPut emptyList()
        val staticEnumFields = classDef.fields.asSequence()
            .filter { it.type == classDef.type && AccessFlags.STATIC.isSet(it.accessFlags) }
            .map { it.name }
            .toSet()
        if (staticEnumFields.isEmpty()) return@getOrPut emptyList()

        val initializer = classDef.methods.singleOrNull { it.name == "<clinit>" }?.implementation
            ?: return@getOrPut emptyList()
        val registerValues = HashMap<Int, EnumRegisterValue>()
        val objects = HashMap<Int, EnumConstantData>()
        val assigned = LinkedHashMap<String, EnumConstantData>()
        var nextObjectId = 0
        var pendingFactory: EnumConstantData? = null

        for (instruction in initializer.instructions) {
            val opcode = instruction.normalizedOpcodeName()
            val operands = SoundCfgMapper.registersOf(instruction)
            val destination = if (
                opcode.startsWith("NEW_INSTANCE") || opcode.startsWith("CONST") ||
                opcode.startsWith("SGET") || opcode.startsWith("MOVE")
            ) operands.firstOrNull() else null
            val copied = when {
                opcode.startsWith("MOVE") && instruction is TwoRegisterInstruction -> registerValues[instruction.registerB]
                opcode == "MOVE_RESULT_OBJECT" -> pendingFactory?.let { data ->
                    EnumRegisterValue.EnumObject(nextObjectId++, classDef.type).also { objects[it.id] = data }
                }
                else -> null
            }
            destination?.let { registerValues.remove(it) }
            if (destination != null && instruction.opcode.setsWideRegister()) registerValues.remove(destination + 1)
            if (destination != null && copied != null) registerValues[destination] = copied
            pendingFactory = null

            if (destination != null) {
                when {
                    opcode == "NEW_INSTANCE" -> {
                        val type = ((instruction as? ReferenceInstruction)?.reference as? com.android.tools.smali.dexlib2.iface.reference.TypeReference)?.type
                        if (type == classDef.type) {
                            val instance = EnumRegisterValue.EnumObject(nextObjectId++, classDef.type)
                            registerValues[destination] = instance
                        }
                    }
                    opcode == "CONST_STRING" || opcode == "CONST_STRING_JUMBO" -> {
                        val value = ((instruction as? ReferenceInstruction)?.reference as? StringReference)?.string
                        if (value != null) registerValues[destination] = EnumRegisterValue.StringValue(value)
                    }
                    opcode.startsWith("CONST") && instruction is NarrowLiteralInstruction -> {
                        registerValues[destination] = EnumRegisterValue.IntValue(instruction.narrowLiteral)
                    }
                    opcode.startsWith("SGET") -> {
                        val field = (instruction as? ReferenceInstruction)?.reference as? FieldReference
                        if (field?.definingClass == classDef.type && field.type == classDef.type) {
                            registerValues[destination] = EnumRegisterValue.EnumField(field.name)
                        }
                    }
                }
            }

            val reference = (instruction as? ReferenceInstruction)?.reference as? MethodReference
            if (reference != null && opcode.startsWith("INVOKE")) {
                val arguments = invokeArgumentStarts(instruction, reference)
                val parameterTypes = reference.parameterTypes.map(CharSequence::toString)
                val isEnumConstructor = reference.name == "<init>" &&
                    parameterTypes.size >= 2 && parameterTypes[0] == "Ljava/lang/String;" && parameterTypes[1] == "I"
                if (isEnumConstructor && arguments.size >= 3) {
                    val receiver = registerValues[arguments[0]] as? EnumRegisterValue.EnumObject
                    val name = (registerValues[arguments[1]] as? EnumRegisterValue.StringValue)?.value
                    val ordinal = (registerValues[arguments[2]] as? EnumRegisterValue.IntValue)?.value
                    if (receiver?.descriptor == classDef.type && name != null && ordinal != null) {
                        objects[receiver.id] = EnumConstantData(ordinal, name)
                    }
                } else if (reference.returnType == classDef.type && opcode.startsWith("INVOKE_STATIC")) {
                    pendingFactory = factoryConstant(parameterTypes, arguments, registerValues)
                }
            }

            if (opcode.startsWith("SPUT") && instruction is OneRegisterInstruction) {
                val field = (instruction as? ReferenceInstruction)?.reference as? FieldReference
                val instance = registerValues[instruction.registerA] as? EnumRegisterValue.EnumObject
                val data = instance?.let { objects[it.id] }
                if (
                    field != null && field.definingClass == classDef.type && field.type == classDef.type &&
                    field.name in staticEnumFields && data != null
                ) {
                    assigned[field.name] = data
                }
            }
        }

        assigned.mapNotNull { (field, data) ->
            data.takeIf { it.ordinal >= 0 }?.let {
                EnumConstantValue(it.ordinal, it.name, field, classDef.type)
            }
        }.sortedBy(EnumConstantValue::ordinal)
    }

    fun constantForField(descriptor: String, field: String): EnumConstantValue? =
        constants(descriptor).singleOrNull { it.field == field }

    private fun factoryConstant(
        parameterTypes: List<String>,
        arguments: List<Int>,
        values: Map<Int, EnumRegisterValue>,
    ): EnumConstantData? {
        val nameIndex = parameterTypes.indexOf("Ljava/lang/String;")
        val ordinalIndex = parameterTypes.indices.firstOrNull { it > nameIndex && parameterTypes[it] == "I" } ?: -1
        if (nameIndex < 0 || ordinalIndex < 0) return null
        val name = arguments.getOrNull(nameIndex)?.let(values::get) as? EnumRegisterValue.StringValue ?: return null
        val ordinal = arguments.getOrNull(ordinalIndex)?.let(values::get) as? EnumRegisterValue.IntValue ?: return null
        return EnumConstantData(ordinal.value, name.value)
    }

    private fun invokeArgumentStarts(instruction: Instruction, reference: MethodReference): List<Int> {
        val registers = SoundCfgMapper.registersOf(instruction)
        val isStatic = instruction.normalizedOpcodeName().startsWith("INVOKE_STATIC")
        var registerIndex = if (isStatic) 0 else 1
        val result = ArrayList<Int>(reference.parameterTypes.size + if (isStatic) 0 else 1)
        if (!isStatic) registers.firstOrNull()?.let(result::add)
        reference.parameterTypes.forEach { type ->
            registers.getOrNull(registerIndex)?.let(result::add)
            registerIndex += if (type.toString() == "J" || type.toString() == "D") 2 else 1
        }
        return result
    }

    private data class EnumConstantData(val ordinal: Int, val name: String)

    private sealed interface EnumRegisterValue {
        data class StringValue(val value: String) : EnumRegisterValue
        data class IntValue(val value: Int) : EnumRegisterValue
        data class EnumObject(val id: Int, val descriptor: String) : EnumRegisterValue
        data class EnumField(val field: String) : EnumRegisterValue
    }
}

/** Enum-case annotation for direct ordinal values, trivial helpers, and Java switch maps. */
internal class EnumCaseResolver(classes: List<ClassDef>) {
    private val classesByType = classes.groupBy { it.type }
    private val constants = EnumConstantIndex(classes)
    private val switchMaps = HashMap<String, Map<Int, String>>()
    private val methodCache = HashMap<String, Method?>()

    fun namesForSwitch(method: Method, instructions: List<Instruction>, switchIndex: Int): Map<Int, String> {
        val switch = instructions.getOrNull(switchIndex) as? OneRegisterInstruction ?: return emptyMap()
        val origin = resolveIntegerOrigin(method, instructions, switchIndex, switch.registerA, 0, HashSet())
        return when (origin) {
            is IntegerOrigin.EnumOrdinal -> constants.constants(origin.enumType)
                .associate { it.ordinal to it.name }
            is IntegerOrigin.SwitchMap -> switchMapNames(origin.field)
            null -> emptyMap()
        }
    }

    private fun resolveIntegerOrigin(
        method: Method,
        instructions: List<Instruction>,
        beforeIndex: Int,
        register: Int,
        depth: Int,
        seen: MutableSet<Pair<Int, Int>>,
    ): IntegerOrigin? {
        if (depth > MAX_ORIGIN_DEPTH) return null
        for (index in beforeIndex - 1 downTo 0) {
            if (!definesRegister(instructions[index], register)) continue
            val instruction = instructions[index]
            return when {
                instruction.normalizedOpcodeName().startsWith("MOVE") && instruction is TwoRegisterInstruction ->
                    resolveIntegerOrigin(method, instructions, index, instruction.registerB, depth + 1, seen)

                instruction.normalizedOpcodeName() == "MOVE_RESULT" -> {
                    val callIndex = previousExecutableIndex(instructions, index)
                    val call = callIndex?.let(instructions::getOrNull) ?: return null
                    val reference = (call as? ReferenceInstruction)?.reference as? MethodReference
                    if (reference == null) return null
                    if (
                        reference.name == "ordinal" && reference.returnType == "I" &&
                        reference.parameterTypes.isEmpty() && !call.normalizedOpcodeName().startsWith("INVOKE_STATIC")
                    ) {
                        val receiver = SoundCfgMapper.registersOf(call).firstOrNull() ?: return null
                        val enumType = inferRegisterType(method, instructions, callIndex, receiver, depth + 1, HashSet())
                        enumType?.takeIf(::isEnum)?.let(IntegerOrigin::EnumOrdinal)
                    } else if (reference.returnType == "I") {
                        val helperType = ordinalTypeFromHelper(reference, depth + 1)
                        val callArguments = invokeArgumentStarts(call, reference)
                        val inputType = callArguments.asSequence()
                            .mapNotNull { arg -> inferRegisterType(method, instructions, callIndex, arg, depth + 1, HashSet()) }
                            .firstOrNull(::isEnum)
                        (helperType ?: inputType)?.let(IntegerOrigin::EnumOrdinal)
                    } else null
                }

                instruction.normalizedOpcodeName().startsWith("AGET") && instruction is com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction -> {
                    val arrayField = staticFieldForRegister(method, instructions, index, instruction.registerB)
                    arrayField?.let(IntegerOrigin::SwitchMap)
                }

                else -> null
            }
        }
        return null
    }

    private fun ordinalTypeFromHelper(reference: MethodReference, depth: Int): String? {
        if (depth > MAX_ORIGIN_DEPTH || reference.returnType != "I") return null
        val method = methodFor(reference)
        method ?: return null
        val instructions = method.implementation?.instructions?.toList() ?: return null
        val candidates = instructions.mapIndexedNotNull { index, instruction ->
            val call = (instruction as? ReferenceInstruction)?.reference as? MethodReference ?: return@mapIndexedNotNull null
            if (call.name != "ordinal" || call.returnType != "I") return@mapIndexedNotNull null
            val receiver = invokeArgumentStarts(instruction, call).firstOrNull() ?: return@mapIndexedNotNull null
            inferRegisterType(method, instructions, index, receiver, depth + 1, HashSet())?.takeIf(::isEnum)
        }.distinct()
        return candidates.singleOrNull()
    }

    private fun inferRegisterType(
        method: Method,
        instructions: List<Instruction>,
        beforeIndex: Int,
        register: Int,
        depth: Int,
        seen: MutableSet<Pair<Int, Int>>,
    ): String? {
        if (depth > MAX_ORIGIN_DEPTH || !seen.add(beforeIndex to register)) return null
        for (index in beforeIndex - 1 downTo 0) {
            val instruction = instructions[index]
            if (!definesRegister(instruction, register)) continue
            val reference = (instruction as? ReferenceInstruction)?.reference
            return when {
                instruction.opcode == com.android.tools.smali.dexlib2.Opcode.CHECK_CAST ->
                    (reference as? com.android.tools.smali.dexlib2.iface.reference.TypeReference)?.type
                instruction.opcode == com.android.tools.smali.dexlib2.Opcode.NEW_INSTANCE ->
                    (reference as? com.android.tools.smali.dexlib2.iface.reference.TypeReference)?.type
                instruction.normalizedOpcodeName().startsWith("MOVE") && instruction is TwoRegisterInstruction ->
                    inferRegisterType(method, instructions, index, instruction.registerB, depth + 1, seen)
                instruction.normalizedOpcodeName().startsWith("IGET") || instruction.normalizedOpcodeName().startsWith("SGET") ->
                    (reference as? FieldReference)?.type
                instruction.normalizedOpcodeName() == "MOVE_RESULT_OBJECT" -> {
                    val call = previousExecutableIndex(instructions, index)?.let(instructions::getOrNull)
                    ((call as? ReferenceInstruction)?.reference as? MethodReference)?.returnType
                }
                else -> null
            }
        }
        return parameterTypeAtRegister(method, register)
    }

    private fun parameterTypeAtRegister(method: Method, register: Int): String? {
        val implementation = method.implementation ?: return null
        val parameters = method.parameterTypes.map(CharSequence::toString)
        val parameterCount = try {
            com.android.tools.smali.dexlib2.util.MethodUtil.getParameterRegisterCount(method)
        } catch (_: RuntimeException) {
            return null
        }
        var next = implementation.registerCount - parameterCount
        if (!com.android.tools.smali.dexlib2.util.MethodUtil.isStatic(method)) {
            if (register == next) return method.definingClass
            next++
        }
        parameters.forEach { type ->
            if (register == next) return type
            next += if (type == "J" || type == "D") 2 else 1
        }
        return null
    }

    private fun staticFieldForRegister(
        method: Method,
        instructions: List<Instruction>,
        beforeIndex: Int,
        register: Int,
    ): FieldReference? {
        for (index in beforeIndex - 1 downTo 0) {
            val instruction = instructions[index]
            if (!definesRegister(instruction, register)) continue
            return when {
                instruction.normalizedOpcodeName().startsWith("SGET_OBJECT") ->
                    (instruction as? ReferenceInstruction)?.reference as? FieldReference
                instruction.normalizedOpcodeName().startsWith("MOVE") && instruction is TwoRegisterInstruction ->
                    staticFieldForRegister(method, instructions, index, instruction.registerB)
                else -> null
            }
        }
        return null
    }

    private fun switchMapNames(field: FieldReference): Map<Int, String> = switchMaps.getOrPut(fieldKey(field)) {
        val owner = classesByType[field.definingClass]?.singleOrNull() ?: return@getOrPut emptyMap()
        val initializer = owner.methods.singleOrNull { it.name == "<clinit>" }?.implementation
            ?: return@getOrPut emptyMap()
        val values = HashMap<Int, MapRegisterValue>()
        val assignedArrays = HashMap<Int, FieldReference>()
        val arrayIdsByField = HashMap<String, Int>()
        val mappingsByArray = HashMap<Int, MutableMap<Int, EnumConstantValue>>()
        var nextArrayId = 0
        var pendingOrdinal: MapRegisterValue.EnumOrdinal? = null

        for (instruction in initializer.instructions) {
            val opcode = instruction.normalizedOpcodeName()
            val registers = SoundCfgMapper.registersOf(instruction)
            val destination = if (
                opcode == "NEW_ARRAY" || opcode.startsWith("SGET_OBJECT") || opcode.startsWith("CONST") ||
                opcode.startsWith("MOVE")
            ) registers.firstOrNull() else null
            val copied = when {
                opcode.startsWith("MOVE") && instruction is TwoRegisterInstruction -> values[instruction.registerB]
                opcode == "MOVE_RESULT" -> pendingOrdinal
                else -> null
            }
            destination?.let(values::remove)
            if (destination != null && copied != null) values[destination] = copied
            pendingOrdinal = null

            if (destination != null) {
                when {
                    opcode == "NEW_ARRAY" -> values[destination] = MapRegisterValue.Array(nextArrayId++)
                    opcode.startsWith("SGET_OBJECT") -> {
                        val field = (instruction as? ReferenceInstruction)?.reference as? FieldReference
                        val arrayId = field?.let { arrayIdsByField[fieldKey(it)] }
                        if (arrayId != null) values[destination] = MapRegisterValue.Array(arrayId)
                        val enumField = field
                        val constant = enumField?.let { constants.constantForField(it.definingClass, it.name) }
                        if (constant != null) values[destination] = MapRegisterValue.EnumField(constant)
                    }
                    opcode.startsWith("CONST") && instruction is NarrowLiteralInstruction ->
                        values[destination] = MapRegisterValue.IntValue(instruction.narrowLiteral)
                }
            }

            val methodReference = (instruction as? ReferenceInstruction)?.reference as? MethodReference
            if (opcode.startsWith("INVOKE") && methodReference?.name == "ordinal") {
                val receiver = invokeArgumentStarts(instruction, methodReference).firstOrNull()
                val enumField = receiver?.let(values::get) as? MapRegisterValue.EnumField
                pendingOrdinal = enumField?.let { MapRegisterValue.EnumOrdinal(it.constant) }
            }

            if (opcode.startsWith("SPUT_OBJECT") && instruction is OneRegisterInstruction) {
                val array = values[instruction.registerA] as? MapRegisterValue.Array
                val staticField = (instruction as? ReferenceInstruction)?.reference as? FieldReference
                if (array != null && staticField != null && staticField.type == "[I") {
                    assignedArrays[array.id] = staticField
                    arrayIdsByField[fieldKey(staticField)] = array.id
                }
            }

            if (opcode == "APUT" && instruction is com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction) {
                val value = values[instruction.registerA] as? MapRegisterValue.IntValue ?: continue
                val array = values[instruction.registerB] as? MapRegisterValue.Array ?: continue
                val ordinal = values[instruction.registerC] as? MapRegisterValue.EnumOrdinal ?: continue
                mappingsByArray.getOrPut(array.id) { HashMap() }[value.value] = ordinal.constant
            }
        }

        val arrayId = assignedArrays.entries.singleOrNull { (_, assignedField) -> fieldKey(assignedField) == fieldKey(field) }?.key
            ?: return@getOrPut emptyMap()
        mappingsByArray[arrayId].orEmpty().mapValues { (_, constant) -> constant.name }
    }

    private fun methodFor(reference: MethodReference): Method? {
        val signature = methodReferenceSignature(reference)
        val key = "${reference.definingClass}->$signature"
        if (methodCache.containsKey(key)) return methodCache[key]
        val method = classesByType[reference.definingClass]?.singleOrNull()?.methods
            ?.singleOrNull { candidate ->
                "${candidate.name}(${candidate.parameterTypes.joinToString(separator = "") { it.toString() }})${candidate.returnType}" == signature
            }
        methodCache[key] = method
        return method
    }

    private fun methodReferenceSignature(reference: MethodReference): String =
        "${reference.name}(${reference.parameterTypes.joinToString(separator = "") { it.toString() }})${reference.returnType}"

    private fun invokeArgumentStarts(instruction: Instruction, reference: MethodReference): List<Int> {
        val registers = SoundCfgMapper.registersOf(instruction)
        val isStatic = instruction.normalizedOpcodeName().startsWith("INVOKE_STATIC")
        var cursor = if (isStatic) 0 else 1
        val result = ArrayList<Int>(reference.parameterTypes.size + if (isStatic) 0 else 1)
        if (!isStatic) registers.firstOrNull()?.let(result::add)
        reference.parameterTypes.forEach { type ->
            registers.getOrNull(cursor)?.let(result::add)
            cursor += if (type.toString() == "J" || type.toString() == "D") 2 else 1
        }
        return result
    }

    private fun definesRegister(instruction: Instruction, register: Int): Boolean {
        if (!instruction.opcode.setsRegister()) return false
        val destination = SoundCfgMapper.registersOf(instruction).firstOrNull() ?: return false
        return destination == register
    }

    private fun previousExecutableIndex(instructions: List<Instruction>, from: Int): Int? =
        (from - 1 downTo 0).firstOrNull { !instructions[it].opcode.format.isPayloadFormat }

    private fun isEnum(type: String): Boolean =
        classesByType[type]?.singleOrNull()?.superclass == "Ljava/lang/Enum;"

    private fun fieldKey(field: FieldReference): String =
        "${field.definingClass}->${field.name}:${field.type}"

    private sealed interface IntegerOrigin {
        data class EnumOrdinal(val enumType: String) : IntegerOrigin
        data class SwitchMap(val field: FieldReference) : IntegerOrigin
    }

    private sealed interface MapRegisterValue {
        data class Array(val id: Int) : MapRegisterValue
        data class IntValue(val value: Int) : MapRegisterValue
        data class EnumField(val constant: EnumConstantValue) : MapRegisterValue
        data class EnumOrdinal(val constant: EnumConstantValue) : MapRegisterValue
    }

    companion object {
        private const val MAX_ORIGIN_DEPTH = 8
    }
}
