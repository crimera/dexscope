package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.util.ReferenceUtil
import com.android.tools.smali.dexlib2.util.TypeUtils

/** Maps DEX constructor parameter register spans to fields initialized from them. */
class ConstructorFields(
    private val dexRepository: DexRepository,
    private val traceArgument: TraceArgument,
) {
    data class Request(val apk: String, val classDescriptor: String)

    data class Parameter(
        val index: Int,
        val alias: String,
        val register: Int,
        val width: Int,
        val descriptor: String,
        val fields: List<String>,
    ) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "index" to index,
            "alias" to alias,
            "register" to register,
            "width" to width,
            "descriptor" to descriptor,
            "fields" to fields,
        )
    }

    data class Constructor(val signature: String, val parameters: List<Parameter>) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "signature" to signature,
            "parameters" to parameters.map(Parameter::toMap),
        )
    }

    data class Result(val classDescriptor: String, val constructors: List<Constructor>) {
        fun toMap(): Map<String, Any> = linkedMapOf(
            "class" to classDescriptor,
            "constructors" to constructors.map(Constructor::toMap),
        )
    }

    fun inspect(request: Request): Result {
        if (request.apk.isBlank()) throw failure("INVALID_ARGUMENT", "apk must be a non-empty path.", "Provide an APK path.")
        if (!request.classDescriptor.startsWith('L') || !request.classDescriptor.endsWith(';')) {
            throw failure("INVALID_ARGUMENT", "class must be a class descriptor.", "Use Lpackage/Class; syntax.")
        }
        val classes = dexRepository.load(request.apk).findClasses(request.classDescriptor)
        val classDef = when (classes.size) {
            0 -> throw failure("CLASS_NOT_FOUND", "Class '${request.classDescriptor}' was not found.", "Use an exact class descriptor.")
            1 -> classes.single()
            else -> throw failure("CLASS_AMBIGUOUS", "Class '${request.classDescriptor}' has multiple definitions.", "Use an APK with one definition.")
        }
        val constructors = classDef.methods.asSequence()
            .filter { it.name == "<init>" && it.implementation != null }
            .sortedBy { canonicalSignature(it) }
            .map { constructor -> mapConstructor(request.apk, classDef, constructor) }
            .toList()
        if (constructors.isEmpty()) {
            throw failure("CONSTRUCTORS_NOT_FOUND", "No concrete constructors were found in '${classDef.type}'.", "Choose a class with constructor bytecode.")
        }
        return Result(classDef.type, constructors)
    }

    private fun mapConstructor(apk: String, classDef: ClassDef, method: Method): Constructor {
        val implementation = method.implementation ?: error("Constructor implementation disappeared")
        val parameters = method.parameterTypes.map(CharSequence::toString)
        val isStatic = MethodUtil.isStatic(method)
        val firstParameterRegister = implementation.registerCount - MethodUtil.getParameterRegisterCount(method)
        var parameterRegister = firstParameterRegister + if (isStatic) 0 else 1
        var parameterAlias = if (isStatic) 0 else 1
        val layouts = parameters.mapIndexed { index, descriptor ->
            val width = if (TypeUtils.isWideType(descriptor)) 2 else 1
            ParameterLayout(index, parameterAlias, parameterRegister, width, descriptor).also {
                parameterRegister += width
                parameterAlias += width
            }
        }

        val instructions = implementation.instructions.toList()
        val fieldsByParameter = Array(layouts.size) { linkedSetOf<String>() }
        instructions.forEachIndexed { index, instruction ->
            if (!instruction.normalizedOpcodeName().startsWith("IPUT")) return@forEachIndexed
            val registers = instruction as? TwoRegisterInstruction ?: return@forEachIndexed
            val field = (instruction as? ReferenceInstruction)?.reference as? FieldReference ?: return@forEachIndexed
            if (field.definingClass != classDef.type) return@forEachIndexed

            val objectOrigins = traceArgument.trace(
                TraceArgument.Request(apk, classDef.type, canonicalSignature(method), atIndex = index, register = registers.registerB),
            ).definitions
            if (objectOrigins.none { it.sourceKind == "parameter" && it.parameterIndex == -1 }) {
                return@forEachIndexed
            }

            val valueOrigins = traceArgument.trace(
                TraceArgument.Request(apk, classDef.type, canonicalSignature(method), atIndex = index, register = registers.registerA),
            ).definitions
            valueOrigins.mapNotNull { origin ->
                origin.parameterIndex?.takeIf { it >= 0 && it < layouts.size }
            }.distinct().forEach { parameterIndex ->
                fieldsByParameter[parameterIndex] += "${field.name}:${field.type}"
            }
        }

        return Constructor(
            signature = canonicalSignature(method),
            parameters = layouts.map { layout ->
                val aliasEnd = layout.alias + layout.width - 1
                Parameter(
                    index = layout.index,
                    alias = if (layout.width == 1) "p${layout.alias}" else "p${layout.alias}..p$aliasEnd",
                    register = layout.register,
                    width = layout.width,
                    descriptor = layout.descriptor,
                    fields = fieldsByParameter[layout.index].sorted(),
                )
            },
        )
    }

    private fun canonicalSignature(method: Method): String = ReferenceUtil.getMethodDescriptor(method, true)

    private fun failure(code: String, message: String, recovery: String): DexAnalysisFailure =
        DexAnalysisFailure(code, message, recovery, retryable = false)

    private data class ParameterLayout(
        val index: Int,
        val alias: Int,
        val register: Int,
        val width: Int,
        val descriptor: String,
    )
}
