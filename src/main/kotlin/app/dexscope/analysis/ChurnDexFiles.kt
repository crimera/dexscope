package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.base.reference.BaseMethodReference
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.Annotation
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.MethodParameter
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import java.io.IOException
import java.nio.file.Path
import java.util.LinkedHashMap
import java.util.zip.ZipFile

/** A method identity that is independent of the dexlib2 implementation it came from. */
internal data class MethodId(
    val definingClass: String,
    val name: String,
    val parameters: List<String>,
    val returnType: String,
) {
    override fun toString(): String =
        parameters.joinToString("", "$definingClass->$name(", ")$returnType")

    companion object {
        fun of(method: MethodReference): MethodId = MethodId(
            method.definingClass,
            method.name,
            method.parameterTypes.map(CharSequence::toString),
            method.returnType,
        )
    }
}

internal fun isStatic(accessFlags: Int): Boolean = accessFlags and 0x8 != 0

internal fun registerWidth(type: CharSequence): Int = if (type[0] == 'J' || type[0] == 'D') 2 else 1

/** Registers occupied by the incoming arguments, including the receiver. */
internal fun incomingRegisters(method: Method): Int =
    MethodUtil.getParameterRegisterCount(method.parameterTypes, isStatic(method.accessFlags))

/** Element type of an array descriptor, or the descriptor itself. */
internal fun elementType(type: String): String = type.trimStart('[')

internal fun packageOf(type: String): String =
    type.lastIndexOf('/').let { if (it < 0) "L" else type.substring(0, it + 1) }

private val STATIC_INVOKES = setOf(Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE)

private val DIRECT_INVOKES = setOf(Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE)

internal fun isStaticInvoke(opcode: Opcode): Boolean = opcode in STATIC_INVOKES

internal fun isDirectInvoke(opcode: Opcode): Boolean = opcode in DIRECT_INVOKES

/**
 * A private view of one DEX. Decoding strings dominates whole-APK passes, so each string and type
 * is decoded once. The view is never shared with [DexRepository].
 */
internal class ChurnDexFile(opcodes: Opcodes, val raw: ByteArray) : DexBackedDexFile(opcodes, raw) {
    private val cachedStrings by lazy { CachedSection(super.getStringSection()) }
    private val cachedTypes by lazy { CachedSection(super.getTypeSection()) }

    override fun getStringSection(): OptionalIndexedSection<String> = cachedStrings
    override fun getTypeSection(): OptionalIndexedSection<String> = cachedTypes

    private class CachedSection(private val source: OptionalIndexedSection<String>) :
        OptionalIndexedSection<String>() {
        // Racing writers store equal strings, so the array needs no lock.
        private val values = arrayOfNulls<String>(source.size)

        override fun get(index: Int): String =
            values[index] ?: source[index].also { values[index] = it }

        override fun getOptional(index: Int): String? = if (index == -1) null else get(index)
        override fun getOffset(index: Int): Int = source.getOffset(index)
        override val size: Int get() = values.size
    }
}

internal object ChurnDexFiles {
    val DEX_ENTRY = Regex("classes([2-9]|[1-9][0-9]+)?\\.dex")
    private const val DEX_VERSION_OFFSET = 4
    private const val DEX_VERSION_LENGTH = 3
    private const val MAX_DEX_VERSION = 40

    fun entryName(number: Int): String = if (number == 1) "classes.dex" else "classes$number.dex"

    /** Reads the DEX files Android would load, in class-lookup order. */
    fun read(apk: Path): LinkedHashMap<String, ChurnDexFile> {
        val result = LinkedHashMap<String, ChurnDexFile>()
        try {
            ZipFile(apk.toFile()).use { zip ->
                generateSequence(1, Int::inc).map(::entryName).forEach { name ->
                    val entry = zip.getEntry(name) ?: return@use
                    result[name] = parse(name, zip.getInputStream(entry).use { it.readBytes() })
                }
            }
        } catch (error: IOException) {
            throw DexAnalysisFailure(
                code = "APK_PARSE_FAILED",
                message = "Could not read '$apk' as an APK: ${error.message}",
                recovery = "Provide a readable APK file.",
                retryable = false,
                cause = error,
            )
        }
        if (result.isEmpty()) {
            throw DexAnalysisFailure(
                code = "NO_DEX_FOUND",
                message = "'$apk' has no top-level classes.dex.",
                recovery = "Pass a plain APK. Extract the base APK from .apkm or .xapk containers first.",
                retryable = false,
            )
        }
        return result
    }

    fun parse(name: String, bytes: ByteArray): ChurnDexFile {
        val version = if (bytes.size < DEX_VERSION_OFFSET + DEX_VERSION_LENGTH) {
            null
        } else {
            String(bytes, DEX_VERSION_OFFSET, DEX_VERSION_LENGTH, Charsets.US_ASCII).toIntOrNull()
        }
        if (version == null || version > MAX_DEX_VERSION) {
            throw DexAnalysisFailure(
                code = "UNSUPPORTED_DEX",
                message = "$name has unsupported DEX version '${version ?: "unknown"}'.",
                recovery = "Use an APK with DEX versions 035 through 0$MAX_DEX_VERSION.",
                retryable = false,
            )
        }
        return ChurnDexFile(Opcodes.forDexVersion(version), bytes)
    }
}

/** The classes ART would load: the first definition of each type in DEX order. */
internal class ChurnClassIndex(dexFiles: Collection<DexFile>) {
    private val homes = HashMap<String, DexFile>()
    val classes: Map<String, ClassDef> = HashMap<String, ClassDef>().also { index ->
        dexFiles.forEach { dex ->
            dex.classes.forEach { if (index.putIfAbsent(it.type, it) == null) homes[it.type] = dex }
        }
    }

    /** False for a definition that an earlier DEX shadows. dexlib2 recreates class objects, so compare files. */
    fun isLoaded(type: String, dex: DexFile): Boolean = homes[type] === dex

    sealed interface Resolution<out T> {
        data class Found<T>(val owner: ClassDef, val member: T) : Resolution<T>

        /** The lookup left the APK, so a framework class may declare the member. */
        data object External : Resolution<Nothing>
        data object Missing : Resolution<Nothing>
    }

    fun resolveField(reference: FieldReference) = resolve(reference.definingClass) { owner ->
        owner.fields.firstOrNull { it.name == reference.name && it.type == reference.type }
    }

    fun resolveMethod(reference: MethodReference) = resolve(reference.definingClass) { owner ->
        owner.methods.firstOrNull { it.name == reference.name && sameSignature(it, reference) }
    }

    private inline fun <T : Any> resolve(start: String, find: (ClassDef) -> T?): Resolution<T> {
        val pending = ArrayDeque(listOf(start))
        val seen = HashSet<String>()
        var external = false
        while (pending.isNotEmpty()) {
            val type = pending.removeFirst()
            if (!seen.add(type)) continue
            val owner = classes[type]
            if (owner == null) {
                // Object is a supertype of everything and declares no app member.
                if (type != "Ljava/lang/Object;" || start == type) external = true
                continue
            }
            find(owner)?.let { return Resolution.Found(owner, it) }
            owner.superclass?.let(pending::add)
            pending.addAll(owner.interfaces)
        }
        return if (external) Resolution.External else Resolution.Missing
    }

    companion object {
        /** `Object` methods are callable on any class and interface. */
        private val OBJECT_METHODS = setOf(
            "getClass", "hashCode", "equals", "clone", "toString", "notify", "notifyAll", "wait", "finalize",
        )

        fun isObjectMethod(reference: MethodReference): Boolean = reference.name in OBJECT_METHODS

        private fun sameSignature(first: MethodReference, second: MethodReference): Boolean {
            if (first.returnType != second.returnType) return false
            val left = first.parameterTypes
            val right = second.parameterTypes
            return left.size == right.size && left.indices.all { left[it].toString() == right[it].toString() }
        }
    }
}

/** A method with a replaced prototype or body. dexlib2's immutable classes would copy every instruction. */
internal class EditedMethod(
    private val original: Method,
    private val editedParameters: List<MethodParameter>,
    private val body: MethodImplementation,
) : BaseMethodReference(), Method {
    override fun getDefiningClass(): String = original.definingClass
    override fun getName(): String = original.name
    override fun getReturnType(): String = original.returnType
    override fun getParameterTypes(): List<CharSequence> = editedParameters.map { it.type }
    override fun getParameters(): List<MethodParameter> = editedParameters
    override fun getAccessFlags(): Int = original.accessFlags
    override fun getAnnotations(): Set<Annotation> = original.annotations
    override fun getHiddenApiRestrictions() = original.hiddenApiRestrictions
    override fun getImplementation(): MethodImplementation = body
}

/** A class whose methods were replaced. */
internal class EditedClass(private val original: ClassDef, private val editedMethods: List<Method>) :
    ClassDef by original {
    override fun getMethods(): Iterable<Method> = editedMethods
    override fun getDirectMethods(): Iterable<Method> = editedMethods.filter(MethodUtil::isDirect)
    override fun getVirtualMethods(): Iterable<Method> = editedMethods.filterNot(MethodUtil::isDirect)
    override fun equals(other: Any?): Boolean = original == other
    override fun hashCode(): Int = original.hashCode()
    override fun toString(): String = original.toString()
}

internal class EditedDexFile(private val opcodes: Opcodes, private val classes: Set<ClassDef>) : DexFile {
    override fun getOpcodes(): Opcodes = opcodes
    override fun getClasses(): Set<ClassDef> = classes
}
