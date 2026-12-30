package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.LongAdder

/**
 * What a churn run may change, in input names. [touched] narrows the descriptor [prefixes]: modes
 * that rename follow its classes, and modes that edit code follow its methods.
 */
internal class ChurnScope(val prefixes: List<String>, val touched: Touched? = null) {
    data class Touched(val classes: Set<String>, val methods: Set<MethodId>)

    fun includes(type: String): Boolean =
        (touched == null || type in touched.classes) && prefixes.any(type::startsWith)

    fun includes(method: MethodReference): Boolean =
        includes(method.definingClass) && (touched == null || MethodId.of(method) in touched.methods)

    fun includes(method: MethodId): Boolean =
        includes(method.definingClass) && (touched == null || method in touched.methods)

    /** Adds classes the churn created, such as decoys, so later modes treat them like their models. */
    fun withClasses(types: Set<String>): ChurnScope =
        if (touched == null) this else ChurnScope(prefixes, touched.copy(classes = touched.classes + types))
}

/** Finds what a patch set changed by comparing an APK with its patched copy. */
internal object ChurnTouched {
    class Found(val touched: ChurnScope.Touched, val modifiedClasses: Int, val modifiedMethods: Int, val callees: Int)

    /**
     * The modified classes and methods, plus every app method those methods call. Calls are read from
     * both copies, because a patch may call app code that the original method did not.
     */
    fun find(original: ChurnClassIndex, patched: ChurnClassIndex): Found {
        val classes = ConcurrentHashMap.newKeySet<String>()
        val modified = ConcurrentHashMap.newKeySet<MethodId>()
        val callees = ConcurrentHashMap.newKeySet<MethodId>()
        val modifiedClasses = LongAdder()

        fun addCallees(method: Method) = ChurnNames.references(method) { reference ->
            if (reference !is MethodReference || reference.definingClass !in original.classes) return@references
            val found = original.resolveMethod(reference) as? ChurnClassIndex.Resolution.Found ?: return@references
            callees += MethodId.of(found.member)
        }

        original.classes.values.parallelStream().forEach { before ->
            val after = patched.classes[before.type] ?: return@forEach
            val old = before.methods.associateBy(MethodId::of)
            val new = after.methods.associateBy(MethodId::of)
            var changed = declaration(before) != declaration(after) || old.keys != new.keys
            new.forEach { (id, method) ->
                val source = old[id]
                if (source != null && sameBody(source, method)) return@forEach
                changed = true
                if (source != null) {
                    modified += id
                    addCallees(source)
                }
                addCallees(method)
            }
            if (changed) {
                classes += before.type
                modifiedClasses.increment()
            }
        }
        callees.mapTo(classes, MethodId::definingClass)
        return Found(
            ChurnScope.Touched(classes, modified + callees),
            modifiedClasses.toInt(),
            modified.size,
            callees.count { it !in modified },
        )
    }

    private fun declaration(owner: ClassDef): List<Any?> = listOf(
        owner.accessFlags,
        owner.superclass,
        owner.interfaces.toList(),
        owner.fields.mapTo(HashSet()) { Triple(it.name, it.type, it.accessFlags) },
    )

    /**
     * Compares meaning rather than encoding. Rebuilding a DEX renumbers its strings, which can widen
     * `const-string` and `goto` and move every branch, so offsets count only when the sizes agree.
     */
    private fun sameBody(first: Method, second: Method): Boolean {
        val left = first.implementation
        val right = second.implementation
        if (left == null || right == null) return left == null && right == null
        if (left.registerCount != right.registerCount) return false
        val before = left.instructions.filter { it.opcode != Opcode.NOP }
        val after = right.instructions.filter { it.opcode != Opcode.NOP }
        if (before.size != after.size) return false
        val sameLayout = before.indices.all { before[it].codeUnits == after[it].codeUnits }
        return before.indices.all { same(before[it], after[it], sameLayout) }
    }

    private fun same(first: Instruction, second: Instruction, compareOffsets: Boolean): Boolean {
        if (canonical(first.opcode) != canonical(second.opcode)) return false
        if (SoundCfgMapper.registersOf(first) != SoundCfgMapper.registersOf(second)) return false
        if ((first as? WideLiteralInstruction)?.wideLiteral != (second as? WideLiteralInstruction)?.wideLiteral) return false
        if ((first as? ReferenceInstruction)?.reference != (second as? ReferenceInstruction)?.reference) return false
        if ((first as? DualReferenceInstruction)?.reference2 != (second as? DualReferenceInstruction)?.reference2) return false
        if (first is ArrayPayload) return first.arrayElements == (second as ArrayPayload).arrayElements
        if (first is SwitchPayload) {
            val cases = (second as SwitchPayload).switchElements
            return first.switchElements.size == cases.size && first.switchElements.zip(cases).all { (left, right) ->
                left.key == right.key && (!compareOffsets || left.offset == right.offset)
            }
        }
        return !compareOffsets ||
            (first as? OffsetInstruction)?.codeOffset == (second as? OffsetInstruction)?.codeOffset
    }

    private fun canonical(opcode: Opcode): Opcode = when (opcode) {
        Opcode.CONST_STRING_JUMBO -> Opcode.CONST_STRING
        Opcode.GOTO_16, Opcode.GOTO_32 -> Opcode.GOTO
        else -> opcode
    }
}
