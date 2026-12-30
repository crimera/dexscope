package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Describes where the values in one method's registers came from: a parameter, a field, a constant,
 * a call result. Descriptions use the input APK's names and parameter order, and never mention a
 * register, so those of a churned method can be compared with those of the original.
 *
 * Every definition that reaches a use on any path is listed. Handlers are entered from each
 * instruction of their `try` block, as in [SoundCfgMapper].
 *
 * @param cleared argument words zeroed by the `hoist` prologue, by instruction index
 */
internal class ValueOrigins(
    private val method: Method,
    private val instructions: List<Instruction>,
    private val code: List<SoundInsn>,
    private val map: ChurnMap,
    private val cleared: Map<Int, Int>,
) {
    /** [cleared] is true when the value may be the zero that `hoist` wrote over an argument. */
    data class Origin(val text: String, val cleared: Boolean)

    /** A register value on entry to the instruction at [position], or written by it. */
    private data class Point(val position: Int, val register: Int)

    private val predecessors: Array<MutableList<Int>> = Array(code.size) { ArrayList(1) }
    private val described = HashMap<Pair<Point, Int>, Origin>()

    init {
        val reachable = BooleanArray(code.size)
        val pending = arrayListOf(0)
        while (pending.isNotEmpty()) {
            val position = pending.removeAt(pending.lastIndex)
            if (reachable[position]) continue
            reachable[position] = true
            code[position].successors.forEach {
                predecessors[it] += position
                pending += it
            }
        }
    }

    /** Origins of the arguments passed by the invoke at [position], receiver first. */
    fun arguments(position: Int): List<Origin> =
        argumentRegisters(instructions[position]).map { origin(position, it, MAX_DEPTH) }

    private fun argumentRegisters(invoke: Instruction): List<Int> {
        val registers = SoundCfgMapper.registersOf(invoke)
        val target = (invoke as ReferenceInstruction).reference as MethodReference
        var word = 0
        return buildList {
            if (!isStaticInvoke(invoke.opcode)) add(registers[word++])
            target.parameterTypes.forEach {
                add(registers[word])
                word += registerWidth(it)
            }
        }
    }

    private fun origin(position: Int, register: Int, depth: Int): Origin {
        val key = Point(position, register) to depth
        described[key]?.let { return it }
        val origins = definitions(position, register).map { describe(it, depth) }
        val texts = origins.mapTo(sortedSetOf(), Origin::text)
        val text = when {
            texts.isEmpty() -> "unreachable code"
            depth < MAX_DEPTH && texts.size > MAX_NESTED_ALTERNATIVES -> "one of ${texts.size} values"
            else -> texts.joinToString(" or ")
        }
        return Origin(text, origins.any(Origin::cleared)).also { described[key] = it }
    }

    /** Walks back to the instructions that produced a value, through moves and casts. */
    private fun definitions(position: Int, register: Int): Set<Point> {
        val found = LinkedHashSet<Point>()
        val seen = HashSet<Point>()
        val pending = arrayListOf(Point(position, register))
        while (pending.isNotEmpty()) {
            val point = pending.removeAt(pending.lastIndex)
            if (!seen.add(point)) continue
            if (point.position == 0) found += Point(ENTRY, point.register)
            predecessors[point.position].forEach { previous ->
                val instruction = instructions[previous]
                when {
                    point.register !in code[previous].def || instruction.opcode == Opcode.CHECK_CAST ->
                        pending += Point(previous, point.register)
                    instruction.opcode in MOVES -> {
                        val move = instruction as TwoRegisterInstruction
                        pending += Point(previous, move.registerB + point.register - move.registerA)
                    }
                    else -> found += Point(previous, point.register)
                }
            }
        }
        return found
    }

    private fun describe(definition: Point, depth: Int): Origin {
        val (position, register) = definition
        if (position == ENTRY) return Origin(incoming(register), false)
        cleared[position]?.let { return Origin("cleared argument word $it", true) }
        val instruction = instructions[position]
        // A nested value that was cleared taints the whole one.
        var tainted = false
        fun operand(used: Int): String =
            if (depth == 0) "..." else origin(position, used, depth - 1).also { tainted = tainted || it.cleared }.text

        val opcode = instruction.opcode
        val registers = SoundCfgMapper.registersOf(instruction)
        val reference = (instruction as? ReferenceInstruction)?.reference
        val text = when {
            opcode == Opcode.MOVE_EXCEPTION -> "caught exception"
            opcode in RESULTS -> result(position, depth) { tainted = true }
            reference is FieldReference -> {
                val field = map.toOriginal(reference)
                if (opcode.name.startsWith("sget")) "static field $field" else "field $field of ${operand(registers[1])}"
            }
            reference is StringReference -> quote(reference.string)
            opcode == Opcode.CONST_CLASS -> "class ${map.toOriginal((reference as TypeReference).type)}"
            opcode == Opcode.NEW_INSTANCE -> "new ${map.toOriginal((reference as TypeReference).type)}"
            instruction is WideLiteralInstruction && registers.size == 1 -> "constant ${instruction.wideLiteral}"
            else -> {
                val used = if (opcode.name.endsWith("/2addr")) registers else registers.drop(1)
                val parts = used.map(::operand).toMutableList()
                (instruction as? WideLiteralInstruction)?.let { parts += it.wideLiteral.toString() }
                (reference as? TypeReference)?.let { parts += map.toOriginal(it.type) }
                "${opcode.name}(${parts.joinToString()})"
            }
        }
        val high = registers.isNotEmpty() && register != registers.first()
        return Origin(if (high) "high word of $text" else text, tainted)
    }

    private fun result(position: Int, depth: Int, taint: () -> Unit): String {
        val producer = (position - 1 downTo 0).firstOrNull { instructions[it].opcode != Opcode.NOP }
        val invoke = producer?.let(instructions::get)
        val target = (invoke as? ReferenceInstruction)?.reference as? MethodReference
        if (invoke == null || target == null) return "result of ${invoke?.opcode?.name}"
        val called = MethodId.of(target)
        val name = "result of ${map.toOriginal(called)}"
        val registers = argumentRegisters(invoke)
        if (depth == 0 || registers.isEmpty()) return name
        val values = registers.map { origin(producer, it, depth - 1) }
        val receiver = if (isStaticInvoke(invoke.opcode)) 0 else 1
        // Drop the arguments the churn added and undo any swap.
        val original = map.parameterSources(called).withIndex()
            .mapNotNull { (index, source) -> source?.let { it to values[receiver + index] } }
            .sortedBy { it.first }.map { it.second }
        val used = values.take(receiver) + original
        if (used.any(Origin::cleared)) taint()
        return if (used.isEmpty()) name else "$name with (${used.joinToString { it.text }})"
    }

    private fun incoming(register: Int): String {
        var word = register - (method.implementation!!.registerCount - incomingRegisters(method))
        if (word < 0) return "uninitialized register"
        if (!isStatic(method.accessFlags) && word-- == 0) return "this"
        val sources = map.parameterSources(MethodId.of(method))
        method.parameterTypes.forEachIndexed { index, type ->
            val width = registerWidth(type)
            if (word < width) {
                val source = sources[index] ?: return "parameter added by churn"
                val name = "parameter $source (${map.toOriginal(type.toString())})"
                return if (word == 0) name else "high word of $name"
            }
            word -= width
        }
        return "uninitialized register"
    }

    private fun quote(value: String): String = "\"" + value.replace("\\", "\\\\").replace("\n", "\\n") + "\""

    private companion object {
        const val ENTRY = -1

        /** How many fields and calls to look through before giving up on a deeper value. */
        const val MAX_DEPTH = 3
        const val MAX_NESTED_ALTERNATIVES = 8

        val RESULTS = setOf(Opcode.MOVE_RESULT, Opcode.MOVE_RESULT_WIDE, Opcode.MOVE_RESULT_OBJECT)
        val MOVES = setOf(
            Opcode.MOVE, Opcode.MOVE_FROM16, Opcode.MOVE_16,
            Opcode.MOVE_WIDE, Opcode.MOVE_WIDE_FROM16, Opcode.MOVE_WIDE_16,
            Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16,
        )
    }
}
