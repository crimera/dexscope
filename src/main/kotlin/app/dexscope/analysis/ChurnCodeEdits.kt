package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.BuilderInstruction
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction12x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21ih
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21lh
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22b
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction32x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction45cc
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction4rcc
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction51l
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.ImmutableExceptionHandler
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.ImmutableTryBlock
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22x
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import java.util.Random

private const val MAX_4BIT = 15
private const val MAX_8BIT = 255

/** Body edits that need no knowledge of other methods. */
internal object ChurnCodeEdits {
    private const val NOP_PERCENT = 15

    /** Hoisting adds one register per argument word; past this the copies no longer encode. */
    private const val MAX_HOISTED_REGISTERS = 250

    fun canHoist(method: Method): Boolean {
        val body = method.implementation ?: return false
        val incoming = incomingRegisters(method)
        return incoming > 0 && body.registerCount + incoming <= MAX_HOISTED_REGISTERS
    }

    /**
     * Copies the arguments to the registers the body already uses, then zeroes the registers they
     * arrived in. A hook that reads `p0` after the prologue now sees 0 or null.
     */
    fun hoist(method: Method): Method {
        val body = checkNotNull(method.implementation)
        val incoming = incomingRegisters(method)
        val arrival = body.registerCount
        val home = arrival - incoming
        val prologue = ArrayList<Instruction>()
        var word = 0
        argumentTypes(method).forEach { type ->
            prologue += ImmutableInstruction22x(moveFrom16(type), home + word, arrival + word)
            word += registerWidth(type)
        }
        repeat(incoming) { prologue += ImmutableInstruction21s(Opcode.CONST_16, arrival + it, 0) }
        return method.withBody(PrologueImplementation(body, arrival + incoming, prologue))
    }

    /** Spreads `nop`s through the body to break matches on instruction distance. Returns null when none fit. */
    fun insertNops(method: Method, seed: Long): Method? {
        val source = method.implementation ?: return null
        val body = MutableMethodImplementation(source)
        val random = Random(seed xor MethodId.of(method).toString().hashCode().toLong())
        var changed = false
        for (index in body.instructions.size - 1 downTo 1) {
            val opcode = body.instructions[index].opcode
            if (opcode in RESULT_CONSUMERS || opcode == Opcode.NOP || opcode.format.isPayloadFormat) continue
            if (random.nextInt(100) >= NOP_PERCENT) continue
            body.addInstruction(index, BuilderInstruction10x(Opcode.NOP))
            changed = true
        }
        return if (changed) method.withBody(body) else null
    }

    /** Receiver and parameter types in register order. */
    fun argumentTypes(method: Method): List<String> = buildList {
        if (!isStatic(method.accessFlags)) add(method.definingClass)
        method.parameterTypes.mapTo(this, CharSequence::toString)
    }

    fun moveFrom16(type: String): Opcode = when {
        type[0] == 'L' || type[0] == '[' -> Opcode.MOVE_OBJECT_FROM16
        registerWidth(type) == 2 -> Opcode.MOVE_WIDE_FROM16
        else -> Opcode.MOVE_FROM16
    }

    private fun Method.withBody(body: MethodImplementation): Method = EditedMethod(this, parameters, body)

    private val RESULT_CONSUMERS = setOf(
        Opcode.MOVE_RESULT,
        Opcode.MOVE_RESULT_WIDE,
        Opcode.MOVE_RESULT_OBJECT,
        Opcode.MOVE_EXCEPTION,
    )

    /**
     * Prepends instructions without copying the body. Branches are relative, so only the try table
     * moves. The prologue holds two-unit instructions, which keeps switch payloads aligned.
     */
    private class PrologueImplementation(
        private val body: MethodImplementation,
        private val registers: Int,
        private val prologue: List<Instruction>,
    ) : MethodImplementation {
        private val shift = prologue.sumOf(Instruction::getCodeUnits)

        override fun getRegisterCount(): Int = registers
        override fun getInstructions(): Iterable<Instruction> =
            Iterable { (prologue.asSequence() + body.instructions.asSequence()).iterator() }

        override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = body.tryBlocks.map { block ->
            ImmutableTryBlock(
                block.startCodeAddress + shift,
                block.codeUnitCount,
                block.exceptionHandlers.map {
                    ImmutableExceptionHandler(it.exceptionType, it.handlerCodeAddress + shift)
                },
            )
        }

        // Debug addresses and register names no longer apply.
        override fun getDebugItems(): Iterable<DebugItem> = emptyList()
    }
}

/** Moves registers without changing what an instruction does. */
internal object RegisterRemapper {
    /** Returns the body with [registerCount] registers; dexlib2 fixes the count at construction. */
    fun resize(body: MutableMethodImplementation, registerCount: Int): MutableMethodImplementation =
        MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = registerCount
            override fun getInstructions(): Iterable<Instruction> = body.instructions
            override fun getTryBlocks() = body.tryBlocks
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        })

    fun canRemap(body: MethodImplementation, map: (Int) -> Int): Boolean =
        body.instructions.all { !touches(it, map) || encodes(it, map) }

    /** Applies [map] in place. Returns false, leaving [body] unusable, when an instruction cannot follow. */
    fun remap(body: MutableMethodImplementation, map: (Int) -> Int): Boolean {
        // Widening an instruction can add or drop the alignment `nop` before a later payload, so the
        // size is read again on every step. Instructions already visited never move.
        var index = -1
        while (++index < body.instructions.size) {
            val instruction = body.instructions[index]
            if (!touches(instruction, map)) continue
            if (!pairsFollow(instruction, map)) return false
            body.replaceInstruction(index, rebuild(instruction, map) ?: return false)
        }
        return true
    }

    private fun touches(instruction: Instruction, map: (Int) -> Int): Boolean =
        SoundCfgMapper.registersOf(instruction).any { map(it) != it || map(it + 1) != it + 1 }

    private fun pairsFollow(instruction: Instruction, map: (Int) -> Int): Boolean {
        val pairs = SoundCfgMapper.wideValueStarts(instruction).toMutableList()
        if (instruction.opcode.setsWideRegister()) pairs += (instruction as OneRegisterInstruction).registerA
        return pairs.all { map(it + 1) == map(it) + 1 }
    }

    private fun encodes(instruction: Instruction, map: (Int) -> Int): Boolean {
        if (!pairsFollow(instruction, map)) return false
        val registers = SoundCfgMapper.registersOf(instruction).map(map)
        return when (instruction.opcode.format) {
            Format.Format35c, Format.Format45cc -> registers.all { it <= MAX_4BIT }
            Format.Format3rc, Format.Format4rcc -> registers.zipWithNext().all { (left, right) -> right == left + 1 }
            Format.Format12x -> registers.all { it <= MAX_4BIT } ||
                (instruction.opcode in SHORT_MOVES && registers[0] <= MAX_8BIT)
            Format.Format22c, Format.Format22s, Format.Format22t -> registers.all { it <= MAX_4BIT }
            Format.Format22x -> registers[0] <= MAX_8BIT
            Format.Format32x -> true
            in REBUILT_FORMATS -> registers.all { it <= MAX_8BIT }
            else -> false
        }
    }

    private fun rebuild(instruction: BuilderInstruction, map: (Int) -> Int): BuilderInstruction? {
        if (!encodes(instruction, map)) return null
        val opcode = instruction.opcode
        val reference = (instruction as? ReferenceInstruction)?.reference
        if (instruction is FiveRegisterInstruction) {
            val v = SoundCfgMapper.registersOf(instruction).map(map)
            fun at(index: Int) = v.getOrElse(index) { 0 }
            return if (instruction is DualReferenceInstruction) {
                BuilderInstruction45cc(opcode, v.size, at(0), at(1), at(2), at(3), at(4), reference!!, instruction.reference2)
            } else {
                BuilderInstruction35c(opcode, v.size, at(0), at(1), at(2), at(3), at(4), reference!!)
            }
        }
        if (instruction is RegisterRangeInstruction) {
            val start = map(instruction.startRegister)
            val count = instruction.getRegisterCount()
            return if (instruction is DualReferenceInstruction) {
                BuilderInstruction4rcc(opcode, start, count, reference!!, instruction.reference2)
            } else {
                BuilderInstruction3rc(opcode, start, count, reference!!)
            }
        }
        val a = map((instruction as OneRegisterInstruction).registerA)
        val b = (instruction as? TwoRegisterInstruction)?.let { map(it.registerB) } ?: 0
        val c = (instruction as? ThreeRegisterInstruction)?.let { map(it.registerC) } ?: 0
        val literal = (instruction as? NarrowLiteralInstruction)?.narrowLiteral ?: 0
        return when (opcode.format) {
            Format.Format11n ->
                if (a > MAX_4BIT) BuilderInstruction21s(Opcode.CONST_16, a, literal)
                else BuilderInstruction11n(opcode, a, literal)
            Format.Format11x -> BuilderInstruction11x(opcode, a)
            Format.Format12x ->
                if (a <= MAX_4BIT && b <= MAX_4BIT) BuilderInstruction12x(opcode, a, b)
                else BuilderInstruction22x(SHORT_MOVES.getValue(opcode), a, b)
            Format.Format21c -> BuilderInstruction21c(opcode, a, reference!!)
            Format.Format21ih -> BuilderInstruction21ih(opcode, a, literal)
            Format.Format21lh -> BuilderInstruction21lh(opcode, a, (instruction as WideLiteralInstruction).wideLiteral)
            Format.Format21s -> BuilderInstruction21s(opcode, a, literal)
            Format.Format21t -> BuilderInstruction21t(opcode, a, (instruction as BuilderInstruction21t).target)
            Format.Format22b -> BuilderInstruction22b(opcode, a, b, literal)
            Format.Format22c -> BuilderInstruction22c(opcode, a, b, reference!!)
            Format.Format22s -> BuilderInstruction22s(opcode, a, b, literal)
            Format.Format22t -> BuilderInstruction22t(opcode, a, b, (instruction as BuilderInstruction22t).target)
            Format.Format22x -> BuilderInstruction22x(opcode, a, b)
            Format.Format23x -> BuilderInstruction23x(opcode, a, b, c)
            Format.Format31c -> BuilderInstruction31c(opcode, a, reference!!)
            Format.Format31i -> BuilderInstruction31i(opcode, a, literal)
            Format.Format31t -> BuilderInstruction31t(opcode, a, (instruction as BuilderInstruction31t).target)
            Format.Format32x -> BuilderInstruction32x(opcode, a, b)
            Format.Format51l -> BuilderInstruction51l(opcode, a, (instruction as WideLiteralInstruction).wideLiteral)
            else -> null
        }
    }

    private val SHORT_MOVES = mapOf(
        Opcode.MOVE to Opcode.MOVE_FROM16,
        Opcode.MOVE_OBJECT to Opcode.MOVE_OBJECT_FROM16,
        Opcode.MOVE_WIDE to Opcode.MOVE_WIDE_FROM16,
    )

    /** Formats with 8-bit registers only. `const/4` is widened to `const/16` when needed. */
    private val REBUILT_FORMATS = setOf(
        Format.Format11n, Format.Format11x, Format.Format21c, Format.Format21ih, Format.Format21lh,
        Format.Format21s, Format.Format21t, Format.Format22b, Format.Format23x, Format.Format31c,
        Format.Format31i, Format.Format31t, Format.Format51l,
    )
}

/**
 * Changes the prototypes of static methods and lambda constructors, and rewrites every call to them.
 *
 * Callers gain scratch registers between their locals and their arguments when a call needs a new
 * value or has to be rebuilt as a range call. A method is left alone when it or any caller cannot
 * be re-encoded.
 */
internal class ChurnPrototypeEdits(
    private val index: ChurnClassIndex,
    private val inScope: (Method) -> Boolean,
    private val swap: Boolean,
    private val append: Boolean,
    private val prepend: Boolean,
    private val seed: Long,
) {
    /** @property appendAt where among the original parameters the extra `I` goes, or null for none */
    class Edit(val method: MethodId, val order: List<Int>?, appendAt: Int?, val prepend: Boolean) {
        val append: Boolean = appendAt != null

        /** The original index of each new parameter, or null for one this edit adds. */
        val sources: List<Int?> = (order ?: method.parameters.indices.toList()).toMutableList<Int?>().also {
            if (appendAt != null) it.add(appendAt, null)
            if (prepend) it.add(0, null)
        }

        /** Where the extra `I` is among [parameters]. */
        val appendedIndex: Int? = appendAt?.let { if (prepend) it + 1 else it }

        val parameters: List<String> = sources.mapIndexed { index, source ->
            source?.let(method.parameters::get) ?: if (index == appendedIndex) "I" else "Z"
        }
        val constructor: Boolean get() = method.name == CONSTRUCTOR

        /** Argument words added to every call. */
        val added: Int get() = sources.count { it == null }

        /** True when existing parameters move to other registers. */
        val movesParameters: Boolean = order != null || prepend || (append && appendedIndex != sources.lastIndex)
    }

    /** Edited callees by class, then signature. The class lookup rejects most call sites cheaply. */
    private val edits = HashMap<String, HashMap<MethodId, Edit>>()

    var candidates = 0
        private set
    var skipped = 0
        private set

    val all: List<Edit> get() = edits.values.flatMap { it.values }

    init {
        index.classes.values.forEach(::planClass)
        dropUnencodable()
    }

    private fun planClass(classDef: ClassDef) {
        var taken: HashSet<MethodId>? = null
        val editConstructor = prepend && hasLambdaConstructor(classDef)
        for (method in classDef.methods) {
            if (method.implementation == null || !inScope(method)) continue
            val edit = when {
                isStatic(method.accessFlags) && ChurnNames.isShort(method.name) -> staticEdit(method) ?: continue
                editConstructor && method.name == CONSTRUCTOR ->
                    Edit(MethodId.of(method), order = null, appendAt = null, prepend = true)
                else -> continue
            }
            candidates++
            if (!canMoveParameters(method, edit)) {
                skipped++
                continue
            }
            val signatures = taken ?: classDef.methods.mapTo(HashSet(), MethodId::of).also { taken = it }
            if (!signatures.add(edit.method.copy(parameters = edit.parameters))) {
                skipped++
                continue
            }
            edits.getOrPut(classDef.type, ::HashMap)[edit.method] = edit
        }
    }

    private fun staticEdit(method: Method): Edit? {
        val id = MethodId.of(method)
        val order = if (swap) swapOrder(id) else null
        // Calls pass an existing int again, as R8 does with a second Compose change mask.
        val appended = append && "I" in id.parameters
        // Prepending fits any method, so it does not depend on the other modes finding a match.
        if (!prepend && ((swap && order == null) || (append && !appended))) return null
        return Edit(id, order, if (appended) appendPosition(id.parameters) else null, prepend)
    }

    /**
     * Compose adds `$changed1` between `$changed` and `$default`, so a composable that has both gets
     * the new mask before the last one. A swap never moves an int, so the position survives it.
     */
    private fun appendPosition(parameters: List<String>): Int {
        val masks = parameters.drop(parameters.lastIndexOf(COMPOSER) + 1)
        val composable = masks.size < parameters.size && masks.size >= 2 && masks.all("I"::equals)
        return if (composable) parameters.size - 1 else parameters.size
    }

    /**
     * True for a Kotlin function object or a synthetic class with exactly one constructor that is
     * not a bare R8 HorizontalClassMerger switch dispatcher (`<init>(I)` or `<init>(B)`).
     */
    private fun hasLambdaConstructor(classDef: ClassDef): Boolean {
        if (classDef.accessFlags and SYNTHETIC == 0 && classDef.interfaces.none { it.startsWith(FUNCTION_PREFIX) }) {
            return false
        }
        val constructors = classDef.methods.filter { it.name == CONSTRUCTOR }
        if (constructors.size != 1) return false
        val params = constructors.single().parameterTypes.map(CharSequence::toString)
        return params != listOf("I") && params != listOf("B")
    }

    /** Picks one adjacent pair of different reference parameters. */
    private fun swapOrder(id: MethodId): List<Int>? {
        val types = id.parameters
        val pairs = (0 until types.size - 1).filter {
            types[it][0] == 'L' && types[it + 1][0] == 'L' && types[it] != types[it + 1]
        }
        if (pairs.isEmpty()) return null
        val first = pairs[Random(seed xor id.toString().hashCode().toLong()).nextInt(pairs.size)]
        return types.indices.toMutableList().also {
            it[first] = first + 1
            it[first + 1] = first
        }
    }

    private fun dropUnencodable() {
        // Dropping an edit only lowers the scratch count of other callers, so one pass per rule is enough.
        val rejected = java.util.concurrent.ConcurrentHashMap.newKeySet<MethodId>()
        val classes = index.classes.values
        classes.parallelStream().forEach { owner -> owner.methods.forEach { rejectCalls(it, rejected) } }
        drop(rejected)
        rejected.clear()
        all.groupBy { it.method.definingClass }.entries.parallelStream().forEach { (type, group) ->
            val byId = group.associateBy(Edit::method)
            index.classes.getValue(type).methods.forEach { method ->
                val edit = byId[MethodId.of(method)] ?: return@forEach
                if (!edit.movesParameters) return@forEach
                val called = editCalls(method) ?: return@forEach
                if (!canMoveParameters(called, edit)) rejected += edit.method
            }
        }
        drop(rejected)
    }

    private fun drop(rejected: Set<MethodId>) {
        rejected.forEach { if (edits[it.definingClass]?.remove(it) != null) skipped++ }
    }

    private fun rejectCalls(method: Method, rejected: MutableSet<MethodId>) {
        val body = method.implementation ?: return
        val locals = body.registerCount - incomingRegisters(method)
        val scratchUsers = ArrayList<MethodId>()
        var scratch = 0
        body.instructions.forEach { instruction ->
            if (!isEditableInvoke(instruction)) return@forEach
            val reference = (instruction as ReferenceInstruction).reference as MethodReference
            val edit = find(reference)
            if (edit == null) {
                if (isStaticInvoke(instruction.opcode)) rejectInherited(reference, rejected)
                return@forEach
            }
            val needed = scratchFor(instruction, edit, locals)
            if (needed == 0) return@forEach
            scratch = maxOf(scratch, needed)
            scratchUsers += edit.method
        }
        if (scratch == 0) return
        val fits = locals + scratch <= MAX_8BIT &&
            RegisterRemapper.canRemap(body) { if (it >= locals) it + scratch else it }
        if (!fits) rejected += scratchUsers
    }

    /** A call through a subclass keeps the old prototype, so the inherited method must keep it too. */
    private fun rejectInherited(reference: MethodReference, rejected: MutableSet<MethodId>) {
        val owner = index.classes[reference.definingClass] ?: return
        if (owner.superclass.let { it == null || it == "Ljava/lang/Object;" }) return
        val found = index.resolveMethod(reference) as? ChurnClassIndex.Resolution.Found ?: return
        if (found.owner.type != reference.definingClass) find(found.member)?.let { rejected += it.method }
    }

    private fun isEditableInvoke(instruction: Instruction): Boolean =
        isStaticInvoke(instruction.opcode) || (prepend && isDirectInvoke(instruction.opcode))

    private fun find(reference: MethodReference): Edit? =
        edits[reference.definingClass]?.get(MethodId.of(reference))

    /** Applies call-site and prototype edits. Returns null when [method] is unaffected. */
    fun apply(method: Method): Method? {
        val called = editCalls(method)
        val edit = find(method) ?: return called
        return editPrototype(called ?: method, edit)
    }

    private fun editPrototype(method: Method, edit: Edit): Method {
        var body = MutableMethodImplementation(method.implementation!!)
        body = RegisterRemapper.resize(body, body.registerCount + edit.added)
        if (edit.movesParameters) {
            check(RegisterRemapper.remap(body, parameterMap(method, edit))) { "Cannot move parameters of ${edit.method}" }
        }
        return EditedMethod(method, edit.parameters.map { ImmutableMethodParameter(it, null, null) }, body)
    }

    private fun canMoveParameters(method: Method, edit: Edit): Boolean =
        !edit.movesParameters || RegisterRemapper.canRemap(method.implementation!!, parameterMap(method, edit))

    /** Maps each register of [method] to its place under the new prototype. The receiver never moves. */
    private fun parameterMap(method: Method, edit: Edit): (Int) -> Int {
        val receiver = if (edit.constructor) 1 else 0
        val first = method.implementation!!.registerCount - incomingRegisters(method) + receiver
        val moved = HashMap<Int, Int>()
        val offsets = parameterOffsets(edit.method.parameters)
        var next = first
        edit.sources.forEachIndexed { index, source ->
            repeat(registerWidth(edit.parameters[index])) {
                if (source != null) moved[first + offsets[source] + it] = next
                next++
            }
        }
        return { moved[it] ?: it }
    }

    private fun parameterOffsets(types: List<String>): List<Int> =
        types.runningFold(0) { offset, type -> offset + registerWidth(type) }

    /** Scratch registers needed to rebuild one call; [locals] is the caller's first argument register. */
    private fun scratchFor(instruction: Instruction, edit: Edit, locals: Int): Int {
        val registers = SoundCfgMapper.registersOf(instruction)
        val total = registers.size + edit.added
        return when {
            instruction is FiveRegisterInstruction && total <= MAX_LISTED_ARGUMENTS -> when {
                !edit.prepend -> 0
                // The new argument is a constant, which needs a register that the short form can name.
                locals <= MAX_4BIT -> 1
                else -> total
            }
            canExtendRange(instruction, edit, registers, locals) -> edit.added
            else -> total
        }
    }

    /** True when an appended argument can go in the register right after the existing range. */
    private fun canExtendRange(instruction: Instruction, edit: Edit, registers: List<Int>, locals: Int): Boolean =
        instruction is RegisterRangeInstruction && !edit.movesParameters && registers.last() == locals - 1

    private fun editCalls(method: Method): Method? {
        val source = method.implementation ?: return null
        val locals = source.registerCount - incomingRegisters(method)
        var scratch = -1
        source.instructions.forEach { instruction ->
            if (!isEditableInvoke(instruction)) return@forEach
            val edit = find((instruction as ReferenceInstruction).reference as MethodReference) ?: return@forEach
            scratch = maxOf(scratch, scratchFor(instruction, edit, locals))
        }
        if (scratch < 0) return null

        var body = MutableMethodImplementation(source)
        if (scratch > 0) {
            body = RegisterRemapper.resize(body, source.registerCount + scratch)
            check(RegisterRemapper.remap(body) { if (it >= locals) it + scratch else it }) {
                "Cannot add scratch registers to ${MethodId.of(method)}"
            }
        }
        for (position in body.instructions.size - 1 downTo 0) {
            val instruction = body.instructions[position]
            if (!isEditableInvoke(instruction)) continue
            val reference = (instruction as ReferenceInstruction).reference as MethodReference
            val edit = find(reference) ?: continue
            rebuildCall(instruction, edit, locals).forEachIndexed { offset, replacement ->
                if (offset == 0) body.replaceInstruction(position, replacement)
                else body.addInstruction(position + offset, replacement)
            }
        }
        return EditedMethod(method, method.parameters, body)
    }

    private fun rebuildCall(instruction: Instruction, edit: Edit, locals: Int): List<BuilderInstruction> {
        val target = ImmutableMethodReference(
            edit.method.definingClass,
            edit.method.name,
            edit.parameters,
            edit.method.returnType,
        )
        val short = if (edit.constructor) Opcode.INVOKE_DIRECT else Opcode.INVOKE_STATIC
        val range = if (edit.constructor) Opcode.INVOKE_DIRECT_RANGE else Opcode.INVOKE_STATIC_RANGE
        val original = SoundCfgMapper.registersOf(instruction)
        val arguments = newArguments(original, edit)

        if (instruction is FiveRegisterInstruction && arguments.size <= MAX_LISTED_ARGUMENTS &&
            (!edit.prepend || locals <= MAX_4BIT)
        ) {
            val v = arguments.toMutableList()
            edit.appendedIndex?.let { added ->
                val offsets = parameterOffsets(edit.parameters)
                v[offsets[added]] = v[offsets[edit.parameters.indexOf("I")]]
            }
            fun at(position: Int) = if (position < v.size) v[position] ?: locals else 0
            val call = BuilderInstruction35c(short, v.size, at(0), at(1), at(2), at(3), at(4), target)
            return if (edit.prepend) listOf(BuilderInstruction11n(Opcode.CONST_4, locals, 0), call) else listOf(call)
        }
        if (canExtendRange(instruction, edit, original, locals)) {
            return listOf(zero(locals), BuilderInstruction3rc(range, original.first(), arguments.size, target))
        }
        return buildList {
            var word = 0
            val types = if (edit.constructor) listOf(edit.method.definingClass) + edit.parameters else edit.parameters
            types.forEach { type ->
                val source = arguments[word]
                add(
                    if (source == null) zero(locals + word)
                    else BuilderInstruction22x(ChurnCodeEdits.moveFrom16(type), locals + word, source),
                )
                word += registerWidth(type)
            }
            add(BuilderInstruction3rc(range, locals, arguments.size, target))
        }
    }

    /** The register for each argument word of the edited call, or null for a word the edit added. */
    private fun newArguments(original: List<Int>, edit: Edit): List<Int?> = buildList {
        val receiver = if (edit.constructor) 1 else 0
        addAll(original.take(receiver))
        val offsets = parameterOffsets(edit.method.parameters)
        edit.sources.forEachIndexed { index, source ->
            repeat(registerWidth(edit.parameters[index])) {
                add(source?.let { parameter -> original[receiver + offsets[parameter] + it] })
            }
        }
    }

    private fun zero(register: Int): BuilderInstruction = BuilderInstruction21s(Opcode.CONST_16, register, 0)

    private companion object {
        const val CONSTRUCTOR = "<init>"
        const val FUNCTION_PREFIX = "Lkotlin/jvm/functions/Function"
        const val COMPOSER = "Landroidx/compose/runtime/Composer;"
        const val SYNTHETIC = 0x1000

        /** The most argument words a non-range invoke can name. */
        const val MAX_LISTED_ARGUMENTS = 5
    }
}
