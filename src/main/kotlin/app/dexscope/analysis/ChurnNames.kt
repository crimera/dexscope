package app.dexscope.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.Reference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.rewriter.DexRewriter
import com.android.tools.smali.dexlib2.rewriter.Rewriter
import com.android.tools.smali.dexlib2.rewriter.RewriterModule
import com.android.tools.smali.dexlib2.rewriter.Rewriters
import com.android.tools.smali.dexlib2.rewriter.TypeRewriter
import java.util.Collections
import java.util.Random
import java.util.TreeMap
import java.util.TreeSet
import java.util.concurrent.ConcurrentHashMap

/** Plans renames that R8 may legally make, limited to names that already look minified. */
internal class ChurnNames(private val index: ChurnClassIndex, private val scope: ChurnScope) {
    private val minified = index.classes.keys.filter { isMinified(it) && scope.includes(it) }.toSortedSet()

    /**
     * Rotates the minified class names inside each package, so every one of them changes. A touched
     * class that is alone in its package trades names with a neighbor, or takes a free name.
     */
    fun shuffleClasses(seed: Long): Map<String, String> {
        val random = Random(seed)
        val result = HashMap<String, String>()
        val packages = minified.groupByTo(TreeMap(), ::packageOf)
        packages.values.forEach { names -> rotate(names, random, result) }
        if (scope.touched == null) return result

        val alone = packages.filterValues { it.size == 1 }.mapValues { it.value.single() }
        val neighbors = index.classes.keys.filter { isMinified(it) && packageOf(it) in alone && it !in minified }
            .sorted().groupBy(::packageOf)
        alone.forEach { (home, type) ->
            val others = neighbors[home].orEmpty()
            if (others.isNotEmpty()) {
                rotate(listOf(type, others[random.nextInt(others.size)]), random, result)
            } else {
                result[type] = generateSequence(0, Int::inc).map { "$home${letters(it)};" }.first { it !in index.classes }
            }
        }
        return result
    }

    data class Members(val fields: Map<String, Map<String, String>>, val methods: Map<String, Map<String, String>>)

    /**
     * Rotates field names and static method names. Classes with app subclasses are skipped because
     * a member may be referenced through the subclass, and fields also need a framework superclass.
     */
    fun shuffleMembers(seed: Long): Members {
        val extended = index.classes.values.mapNotNullTo(HashSet()) { it.superclass }
        val random = Random(seed)
        val fields = HashMap<String, Map<String, String>>()
        val methods = HashMap<String, Map<String, String>>()
        index.classes.keys.filter { scope.includes(it) && it !in extended }.sorted().forEach { type ->
            val owner = index.classes.getValue(type)
            if (owner.superclass !in index.classes) {
                val names = owner.fields.map { it.name }.filterTo(TreeSet(), ::isShort)
                rotate(names.toList(), random)?.let { fields[type] = it }
            }
            val (movable, fixed) = owner.methods.partition {
                isStatic(it.accessFlags) && it.implementation != null && isShort(it.name)
            }
            val names = movable.mapTo(TreeSet()) { it.name } - fixed.mapTo(HashSet()) { it.name }
            rotate(names.toList(), random)?.let { methods[type] = it }
        }
        return Members(fields, methods)
    }

    data class Repackage(val classes: Map<String, String>, val illegal: Int)

    fun repackage(seed: Long, target: String): Repackage {
        val movable = legalMoves(minified)
        val used = HashSet(index.classes.keys)
        var next = 0
        val result = HashMap<String, String>()
        movable.toMutableList().also { Collections.shuffle(it, Random(seed)) }.forEach { type ->
            var name: String
            do name = "$target${letters(next++)};" while (!used.add(name))
            result[type] = name
        }
        return Repackage(result, minified.size - movable.size)
    }

    /**
     * Drops classes whose move would break package-private or protected access. A class that stays
     * pins everything it shares such access with, so the rule is applied until nothing changes.
     */
    private fun legalMoves(wanted: Set<String>): Set<String> {
        val bound = ConcurrentHashMap<String, MutableSet<String>>()
        fun bind(first: String, second: String) {
            bound.computeIfAbsent(first) { ConcurrentHashMap.newKeySet() } += second
            bound.computeIfAbsent(second) { ConcurrentHashMap.newKeySet() } += first
        }
        index.classes.values.parallelStream().forEach { user ->
            val home = packageOf(user.type)
            fun type(descriptor: String) {
                val used = index.classes[elementType(descriptor)] ?: return
                if (used.type != user.type && !isPublic(used.accessFlags) && packageOf(used.type) == home) {
                    bind(user.type, used.type)
                }
            }
            fun member(owner: ClassDef, accessFlags: Int) {
                if (owner.type != user.type && !isPublic(accessFlags) && packageOf(owner.type) == home) {
                    bind(user.type, owner.type)
                }
            }
            user.superclass?.let(::type)
            user.interfaces.forEach(::type)
            user.methods.forEach { method ->
                references(method) { reference ->
                    when (reference) {
                        is TypeReference -> type(reference.type)
                        is FieldReference -> {
                            type(reference.definingClass)
                            (index.resolveField(reference) as? ChurnClassIndex.Resolution.Found)
                                ?.let { member(it.owner, it.member.accessFlags) }
                        }
                        is MethodReference -> {
                            type(reference.definingClass)
                            (index.resolveMethod(reference) as? ChurnClassIndex.Resolution.Found)
                                ?.let { member(it.owner, it.member.accessFlags) }
                        }
                    }
                }
            }
        }
        val legal = TreeSet(wanted)
        val pinned = ArrayDeque(bound.keys.filter { it !in wanted })
        while (pinned.isNotEmpty()) {
            bound[pinned.removeFirst()].orEmpty().forEach { if (legal.remove(it)) pinned += it }
        }
        return legal
    }

    data class Decoys(val classes: List<ClassDef>, val imitated: Map<String, String>)

    /**
     * Adds one sibling per package and interface list, with the same fields and method shapes but
     * stub bodies. A matcher that relies on "the only implementation" now finds two.
     */
    fun decoys(seed: Long): Decoys {
        val random = Random(seed)
        val used = HashSet(index.classes.keys)
        val counters = HashMap<String, Int>()
        val imitated = LinkedHashMap<String, String>()
        val classes = minified.map(index.classes::getValue)
            .filter {
                it.accessFlags and ABSTRACT_OR_INTERFACE == 0 &&
                    it.superclass == OBJECT && it.interfaces.isNotEmpty()
            }
            .groupByTo(TreeMap()) { packageOf(it.type) + it.interfaces.joinToString("") }
            .values.map { siblings ->
                val model = siblings[random.nextInt(siblings.size)]
                val home = packageOf(model.type)
                var type: String
                do {
                    val number = counters.merge(home, 1, Int::plus)!! - 1
                    type = "${home}zz${letters(number)};"
                } while (!used.add(type))
                imitated[type] = model.type
                decoy(type, model)
            }
        return Decoys(classes, imitated)
    }

    private fun decoy(type: String, model: ClassDef): ClassDef = ImmutableClassDef(
        type,
        model.accessFlags,
        OBJECT,
        model.interfaces,
        null,
        null,
        model.fields.filterNot { isStatic(it.accessFlags) }.map {
            ImmutableField(type, it.name, it.type, it.accessFlags and FINAL.inv(), null, null, null)
        },
        model.methods.filterNot { isStatic(it.accessFlags) }.map { stub(type, it) },
    )

    private fun stub(type: String, model: Method): Method {
        val body = ArrayList<ImmutableInstruction>()
        if (model.name == "<init>") {
            val constructor = ImmutableMethodReference(OBJECT, "<init>", emptyList<CharSequence>(), "V")
            body += ImmutableInstruction3rc(Opcode.INVOKE_DIRECT_RANGE, STUB_LOCALS, 1, constructor)
        }
        val returnType = model.returnType
        when {
            returnType == "V" -> body += ImmutableInstruction10x(Opcode.RETURN_VOID)
            registerWidth(returnType) == 2 -> {
                body += ImmutableInstruction21s(Opcode.CONST_WIDE_16, 0, 0)
                body += ImmutableInstruction11x(Opcode.RETURN_WIDE, 0)
            }
            else -> {
                body += ImmutableInstruction11n(Opcode.CONST_4, 0, 0)
                val reference = returnType[0] == 'L' || returnType[0] == '['
                body += ImmutableInstruction11x(if (reference) Opcode.RETURN_OBJECT else Opcode.RETURN, 0)
            }
        }
        return ImmutableMethod(
            type,
            model.name,
            model.parameterTypes.map { ImmutableMethodParameter(it.toString(), null, null) },
            returnType,
            model.accessFlags and NATIVE_OR_SYNCHRONIZED.inv(),
            null,
            null,
            ImmutableMethodImplementation(STUB_LOCALS + incomingRegisters(model), body, null, null),
        )
    }

    companion object {
        private const val OBJECT = "Ljava/lang/Object;"
        private const val STUB_LOCALS = 2
        private const val FINAL = 0x10
        private const val NATIVE_OR_SYNCHRONIZED = 0x120
        private const val ABSTRACT_OR_INTERFACE = 0x600
        private val SHORT_NAME = Regex("[a-z][a-z0-9]{0,2}|[a-zA-Z0-9]{1,2}")

        /** True for names of the shape R8 assigns, such as `a`, `b0`, and `xyz`. */
        fun isShort(name: String): Boolean = name.length <= 3 && SHORT_NAME.matches(name)

        fun isMinified(type: String): Boolean = isShort(type.substring(type.lastIndexOf('/') + 1, type.length - 1))

        private fun isPublic(accessFlags: Int): Boolean = accessFlags and 1 != 0

        /** 0 is `a`, 25 is `z`, 26 is `aa`. */
        private fun letters(number: Int): String = buildString {
            var rest = number
            do {
                insert(0, 'a' + rest % 26)
                rest = rest / 26 - 1
            } while (rest >= 0)
        }

        private fun rotate(names: List<String>, random: Random): Map<String, String>? =
            if (names.size < 2) null else HashMap<String, String>().also { rotate(names, random, it) }

        private fun rotate(names: List<String>, random: Random, into: MutableMap<String, String>) {
            if (names.size < 2) return
            val distance = 1 + random.nextInt(names.size - 1)
            names.forEachIndexed { position, name -> into[name] = names[(position + distance) % names.size] }
        }

        fun references(method: Method, visit: (Reference) -> Unit) {
            method.implementation?.instructions?.forEach { instruction ->
                if (instruction is ReferenceInstruction) visit(instruction.reference)
                if (instruction is DualReferenceInstruction) visit(instruction.reference2)
            }
        }

        /** A lazy view of [dex] with the renames in [map] applied to every reference. */
        fun rename(dex: DexFile, map: ChurnMap): DexFile = DexRewriter(object : RewriterModule() {
            override fun getTypeRewriter(rewriters: Rewriters): Rewriter<String> = object : TypeRewriter() {
                override fun rewriteUnwrappedType(type: String): String = map.classes[type] ?: type
            }

            override fun getFieldReferenceRewriter(rewriters: Rewriters) = Rewriter<FieldReference> { field ->
                ImmutableFieldReference(
                    rewriters.typeRewriter.rewrite(field.definingClass),
                    map.fields[field.definingClass]?.get(field.name) ?: field.name,
                    rewriters.typeRewriter.rewrite(field.type),
                )
            }

            override fun getMethodReferenceRewriter(rewriters: Rewriters) = Rewriter<MethodReference> { method ->
                ImmutableMethodReference(
                    rewriters.typeRewriter.rewrite(method.definingClass),
                    map.methods[method.definingClass]?.get(method.name) ?: method.name,
                    method.parameterTypes.map { rewriters.typeRewriter.rewrite(it.toString()) },
                    rewriters.typeRewriter.rewrite(method.returnType),
                )
            }
        }).dexFileRewriter.rewrite(dex)
    }
}
