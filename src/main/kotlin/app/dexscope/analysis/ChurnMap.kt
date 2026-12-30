package app.dexscope.analysis

import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.fasterxml.jackson.core.JsonProcessingException
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path

/**
 * The renames and prototype edits [ChurnApk] made. Every key uses the names of the input APK, so a
 * method is looked up the same way whichever modes ran.
 */
internal data class ChurnMap(
    val seed: Long,
    val modes: List<String>,
    val scopes: List<String>,
    val classes: Map<String, String> = emptyMap(),
    val fields: Map<String, Map<String, String>> = emptyMap(),
    val methods: Map<String, Map<String, String>> = emptyMap(),
    val prototypes: Map<String, Prototype> = emptyMap(),
    /** Decoy class to the class it imitates. */
    val decoys: Map<String, String> = emptyMap(),
    /** What `--touched-from` found, or null when only [scopes] limited the churn. */
    val touched: ChurnScope.Touched? = null,
) {
    /**
     * @property order original parameter index at each new position, or null when unchanged
     * @property appended true when a synthetic `I` was added
     * @property prepended true when a synthetic leading `Z` was added; [order] does not count it
     * @property appendedIndex where in [parameters] the synthetic `I` is, or null for the end
     */
    data class Prototype(
        val method: MethodId,
        val parameters: List<String>,
        val order: List<Int>?,
        val appended: Boolean,
        val prepended: Boolean = false,
        val appendedIndex: Int? = null,
    ) {
        /** The original index of each new parameter, or null for one the churn added. */
        val sources: List<Int?> by lazy {
            (order ?: method.parameters.indices.toList()).toMutableList<Int?>().also {
                if (prepended) it.add(0, null)
                if (appended) it.add(appendedIndex ?: it.size, null)
            }
        }
    }

    val scope: ChurnScope get() = ChurnScope(scopes, touched)

    private val originalClasses by lazy { classes.entries.associate { (from, to) -> to to from } }
    private val originalMethods by lazy {
        methods.mapValues { (_, names) -> names.entries.associate { (from, to) -> to to from } }
    }
    private val originalFields by lazy {
        fields.mapValues { (_, names) -> names.entries.associate { (from, to) -> to to from } }
    }
    private val originalPrototypes by lazy {
        prototypes.values.associate { it.method.copy(parameters = it.parameters) to it.method }
    }

    fun toChurned(method: MethodId): MethodId = MethodId(
        definingClass = mapType(method.definingClass, classes),
        name = methods[method.definingClass]?.get(method.name) ?: method.name,
        parameters = (prototypes[method.toString()]?.parameters ?: method.parameters).map { mapType(it, classes) },
        returnType = mapType(method.returnType, classes),
    )

    fun toOriginal(method: MethodId): MethodId {
        val owner = mapType(method.definingClass, originalClasses)
        val renamed = MethodId(
            definingClass = owner,
            name = originalMethods[owner]?.get(method.name) ?: method.name,
            parameters = method.parameters.map { mapType(it, originalClasses) },
            returnType = mapType(method.returnType, originalClasses),
        )
        return originalPrototypes[renamed] ?: renamed
    }

    fun toOriginal(type: String): String = mapType(type, originalClasses)

    fun toOriginal(field: FieldReference): String {
        val owner = toOriginal(field.definingClass)
        return "$owner->${originalFields[owner]?.get(field.name) ?: field.name}:${toOriginal(field.type)}"
    }

    /** The original index of each parameter of a churned [method], or null for one the churn added. */
    fun parameterSources(method: MethodId): List<Int?> =
        prototypes[toOriginal(method).toString()]?.sources ?: method.parameters.indices.toList()

    fun write(output: OutputStream) {
        JSON.writeValue(
            output,
            linkedMapOf(
                "format" to FORMAT,
                "version" to VERSION,
                "seed" to seed,
                "modes" to modes,
                "scopes" to scopes,
                "classes" to classes.toSortedMap(),
                "fields" to fields.toSortedMap(),
                "methods" to methods.toSortedMap(),
                "prototypes" to prototypes.toSortedMap().values.map {
                    linkedMapOf(
                        "class" to it.method.definingClass,
                        "name" to it.method.name,
                        "parameters" to it.method.parameters,
                        "return_type" to it.method.returnType,
                        "new_parameters" to it.parameters,
                        "order" to it.order,
                        "appended_int" to it.appended,
                        "prepended_boolean" to it.prepended,
                        "appended_index" to it.appendedIndex,
                    )
                },
                "decoys" to decoys.toSortedMap(),
                "touched" to touched?.let {
                    linkedMapOf(
                        "classes" to it.classes.sorted(),
                        "methods" to it.methods.sortedBy(MethodId::toString).map { method ->
                            listOf(method.definingClass, method.name, method.returnType) + method.parameters
                        },
                    )
                },
            ),
        )
    }

    companion object {
        const val FORMAT = "dexscope-churn-map"
        const val VERSION = 1
        private val JSON = ObjectMapper()

        private fun mapType(type: String, map: Map<String, String>): String {
            if (map.isEmpty()) return type
            val element = elementType(type)
            val mapped = map[element] ?: return type
            return type.substring(0, type.length - element.length) + mapped
        }

        fun read(path: Path): ChurnMap = try {
            val root = Files.newInputStream(path).use(JSON::readTree)
            if (root?.get("format")?.asText() != FORMAT || root["version"]?.asInt() != VERSION) {
                throw invalid(path, "it is not a version $VERSION $FORMAT file")
            }
            ChurnMap(
                seed = root.required("seed").asLong(),
                modes = strings(root.required("modes")),
                scopes = strings(root.required("scopes")),
                classes = stringMap(root.required("classes")),
                fields = nestedMap(root.required("fields")),
                methods = nestedMap(root.required("methods")),
                prototypes = root.required("prototypes").map(::prototype).associateBy { it.method.toString() },
                decoys = stringMap(root.required("decoys")),
                // Absent from maps written before --touched-from existed.
                touched = root["touched"]?.takeUnless(JsonNode::isNull)?.let { node ->
                    ChurnScope.Touched(
                        strings(node.required("classes")).toSet(),
                        node.required("methods").mapTo(HashSet()) { entry ->
                            val parts = strings(entry)
                            require(parts.size >= 3) { "a touched method is incomplete" }
                            MethodId(parts[0], parts[1], parts.drop(3), parts[2])
                        },
                    )
                },
            )
        } catch (error: JsonProcessingException) {
            throw invalid(path, "it is not valid JSON")
        } catch (error: IllegalArgumentException) {
            // Thrown by JsonNode.required for an absent property.
            throw invalid(path, error.message ?: "a property is missing")
        } catch (error: IOException) {
            throw invalid(path, error.message ?: "it cannot be read")
        }

        private fun prototype(node: JsonNode) = Prototype(
            method = MethodId(
                node.required("class").asText(),
                node.required("name").asText(),
                strings(node.required("parameters")),
                node.required("return_type").asText(),
            ),
            parameters = strings(node.required("new_parameters")),
            order = node["order"]?.takeUnless(JsonNode::isNull)?.map(JsonNode::asInt),
            appended = node.required("appended_int").asBoolean(),
            // Absent from maps written before the prepend-param mode existed.
            prepended = node["prepended_boolean"]?.asBoolean() ?: false,
            appendedIndex = node["appended_index"]?.takeUnless(JsonNode::isNull)?.asInt(),
        )

        private fun strings(node: JsonNode): List<String> = node.map(JsonNode::asText)
        private fun stringMap(node: JsonNode): Map<String, String> =
            node.properties().associate { (key, value) -> key to value.asText() }
        private fun nestedMap(node: JsonNode): Map<String, Map<String, String>> =
            node.properties().associate { (key, value) -> key to stringMap(value) }

        private fun invalid(path: Path, reason: String) = DexAnalysisFailure(
            code = "INVALID_CHURN_MAP",
            message = "Cannot use churn map '$path': $reason.",
            recovery = "Pass the file written by 'dexscope churn --map' for this churned APK.",
            retryable = false,
        )
    }
}
