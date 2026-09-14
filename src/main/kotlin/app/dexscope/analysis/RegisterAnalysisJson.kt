package app.dexscope.analysis

import java.util.Locale

/**
 * Builds the stable wire response for register analysis.
 *
 * Engine implementations are deliberately passed in as maps here. This
 * keeps the response contract independent from either engine implementation
 * and lets the daemon expose the complete schema while an engine is absent.
 */
fun buildRegisterAnalysisResponse(
    method: String,
    mode: String,
    registers: Map<String, Any?>,
    focus: Map<String, Any?>,
    excludeRegisters: List<Int>,
    registerProvider: Map<String, Any?>? = null,
    sound: Map<String, Any?>? = null,
): Map<String, Any?> {
    val normalizedMode = mode.lowercase(Locale.ROOT)
    require(normalizedMode == "register_provider" || normalizedMode == "sound") {
        "mode must be register_provider or sound"
    }

    return linkedMapOf(
        "method" to method,
        "mode" to normalizedMode,
        "registers" to linkedMapOf(
            "registers_size" to registers["registers_size"],
            "ins_size" to registers["ins_size"],
            "outs_size" to registers["outs_size"],
            "locals" to registers["locals"],
            "p_to_v" to registers["p_to_v"],
            "wide_spans" to registers["wide_spans"],
        ),
        "focus" to linkedMapOf(
            "at_index" to focus["at_index"],
            "at_offset_code_units" to focus["at_offset_code_units"],
            "edge" to focus["edge"],
        ),
        "exclude_registers" to excludeRegisters.toList(),
        "register_provider" to if (normalizedMode == "register_provider") {
            linkedMapOf(
                "requested_count" to registerProvider?.get("requested_count"),
                "threshold_4bit_count" to registerProvider?.get("threshold_4bit_count"),
                "constructor" to registerProvider?.get("constructor"),
                "pops" to (registerProvider?.get("pops") ?: emptyList<Any?>()),
                "allocated_registers" to (registerProvider?.get("allocated_registers") ?: emptyList<Int>()),
                "status" to registerProvider?.get("status"),
            )
        } else {
            null
        },
        "sound" to if (normalizedMode == "sound") {
            linkedMapOf(
                "live_in" to indexedRegisterTrace(sound?.get("live_in")),
                "live_out" to indexedRegisterTrace(sound?.get("live_out")),
                "safe_registers_4bit" to sound?.get("safe_registers_4bit"),
                "safe_registers_8bit" to sound?.get("safe_registers_8bit"),
                "safe_wide_pairs" to sound?.get("safe_wide_pairs"),
                "format_checks" to (sound?.get("format_checks") ?: emptyList<Any?>()),
            )
        } else {
            null
        },
    )
}

private fun indexedRegisterTrace(value: Any?): Any? = when (value) {
    is Map<*, *> -> linkedMapOf<String, Any?>().also { result ->
        value.entries.forEach { entry ->
            result[entry.key.toString()] = entry.value
        }
    }
    is List<*> -> linkedMapOf<String, Any?>().also { result ->
        value.forEachIndexed { index, entry ->
            result[index.toString()] = entry
        }
    }
    else -> value
}
