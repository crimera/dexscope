package app.dexscope.analysis

import com.android.tools.smali.baksmali.Adaptors.ClassDefinition
import com.android.tools.smali.baksmali.BaksmaliOptions
import com.android.tools.smali.baksmali.formatter.BaksmaliWriter
import com.android.tools.smali.dexlib2.iface.ClassDef
import java.io.IOException
import java.io.StringWriter

/** Disassembles one complete DEX class definition to smali text. */
class DumpClassSmali(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val classDescriptor: String,
    )

    data class Response(
        val apk: String,
        val classDescriptor: String,
        val smali: String,
    ) {
        fun toStructuredContent(): Map<String, Any?> = linkedMapOf(
            "apk" to apk,
            "class_descriptor" to classDescriptor,
            "smali" to smali,
        )
    }

    fun dump(request: Request): Response {
        validateRequest(request)
        val loadedApk = try {
            dexRepository.load(request.apk)
        } catch (failure: DexAnalysisFailure) {
            throw failure
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not load DEX classes from APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the smali dump.",
                cause = error,
            )
        }
        val classDef = resolveClass(loadedApk, request.classDescriptor, request.apk)
        val output = StringWriter()
        try {
            val writer = BaksmaliWriter(output)
            ClassDefinition(BaksmaliOptions(), classDef).writeTo(writer)
            writer.flush()
        } catch (error: IOException) {
            throw failure(
                code = "SMALI_DISASSEMBLY_FAILED",
                message = "Could not disassemble class '${classDef.type}' from APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the smali dump.",
                cause = error,
            )
        } catch (error: RuntimeException) {
            throw failure(
                code = "SMALI_DISASSEMBLY_FAILED",
                message = "Could not disassemble class '${classDef.type}' from APK '${request.apk}': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the smali dump.",
                cause = error,
            )
        }
        return Response(
            apk = request.apk,
            classDescriptor = classDef.type,
            smali = output.toString(),
        )
    }

    private fun resolveClass(
        loadedApk: DexRepository.LoadedApk,
        descriptor: String,
        apk: String,
    ): ClassDef {
        val classMatches = try {
            loadedApk.findClasses(descriptor)
        } catch (error: RuntimeException) {
            throw failure(
                code = "DEX_PARSE_FAILED",
                message = "Could not resolve class '$descriptor' in APK '$apk': ${safeMessage(error)}",
                recovery = "Replace or re-obtain the APK, then retry the smali dump.",
                cause = error,
            )
        }

        return when {
            classMatches.isEmpty() -> throw failure(
                code = "CLASS_NOT_FOUND",
                message = "Class '$descriptor' was not found in APK '$apk'.",
                recovery = "Check the package prefix and spelling, then use search-classes to discover the exact class descriptor.",
            )
            classMatches.size > 1 -> throw failure(
                code = "CLASS_AMBIGUOUS",
                message = "Class '$descriptor' appears in multiple DEX entries in APK '$apk'.",
                recovery = "Inspect APK packaging and use an APK with one unique definition for the requested class.",
            )
            else -> classMatches.single()
        }
    }

    private fun validateRequest(request: Request) {
        dexRepository.apkPathResolver.normalize(request.apk)
        if (request.classDescriptor.isBlank()) {
            throw failure(
                code = "INVALID_ARGUMENT",
                message = "class_descriptor must be a non-empty class descriptor or fully qualified Java class name.",
                recovery = "Provide a value such as Lcom/example/Tag; or com.example.Tag.",
            )
        }
    }

    private fun failure(
        code: String,
        message: String,
        recovery: String,
        cause: Throwable? = null,
    ): DexAnalysisFailure = DexAnalysisFailure(
        code = code,
        message = message,
        recovery = recovery,
        retryable = false,
        cause = cause,
    )

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private companion object {
        const val MAX_DIAGNOSTIC_LENGTH = 500
    }
}
