package app.dexscope.analysis

import app.dexscope.analysis.daemon.DaemonServer
import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.SocketChannel
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes
import java.time.Duration
import java.util.UUID
import java.util.LinkedHashMap
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

/**
 * The installed client half of the single dexscope entry point.
 *
 * It owns only command-line parsing, path normalization, socket transport, and
 * daemon lifecycle. APK parsing remains in [DaemonServer] and the analysis
 * primitives it wires together.
 */
object DexscopeClient {
    val VERSION: String = DexscopeClient::class.java.`package`?.implementationVersion ?: "0.0.0-dev"

    private const val MAIN_CLASS = "app.dexscope.analysis.DexscopeMainKt"
    private const val DEFAULT_FALLBACK_SOCKET = "/tmp/dexscope.sock"
    private const val DEFAULT_STARTUP_TIMEOUT_SECONDS = 25.0
    private const val DEFAULT_REQUEST_TIMEOUT_SECONDS = 120.0
    private const val DEFAULT_HOOK_PREFIX = "Lapp/morphe/extension/"
    private const val DEFAULT_LOG_LINES = 200
    private const val MAX_LOG_LINES = 2_000
    private const val MAX_DAEMON_LOG_BYTES = 512L * 1024L
    private const val MAX_DAEMON_RESPONSE_BYTES = 64L * 1024L * 1024L
    private const val DEFAULT_MAX_HEAP = "3g"
    private const val MAX_DIAGNOSTIC_LENGTH = 500
    private const val MAX_CLI_TOKENS = 256
    private const val MAX_CLI_TOKEN_LENGTH = 16 * 1024
    private const val MAX_FINGERPRINT_BYTES = 512L * 1024L
    private const val MAX_FINGERPRINT_JSON_DEPTH = 32
    private const val MAX_FINGERPRINT_OBJECT_FIELDS = 128
    private const val MAX_FINGERPRINT_ARRAY_ITEMS = 256
    private const val MAX_STACK_TEXT_LENGTH = 16 * 1024

    private val mapper = ObjectMapper(
        JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(
                StreamReadConstraints.builder()
                    .maxNestingDepth(MAX_FINGERPRINT_JSON_DEPTH)
                    .maxStringLength(MAX_DAEMON_RESPONSE_BYTES.toInt())
                    .maxNameLength(MAX_CLI_TOKEN_LENGTH)
                    .maxNumberLength(128)
                    .build(),
            )
            .build(),
    ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
    private val transportExecutor = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "dexscope-client-transport").apply { isDaemon = true }
    }

    fun run(rawArgs: Array<String>): Int {
        return try {
            val (args, jsonRequested) = extractGlobalJson(rawArgs.toList())
            if (args.any { it == "--version" || it == "-V" }) {
                println("dexscope $VERSION")
                return 0
            }
            if (args.isEmpty() || args.first() == "--help" || args.first() == "-h") {
                printUsage()
                return 0
            }

            val command = canonicalCliCommand(args.first())
            when (command) {
                "server" -> runServer(args.drop(1))
                "daemon" -> runDaemonCommand(args.drop(1), jsonRequested)
                "ping" -> runAnalysis(command, args.drop(1), jsonRequested)
                else -> runAnalysis(command, args.drop(1), jsonRequested)
            }
        } catch (error: DaemonError) {
            if (error.jsonBody != null) {
                emit(error.jsonBody)
            } else {
                System.err.println("dexscope: ${error.message}")
            }
            1
        } catch (error: TransportError) {
            System.err.println("dexscope: ${error.message}")
            1
        } catch (error: CliError) {
            System.err.println("dexscope: ${error.message}")
            error.exitCode
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            System.err.println("dexscope: interrupted")
            130
        }
    }

    private fun runServer(rawArgs: List<String>): Int {
        var socket = socketCandidates().first()
        var idleTimeout = DaemonServer.DEFAULT_IDLE_TIMEOUT
        var maxCachedApks = configuredMaxCachedApks()
        var indexMaxBytes: Long? = null
        var index = 0

        while (index < rawArgs.size) {
            when (val option = rawArgs[index]) {
                "--help", "-h" -> {
                    printServerUsage()
                    return 0
                }
                "--socket" -> {
                    socket = normalizeSocketPath(requiredOptionValue(rawArgs, ++index, option))
                }
                "--idle-timeout" -> {
                    val minutes = parsePositiveLong(requiredOptionValue(rawArgs, ++index, option), option)
                    idleTimeout = Duration.ofMinutes(minutes)
                }
                "--max-cached-apks" -> {
                    maxCachedApks = parsePositiveInt(requiredOptionValue(rawArgs, ++index, option), option)
                }
                "--max-index-bytes" -> {
                    indexMaxBytes = parsePositiveLong(requiredOptionValue(rawArgs, ++index, option), option)
                }
                "--persistent" -> idleTimeout = Duration.ofDays(100_000)
                else -> throw CliError("unknown server option '$option'")
            }
            index++
            }

        try {
            try {
                DaemonServer(
                    socketPath = socket,
                    idleTimeout = idleTimeout,
                    maxCachedApks = maxCachedApks,
                    indexMaxBytes = indexMaxBytes,
                    onStarted = ::writeDaemonPid,
                ).run()
            } catch (error: IOException) {
                throw CliError("cannot start daemon: ${safeMessage(error)}")
            }
        } finally {
            clearDaemonPid()
        }
        return 0
    }

    private fun runDaemonCommand(rawArgs: List<String>, json: Boolean): Int {
        if (rawArgs.isEmpty()) throw CliError("daemon requires one of: status, start, stop, restart, trim, logs")
        val options = parseOptions(
            rawArgs.drop(1),
            valueOptions = setOf("--tail"),
        )
        val action = rawArgs.first().lowercase().replace('_', '-')
        val tail = options.value("--tail")?.let { parsePositiveInt(it, "--tail").also { value ->
            if (value > MAX_LOG_LINES) throw CliError("--tail must not exceed $MAX_LOG_LINES")
        } } ?: DEFAULT_LOG_LINES

        if (action == "logs") {
            val log = daemonLogPath()
            val lines = if (Files.isRegularFile(log)) {
                try {
                    readDaemonLogTail(log, tail)
                } catch (error: IOException) {
                    throw CliError("cannot read daemon log $log: ${safeMessage(error)}")
                }
            } else {
                emptyList()
            }
            if (json) emit(mapper.writeValueAsString(linkedMapOf("log" to lines.joinToString("\n"))))
            else if (lines.isNotEmpty()) emit(lines.joinToString("\n"))
            return 0
        }

        if (action !in setOf("status", "start", "stop", "restart", "trim", "clear-cache")) {
            throw CliError("unknown daemon action '$action'")
        }

        fun lifecycle(command: String, autostart: Boolean = false): ClientResponse = request(
            makeRequest(command, emptyMap(), json),
            autostart = autostart,
            transportTimeoutMillis = 1_000,
        )

        when (action) {
            "status" -> {
                val response = try {
                    lifecycle("ping")
                } catch (_: TransportError) {
                    emit(if (json) statusJson("stopped") else "STOPPED")
                    return 0
                }
                if (!response.ok) {
                    emit(if (json) statusJson("stopped") else "STOPPED")
                } else {
                    emit(response.body.ifEmpty { if (json) statusJson("running") else "RUNNING" })
                }
                return if (response.ok) 0 else 1
            }
            "stop" -> {
                val activeSocket = socketCandidates().firstOrNull(::socketIsLive)
                val response = try {
                    lifecycle("shutdown")
                } catch (_: TransportError) {
                    emit(if (json) statusJson("stopped") else "STOPPED")
                    return 0
                }
                if (!response.ok) {
                    emit(if (json) response.body else "STOPPED")
                    return 1
                }
                val stopped = activeSocket == null || waitForSocketToClose(listOf(activeSocket))
                if (json) emit(statusJson(if (stopped) "stopped" else "stopping"))
                else emit(if (stopped) "STOPPED" else "STOPPING")
                return if (stopped) 0 else 1
            }
            "start" -> {
                try {
                    val response = lifecycle("ping")
                    if (response.ok) {
                        emit(response.body.ifEmpty { if (json) statusJson("running") else "RUNNING" })
                        return 0
                    }
                } catch (_: TransportError) {
                    // Start below.
                }
                spawnDaemon()
                val response = lifecycle("ping")
                emit(response.body.ifEmpty { if (json) statusJson("running") else "RUNNING" })
                return if (response.ok) 0 else 1
            }
            "restart" -> {
                val activeSocket = socketCandidates().firstOrNull(::socketIsLive)
                try {
                    lifecycle("shutdown")
                } catch (_: TransportError) {
                    // There may be no daemon to stop.
                }
                if (activeSocket != null) waitForSocketToClose(listOf(activeSocket))
                spawnDaemon()
                val response = lifecycle("ping")
                emit(response.body.ifEmpty { if (json) statusJson("running") else "RUNNING" })
                return if (response.ok) 0 else 1
            }
            "trim", "clear-cache" -> {
                val response = lifecycle("trim_cache")
                if (!response.ok) {
                    emit(if (json) response.body else response.errorDetail ?: response.body)
                    return 1
                }
                emit(response.body.ifEmpty { if (json) statusJson("cache_cleared") else "CACHE_CLEARED" })
                return 0
            }
        }
        return 0
    }

    private fun runAnalysis(command: String, tokens: List<String>, json: Boolean): Int {
        val smaliColorMode = if (command == "smali") parseSmaliColorMode(tokens, json) else SmaliColorMode.NEVER
        val (requestTokens, outputFile) = if (command == "inspect-method") extractOutputFile(tokens) else tokens to null
        val effectiveTokens = if (outputFile == null || "--all" in requestTokens) requestTokens else requestTokens + "--all"
        val request = buildAnalysisRequest(command, effectiveTokens, json)
        val timeout = if (request["cmd"] in setOf("index_prewarm", "churn", "hook_diff")) 600_000L else null
        val response = request(request, transportTimeoutMillis = timeout)
        if (response.ok) {
            if (outputFile == null) {
                val output = if (
                    command == "smali" && !json &&
                    SmaliSyntaxHighlighter.shouldColor(smaliColorMode, System.console() != null)
                ) {
                    SmaliSyntaxHighlighter.highlight(response.body)
                } else {
                    response.body
                }
                emit(output)
            } else {
                try {
                    Files.writeString(outputFile, response.body)
                } catch (error: IOException) {
                    throw CliError("cannot write inspect-method output to $outputFile: ${safeMessage(error)}")
                }
                System.err.println("dexscope: wrote full inspect-method listing to $outputFile")
            }
            if (
                (command in setOf("verify-method", "verify-class", "verify-diff") && isVerificationFailed(response.body, json)) ||
                (command == "verify-hook" && isHookFailed(response.body, json)) ||
                (command in setOf("churn", "hook-diff") && isChurnFailed(response.body, json))
            ) {
                return 1
            }
            return 0
        }
        if (json) emit(response.body) else System.err.println("dexscope: ${response.errorDetail}")
        return 1
    }

    private fun parseSmaliColorMode(tokens: List<String>, json: Boolean): SmaliColorMode {
        val options = parseOptions(tokens, setOf("--apk", "--apks", "--color"))
        val mode = when (options.value("--color")?.lowercase()) {
            null, "auto" -> SmaliColorMode.AUTO
            "always" -> SmaliColorMode.ALWAYS
            "never" -> SmaliColorMode.NEVER
            else -> throw CliError("--color must be auto, always, or never")
        }
        if (json && mode == SmaliColorMode.ALWAYS) {
            throw CliError("--color always cannot be combined with --json")
        }
        return mode
    }

    private fun extractOutputFile(tokens: List<String>): Pair<List<String>, Path?> {
        val remaining = mutableListOf<String>()
        var outputFile: Path? = null
        var index = 0
        while (index < tokens.size) {
            val token = tokens[index]
            if (token == "--out" || token.startsWith("--out=")) {
                if (outputFile != null) throw CliError("option '--out' may only be provided once")
                val value = if (token == "--out") {
                    tokens.getOrNull(index + 1) ?: throw CliError("option '--out' requires a value")
                } else {
                    token.substringAfter('=')
                }
                outputFile = Path.of(normalizeInputPath(value, "output"))
                index += if (token == "--out") 2 else 1
                continue
            }
            remaining += token
            index++
        }
        return remaining to outputFile
    }

    private fun isHookFailed(body: String, json: Boolean): Boolean {
        if (!json) return body.lines().any { it.startsWith("FAIL ") || it.contains("\tFAIL\t") }
        return try {
            val result = mapper.readTree(body)["result"]
            when {
                result?.isArray == true -> result.any { item ->
                    val nested = item["result"]
                    nested?.get("passed")?.asBoolean() == false
                }
                else -> result?.get("passed")?.asBoolean() == false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun isChurnFailed(body: String, json: Boolean): Boolean {
        if (!json) return body.startsWith("FAILED:")
        return try {
            mapper.readTree(body)["result"]?.get("status")?.asText() != "OK"
        } catch (_: Exception) {
            true
        }
    }

    private fun isVerificationFailed(body: String, json: Boolean): Boolean {
        if (json) {
            return try {
                val root = mapper.readTree(body)
                val status = root["status"]?.asText()
                val invalidCount = root["invalid_methods"]?.asInt()
                    ?: root["invalid_methods_count"]?.asInt()
                    ?: 0
                status == "INVALID" || invalidCount > 0
            } catch (_: Exception) {
                false
            }
        }
        return body.startsWith("FAILED:") ||
            body.contains(": INVALID") ||
            body.lines().firstOrNull()?.contains("INVALID") == true
    }

    private fun buildAnalysisRequest(command: String, tokens: List<String>, json: Boolean): Map<String, Any?> {
        fun requestWithApk(name: String, apk: String, args: Map<String, Any?> = emptyMap()): Map<String, Any?> =
            makeRequest(name, args, json).toMutableMap().also { it["apk"] = normalizeApk(apk) }

        fun requestWithApks(name: String, apks: List<String>, args: Map<String, Any?> = emptyMap()): Map<String, Any?> {
            val normalizedApks = apks.map(::normalizeApk)
            if (normalizedApks.size == 1) return requestWithApk(name, normalizedApks.single(), args)
            return makeRequest(
                name,
                LinkedHashMap(args).apply { this["apks"] = normalizedApks },
                json,
            )
        }

        return when (command) {
            "index" -> {
                if (tokens.isEmpty()) throw CliError("index requires stats, list, verify, gc, or prewarm")
                val subcommand = tokens.first().lowercase().replace('_', '-')
                val subTokens = tokens.drop(1)
                when (subcommand) {
                    "stats", "list" -> {
                        val options = parseOptions(subTokens)
                        if (options.positionals.isNotEmpty()) throw CliError("index $subcommand takes no positional arguments")
                        makeRequest("index_${subcommand}", emptyMap(), json)
                    }
                    "verify" -> {
                        val options = parseOptions(subTokens, setOf("--apk", "--scope"))
                        if (options.positionals.isNotEmpty()) throw CliError("index verify takes no positional arguments")
                        val apks = options.allValues("--apk")
                        if (apks.size > 1) throw CliError("index verify accepts at most one --apk")
                        val args = linkedMapOf<String, Any?>()
                        apks.singleOrNull()?.let { args["apk"] = normalizeApk(it) }
                        options.value("--scope")?.let { args["scope"] = it }
                        makeRequest("index_verify", args, json)
                    }
                    "gc" -> {
                        val options = parseOptions(
                            subTokens,
                            flagOptions = setOf("--dry-run", "--legacy", "--stale-temp"),
                        )
                        if (options.positionals.isNotEmpty()) throw CliError("index gc takes no positional arguments")
                        makeRequest(
                            "index_gc",
                            linkedMapOf(
                                "dry_run" to options.flag("--dry-run"),
                                "legacy" to options.flag("--legacy"),
                                "stale_temp" to options.flag("--stale-temp"),
                            ),
                            json,
                        )
                    }
                    "prewarm" -> {
                        val options = parseOptions(subTokens, setOf("--apk", "--scope"))
                        if (options.positionals.isNotEmpty()) throw CliError("index prewarm takes no positional arguments")
                        val apks = options.allValues("--apk")
                        if (apks.size != 1) throw CliError("index prewarm requires exactly one --apk")
                        makeRequest(
                            "index_prewarm",
                            linkedMapOf<String, Any?>(
                                "apk" to normalizeApk(apks.single()),
                                "scopes" to options.allValues("--scope"),
                            ),
                            json,
                        )
                    }
                    else -> throw CliError("unknown index command '$subcommand'")
                }
            }
            "ping" -> {
                if (tokens.isNotEmpty()) throw CliError("ping does not take arguments")
                makeRequest("ping", emptyMap(), json)
            }
            "search-classes" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--prefix", "--query", "--super", "--implements", "--limit", "--apk", "--apks"),
                    setOf("--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 1, "search-classes requires APK")
                } else {
                    requireExactly(options.positionals, 0, "search-classes takes no positional APK when --apk is used")
                }
                val args = linkedMapOf<String, Any?>()
                options.value("--prefix")?.let { args["package_filter"] = canonicalizePackagePrefix(it) }
                options.value("--query")?.let { args["query"] = it }
                options.value("--super")?.let { args["superclass"] = it }
                options.value("--implements")?.let { args["implements_interface"] = it }
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, SearchClasses.MAX_LIMIT) }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "search_classes",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "inspect-class" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--filter", "--limit", "--apk", "--apks"),
                    setOf("--methods", "--fields", "--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "inspect-class requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "inspect-class requires CLASS when --apk is used")
                }
                if (options.flag("--methods") && options.flag("--fields")) {
                    throw CliError("--methods and --fields are mutually exclusive")
                }
                val args = linkedMapOf<String, Any?>(
                    "class" to canonicalizeClassDescriptor(positional.last()),
                    "include_fields" to !options.flag("--methods"),
                    "include_methods" to !options.flag("--fields"),
                )
                options.value("--filter")?.let { args["member_filter"] = it }
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, InspectClass.MAX_LIMIT) }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "inspect_class",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "smali" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks", "--color"))
                val apkOptions = collectApkOptions(options)
                if (apkOptions.size > 1) throw CliError("smali accepts exactly one APK")
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "smali requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "smali requires CLASS when --apk is used")
                }
                requestWithApks(
                    "smali",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf("class" to canonicalizeClassDescriptor(positional.last())),
                )
            }
            "manifest" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--action", "--scheme", "--query", "--apk", "--apks"),
                    setOf("--activities", "--services", "--receivers", "--schemes", "--package", "--xml", "--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 1, "manifest requires APK")
                } else {
                    requireExactly(options.positionals, 0, "manifest takes no positional APK when --apk is used")
                }
                val targetFlags = listOf("activities", "services", "receivers", "schemes", "package", "xml")
                    .filter { options.flag("--$it") }
                if (targetFlags.size > 1) throw CliError("manifest target options are mutually exclusive")
                val args = linkedMapOf<String, Any?>()
                targetFlags.firstOrNull()?.let { args["type"] = it }
                options.value("--action")?.let { args["action"] = it }
                options.value("--scheme")?.let { args["scheme"] = it }
                options.value("--query")?.let { args["query"] = it }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "manifest",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "inspect-method" -> {
                val options = parseOptions(
                    tokens,
                    setOf(
                        "--around-offset", "--limit", "-p", "--pattern", "--filter", "-C", "--context",
                        "--mode", "--at-index", "--at-offset", "--exclude-registers", "--simulate-alloc",
                        "--apk", "--apks",
                    ),
                    setOf("--table", "--liveness", "--all", "--enum-cases"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "inspect-method requires APK and method")
                } else {
                    requireExactly(options.positionals, 1, "inspect-method requires METHOD when --apk is used")
                }
                val method = canonicalizeMethodSignature(positional.last())
                if (hasRegisterAnalysisOptions(options)) {
                    if (options.flag("--all")) throw CliError("--all cannot be combined with register analysis options")
                    return requestWithApks(
                        "analyze_registers",
                        if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                        buildRegisterAnalysisArgs(options, method),
                    )
                }
                val args = linkedMapOf<String, Any?>(
                    "method" to method,
                )
                options.value("--around-offset")?.let { args["around_offset"] = parseOffset(it, "--around-offset") }
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, InspectMethod.MAX_LIMIT) }
                if (options.flag("--all")) args["all"] = true
                aliasedValue(options, listOf("-p", "--pattern", "--filter"), "pattern")?.let {
                    args["pattern"] = it
                    args["context_lines"] = parseNonNegativeInt(aliasedValue(options, listOf("-C", "--context"), "context") ?: "5", "--context")
                }
                if (options.flag("--enum-cases")) args["enum_cases"] = true
                requestWithApks(
                    "inspect_method",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args.apply { if (options.flag("--table")) this["table"] = true },
                )
            }
            "enum" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks"), setOf("--table"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "enum requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "enum requires CLASS when --apk is used")
                }
                requestWithApks(
                    "enum",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf<String, Any?>("class" to canonicalizeClassDescriptor(positional.last())).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "trace-arg" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--at-offset", "--at-index", "--reg", "--apk", "--apks"),
                    setOf("--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "trace-arg requires APK and method")
                } else {
                    requireExactly(options.positionals, 1, "trace-arg requires METHOD when --apk is used")
                }
                val atIndex = options.value("--at-index")?.let { parseNonNegativeInt(it, "--at-index") }
                val atOffset = options.value("--at-offset")?.let { parseOffset(it, "--at-offset") }
                if ((atIndex == null) == (atOffset == null)) {
                    throw CliError("trace-arg requires exactly one of --at-offset or --at-index")
                }
                val register = options.value("--reg")?.let { parsePhysicalRegister(it, "--reg") }
                    ?: throw CliError("trace-arg requires --reg vN")
                val args = linkedMapOf<String, Any?>(
                    "method" to canonicalizeMethodSignature(positional.last()),
                    "register" to register,
                )
                atIndex?.let { args["at_index"] = it }
                atOffset?.let { args["at_offset_code_units"] = it }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "trace_arg",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "ctor-fields" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks"), setOf("--table"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "ctor-fields requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "ctor-fields requires CLASS when --apk is used")
                }
                requestWithApks(
                    "ctor_fields",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf<String, Any?>("class" to canonicalizeClassDescriptor(positional.last())).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "grep-insns" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--package", "--class-filter", "--method-name", "--pattern", "--limit", "--apk", "--apks"),
                    setOf("--allow-broad", "--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 1, "grep-insns requires APK")
                } else {
                    requireExactly(options.positionals, 0, "grep-insns takes no positional APK when --apk is used")
                }
                val packagePrefix = options.value("--package")
                    ?: throw CliError("grep-insns requires --package PREFIX")
                val pattern = options.value("--pattern")
                    ?: throw CliError("grep-insns requires --pattern REGEX")
                val args = linkedMapOf<String, Any?>(
                    "package_prefix" to canonicalizePackagePrefix(packagePrefix),
                    "pattern" to pattern,
                    "allow_broad" to options.flag("--allow-broad"),
                )
                options.value("--class-filter")?.let { args["class_filter"] = it }
                options.value("--method-name")?.let { args["method_name"] = it }
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, GrepInstructions.MAX_LIMIT) }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "grep_insns",
                    if (apkOptions.isEmpty()) listOf(positional.single()) else apkOptions,
                    args,
                )
            }
            "diff" -> {
                val positional = requireExactly(parseOptions(tokens).positionals, 3, "diff requires two APKs and a method")
                makeRequest(
                    "diff_methods",
                    linkedMapOf(
                        "source_apk" to normalizeApk(positional[0]),
                        "target_apk" to normalizeApk(positional[1]),
                        "source_method" to canonicalizeMethodSignature(positional[2]),
                        "target_method" to canonicalizeMethodSignature(positional[2]),
                    ),
                    json,
                )
            }
            "anchors" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--string", "--method", "--int", "--type", "--limit", "--cursor", "--apk", "--apks"),
                    setOf("--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 1, "anchors requires APK")
                } else {
                    requireExactly(options.positionals, 0, "anchors takes no positional APK when --apk is used")
                }
                val selected = listOf("string", "method", "int", "type").filter { options.has("--$it") }
                if (selected.size != 1) throw CliError("anchors requires exactly one of --string, --method, --int, or --type")
                val kind = when (selected.single()) {
                    "string" -> "string"
                    "method" -> "method"
                    "int" -> "integer"
                    else -> "type"
                }
                val raw = options.value("--${selected.single()}")!!
                val anchor = when (kind) {
                    "method" -> canonicalizeMethodSignature(raw)
                    "type" -> canonicalizeClassDescriptor(raw)
                    else -> raw
                }
                val args = linkedMapOf<String, Any?>("kind" to kind, "anchor" to anchor)
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, SearchAnchors.MAX_LIMIT) }
                options.value("--cursor")?.let { args["cursor"] = parseNonNegativeInt(it, "--cursor") }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "search_anchors",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "xref" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--direction", "--kind", "--opcode", "--package", "--package-filter", "--offset", "--limit", "--apk", "--apks"),
                    setOf("--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "xref requires APK and target")
                } else {
                    requireExactly(options.positionals, 1, "xref requires TARGET when --apk is used")
                }
                val direction = when (val value = options.value("--direction") ?: "in") {
                    "in" -> "incoming"
                    "out" -> "outgoing"
                    else -> throw CliError("--direction must be in or out")
                }
                val kind = options.value("--kind")?.lowercase()?.also {
                    if (it !in setOf("method", "field", "type", "all", "string")) {
                        throw CliError("--kind must be method, field, type, all, or string")
                    }
                }
                val opcodes = options.allValues("--opcode")
                    .flatMap { it.split(',') }
                    .map(String::trim)
                    .filter(String::isNotEmpty)
                val packageFilter = aliasedValue(options, listOf("--package", "--package-filter"), "package filter")
                val offset = options.value("--offset")?.let { parseOffset(it, "--offset") } ?: 0
                val limit = options.value("--limit")?.let {
                    parseClampedLimit(it, "--limit", 1, if (kind == "string") SearchAnchors.MAX_LIMIT else FindReferences.MAX_LIMIT)
                }

                if (kind == "string") {
                    if (direction != "incoming") {
                        throw CliError("--kind string supports incoming lookup only; use anchors --string for string anchors")
                    }
                    if (opcodes.isNotEmpty()) {
                        throw CliError("--opcode is not supported for --kind string; use anchors --string or a method/field/type xref")
                    }
                    val anchorArgs = linkedMapOf<String, Any?>(
                        "kind" to "string",
                        "anchor" to canonicalizeTarget(positional.last(), "string"),
                        "cursor" to offset,
                    )
                    packageFilter?.let { anchorArgs["package_filter"] = canonicalizePackagePrefix(it) }
                    limit?.let { anchorArgs["limit"] = it }
                    if (options.flag("--table")) anchorArgs["table"] = true
                    return requestWithApks(
                        "search_anchors",
                        if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                        anchorArgs,
                    )
                }

                val args = linkedMapOf<String, Any?>(
                    "target" to canonicalizeTarget(positional.last(), kind),
                    "direction" to direction,
                )
                kind?.let { args["kind"] = it }
                if (opcodes.isNotEmpty()) args["opcode_filter"] = opcodes
                packageFilter?.let { args["package_filter"] = canonicalizePackagePrefix(it) }
                args["offset"] = offset
                limit?.let { args["limit"] = it }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "find_references",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "check-stability" -> {
                val options = parseOptions(tokens, setOf("--kind"))
                if (options.positionals.size < 2) throw CliError("check-stability requires an anchor and at least one APK")
                val kind = when (val value = options.value("--kind") ?: "string") {
                    "int", "integer", "resource_id" -> "integer"
                    "string", "type", "method" -> value
                    else -> throw CliError("--kind must be string, type, method, or integer")
                }
                val target = canonicalizeKindTarget(options.positionals.first(), kind)
                makeRequest(
                    "check_anchor_stability",
                    linkedMapOf(
                        "anchor" to target,
                        "kind" to kind,
                        "apks" to options.positionals.drop(1).map(::normalizeApk),
                    ),
                    json,
                )
            }
            "dry-run" -> {
                val options = parseOptions(
                    tokens,
                    setOf(
                        "--class", "--name", "--return", "--param", "--string", "--access",
                        "--opcode", "--call", "--field", "--literal", "--filter", "--fingerprint",
                        "--limit", "--apk", "--apks",
                    ),
                    setOf("--table"),
                )
                val optionApks = collectApkOptions(options)
                val apks = if (optionApks.isEmpty()) {
                    if (options.positionals.isEmpty()) throw CliError("dry-run requires at least one APK")
                    options.positionals
                } else {
                    if (options.positionals.isNotEmpty()) throw CliError("dry-run takes APKs either positionally or with --apk, not both")
                    optionApks
                }
                val args = linkedMapOf<String, Any?>()
                options.value("--fingerprint")?.let { args.putAll(readFingerprintDefinition(it)) }
                options.value("--class")?.let { args["defining_class"] = canonicalizeClassSelector(it) }
                options.value("--name")?.let { args["name"] = it }
                options.value("--return")?.let { args["return_type"] = canonicalizeFingerprintType(it, allowWildcards = false) }

                val parameters = options.allValues("--param")
                    .flatMapIndexed { index, value -> splitCommaValues(value, "--param", index) }
                    .map { canonicalizeFingerprintType(it, allowWildcards = true) }
                if (parameters.isNotEmpty()) args["parameters"] = parameters

                val strings = options.allValues("--string")
                if (strings.isNotEmpty()) args["strings"] = strings

                val accessFlags = options.allValues("--access")
                    .flatMapIndexed { index, value -> splitCommaValues(value, "--access", index) }
                if (accessFlags.isNotEmpty()) args["access_flags"] = accessFlags

                val filters = parseFingerprintFilters(options)
                if (filters.isNotEmpty()) args["filters"] = filters

                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", 1, DryRunFingerprint.MAX_LIMIT) }
                if (options.flag("--table")) args["table"] = true
                args["apks"] = apks.map(::normalizeApk)
                makeRequest("dry_run_fingerprint", args, json)
            }
            "registers" -> {
                val options = parseOptions(
                    tokens,
                    setOf(
                        "--apk", "--apks", "--param", "--value", "--mode", "--at-index", "--at-offset",
                        "--exclude-registers", "--simulate-alloc",
                    ),
                    setOf("--liveness"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "registers requires APK and method")
                } else {
                    requireExactly(options.positionals, 1, "registers requires METHOD when --apk is used")
                }
                val args = buildRegisterAnalysisArgs(options, canonicalizeMethodSignature(positional.last()))
                options.value("--param")?.let { args["target_param_index"] = parseNonNegativeInt(it, "--param") }
                options.value("--value")?.let { args["override_value"] = it }
                requestWithApks(
                    "analyze_registers",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "data-class" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks"), setOf("--table"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "data-class requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "data-class requires CLASS when --apk is used")
                }
                requestWithApks(
                    "introspect_data_class",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf<String, Any?>("class" to canonicalizeClassDescriptor(positional.last())).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "color" -> {
                val options = parseOptions(tokens, setOf("--limit"), setOf("--table"))
                val positional = requireExactly(options.positionals, 2, "color requires APK and COLOR")
                val args = linkedMapOf<String, Any?>("color" to positional[1])
                options.value("--limit")?.let {
                    args["limit"] = parseClampedLimit(it, "--limit", 1, ColorSearch.MAX_LIMIT)
                }
                if (options.flag("--table")) args["table"] = true
                requestWithApks("search_color", listOf(positional[0]), args)
            }
            "res" -> {
                val operation = tokens.firstOrNull()?.takeIf { it in setOf("values", "refs", "references", "search") }
                val operationTokens = if (operation == null) tokens else tokens.drop(1)
                val valueOptions = setOf("--apk", "--apks") + if (operation == "search") setOf("--type") else emptySet()
                val options = parseOptions(
                    operationTokens,
                    valueOptions,
                    setOf("--table", "--flatten"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = options.positionals

                if (operation != null) {
                    val resource = if (apkOptions.isEmpty()) {
                        requireExactly(positional, 2, "res $operation requires APK and one resource or value")
                    } else {
                        requireExactly(positional, 1, "res $operation requires one resource or value when --apk is used")
                    }
                    if (options.flag("--flatten") && operation != "values") {
                        throw CliError("--flatten is supported only by res values")
                    }
                    val operationName = if (operation == "refs") "references" else operation
                    val args = linkedMapOf<String, Any?>("operation" to operationName)
                    if (operation == "search") {
                        args["value"] = resource.last()
                        options.value("--type")?.let { args["type"] = it }
                    } else {
                        args["target"] = resource.last()
                    }
                    if (options.flag("--flatten")) args["flatten"] = true
                    if (options.flag("--table")) args["table"] = true
                    return requestWithApks(
                        "resolve_resource",
                        if (apkOptions.isEmpty()) listOf(resource.first()) else apkOptions,
                        args,
                    )
                }

                if (options.flag("--flatten")) {
                    throw CliError("--flatten requires a res values operation")
                }
                if (apkOptions.isEmpty() && positional.size < 2) {
                    throw CliError("res requires an APK and at least one query")
                }
                if (apkOptions.isNotEmpty() && positional.isEmpty()) {
                    throw CliError("res requires at least one query when --apk is used")
                }
                requestWithApks(
                    "resolve_resource",
                    if (apkOptions.isEmpty()) listOf(positional.first()) else apkOptions,
                    linkedMapOf<String, Any?>("queries" to if (apkOptions.isEmpty()) positional.drop(1) else positional).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "jadx" -> {
                val options = parseOptions(
                    tokens,
                    setOf("--limit", "--line-start", "--around-line", "--around-method", "--apk", "--apks"),
                    setOf("--table"),
                )
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "jadx requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "jadx requires CLASS when --apk is used")
                }
                val args = linkedMapOf<String, Any?>("class" to canonicalizeClassDescriptor(positional.last()))
                options.value("--limit")?.let { args["limit"] = parseClampedLimit(it, "--limit", InspectSourceJadx.MIN_LIMIT, InspectSourceJadx.MAX_LIMIT) }
                options.value("--line-start")?.let { args["line_start"] = parsePositiveInt(it, "--line-start") }
                options.value("--around-line")?.let { args["around_line"] = parsePositiveInt(it, "--around-line") }
                options.value("--around-method")?.let { args["around_method"] = it }
                if (options.flag("--table")) args["table"] = true
                requestWithApks(
                    "jadx",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "verify-method" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks"), setOf("--table"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "verify-method requires APK and method")
                } else {
                    requireExactly(options.positionals, 1, "verify-method requires METHOD when --apk is used")
                }
                requestWithApks(
                    "verify_method",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf<String, Any?>("method" to canonicalizeMethodSignature(positional.last())).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "verify-hook" -> {
                val options = parseOptions(tokens, setOf("--expect", "--at-index", "--apk", "--apks"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "verify-hook requires APK and method")
                } else {
                    requireExactly(options.positionals, 1, "verify-hook requires METHOD when --apk is used")
                }
                val expectations = options.allValues("--expect")
                if (expectations.isEmpty()) throw CliError("verify-hook requires at least one --expect")
                val args = linkedMapOf<String, Any?>(
                    "method" to canonicalizeMethodSignature(positional.last()),
                    "expect" to expectations,
                )
                options.value("--at-index")?.let { args["at_index"] = parseNonNegativeInt(it, "--at-index") }
                requestWithApks(
                    "verify_hook",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    args,
                )
            }
            "stack" -> {
                if (tokens.isEmpty() || tokens.size > 2) throw CliError("stack requires APK and optional FILE|-")
                val stackText = readStackText(tokens.getOrNull(1) ?: "-")
                if (stackText.length > MAX_STACK_TEXT_LENGTH) {
                    throw CliError("stack trace exceeds $MAX_STACK_TEXT_LENGTH characters")
                }
                requestWithApk("stack", tokens[0], linkedMapOf("stack_trace" to stackText))
            }
            "verify-class" -> {
                val options = parseOptions(tokens, setOf("--apk", "--apks"), setOf("--table"))
                val apkOptions = collectApkOptions(options)
                val positional = if (apkOptions.isEmpty()) {
                    requireExactly(options.positionals, 2, "verify-class requires APK and class")
                } else {
                    requireExactly(options.positionals, 1, "verify-class requires CLASS when --apk is used")
                }
                requestWithApks(
                    "verify_class",
                    if (apkOptions.isEmpty()) listOf(positional[0]) else apkOptions,
                    linkedMapOf<String, Any?>("class" to canonicalizeClassDescriptor(positional.last())).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                )
            }
            "verify-diff" -> {
                val options = parseOptions(tokens, valueOptions = emptySet(), flagOptions = setOf("--table"))
                val positional = requireExactly(options.positionals, 2, "verify-diff requires source APK and target APK")
                makeRequest(
                    "verify_diff",
                    linkedMapOf<String, Any?>(
                        "source_apk" to normalizeApk(positional[0]),
                        "target_apk" to normalizeApk(positional[1]),
                    ).apply {
                        if (options.flag("--table")) this["table"] = true
                    },
                    json,
                )
            }
            "churn" -> {
                val options = parseOptions(
                    tokens,
                    setOf("-o", "--output", "--mode", "--scope", "--touched-from", "--seed", "--repack-to", "--map"),
                )
                val apk = requireExactly(options.positionals, 1, "churn requires one APK").single()
                val output = aliasedValue(options, listOf("-o", "--output"), "output")
                    ?: throw CliError("churn requires -o OUT_APK")
                val modes = options.allValues("--mode").flatMap { it.split(',') }.map(String::trim).filter(String::isNotEmpty)
                if (modes.isEmpty()) throw CliError("churn requires at least one --mode")
                requestWithApk(
                    "churn",
                    apk,
                    buildMap {
                        put("output", normalizeInputPath(output, "output"))
                        put("modes", modes)
                        put("scopes", options.allValues("--scope"))
                        options.value("--seed")?.let {
                            put("seed", it.toLongOrNull() ?: throw CliError("--seed must be a 64-bit integer"))
                        }
                        options.value("--touched-from")?.let { put("touched_from", normalizeApk(it)) }
                        options.value("--repack-to")?.let { put("repack_to", it) }
                        options.value("--map")?.let { put("map", normalizeInputPath(it, "map")) }
                    },
                )
            }
            "hook-diff" -> {
                val options = parseOptions(tokens, setOf("--map", "--hook-prefix", "--exclude-hook", "--limit"))
                val positional = requireExactly(
                    options.positionals,
                    2,
                    "hook-diff requires baseline-patched APK and churned-patched APK",
                )
                val map = options.value("--map") ?: throw CliError("hook-diff requires --map")
                makeRequest(
                    "hook_diff",
                    buildMap {
                        put("baseline_apk", normalizeApk(positional[0]))
                        put("churned_apk", normalizeApk(positional[1]))
                        put("map", normalizeInputPath(map, "map"))
                        put("hook_prefix", options.value("--hook-prefix") ?: DEFAULT_HOOK_PREFIX)
                        put("exclude_hooks", options.allValues("--exclude-hook"))
                        options.value("--limit")?.let { put("limit", parsePositiveInt(it, "--limit")) }
                    },
                    json,
                )
            }
            "test-patch" -> {
                val options = parseOptions(tokens, setOf("--patch", "--apk"))
                if (options.positionals.isNotEmpty()) throw CliError("test-patch takes only --patch and --apk")
                val patch = options.value("--patch") ?: throw CliError("test-patch requires --patch")
                val apk = options.value("--apk") ?: throw CliError("test-patch requires --apk")
                makeRequest("test_patch", linkedMapOf("patch" to normalizeInputPath(patch, "patch"), "apk" to normalizeApk(apk)), json)
            }
            else -> throw CliError("unsupported command '$command'")
        }
    }

    private fun request(
        request: Map<String, Any?>,
        autostart: Boolean = true,
        transportTimeoutMillis: Long? = null,
    ): ClientResponse {
        val failures = mutableListOf<String>()
        // A live daemon may legitimately spend longer than the startup window
        // parsing a cold APK. The startup timeout only bounds daemon launch;
        // it must not turn an existing request into a duplicate retry.
        val firstTimeout = transportTimeoutMillis
            ?: envSeconds("DEXSCOPE_REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT_SECONDS).toMillis()

        for (socket in socketCandidates()) {
            try {
                return decodeCommittedResponse(readSocket(socket, request, firstTimeout))
            } catch (error: TransportCommittedError) {
                throw error
            } catch (error: TransportTimeoutError) {
                throw error
            } catch (error: TransportError) {
                failures += error.message ?: "socket unavailable"
            }
        }
        if (!autostart) throw TransportError(failures.lastOrNull() ?: "daemon socket is unavailable")

        spawnDaemon()
        val deadline = System.nanoTime() + envSeconds("DEXSCOPE_STARTUP_TIMEOUT", DEFAULT_STARTUP_TIMEOUT_SECONDS).toNanos()
        while (System.nanoTime() < deadline) {
            for (socket in socketCandidates()) {
                try {
                    return decodeCommittedResponse(readSocket(socket, request, firstTimeout))
                } catch (error: TransportCommittedError) {
                    throw error
                } catch (error: TransportTimeoutError) {
                    throw error
                } catch (error: TransportError) {
                    failures += error.message ?: "socket unavailable"
                }
            }
            Thread.sleep(50)
        }
        throw TransportError("daemon unavailable: ${failures.lastOrNull() ?: "socket is unavailable"}")
    }

    private fun spawnDaemon() {
        withStartupLock {
            if (socketCandidates().any(::socketIsLive)) return@withStartupLock

            val socket = socketCandidates().first()
            val log = daemonLogPath()
            try {
                ensureClientDirectory(log.parent)
                if (Files.isSymbolicLink(log) || (Files.exists(log, java.nio.file.LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(log, java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                    throw IOException("daemon log path is not a private regular file")
                }
                if (!Files.exists(log, java.nio.file.LinkOption.NOFOLLOW_LINKS)) Files.createFile(log)
                restrictPermissions(log, 0x180) // 0600
                trimDaemonLog(log)
                val rotated = log.resolveSibling("${log.fileName}.1")
                if (Files.exists(rotated, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    if (Files.isSymbolicLink(rotated) || !Files.isRegularFile(rotated, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                        throw IOException("rotated daemon log is not a private regular file")
                    }
                    trimDaemonLog(rotated)
                }
            } catch (error: IOException) {
                throw CliError("cannot prepare daemon log $log: ${safeMessage(error)}")
            }

            val process = try {
                ProcessBuilder(runtimeServerCommand(socket, log))
                    .directory(daemonDirectory().toFile())
                    .redirectInput(ProcessBuilder.Redirect.from(if (isWindows()) File("NUL") else File("/dev/null")))
                    // Logback's size-bounded rolling appender owns the file.
                    // Do not also append the child's console stream here.
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start()
            } catch (error: IOException) {
                throw CliError("cannot auto-start daemon: ${safeMessage(error)}")
            }
            writeDaemonPid(process.pid())

            val timeout = envSeconds("DEXSCOPE_STARTUP_TIMEOUT", DEFAULT_STARTUP_TIMEOUT_SECONDS)
            val deadline = System.nanoTime() + timeout.toNanos()
            while (System.nanoTime() < deadline) {
                if (socketIsLive(socket)) return@withStartupLock
                if (!process.isAlive) break
                Thread.sleep(50)
            }
            val logHint = if (Files.exists(log)) "; see $log" else ""
            if (!process.isAlive) throw CliError("daemon exited before opening its socket$logHint")
            throw CliError("daemon did not open a socket within the startup timeout$logHint")
        }
    }

    private fun runtimeServerCommand(socket: Path, log: Path): List<String> {
        val javaHome = try {
            Path.of(System.getProperty("java.home"))
        } catch (error: Exception) {
            throw CliError("cannot locate the current Java runtime: ${safeMessage(error)}")
        }
        val java = javaHome.resolve("bin").resolve(if (isWindows()) "java.exe" else "java")
        val classPath = System.getProperty("java.class.path")
            ?.takeIf { it.isNotBlank() }
            ?: throw CliError("cannot auto-start daemon: current Java classpath is unavailable")
        val normalizedClassPath = classPath.split(File.pathSeparator).joinToString(File.pathSeparator) { entry ->
            try {
                Path.of(entry).let { if (it.isAbsolute) it else Path.of(System.getProperty("user.dir", ".")).resolve(it) }
                    .toAbsolutePath().normalize().toString()
            } catch (_: RuntimeException) {
                entry
            }
        }
        return listOf(
            java.toString(),
            daemonMaxHeapOption(),
            "-Dlogback.configurationFile=logback-daemon.xml",
            "-DDEXSCOPE_DAEMON_LOG=${log.toAbsolutePath().normalize()}",
            "-XX:MaxHeapFreeRatio=20",
            "-XX:MinHeapFreeRatio=10",
            "-XX:+UseStringDeduplication",
            "-cp",
            normalizedClassPath,
            MAIN_CLASS,
            "server",
            "--socket",
            socket.toString(),
        )
    }

    /** Keeps an auto-started daemon from reserving the JVM's full host heap. */
    private fun daemonMaxHeapOption(): String {
        val configured = try {
            System.getenv("DEXSCOPE_MAX_HEAP")?.trim()
        } catch (_: SecurityException) {
            null
        }
        val heap = configured?.takeIf { it.matches(Regex("(?i)^[1-9][0-9]*(?:[kmg])?$")) }
            ?: DEFAULT_MAX_HEAP
        return "-Xmx$heap"
    }

    private fun readSocket(path: Path, request: Map<String, Any?>, timeoutMillis: Long): String {
        val payload = (mapper.writeValueAsString(request) + "\n").toByteArray(Charsets.UTF_8)
        val channelRef = AtomicReference<SocketChannel?>(null)
        val task: Future<String> = transportExecutor.submit<String> {
            SocketChannel.open(StandardProtocolFamily.UNIX).use { channel ->
                channelRef.set(channel)
                var requestSent = false
                try {
                    channel.connect(UnixDomainSocketAddress.of(path))
                    val buffer = ByteBuffer.wrap(payload)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    requestSent = true
                    try {
                        channel.shutdownOutput()
                    } catch (_: IOException) {
                        // The peer can still read a complete request if shutdown is unsupported.
                    }
                    val output = ByteArrayOutputStream()
                    val readBuffer = ByteBuffer.allocate(65_536)
                    while (true) {
                        readBuffer.clear()
                        val count = channel.read(readBuffer)
                        if (count < 0) break
                        if (count > 0) {
                            if (output.size().toLong() + count > MAX_DAEMON_RESPONSE_BYTES) {
                                throw TransportError("daemon response exceeds the maximum supported wire size of $MAX_DAEMON_RESPONSE_BYTES bytes")
                            }
                            output.write(readBuffer.array(), 0, count)
                        }
                    }
                    output.toString(Charsets.UTF_8.name()).takeIf { it.isNotBlank() }
                        ?: throw TransportError("daemon at $path returned no response")
                } catch (error: TransportCommittedError) {
                    throw error
                } catch (error: TransportError) {
                    if (requestSent) throw TransportCommittedError(error.message ?: "daemon response failed", error)
                    throw error
                } catch (error: IOException) {
                    if (requestSent) throw TransportCommittedError("daemon request was sent but its response failed: ${safeMessage(error)}", error)
                    throw error
                }
            }
        }
        return try {
            task.get(timeoutMillis.coerceAtLeast(1), TimeUnit.MILLISECONDS)
        } catch (error: TimeoutException) {
            channelRef.get()?.close()
            task.cancel(true)
            throw TransportTimeoutError("timed out waiting for daemon at $path")
        } catch (error: ExecutionException) {
            val cause = error.cause
            when (cause) {
                is TransportError -> throw cause
                is IOException -> throw TransportError("could not connect to daemon at $path: ${safeMessage(cause)}")
                else -> throw TransportError("could not connect to daemon at $path: ${safeMessage(cause ?: error)}")
            }
        } catch (_: CancellationException) {
            throw TransportError("request to daemon at $path was cancelled")
        } catch (error: InterruptedException) {
            channelRef.get()?.close()
            task.cancel(true)
            throw error
        } finally {
            channelRef.get()?.close()
        }
    }

    private fun decodeCommittedResponse(raw: String): ClientResponse = try {
        decodeResponse(raw)
    } catch (error: TransportError) {
        throw TransportCommittedError(error.message ?: "daemon response was malformed", error)
    }

    private fun decodeResponse(raw: String): ClientResponse {
        val firstBreak = raw.indexOf('\n')
        val firstLine = (if (firstBreak < 0) raw else raw.substring(0, firstBreak)).trimEnd('\r')
        val body = if (firstBreak < 0) "" else raw.substring(firstBreak + 1)
        val status = Regex("^(OK|ERR)\\s+(\\d{3})(?:\\s+(.*))?\\s*$").matchEntire(firstLine)
        if (status != null) {
            val code = status.groupValues[2].toInt()
            val diagnostic = status.groupValues.getOrNull(3)?.takeIf { it.isNotBlank() }
            if (code >= 400) {
                return ClientResponse(false, body, diagnostic ?: body.trim(), null)
            }
            return ClientResponse(true, body, null, null)
        }

        val trimmed = raw.trim()
        val parsed = try {
            mapper.readTree(trimmed)
        } catch (_: Exception) {
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                throw TransportError("daemon returned malformed JSON")
            }
            null
        }
        if (parsed?.isObject == true && parsed["ok"]?.isBoolean == true && parsed["ok"].booleanValue() == false) {
            return ClientResponse(false, raw.trimEnd(), jsonErrorDetail(parsed), raw.trimEnd())
        }
        return ClientResponse(true, raw.trimEnd(), null, null)
    }

    private fun jsonErrorDetail(node: JsonNode): String {
        val error = node["error"]
        return error?.get("message")?.textValue()?.take(MAX_DIAGNOSTIC_LENGTH)
            ?: node["result"]?.textValue()?.take(MAX_DIAGNOSTIC_LENGTH)
            ?: "daemon returned an error"
    }

    private fun socketCandidates(): List<Path> {
        val configured = try { System.getenv("DEXSCOPE_SOCKET")?.takeIf { it.isNotBlank() } } catch (_: SecurityException) { null }
        if (configured != null) return listOf(normalizeSocketPath(configured))
        return listOf(DaemonServer.socketPathFor(currentUserName()), Path.of(DEFAULT_FALLBACK_SOCKET)).distinct()
    }

    private fun socketIsLive(path: Path): Boolean {
        if (!isSafeSocketPath(path)) return false
        return try {
            SocketChannel.open(StandardProtocolFamily.UNIX).use { channel ->
                channel.connect(UnixDomainSocketAddress.of(path))
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun waitForSocketToClose(paths: List<Path>): Boolean {
        val deadline = System.nanoTime() + 2_000_000_000L
        while (System.nanoTime() < deadline && paths.any(::socketIsLive)) Thread.sleep(25)
        return paths.none(::socketIsLive)
    }

    private fun <T> withStartupLock(action: () -> T): T {
        val directory = daemonDirectory()
        try {
            ensureClientDirectory(directory)
            restrictPermissions(directory, 0x1C0) // 0700
        } catch (error: IOException) {
            throw CliError("cannot prepare daemon state directory $directory: ${safeMessage(error)}")
        }

        val pid = daemonPidPath()
        var channel: FileChannel? = null
        var lock: FileLock? = null
        try {
            if (Files.isSymbolicLink(pid) || (Files.exists(pid, java.nio.file.LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(pid, java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                throw IOException("daemon PID path is not a safe regular file")
            }
            channel = FileChannel.open(pid, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            restrictPermissions(pid, 0x180) // 0600
            lock = try { channel.lock() } catch (_: Exception) { null }
            return action()
        } finally {
            try { lock?.release() } catch (_: IOException) { }
            try { channel?.close() } catch (_: IOException) { }
        }
    }

    private fun writeDaemonPid(pid: Long = ProcessHandle.current().pid()) {
        try {
            val path = daemonPidPath()
            if (Files.isSymbolicLink(path) || (Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS))) return
            ensureClientDirectory(path.parent)
            restrictPermissions(path.parent, 0x1C0) // 0700
            Files.writeString(path, "$pid\n", StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            restrictPermissions(path, 0x180) // 0600
        } catch (_: IOException) {
            // PID metadata is best effort; socket ownership remains authoritative.
        }
    }

    private fun clearDaemonPid() {
        try {
            val path = daemonPidPath()
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return
            val recordedPid = Files.readString(path).trim().toLongOrNull()
            if (recordedPid == ProcessHandle.current().pid()) Files.deleteIfExists(path)
        } catch (_: IOException) {
            // PID metadata is best effort; socket cleanup remains authoritative.
        } catch (_: NumberFormatException) {
            // Leave unrelated or malformed metadata for the next lifecycle command.
        }
    }

    private fun daemonDirectory(): Path = userHomeDirectory().resolve(".dexscope")

    private fun userHomeDirectory(): Path = try {
        val environmentName = if (isWindows()) "USERPROFILE" else "HOME"
        val environmentHome = System.getenv(environmentName)?.takeIf { it.isNotBlank() }
        Path.of(environmentHome ?: System.getProperty("user.home"))
    } catch (_: Exception) {
        Path.of(".").toAbsolutePath()
    }

    private fun daemonLogPath(): Path = daemonDirectory().resolve("daemon.log")
    private fun daemonPidPath(): Path = daemonDirectory().resolve("daemon.pid")

    private fun ensureClientDirectory(path: Path?) {
        val absolute = path?.toAbsolutePath()?.normalize() ?: throw IOException("daemon state directory is missing")
        var current = absolute.root ?: throw IOException("daemon state directory must be absolute")
        for (part in absolute) {
            current = current.resolve(part)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Files.createDirectory(current)
                } catch (_: java.nio.file.FileAlreadyExistsException) {
                    // Revalidate the raced entry below without following it.
                }
            }
            if (Files.isSymbolicLink(current) || !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("daemon state path traverses an unsafe directory: $current")
            }
        }
    }

    private fun trimDaemonLog(path: Path) {
        if (!Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return
        val size = Files.size(path)
        if (size <= MAX_DAEMON_LOG_BYTES) return
        val keep = MAX_DAEMON_LOG_BYTES / 2L
        FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS).use { channel ->
            val source = ByteBuffer.allocate(keep.toInt())
            var position = (size - keep).coerceAtLeast(0L)
            while (source.hasRemaining()) {
                val count = channel.read(source, position)
                if (count < 0) break
                if (count == 0) throw IOException("could not read daemon log while bounding it")
                position += count
            }
            source.flip()
            channel.position(0L)
            while (source.hasRemaining()) channel.write(source)
            channel.truncate(keep)
            channel.force(false)
        }
    }

    private fun readDaemonLogTail(path: Path, requestedLines: Int): List<String> {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("daemon log is not a safe regular file")
        }
        val size = Files.size(path)
        val length = minOf(size, MAX_DAEMON_LOG_BYTES).toInt()
        val bytes = ByteArray(length)
        FileChannel.open(path, StandardOpenOption.READ, java.nio.file.LinkOption.NOFOLLOW_LINKS).use { channel ->
            var position = (size - length).coerceAtLeast(0L)
            var offset = 0
            while (offset < bytes.size) {
                val count = channel.read(ByteBuffer.wrap(bytes, offset, bytes.size - offset), position)
                if (count < 0) break
                if (count == 0) throw IOException("could not read daemon log")
                offset += count
                position += count
            }
        }
        val text = bytes.toString(Charsets.UTF_8)
        val lines = text.split('\n').map { it.trimEnd('\r') }
        val completeLines = if (size > length) lines.drop(1) else lines
        return completeLines.takeLast(requestedLines)
    }

    private fun restrictPermissions(path: Path, mode: Int) {
        try {
            Files.setPosixFilePermissions(path, java.nio.file.attribute.PosixFilePermissions.fromString(
                when (mode) {
                    0x1C0 -> "rwx------"
                    else -> "rw-------"
                },
            ))
        } catch (_: UnsupportedOperationException) {
        } catch (_: IOException) {
        } catch (_: SecurityException) {
        }
    }

    private fun statusJson(status: String): String = mapper.writeValueAsString(linkedMapOf("status" to status))

    private fun emit(body: String) {
        if (body.isEmpty()) return
        try {
            print(if (body.endsWith('\n')) body else "$body\n")
            System.out.flush()
        } catch (_: IOException) {
            // A closed pipe (for example, `dexscope ... | head`) is successful.
        }
    }

    private fun extractGlobalJson(args: List<String>): Pair<List<String>, Boolean> {
        var json = false
        val filtered = buildList {
            args.forEach { argument ->
                if (argument == "--json") {
                    if (json) throw CliError("option '--json' may only be provided once")
                    json = true
                } else {
                    add(argument)
                }
            }
        }
        return filtered to json
    }

    private fun makeRequest(command: String, args: Map<String, Any?>, json: Boolean): Map<String, Any?> = linkedMapOf(
        "id" to "req-${UUID.randomUUID().toString().replace("-", "").take(12)}",
        "cmd" to command,
        "args" to args,
        "format" to if (json) "json" else "compact",
    )

    private fun canonicalCliCommand(value: String): String = when (value.lowercase().replace('_', '-')) {
        "search-classes" -> "search-classes"
        "inspect-class" -> "inspect-class"
        "dump-class", "smali" -> "smali"
        "inspect-method" -> "inspect-method"
        "check-stability" -> "check-stability"
        "dry-run", "dry-run-fingerprint" -> "dry-run"
        "data-class", "introspect-data-class" -> "data-class"
        "verify-method" -> "verify-method"
        "verify-class" -> "verify-class"
        "verify-diff" -> "verify-diff"
        "test-patch" -> "test-patch"
        "index" -> "index"
        else -> value.lowercase().replace('_', '-')
    }

    private data class OptionBag(
        val positionals: List<String>,
        val values: Map<String, String>,
        val repeatedValues: Map<String, List<String>>,
        val flags: Set<String>,
        val occurrences: Set<String>,
        val valueOccurrences: List<OptionOccurrence>,
    ) {
        fun value(name: String): String? = repeatedValues[name]?.let { occurrences ->
            if (occurrences.size > 1) throw CliError("option '$name' may only be provided once")
            occurrences.single()
        }
        fun allValues(name: String): List<String> = repeatedValues[name].orEmpty()
        fun flag(name: String): Boolean = name in flags
        fun has(name: String): Boolean = name in occurrences
    }

    private fun parseOptions(
        tokens: List<String>,
        valueOptions: Set<String> = emptySet(),
        flagOptions: Set<String> = emptySet(),
    ): OptionBag {
        if (tokens.size > MAX_CLI_TOKENS) throw CliError("too many command-line arguments")
        if (tokens.any { it.length > MAX_CLI_TOKEN_LENGTH }) throw CliError("a command-line argument exceeds $MAX_CLI_TOKEN_LENGTH characters")
        val positionals = mutableListOf<String>()
        val values = linkedMapOf<String, String>()
        val repeatedValues = linkedMapOf<String, MutableList<String>>()
        val flags = linkedSetOf<String>()
        val occurrences = linkedSetOf<String>()
        val valueOccurrences = mutableListOf<OptionOccurrence>()
        var index = 0
        var positionalOnly = false
        while (index < tokens.size) {
            val token = tokens[index]
            if (positionalOnly) {
                positionals += token
                index++
                continue
            }
            if (token == "--") {
                positionalOnly = true
                index++
                continue
            }
            if (!token.startsWith("-")) {
                positionals += token
                index++
                continue
            }

            val equals = token.indexOf('=')
            val name = if (equals >= 0) token.substring(0, equals) else token
            val inlineValue = if (equals >= 0) token.substring(equals + 1) else null
            if (name !in valueOptions && name !in flagOptions) throw CliError("unknown option '$name'")
            if (name in flagOptions && name in occurrences) throw CliError("option '$name' may only be provided once")
            occurrences += name
            if (name in flagOptions) {
                if (inlineValue != null) throw CliError("option '$name' does not take a value")
                flags += name
                index++
            } else {
                val next = tokens.getOrNull(index + 1)
                val value = inlineValue ?: next?.takeUnless {
                    it.startsWith("-") && !(
                        name in setOf(
                            "--value", "--limit", "--literal", "--at-index", "--at-offset", "--simulate-alloc",
                            "--seed",
                        ) && isSignedIntegerLiteral(it)
                    )
                } ?: throw CliError("option '$name' requires a value")
                values[name] = value
                repeatedValues.getOrPut(name) { mutableListOf() } += value
                valueOccurrences += OptionOccurrence(name, value)
                index += if (inlineValue == null) 2 else 1
            }
        }
        return OptionBag(positionals, values, repeatedValues, flags, occurrences, valueOccurrences)
    }

    private data class OptionOccurrence(val name: String, val value: String)

    private fun collectApkOptions(options: OptionBag): List<String> {
        val singular = options.allValues("--apk")
        val plural = options.allValues("--apks")
        if (singular.isNotEmpty() && plural.isNotEmpty()) {
            throw CliError("provide APKs with --apk or --apks, not both")
        }
        return singular + plural
    }

    private fun aliasedValue(options: OptionBag, names: List<String>, label: String): String? {
        val present = names.filter(options::has)
        if (present.size > 1) {
            throw CliError("provide only one option for $label: ${present.joinToString(" or ")}")
        }
        return present.singleOrNull()?.let(options::value)
    }

    private fun hasRegisterAnalysisOptions(options: OptionBag): Boolean = listOf(
        "--mode", "--at-index", "--at-offset", "--exclude-registers", "--simulate-alloc", "--liveness",
    ).any(options::has)

    private fun buildRegisterAnalysisArgs(options: OptionBag, method: String): LinkedHashMap<String, Any?> {
        val args = linkedMapOf<String, Any?>("method" to method)
        if (!hasRegisterAnalysisOptions(options)) return args

        val mode = options.value("--mode") ?: "sound"
        if (mode !in setOf("register_provider", "sound")) {
            throw CliError("--mode must be register_provider or sound")
        }

        val atIndex = options.value("--at-index")?.let { parseNonNegativeInt(it, "--at-index") }
        val atOffset = options.value("--at-offset")?.let { parseOffset(it, "--at-offset") }
        val excludedRaw = options.allValues("--exclude-registers")
            .flatMapIndexed { index, value -> splitCommaValues(value, "--exclude-registers", index) }
        val excluded = excludedRaw.map { parsePhysicalRegister(it, "--exclude-registers") }
        val simulateAlloc = options.value("--simulate-alloc")?.let { parsePositiveInt(it, "--simulate-alloc") }
        if (simulateAlloc != null && mode != "register_provider") {
            throw CliError("--simulate-alloc requires --mode register_provider")
        }

        args["mode"] = mode
        args["at_index"] = atIndex
        args["at_offset_code_units"] = atOffset
        args["exclude_registers"] = excluded
        args["exclude_registers_raw"] = excludedRaw
        args["simulate_alloc"] = simulateAlloc
        args["liveness"] = options.flag("--liveness")
        return args
    }

    private fun parseClampedLimit(value: String, option: String, minimum: Int, maximum: Int): Int {
        val parsed = parseNumber(value, option)
        val bounded = parsed.coerceIn(minimum, maximum)
        if (bounded != parsed) {
            System.err.println("dexscope: $option $parsed is outside $minimum..$maximum; using $bounded")
        }
        return bounded
    }

    private fun parseOffset(value: String, option: String): Int {
        val prefixedHex = value.startsWith("0x", ignoreCase = true)
        val digits = if (prefixedHex) value.substring(2) else value
        val radix = when {
            prefixedHex && digits.isNotEmpty() && digits.all { it in "0123456789abcdefABCDEF" } -> 16
            !prefixedHex && digits.isNotEmpty() && digits.all(Char::isDigit) -> 10
            !prefixedHex && digits.isNotEmpty() && digits.any { it in "abcdefABCDEF" } &&
                digits.all { it in "0123456789abcdefABCDEF" } -> 16
            else -> throw CliError("$option must be a non-negative decimal or hexadecimal offset (use 0x prefix for hex)")
        }
        return try {
            digits.toInt(radix)
        } catch (_: NumberFormatException) {
            throw CliError("$option is out of range")
        }
    }

    private fun parsePhysicalRegister(value: String, option: String): Int {
        val match = Regex("v([0-9]+)").matchEntire(value)
            ?: throw CliError("$option values must be physical registers in vN form")
        return try {
            match.groupValues[1].toInt()
        } catch (_: NumberFormatException) {
            throw CliError("$option register '$value' is out of range")
        }
    }

    private fun splitCommaValues(value: String, option: String, occurrenceIndex: Int): List<String> {
        val values = value.split(',').map(String::trim)
        if (values.any(String::isEmpty)) {
            throw CliError("$option[$occurrenceIndex] contains an empty comma-separated value")
        }
        return values
    }

    private fun parseFingerprintFilters(options: OptionBag): List<Map<String, Any?>> {
        val result = mutableListOf<Map<String, Any?>>()
        options.valueOccurrences.forEach { occurrence ->
            when (occurrence.name) {
                "--filter" -> result += parseFilterExpression(occurrence.value)
                "--opcode" -> occurrence.value.split(',').map(String::trim).forEach { opcode ->
                    if (opcode.isEmpty()) throw CliError("--opcode contains an empty opcode")
                    result += linkedMapOf("opcode" to opcode)
                }
                "--call" -> result += linkedMapOf("method_call" to occurrence.value)
                "--field" -> result += linkedMapOf("field_access" to occurrence.value)
                "--literal" -> result += linkedMapOf("literal" to occurrence.value)
            }
        }
        return result
    }

    private fun parseFilterExpression(raw: String): Map<String, Any?> {
        if (raw.isBlank()) throw CliError("--filter requires comma-separated key=value properties")
        val properties = splitFilterProperties(raw)
        val result = linkedMapOf<String, Any?>()
        properties.forEach { property ->
            val separator = property.indexOf('=')
            if (separator <= 0) {
                throw CliError("--filter property '$property' must use key=value syntax")
            }
            val key = property.substring(0, separator).trim().lowercase()
            val value = property.substring(separator + 1).trim()
            if (value.isEmpty()) throw CliError("--filter property '$key' must have a value")
            val wireKey = when (key) {
                "opcode" -> "opcode"
                "string" -> "string"
                "literal" -> "literal"
                "call", "method_call", "methodcall" -> "method_call"
                "field", "field_access", "fieldaccess" -> "field_access"
                "location" -> "location"
                else -> throw CliError("unsupported --filter property '$key'")
            }
            if (result.containsKey(wireKey)) throw CliError("--filter contains duplicate '$key'")
            result[wireKey] = value
        }
        if (result.keys.none { it in setOf("opcode", "string", "literal", "method_call", "field_access") }) {
            throw CliError("--filter must define opcode, string, literal, call, or field")
        }
        return result
    }

    private fun splitFilterProperties(raw: String): List<String> {
        val recognizedKeys = setOf(
            "opcode", "string", "literal", "call", "method_call", "methodcall",
            "field", "field_access", "fieldaccess", "location",
        )
        val result = mutableListOf<String>()
        var start = 0
        for (index in raw.indices) {
            if (raw[index] != ',') continue
            val remainder = raw.substring(index + 1)
            val separator = remainder.indexOf('=')
            if (separator <= 0) continue
            val nextKey = remainder.substring(0, separator).trim().lowercase()
            if (nextKey !in recognizedKeys) continue
            result += raw.substring(start, index)
            start = index + 1
        }
        result += raw.substring(start)
        return result
    }

    private fun readFingerprintDefinition(raw: String): Map<String, Any?> {
        val source = raw.trim()
        if (source.isEmpty()) throw CliError("--fingerprint requires JSON or a JSON file path")
        val json = try {
            val path = Path.of(source).toAbsolutePath().normalize()
            if (!source.startsWith("{") && Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                // Reuse the component-wise APK resolver for an existing
                // fingerprint file so a parent symlink cannot redirect the
                // bounded read outside the caller's supplied path.
                readBoundedFingerprintFile(ApkPathResolver().resolve(path.toString()))
            } else {
                source
            }
        } catch (error: CliError) {
            throw error
        } catch (error: IOException) {
            throw CliError("could not read --fingerprint: ${safeMessage(error)}")
        } catch (error: RuntimeException) {
            throw CliError("invalid --fingerprint JSON or file path: ${safeMessage(error)}")
        }

        val node = try {
            mapper.readTree(json)
        } catch (error: Exception) {
            throw CliError("--fingerprint is not valid JSON: ${safeMessage(error)}")
        }
        if (node == null || !node.isObject) throw CliError("--fingerprint JSON must be an object")
        validateFingerprintNode(node)

        val result = linkedMapOf<String, Any?>()
        val fields = node.fields()
        while (fields.hasNext()) {
            val entry = fields.next()
            val key = fingerprintFieldName(entry.key)
                ?: throw CliError("unsupported --fingerprint property '${entry.key}'")
            if (result.containsKey(key)) throw CliError("--fingerprint contains duplicate property '${entry.key}'")
            result[key] = normalizeFingerprintValue(key, entry.value)
        }
        return result
    }

    private fun readBoundedFingerprintFile(path: Path): String {
        val before = try {
            Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (error: IOException) {
            throw CliError("--fingerprint path is not readable: ${safeMessage(error)}")
        }
        if (Files.isSymbolicLink(path) || !before.isRegularFile) {
            throw CliError("--fingerprint path is not a regular file")
        }
        if (before.size() > MAX_FINGERPRINT_BYTES) {
            throw CliError("--fingerprint file exceeds $MAX_FINGERPRINT_BYTES bytes")
        }
        val output = ByteArrayOutputStream()
        FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val buffer = ByteBuffer.allocate(64 * 1024)
            while (true) {
                buffer.clear()
                val count = channel.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                if (output.size().toLong() > MAX_FINGERPRINT_BYTES - count) {
                    throw CliError("--fingerprint file exceeds $MAX_FINGERPRINT_BYTES bytes")
                }
                output.write(buffer.array(), 0, count)
            }
        }
        val after = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!after.isRegularFile || Files.isSymbolicLink(path) ||
            before.fileKey() != after.fileKey() || before.size() != after.size() ||
            before.lastModifiedTime() != after.lastModifiedTime()
        ) {
            throw CliError("--fingerprint file changed while it was being read")
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private fun validateFingerprintNode(node: JsonNode, depth: Int = 0) {
        if (depth > MAX_FINGERPRINT_JSON_DEPTH) {
            throw CliError("--fingerprint JSON exceeds the maximum nesting depth of $MAX_FINGERPRINT_JSON_DEPTH")
        }
        if (node.isTextual && node.textValue().length > MAX_CLI_TOKEN_LENGTH) {
            throw CliError("--fingerprint string exceeds $MAX_CLI_TOKEN_LENGTH characters")
        }
        when {
            node.isObject -> {
                if (node.size() > MAX_FINGERPRINT_OBJECT_FIELDS) {
                    throw CliError("--fingerprint object exceeds $MAX_FINGERPRINT_OBJECT_FIELDS fields")
                }
                node.fields().forEachRemaining { entry -> validateFingerprintNode(entry.value, depth + 1) }
            }
            node.isArray -> {
                if (node.size() > MAX_FINGERPRINT_ARRAY_ITEMS) {
                    throw CliError("--fingerprint array exceeds $MAX_FINGERPRINT_ARRAY_ITEMS items")
                }
                node.forEach { validateFingerprintNode(it, depth + 1) }
            }
        }
    }

    private fun fingerprintFieldName(raw: String): String? = when (raw.trim().lowercase()) {
        "class", "defining_class", "definingclass" -> "defining_class"
        "name" -> "name"
        "return", "return_type", "returntype" -> "return_type"
        "access_flags", "accessflags" -> "access_flags"
        "parameters", "params" -> "parameters"
        "strings" -> "strings"
        "filters" -> "filters"
        else -> null
    }

    private fun normalizeFingerprintValue(key: String, node: JsonNode): Any? = when (key) {
        "defining_class" -> canonicalizeClassSelector(requireJsonString(node, key))
        "name" -> requireJsonString(node, key)
        "return_type" -> canonicalizeFingerprintType(requireJsonString(node, key), allowWildcards = false)
        "access_flags" -> normalizeJsonStringList(node, key)
        "parameters" -> normalizeJsonStringList(node, key).map { canonicalizeFingerprintType(it, allowWildcards = true) }
        "strings" -> normalizeJsonStringList(node, key)
        "filters" -> normalizeJsonFilters(node)
        else -> throw CliError("unsupported --fingerprint property '$key'")
    }

    private fun requireJsonString(node: JsonNode, key: String): String =
        node.takeIf { it.isTextual }?.textValue()
            ?: throw CliError("--fingerprint.$key must be a string")

    private fun normalizeJsonStringList(node: JsonNode, key: String): List<String> {
        if (!node.isArray) throw CliError("--fingerprint.$key must be an array of strings")
        return node.mapIndexed { index, item ->
            if (!item.isTextual || item.textValue().isBlank()) {
                throw CliError("--fingerprint.$key[$index] must be a non-empty string")
            }
            item.textValue()
        }
    }

    private fun normalizeJsonFilters(node: JsonNode): List<Map<String, Any?>> {
        if (!node.isArray) throw CliError("--fingerprint.filters must be an array of objects")
        return node.mapIndexed { index, item ->
            if (!item.isObject) throw CliError("--fingerprint.filters[$index] must be an object")
            val filter = linkedMapOf<String, Any?>()
            val fields = item.fields()
            while (fields.hasNext()) {
                val entry = fields.next()
                val key = when (entry.key.trim().lowercase()) {
                    "opcode" -> "opcode"
                    "string" -> "string"
                    "literal" -> "literal"
                    "call", "method_call", "methodcall" -> "method_call"
                    "field", "field_access", "fieldaccess" -> "field_access"
                    "location" -> "location"
                    else -> throw CliError("unsupported --fingerprint.filters[$index] property '${entry.key}'")
                }
                if (filter.containsKey(key)) throw CliError("--fingerprint.filters[$index] contains duplicate '$key'")
                filter[key] = if (key == "literal") nodeToCliValue(entry.value) else requireJsonString(entry.value, "filters[$index].${entry.key}")
            }
            if (filter.keys.none { it in setOf("opcode", "string", "literal", "method_call", "field_access") }) {
                throw CliError("--fingerprint.filters[$index] must define a match property")
            }
            filter
        }
    }

    private fun nodeToCliValue(node: JsonNode): Any? = when {
        node.isNull -> null
        node.isObject -> {
            val result = linkedMapOf<String, Any?>()
            val fields = node.fields()
            while (fields.hasNext()) {
                val entry = fields.next()
                result[entry.key] = nodeToCliValue(entry.value)
            }
            result
        }
        node.isArray -> node.map(::nodeToCliValue)
        node.isInt -> node.intValue()
        node.isLong -> node.longValue()
        node.isBigInteger -> node.bigIntegerValue()
        node.isFloat || node.isDouble -> node.doubleValue()
        node.isBigDecimal -> node.decimalValue()
        node.isBoolean -> node.booleanValue()
        node.isTextual -> node.textValue()
        else -> node.toString()
    }

    private fun requireExactly(values: List<String>, count: Int, message: String): List<String> {
        if (values.size != count) throw CliError(message)
        return values
    }

    private fun requiredOptionValue(args: List<String>, index: Int, option: String): String =
        args.getOrNull(index) ?: throw CliError("$option requires a value")

    private fun parsePositiveInt(value: String, option: String): Int = parseNumber(value, option).also {
        if (it < 1) throw CliError("$option must be at least 1")
    }

    private fun parseNonNegativeInt(value: String, option: String): Int = parseNumber(value, option).also {
        if (it < 0) throw CliError("$option must be non-negative")
    }

    private fun readStackText(source: String): String {
        val bytes = try {
            if (source == "-") {
                System.`in`.readNBytes(MAX_STACK_TEXT_LENGTH * 4 + 1)
            } else {
                val path = Path.of(normalizeInputPath(source, "stack trace"))
                if (Files.size(path) > MAX_STACK_TEXT_LENGTH * 4L) {
                    throw CliError("stack trace exceeds $MAX_STACK_TEXT_LENGTH characters")
                }
                Files.readAllBytes(path)
            }
        } catch (error: IOException) {
            throw CliError("cannot read stack trace from '$source': ${safeMessage(error)}")
        } catch (error: RuntimeException) {
            if (error is CliError) throw error
            throw CliError("cannot read stack trace from '$source': ${safeMessage(error)}")
        }
        if (bytes.size > MAX_STACK_TEXT_LENGTH * 4) {
            throw CliError("stack trace exceeds $MAX_STACK_TEXT_LENGTH characters")
        }
        return bytes.toString(Charsets.UTF_8).also { text ->
            if (text.length > MAX_STACK_TEXT_LENGTH) {
                throw CliError("stack trace exceeds $MAX_STACK_TEXT_LENGTH characters")
            }
        }
    }

    private fun parsePositiveLong(value: String, option: String): Long = value.toLongOrNull()?.also {
        if (it < 1) throw CliError("$option must be positive")
    } ?: throw CliError("$option must be a positive integer")

    private fun parseNumber(value: String, option: String): Int = try {
        if (value.startsWith("0x", true)) value.substring(2).toInt(16) else value.toInt()
    } catch (_: NumberFormatException) {
        throw CliError("$option must be an integer")
    }

    private fun isSignedIntegerLiteral(value: String): Boolean =
        value.matches(Regex("[+-](?:[0-9]+|0[xX][0-9a-fA-F]+)"))

    private fun normalizeApk(value: String): String {
        if (value.isBlank() || value.trim() == "." || value.trim() == "..") {
            throw CliError("APK path must be a non-empty path other than '.' or '..'")
        }
        return try {
            Path.of(value).toAbsolutePath().normalize().toString()
        } catch (error: RuntimeException) {
            throw CliError("invalid APK path '$value': ${safeMessage(error)}")
        }
    }

    private fun normalizeInputPath(value: String, name: String): String {
        if (value.isBlank() || value.trim() == "." || value.trim() == "..") {
            throw CliError("$name path must be non-empty and not '.' or '..'")
        }
        return try {
            Path.of(value).toAbsolutePath().normalize().toString()
        } catch (error: RuntimeException) {
            throw CliError("invalid $name path '$value': ${safeMessage(error)}")
        }
    }

    private fun canonicalizeFingerprintType(raw: String, allowWildcards: Boolean): String {
        val value = raw.trim()
        if (value == "L") return value
        if (allowWildcards && value in setOf("*", "?")) return value
        if (value in setOf("*", "?")) {
            throw CliError("return type '$value' is not a supported return wildcard; use L for any object")
        }
        if (value.startsWith("[")) {
            return "[" + canonicalizeFingerprintType(value.substring(1), allowWildcards = false)
        }
        return canonicalizeClassDescriptor(value)
    }

    private fun normalizeSocketPath(value: String): Path {
        if (value.isBlank() || value.trim() == "." || value.trim() == "..") {
            throw CliError("invalid socket path '$value': provide a non-empty path other than '.' or '..'")
        }
        return try {
            Path.of(value).toAbsolutePath().normalize()
        } catch (error: RuntimeException) {
            throw CliError("invalid socket path '$value': ${safeMessage(error)}")
        }
    }

    private fun isSafeSocketPath(path: Path): Boolean {
        val candidate = path.toAbsolutePath().normalize()
        var current = candidate.root ?: return false
        for (part in candidate) {
            current = current.resolve(part)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) break
            if (Files.isSymbolicLink(current)) {
                if (!isTrustedSystemAlias(current)) return false
                current = try { current.toRealPath() } catch (_: IOException) { return false }
            }
        }
        return true
    }

    private fun isTrustedSystemAlias(alias: Path): Boolean {
        if (!Files.isSymbolicLink(alias) || alias.parent != alias.root) return false
        return try {
            val target = alias.toRealPath()
            if (!Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) return false
            val aliasOwner = Files.getOwner(alias, LinkOption.NOFOLLOW_LINKS).name
            val targetOwner = Files.getOwner(target, LinkOption.NOFOLLOW_LINKS).name
            val rootPermissions = Files.getPosixFilePermissions(alias.root, LinkOption.NOFOLLOW_LINKS)
            aliasOwner == "root" && targetOwner == "root" &&
                java.nio.file.attribute.PosixFilePermission.GROUP_WRITE !in rootPermissions &&
                java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE !in rootPermissions
        } catch (_: UnsupportedOperationException) {
            false
        } catch (_: IOException) {
            false
        }
    }

    private fun envSeconds(name: String, default: Double): Duration {
        val value = try { System.getenv(name) } catch (_: SecurityException) { null }
        val seconds = value?.toDoubleOrNull()?.takeIf { it > 0 } ?: default
        return Duration.ofNanos((seconds * 1_000_000_000.0).toLong().coerceAtLeast(1L))
    }

    private fun currentUserName(): String? = try { System.getProperty("user.name") } catch (_: SecurityException) { null }
    private fun isWindows(): Boolean = System.getProperty("os.name", "").startsWith("Windows", ignoreCase = true)

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun printUsage() {
        println(
            """Usage: dexscope [--json] COMMAND [OPTIONS]

Commands:
  search-classes APK [--prefix PREFIX] [--query TEXT] [--super CLASS]
                 [--implements INTERFACE] [--limit N] [--table]
  search-classes [--apk APK ...] [--prefix PREFIX] [--query TEXT] [--super CLASS]
                 [--implements INTERFACE] [--limit N] [--table]
  inspect-class APK CLASS [--methods|--fields] [--filter TEXT] [--limit N]
  inspect-class [--apk APK ...] CLASS [--methods|--fields] [--filter TEXT] [--limit N] [--table]
  smali APK CLASS [--color auto|always|never] (alias: dump-class)
  smali --apk APK CLASS [--color auto|always|never]
      auto (default) highlights only on a terminal; redirected output remains plain smali
  manifest APK [--activities|--services|--receivers|--schemes|--package|--xml] [--table]
           [--action ACTION] [--scheme SCHEME] [--query TEXT]
  manifest [--apk APK ...] [--activities|--services|--receivers|--schemes|--package|--xml]
           [--action ACTION] [--scheme SCHEME] [--query TEXT]
  inspect-method APK METHOD [--around-offset OFFSET] [--limit N] [--all] [--out FILE] [--table]
                 [--enum-cases] [--mode register_provider|sound] [--at-index N] [--at-offset OFFSET]
                 [--exclude-registers vN,vM] [--simulate-alloc K] [--liveness]
  inspect-method [--apk APK ...] METHOD [--around-offset OFFSET] [--limit N] [--all] [--out FILE]
                 [-p|--pattern TEXT] [-C|--context N] [--filter TEXT]
                 [--enum-cases]
                 [--mode register_provider|sound] [--at-index N] [--at-offset OFFSET]
                 [--exclude-registers vN,vM] [--simulate-alloc K] [--liveness]
  diff APK1 APK2 METHOD
  verify-hook PATCHED_APK METHOD --expect REGEX [--expect REGEX ...] [--at-index N]
  stack APK [FILE|-]                 (reads stdin when FILE is omitted or '-'; use diff for original vs patched)
  anchors APK (--string TEXT|--method METHOD|--int VALUE|--type CLASS) [--limit N] [--cursor N] [--table]
  anchors [--apk APK ...] (--string TEXT|--method METHOD|--int VALUE|--type CLASS) [--limit N] [--cursor N]
  xref APK TARGET [--direction in|out] [--kind method|field|type|all|string]
       [--opcode OPCODE[,OPCODE...]] [--package PREFIX] [--offset OFFSET] [--limit N]
  xref [--apk APK ...] TARGET [--direction in|out] [--kind method|field|type|all|string]
       [--opcode OPCODE[,OPCODE...]] [--package PREFIX] [--offset OFFSET] [--limit N]
  check-stability TARGET APK [APK ...] [--kind string|type|method|integer]
  dry-run APK [APK ...] [--class CLASS] [--name NAME] [--return TYPE]
           [--param TYPE ...] [--string TEXT ...] [--access FLAG ...]
           [--opcode OPCODE ...] [--call METHOD ...] [--field FIELD ...]
           [--filter KEY=VALUE,... ...] [--fingerprint JSON|FILE] [--limit N] [--table]
  registers APK METHOD [--param INDEX] [--value OVERRIDE]
           [--mode register_provider|sound] [--at-index N] [--at-offset OFFSET]
           [--exclude-registers vN,vM] [--simulate-alloc K] [--liveness]
           (or --apk APK ... METHOD)
  enum APK CLASS [--table]             (list enum ordinal, name, and field)
  trace-arg APK METHOD (--at-offset OFFSET|--at-index N) --reg vN [--table]
  ctor-fields APK CLASS [--table]      (constructor parameter-to-field map)
  grep-insns APK --package PREFIX --pattern REGEX [--class-filter TEXT]
              [--method-name NAME] [--limit N] [--allow-broad] [--table]
  grep-insns [--apk APK ...] --package PREFIX --pattern REGEX
              [--class-filter TEXT] [--method-name NAME] [--limit N] [--allow-broad]
  data-class APK CLASS [--table]       (or --apk APK ... CLASS)
  res APK QUERY [QUERY ...] [--table]  (or --apk APK ... QUERY [QUERY ...])
  res values APK RESOURCE [--flatten]  (all configurations; styles may be flattened)
  res refs APK RESOURCE               (resource, style, and XML references per config)
  res search APK VALUE [--type TYPE]  (exact search over resolved values)
  res values|refs|search [--apk APK ...] RESOURCE_OR_VALUE
  jadx APK CLASS [--limit N (10..10000)] [--line-start N] [--around-line N]
  color APK COLOR [--limit N] [--table]
       [--around-method NAME]
  jadx [--apk APK ...] CLASS [--limit N (10..10000)] [--line-start N] [--around-line N]
       [--around-method NAME]
  verify-method APK METHOD [--table] (or --apk APK ... METHOD)
  verify-class APK CLASS [--table] (or --apk APK ... CLASS)
  verify-diff APK1 APK2 [--table]
  churn APK -o OUT_APK --mode MODE[,MODE...] [--mode MODE ...] [--scope PREFIX ...]
        [--touched-from BASELINE_PATCHED_APK] [--seed N] [--repack-to PACKAGE] [--map FILE]
        (modes: names, members, repack, append-i, prepend-param, swap, hoist, decoy, nop;
         presets: strict = names,append-i,hoist,decoy; stress = strict,swap,prepend-param)
  hook-diff BASELINE_PATCHED_APK CHURNED_PATCHED_APK --map FILE [--hook-prefix PREFIX]
        [--exclude-hook PREFIX ...] [--limit N]   (exits 1 on missing calls, clobbered reads,
        or arguments with another origin)
  test-patch --patch PATH --apk APK  (validation only; patch engine unavailable)
  index stats|list [--json]
  index verify [--apk APK] [--scope SCOPE]
  index gc [--dry-run] [--legacy] [--stale-temp]
  index prewarm --apk APK [--scope SCOPE ...]
  daemon status|start|stop|restart|trim|logs [--tail N]
  server [--socket PATH] [--idle-timeout MINUTES] [--max-cached-apks N]
         [--max-index-bytes BYTES] [--persistent]
  ping

The default mode is a client request. APK arguments are normalized to absolute
paths before they cross the daemon socket. Repeat --apk (or --apks) to inspect
up to 10 APKs in one request; results are processed sequentially and grouped
by APK. Use --table for a one-row-per-APK summary when batching. Compact output
is the default; --json emits the structured response envelope. The daemon
retains two parsed APKs by default; use daemon trim to drop them, or set
DEXSCOPE_MAX_CACHED_APKS (1-4) and DEXSCOPE_MAX_HEAP to tune memory.
inspect-method --all bypasses paging; --out FILE implies --all and writes the
listing instead of printing it. Offset options accept decimal or 0x-prefixed
hexadecimal DEX code-unit offsets.""",
        )
    }

    private fun printServerUsage() {
        println("Usage: dexscope server [--socket PATH] [--idle-timeout MINUTES] [--max-cached-apks N] [--max-index-bytes BYTES] [--persistent]")
    }

    private fun canonicalizeClassDescriptor(raw: String): String {
        var value = raw.trim()
        if (value.endsWith(".class")) value = value.removeSuffix(".class")
        if (value.startsWith("[")) return "[${canonicalizeClassDescriptor(value.substring(1))}"
        val primitive = mapOf(
            "V" to "V", "Z" to "Z", "B" to "B", "S" to "S", "C" to "C", "I" to "I",
            "J" to "J", "F" to "F", "D" to "D", "void" to "V", "boolean" to "Z",
            "byte" to "B", "short" to "S", "char" to "C", "int" to "I", "long" to "J",
            "float" to "F", "double" to "D",
        )
        primitive[value]?.let { return it }
        val body = (if (value.startsWith("L")) value.substring(1) else value)
            .removeSuffix(";")
            .replace('\\', '/')
            .replace('.', '/')
            .trim('/')
        return "L$body;"
    }

    private fun canonicalizeClassSelector(raw: String): String {
        val value = raw.trim()
        if (value.endsWith("/") || value.endsWith(".") || value.endsWith("/*")) {
            val body = value.removeSuffix("*").removePrefix("L").replace('.', '/').trim('/')
            return "L$body/"
        }
        return canonicalizeClassDescriptor(value)
    }

    private fun canonicalizeMethodSignature(raw: String): String {
        val value = Regex("L[^;\\s()]+;").replace(raw.trim()) { canonicalizeClassDescriptor(it.value) }
        val separator = value.indexOf("->")
        if (separator >= 0) {
            val defining = value.substring(0, separator)
            return if (defining.isEmpty()) value else "${canonicalizeClassDescriptor(defining)}->${value.substring(separator + 2)}"
        }
        val openParen = value.indexOf('(')
        if (openParen > 0) {
            val prefix = value.substring(0, openParen)
            val dot = prefix.lastIndexOf('.')
            if (dot > 0) return "${canonicalizeClassDescriptor(prefix.substring(0, dot))}->${prefix.substring(dot + 1)}${value.substring(openParen)}"
        }
        return value
    }

    private fun canonicalizeTarget(raw: String, kind: String?): String = when {
        kind == "string" -> raw.trim()
        kind == "type" -> canonicalizeClassDescriptor(raw)
        kind == "method" || raw.contains("->") -> canonicalizeMethodSignature(raw)
        kind == "field" -> canonicalizeMethodSignature(raw)
        raw.contains('.') && !raw.contains(' ') -> canonicalizeClassDescriptor(raw)
        else -> raw.trim()
    }

    private fun canonicalizePackagePrefix(raw: String): String = raw.trim()
        .removePrefix("L")
        .removeSuffix(";")
        .trim('/')
        .replace('.', '/')

    private fun canonicalizeKindTarget(raw: String, kind: String): String = when (kind) {
        "type" -> canonicalizeClassDescriptor(raw)
        "method" -> canonicalizeMethodSignature(raw)
        else -> raw.trim()
    }

    private data class ClientResponse(
        val ok: Boolean,
        val body: String,
        val errorDetail: String?,
        val jsonBody: String?,
    )

    private class CliError(message: String, val exitCode: Int = 2) : RuntimeException(message)
    private open class TransportError(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
    private class TransportCommittedError(message: String, cause: Throwable? = null) : TransportError(message, cause)
    private class TransportTimeoutError(message: String) : TransportError(message)
    private class DaemonError(message: String, val jsonBody: String? = null) : RuntimeException(message)
}
