package app.dexscope.analysis.daemon

import app.dexscope.analysis.AnalyzeRegisters
import app.dexscope.analysis.ApkPathResolver
import app.dexscope.analysis.CheckAnchorStability
import app.dexscope.analysis.ChurnApk
import app.dexscope.analysis.ColorSearch
import app.dexscope.analysis.compactNoMatches
import app.dexscope.analysis.DexAnalysisFailure
import app.dexscope.analysis.DexRepository
import app.dexscope.analysis.DiffMethods
import app.dexscope.analysis.DumpClassSmali
import app.dexscope.analysis.DeobfuscateStackTrace
import app.dexscope.analysis.DryRunFingerprint
import app.dexscope.analysis.ConstructorFields
import app.dexscope.analysis.EnumInspection
import app.dexscope.analysis.FindReferences
import app.dexscope.analysis.GrepInstructions
import app.dexscope.analysis.HookDiff
import app.dexscope.analysis.InspectClass
import app.dexscope.analysis.InspectManifest
import app.dexscope.analysis.InspectMethod
import app.dexscope.analysis.InspectSourceJadx
import app.dexscope.analysis.IntrospectDataClass
import app.dexscope.analysis.OutputFormat
import app.dexscope.analysis.ResolveResource
import app.dexscope.analysis.SearchAnchors
import app.dexscope.analysis.SearchClasses
import app.dexscope.analysis.TraceArgument
import app.dexscope.analysis.SqliteIndexStore
import app.dexscope.analysis.V3IndexStore
import app.dexscope.analysis.VerifyBytecode
import app.dexscope.analysis.VerifyHook
import app.dexscope.analysis.configuredIndexHomePath
import app.dexscope.analysis.configuredMaxCachedApks
import app.dexscope.analysis.parseDiffMethodsRequest
import com.fasterxml.jackson.core.JsonProcessingException
import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.core.exc.StreamConstraintsException
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.NullNode
import java.io.ByteArrayOutputStream
import java.io.BufferedWriter
import java.io.IOException
import java.io.InputStream
import java.math.BigDecimal
import java.math.BigInteger
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.AsynchronousCloseException
import java.nio.channels.Channels
import java.nio.channels.ClosedChannelException
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import java.util.Collections
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import org.slf4j.Logger
import org.slf4j.LoggerFactory

/**
 * Persistent JSON-lines server for the APK analysis primitives.
 *
 * The server deliberately keeps the wire layer small: a client sends one
 * request object per line and receives one response (a compact text response
 * may contain several lines).  Analysis state lives in the shared tool
 * instances, while each connection is handled by an independent worker.
 */
class DaemonServer(
    socketPath: Path = defaultSocketPath(),
    private val idleTimeout: Duration = DEFAULT_IDLE_TIMEOUT,
    private val onStarted: (() -> Unit)? = null,
    maxCachedApks: Int = configuredMaxCachedApks(),
    private val indexMaxBytes: Long? = null,
    indexHome: Path? = null,
) : AutoCloseable {
    val socketPath: Path = try {
        resolveSocketPath(socketPath)
    } catch (error: IOException) {
        throw IllegalArgumentException("unsafe daemon socket path: ${error.message ?: "path validation failed"}", error)
    }

    private val logger: Logger = LoggerFactory.getLogger(DaemonServer::class.java)
    private val mapper = ObjectMapper(
        JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(
                StreamReadConstraints.builder()
                    .maxNestingDepth(MAX_JSON_DEPTH)
                    .maxStringLength(MAX_JSON_STRING_CHARS)
                    .maxNameLength(MAX_JSON_STRING_CHARS)
                    .maxNumberLength(MAX_JSON_NUMBER_CHARS)
                    .build(),
            )
            .build(),
    ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
    private val running = AtomicBoolean(false)
    private val cleanupStarted = AtomicBoolean(false)
    private val socketBound = AtomicBoolean(false)
    private val activeRequests = AtomicInteger(0)
    private val clientChannels = Collections.synchronizedSet(mutableSetOf<SocketChannel>())
    private val readingChannels = ConcurrentHashMap.newKeySet<SocketChannel>()
    private val readStartNanos = ConcurrentHashMap<SocketChannel, Long>()
    private val lastActivityNanos = AtomicLong(System.nanoTime())
    private val serverChannel = AtomicReference<ServerSocketChannel?>(null)
    private val daemonLockChannel = AtomicReference<FileChannel?>(null)
    private val daemonFileLock = AtomicReference<FileLock?>(null)
    private val workerSequence = AtomicInteger(0)
    private val workerExecutor = ThreadPoolExecutor(
        MAX_WORKER_THREADS,
        MAX_WORKER_THREADS,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(MAX_PENDING_CONNECTIONS),
        namedThreadFactory("dexscope-daemon-worker", workerSequence),
        ThreadPoolExecutor.AbortPolicy(),
    )
    private val idleExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(
        namedThreadFactory("dexscope-daemon-idle", AtomicInteger(0)),
    )
    private val acceptThread = AtomicReference<Thread?>(null)
    private val shutdownHook = AtomicReference<Thread?>(null)

    private val apkPathResolver = ApkPathResolver()
    private val persistentIndex = SqliteIndexStore(
        apkPathResolver = apkPathResolver,
        configuredHome = indexHome ?: configuredIndexHomePath(),
        configuredMaxBytes = indexMaxBytes ?: V3IndexStore.configuredMaxBytes(),
    )
    private val dexRepository = DexRepository(apkPathResolver, maxCachedApks, persistentIndex)
    private val dryRunFingerprint = DryRunFingerprint(dexRepository)
    private val diffMethods = DiffMethods(dexRepository, dryRunFingerprint)
    private val searchClasses = SearchClasses(dexRepository)
    private val inspectClass = InspectClass(dexRepository)
    private val dumpClassSmali = DumpClassSmali(dexRepository)
    private val inspectManifest = InspectManifest(dexRepository)
    private val inspectMethod = InspectMethod(dexRepository)
    private val verifyHook = VerifyHook(inspectMethod)
    private val deobfuscateStackTrace = DeobfuscateStackTrace(dexRepository, inspectMethod)
    private val enumInspection = EnumInspection(dexRepository)
    private val traceArgument = TraceArgument(dexRepository)
    private val constructorFields = ConstructorFields(dexRepository, traceArgument)
    private val grepInstructions = GrepInstructions(dexRepository, inspectMethod)
    private val searchAnchors = SearchAnchors(dexRepository)
    private val findReferences = FindReferences(dexRepository)
    private val checkAnchorStability = CheckAnchorStability(dexRepository)
    private val analyzeRegisters = AnalyzeRegisters(dexRepository)
    private val introspectDataClass = IntrospectDataClass(dexRepository)
    private val resolveResource = ResolveResource(dexRepository, maxCachedApks)
    private val colorSearch = ColorSearch(dexRepository, resolveResource)
    private val inspectSourceJadx = InspectSourceJadx(dexRepository)
    private val verifyBytecode = VerifyBytecode(dexRepository)
    private val churnApk = ChurnApk(apkPathResolver)
    private val hookDiff = HookDiff(apkPathResolver)

    init {
        require(!idleTimeout.isZero && !idleTimeout.isNegative) {
            "idleTimeout must be positive"
        }
        require(maxCachedApks > 0) { "maxCachedApks must be positive" }
        require(indexMaxBytes == null || indexMaxBytes > 0L) { "indexMaxBytes must be positive" }
    }

    /** Starts accepting requests and blocks until shutdown or idle expiry. */
    fun run() {
        check(running.compareAndSet(false, true)) { "DaemonServer can only be run once" }
        acceptThread.set(Thread.currentThread())

        try {
            acquireDaemonLock()
            prepareSocketPath()
            val address = UnixDomainSocketAddress.of(socketPath)
            val channel = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
            try {
                channel.bind(address)
            } catch (error: IOException) {
                channel.close()
                throw error
            }
            serverChannel.set(channel)
            socketBound.set(true)
            restrictSocketPermissions()
            installShutdownHook()
            onStarted?.invoke()
            scheduleIdleCheck()

            logger.info("Dexscope daemon listening on {}", socketPath)
            while (running.get()) {
                val client = try {
                    channel.accept()
                } catch (_: ClosedChannelException) {
                    break
                } catch (_: AsynchronousCloseException) {
                    break
                } catch (error: IOException) {
                    if (running.get()) {
                        logger.error("UNIX socket accept failed", error)
                    }
                    break
                }

                synchronized(clientChannels) {
                    if (!running.get()) {
                        closeQuietly(client)
                    } else {
                        clientChannels += client
                    }
                }
                if (!running.get()) break

                try {
                    workerExecutor.submit { handleConnection(client) }
                } catch (_: RejectedExecutionException) {
                    clientChannels.remove(client)
                    closeQuietly(client)
                    break
                }
            }
        } finally {
            cleanup()
        }
    }

    override fun close() {
        requestStop()
        cleanup()
    }

    private fun prepareSocketPath() {
        val parent = socketPath.parent
        if (parent != null) ensureSocketDirectory(parent)
        if (!Files.exists(socketPath, LinkOption.NOFOLLOW_LINKS)) return
        if (Files.isSymbolicLink(socketPath) || !isUnixSocketEntry(socketPath)) {
            throw IOException("refusing to replace a non-socket daemon path: $socketPath")
        }

        if (isSocketLive(socketPath)) {
            throw IOException("Dexscope daemon socket is already in use: $socketPath")
        }

        // Only a dead UNIX-domain socket is removable.  A caller-controlled
        // socket path must never turn startup into an arbitrary-file unlink.
        Files.deleteIfExists(socketPath)
    }

    /**
     * Serializes all server invocations for this socket, including manually
     * launched `server` commands that do not pass through the client startup
     * lock. The socket probe alone is inherently racy during startup.
     */
    private fun acquireDaemonLock() {
        val lockPath = socketPath.resolveSibling("${socketPath.fileName}.lock")
        val parent = lockPath.parent
        if (parent != null) ensureSocketDirectory(parent)

        val channel = FileChannel.open(
            lockPath,
            StandardOpenOption.CREATE,
            StandardOpenOption.READ,
            StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS,
        )
        restrictSocketPermissions(lockPath)

        val lock = try {
            channel.tryLock()
        } catch (_: OverlappingFileLockException) {
            null
        } catch (error: IOException) {
            closeQuietly(channel)
            throw error
        }
        if (lock == null) {
            closeQuietly(channel)
            throw IOException("Dexscope daemon is already running for socket $socketPath")
        }

        daemonLockChannel.set(channel)
        daemonFileLock.set(lock)
    }

    private fun ensureSocketDirectory(path: Path) {
        val absolute = path.toAbsolutePath().normalize()
        var current = absolute.root ?: throw IOException("daemon socket directory must be absolute")
        for (part in absolute) {
            current = current.resolve(part)
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Files.createDirectory(current)
                } catch (_: java.nio.file.FileAlreadyExistsException) {
                    // Revalidate the raced entry below without following it.
                }
            }
            if (Files.isSymbolicLink(current)) {
                if (!trustedSystemAlias(current)) throw IOException("daemon socket path traverses an unsafe directory: $current")
                continue
            }
            if (!Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("daemon socket path traverses an unsafe directory: $current")
            }
        }
    }

    private fun restrictSocketPermissions(path: Path = socketPath) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        } catch (_: UnsupportedOperationException) {
            // UNIX-domain sockets are unavailable on platforms without POSIX permissions.
        } catch (_: SecurityException) {
            logger.debug("Could not restrict daemon socket permissions for {}", socketPath)
        } catch (error: IOException) {
            logger.warn("Could not restrict daemon socket permissions for {}", socketPath, error)
        }
    }

    private fun isSocketLive(path: Path): Boolean {
        return try {
            SocketChannel.open().use { client ->
                client.configureBlocking(true)
                client.connect(UnixDomainSocketAddress.of(path))
                true
            }
        } catch (_: IOException) {
            false
        } catch (_: RuntimeException) {
            false
        }
    }

    private fun isUnixSocketEntry(path: Path): Boolean = try {
        val attributes = Files.readAttributes(
            path,
            java.nio.file.attribute.BasicFileAttributes::class.java,
            LinkOption.NOFOLLOW_LINKS,
        )
        !attributes.isRegularFile && !attributes.isDirectory && !attributes.isSymbolicLink
    } catch (_: IOException) {
        false
    }

    private fun installShutdownHook() {
        val hook = Thread({ cleanup() }, "dexscope-daemon-shutdown-hook")
        shutdownHook.set(hook)
        try {
            Runtime.getRuntime().addShutdownHook(hook)
        } catch (error: IllegalStateException) {
            // JVM shutdown may have begun between binding and hook install.
            logger.debug("Could not install daemon shutdown hook", error)
        }
    }

    private fun scheduleIdleCheck() {
        val timeoutNanos = try {
            idleTimeout.toNanos()
        } catch (error: ArithmeticException) {
            throw IllegalArgumentException("idleTimeout is too large", error)
        }
        val periodNanos = minOf(timeoutNanos, Duration.ofMinutes(1).toNanos()).coerceAtLeast(1_000_000L)
        idleExecutor.scheduleAtFixedRate(
            {
                if (
                    running.get() &&
                    activeRequests.get() == 0 &&
                    System.nanoTime() - lastActivityNanos.get() >= timeoutNanos
                ) {
                    logger.info("Dexscope daemon idle timeout reached; shutting down")
                    requestStop()
                }
            },
            periodNanos,
            periodNanos,
            TimeUnit.NANOSECONDS,
        )
        idleExecutor.scheduleAtFixedRate(
            { closeStalledReaders() },
            REQUEST_READ_TIMEOUT_MILLIS,
            REQUEST_READ_TIMEOUT_MILLIS,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun closeStalledReaders() {
        if (!running.get()) return
        val cutoff = System.nanoTime() - TimeUnit.MILLISECONDS.toNanos(REQUEST_READ_TIMEOUT_MILLIS)
        readingChannels.toList().forEach { channel ->
            val started = readStartNanos[channel]
            if (started != null && started <= cutoff) closeQuietly(channel)
        }
    }

    private fun requestStop() {
        if (!running.compareAndSet(true, false)) return
        idleExecutor.shutdownNow()
        serverChannel.getAndSet(null)?.let(::closeQuietly)
        synchronized(clientChannels) {
            clientChannels.forEach(::closeQuietly)
            clientChannels.clear()
        }
        readingChannels.clear()
        readStartNanos.clear()
    }

    private fun cleanup() {
        requestStop()
        if (!cleanupStarted.compareAndSet(false, true)) return

        idleExecutor.shutdownNow()
        workerExecutor.shutdown()
        dexRepository.persistentIndex.close()
        if (!isWorkerThread()) {
            try {
                workerExecutor.awaitTermination(5, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }

        if (socketBound.compareAndSet(true, false)) {
            // A superseded daemon can outlive a newer server after a startup
            // race. Never let its late cleanup unlink the newer live socket.
            if (!isSocketLive(socketPath) && isUnixSocketEntry(socketPath)) {
                try {
                    Files.deleteIfExists(socketPath)
                } catch (error: IOException) {
                    logger.warn("Could not remove daemon socket {}", socketPath, error)
                }
            }
        }

        daemonFileLock.getAndSet(null)?.let { lock ->
            try {
                lock.release()
            } catch (_: IOException) {
                // Best effort during shutdown.
            }
        }
        closeQuietly(daemonLockChannel.getAndSet(null))

        val hook = shutdownHook.get()
        if (hook != null && Thread.currentThread() !== hook) {
            try {
                Runtime.getRuntime().removeShutdownHook(hook)
            } catch (_: IllegalStateException) {
                // The JVM is already shutting down.
            }
        }
    }

    private fun isWorkerThread(): Boolean = Thread.currentThread().name.startsWith("dexscope-daemon-worker-")

    private fun handleConnection(channel: SocketChannel) {
        try {
            channel.configureBlocking(true)
            val input = Channels.newInputStream(channel)
            val writer = Channels.newWriter(
                channel,
                StandardCharsets.UTF_8.newEncoder(),
                -1,
            ).buffered()

            while (running.get()) {
                val line = try {
                    readingChannels += channel
                    readStartNanos[channel] = System.nanoTime()
                    try {
                        readBoundedRequestLine(input)
                    } finally {
                        readingChannels -= channel
                        readStartNanos.remove(channel)
                    }
                } catch (error: WireLimitException) {
                    writeResponse(
                        writer,
                        WireResponse(
                            payload = encodeFailure(
                                null,
                                WireFormat.COMPACT,
                                FailureInfo(error.code, error.message, error.recovery, error.status, false, null),
                            ),
                            shutdown = false,
                        ),
                    )
                    break
                } ?: break
                if (line.isBlank()) continue

                lastActivityNanos.set(System.nanoTime())
                activeRequests.incrementAndGet()
                var shouldStop = false
                try {
                    val response = handleRequestLine(line)
                    shouldStop = response.shutdown
                    writeResponse(writer, response)
                } finally {
                    activeRequests.decrementAndGet()
                }

                if (shouldStop) {
                    requestStop()
                    break
                }
            }
        } catch (error: IOException) {
            if (running.get()) logger.debug("Client connection closed with an I/O error", error)
        } catch (error: RuntimeException) {
            if (running.get()) logger.debug("Client connection handler failed", error)
        } finally {
            readingChannels -= channel
            readStartNanos.remove(channel)
            clientChannels.remove(channel)
            closeQuietly(channel)
        }
    }

    /** Reads one UTF-8 JSON-lines request without allowing BufferedReader to grow unboundedly. */
    private fun readBoundedRequestLine(input: InputStream): String? {
        val bytes = ByteArrayOutputStream(minOf(4096, MAX_REQUEST_LINE_BYTES))
        var sawByte = false
        while (true) {
            val value = input.read()
            if (value < 0) {
                if (!sawByte) return null
                break
            }
            sawByte = true
            if (value == '\n'.code) break
            if (bytes.size() >= MAX_REQUEST_LINE_BYTES) {
                throw WireLimitException(
                    code = "REQUEST_TOO_LARGE",
                    message = "Request line exceeds the maximum of $MAX_REQUEST_LINE_BYTES bytes.",
                    recovery = "Send one JSON request no larger than $MAX_REQUEST_LINE_BYTES bytes.",
                    status = 413,
                )
            }
            bytes.write(value)
        }
        return try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes.toByteArray()))
                .toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            throw WireLimitException(
                code = "INVALID_JSON",
                message = "Request is not valid UTF-8.",
                recovery = "Send UTF-8 JSON, one object per line.",
                status = 400,
            )
        }
    }

    private fun writeResponse(writer: BufferedWriter, response: WireResponse) {
        // Keep the server-side wire bound independent of the client.  The
        // client also rejects oversized responses, but that check is too
        // late to prevent the daemon from writing an attacker-selected
        // payload. Four UTF-8 bytes per UTF-16 code unit is a conservative
        // upper bound, including the newline written below. Command-specific
        // result builders still own their separate heap/CPU bounds.
        val payload = if (response.payload.length > MAX_RESPONSE_CHARS) {
            val json = response.payload.trimStart().startsWith('{')
            encodeFailure(
                null,
                if (json) WireFormat.JSON else WireFormat.COMPACT,
                FailureInfo(
                    code = "RESPONSE_TOO_LARGE",
                    message = "The response exceeds the maximum of $MAX_RESPONSE_BYTES bytes.",
                    recovery = "The result exceeded the maximum supported response size. For class output, inspect one method with inspect-method if that is sufficient.",
                    status = 413,
                    retryable = false,
                    diagnostics = null,
                ),
            )
        } else {
            response.payload
        }
        writer.write(payload)
        if (!payload.endsWith('\n')) writer.newLine()
        writer.flush()
    }

    private fun handleRequestLine(line: String): WireResponse {
        var requestedFormat = WireFormat.COMPACT
        var id: JsonNode? = null
        return try {
            val request = parseRequest(line)
            requestedFormat = request.format
            id = request.id
            val result = dispatch(request)
            WireResponse(
                payload = encodeSuccess(id, requestedFormat, result),
                shutdown = result.shutdown,
            )
        } catch (error: Exception) {
            val failure = classifyFailure(error)
            WireResponse(
                payload = encodeFailure(id, requestedFormat, failure),
                shutdown = false,
            )
        }
    }

    private fun parseRequest(line: String): ParsedRequest {
        val root = try {
            mapper.readTree(line)
        } catch (error: StreamConstraintsException) {
            throw classifyStreamConstraint(error)
        } catch (error: JsonProcessingException) {
            throw DaemonFailure(
                code = "INVALID_JSON",
                message = "Request is not valid JSON: ${safeMessage(error)}",
                recovery = "Send exactly one JSON object per line.",
            )
        }
        validateRequestNode(root, depth = 0)
        if (root == null || !root.isObject) {
            throw DaemonFailure(
                code = "INVALID_REQUEST",
                message = "Request must be a JSON object.",
                recovery = "Send an object containing id, cmd, args, and optional format.",
            )
        }

        val id = root["id"]
        val command = root["cmd"]?.takeIf { it.isTextual }?.textValue()?.trim()
            ?: throw DaemonFailure(
                code = "INVALID_REQUEST",
                message = "cmd must be a non-empty string.",
                recovery = "Provide a supported command name in the cmd property.",
            )
        if (command.isEmpty()) {
            throw DaemonFailure(
                code = "INVALID_REQUEST",
                message = "cmd must be a non-empty string.",
                recovery = "Provide a supported command name in the cmd property.",
            )
        }

        val args = linkedMapOf<String, Any?>()
        val argsNode = root["args"]
        if (argsNode != null && !argsNode.isNull) {
            if (!argsNode.isObject) {
                throw DaemonFailure(
                    code = "INVALID_REQUEST",
                    message = "args must be a JSON object.",
                    recovery = "Put command-specific arguments inside the args object.",
                )
            }
            args.putAll(nodeAsMap(argsNode, "args"))
        }

        root["apk"]?.let { apkNode ->
            if (!apkNode.isTextual || apkNode.textValue().isBlank()) {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "apk must be a non-empty string when provided at the request level.",
                    recovery = "Provide an absolute or relative path to an existing APK/container file.",
                )
            }
            if (args.containsKey("apk")) {
                throw DaemonFailure(
                    code = "INVALID_REQUEST",
                    message = "apk must be provided either at the request level or inside args, not both.",
                    recovery = "Send one unambiguous apk path.",
                )
            }
            args["apk"] = apkNode.textValue()
        }

        val format = parseWireFormat(root["format"])
        return ParsedRequest(
            id = id,
            command = command,
            arguments = args,
            format = format,
        )
    }

    private fun classifyStreamConstraint(error: StreamConstraintsException): DaemonFailure {
        val detail = error.message.orEmpty().lowercase(Locale.ROOT)
        return when {
            "nesting depth" in detail -> DaemonFailure(
                code = "REQUEST_TOO_DEEP",
                message = "JSON nesting exceeds the maximum depth of $MAX_JSON_DEPTH.",
                recovery = "Flatten the request and send no more than $MAX_JSON_DEPTH nested objects or arrays.",
            )
            "string length" in detail || "name length" in detail -> DaemonFailure(
                code = "REQUEST_STRING_TOO_LARGE",
                message = "A JSON string exceeds the maximum of $MAX_JSON_STRING_CHARS characters.",
                recovery = "Shorten request strings before retrying.",
            )
            "number length" in detail -> DaemonFailure(
                code = "REQUEST_NUMBER_TOO_LARGE",
                message = "A JSON number is too long.",
                recovery = "Use a bounded integer or decimal value.",
            )
            else -> DaemonFailure(
                code = "INVALID_JSON",
                message = "Request is not valid JSON: ${safeMessage(error)}",
                recovery = "Send exactly one JSON object per line.",
            )
        }
    }

    private fun validateRequestNode(node: JsonNode?, depth: Int) {
        if (node == null) return
        if (depth > MAX_JSON_DEPTH) {
            throw DaemonFailure(
                code = "REQUEST_TOO_DEEP",
                message = "JSON nesting exceeds the maximum depth of $MAX_JSON_DEPTH.",
                recovery = "Flatten the request and send no more than $MAX_JSON_DEPTH nested objects or arrays.",
            )
        }
        when {
            node.isTextual -> if (node.textValue().length > MAX_JSON_STRING_CHARS) {
                throw DaemonFailure(
                    code = "REQUEST_STRING_TOO_LARGE",
                    message = "A JSON string exceeds the maximum of $MAX_JSON_STRING_CHARS characters.",
                    recovery = "Shorten request strings before retrying.",
                )
            }
            node.isObject -> {
                if (node.size() > MAX_JSON_OBJECT_FIELDS) {
                    throw DaemonFailure(
                        code = "REQUEST_OBJECT_TOO_LARGE",
                        message = "A JSON object contains more than $MAX_JSON_OBJECT_FIELDS fields.",
                        recovery = "Send only supported command arguments.",
                    )
                }
                val fields = node.fields()
                while (fields.hasNext()) {
                    val field = fields.next()
                    if (field.key.length > MAX_JSON_STRING_CHARS) {
                        throw DaemonFailure(
                            code = "REQUEST_STRING_TOO_LARGE",
                            message = "A JSON property name exceeds the maximum of $MAX_JSON_STRING_CHARS characters.",
                            recovery = "Shorten request property names before retrying.",
                        )
                    }
                    validateRequestNode(field.value, depth + 1)
                }
            }
            node.isArray -> {
                if (node.size() > MAX_JSON_ARRAY_ITEMS) {
                    throw DaemonFailure(
                        code = "REQUEST_ARRAY_TOO_LARGE",
                        message = "A JSON array contains more than $MAX_JSON_ARRAY_ITEMS items.",
                        recovery = "Send fewer items per request.",
                    )
                }
                node.forEach { child -> validateRequestNode(child, depth + 1) }
            }
            node.isNumber && node.asText().length > MAX_JSON_NUMBER_CHARS -> {
                throw DaemonFailure(
                    code = "REQUEST_NUMBER_TOO_LARGE",
                    message = "A JSON number is too long.",
                    recovery = "Use a bounded integer or decimal value.",
                )
            }
        }
    }

    private fun parseWireFormat(node: JsonNode?): WireFormat {
        if (node == null || node.isNull) return WireFormat.COMPACT
        if (!node.isTextual) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "format must be compact or json.",
                recovery = "Omit format for compact output or set it to json.",
            )
        }
        return when (node.textValue().lowercase(Locale.ROOT)) {
            "compact" -> WireFormat.COMPACT
            "json" -> WireFormat.JSON
            else -> throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "format must be compact or json.",
                recovery = "Omit format for compact output or set it to json.",
            )
        }
    }

    private fun nodeAsMap(node: JsonNode, name: String): Map<String, Any?> {
        if (!node.isObject) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "$name must be an object.",
                recovery = "Provide a JSON object for $name.",
            )
        }
        if (node.size() > MAX_JSON_OBJECT_FIELDS) {
            throw DaemonFailure(
                code = "REQUEST_OBJECT_TOO_LARGE",
                message = "$name contains more than $MAX_JSON_OBJECT_FIELDS fields.",
                recovery = "Send only supported command arguments.",
            )
        }
        val result = linkedMapOf<String, Any?>()
        node.properties().forEach { (key, value) ->
            result[key] = nodeAsValue(value)
        }
        return result
    }

    private fun nodeAsValue(node: JsonNode): Any? = when {
        node.isNull -> null
        node.isObject -> nodeAsMap(node, "object")
        node.isArray -> {
            if (node.size() > MAX_JSON_ARRAY_ITEMS) {
                throw DaemonFailure(
                    code = "REQUEST_ARRAY_TOO_LARGE",
                    message = "Request array exceeds the maximum of $MAX_JSON_ARRAY_ITEMS items.",
                    recovery = "Send fewer items per request.",
                )
            }
            node.map(::nodeAsValue)
        }
        node.isTextual -> node.textValue()
        node.isBoolean -> node.booleanValue()
        node.isInt -> node.intValue()
        node.isLong -> node.longValue()
        node.isBigInteger -> node.bigIntegerValue()
        node.isFloat || node.isDouble -> node.doubleValue()
        node.isBigDecimal -> node.decimalValue()
        else -> node.toString()
    }

    private fun dispatch(request: ParsedRequest): DispatchResult {
        val command = canonicalCommand(request.command)
        val args = Arguments(request.arguments)
        return when (command) {
            "search_classes" -> dispatchForApks(args, ::dispatchSearchClasses)
            "inspect_class" -> dispatchForApks(args, ::dispatchInspectClass)
            "smali" -> dispatchSmali(args)
            "manifest" -> dispatchForApks(args, ::dispatchManifest)
            "inspect_method" -> dispatchForApks(
                Arguments(args.asMutableMap().apply {
                    this["include_instruction_details"] = request.format == WireFormat.JSON
                }),
                ::dispatchInspectMethod,
            )
            "verify_hook" -> dispatchForApks(args, ::dispatchVerifyHook)
            "stack" -> dispatchForApks(args, ::dispatchStack)
            "enum" -> dispatchForApks(args, ::dispatchEnum)
            "trace_arg" -> dispatchForApks(args, ::dispatchTraceArgument)
            "ctor_fields" -> dispatchForApks(args, ::dispatchConstructorFields)
            "grep_insns" -> dispatchForApks(args, ::dispatchGrepInstructions)
            "diff_methods" -> dispatchDiffMethods(args)
            "search_anchors" -> dispatchForApks(args, ::dispatchSearchAnchors)
            "find_references" -> dispatchForApks(args, ::dispatchFindReferences)
            "check_anchor_stability" -> dispatchCheckAnchorStability(args)
            "dry_run_fingerprint" -> dispatchDryRunFingerprint(args)
            "analyze_registers" -> dispatchForApks(args, ::dispatchAnalyzeRegisters)
            "introspect_data_class" -> dispatchForApks(args, ::dispatchIntrospectDataClass)
            "resolve_resource" -> dispatchForApks(args, ::dispatchResolveResource)
            "search_color" -> dispatchForApks(args, ::dispatchColor)
            "jadx" -> dispatchForApks(args, ::dispatchJadx)
            "verify_method" -> dispatchForApks(args, ::dispatchVerifyMethod)
            "verify_class" -> dispatchForApks(args, ::dispatchVerifyClass)
            "verify_diff" -> dispatchVerifyDiff(args)
            "churn" -> dispatchChurn(args)
            "hook_diff" -> dispatchHookDiff(args)
            "test_patch" -> dispatchTestPatch(args)
            "index_stats" -> dispatchIndexStats()
            "index_list" -> dispatchIndexList()
            "index_verify" -> dispatchIndexVerify(args)
            "index_gc" -> dispatchIndexGc(args)
            "index_prewarm" -> dispatchIndexPrewarm(args)
            "trim_cache" -> dispatchTrimCache()
            "ping" -> DispatchResult(
                structured = linkedMapOf(
                    "status" to "RUNNING",
                    "socket" to socketPath.toString(),
                ),
                compact = "RUNNING",
            )
            "shutdown" -> DispatchResult(
                structured = "SHUTTING DOWN",
                compact = "SHUTTING DOWN",
                shutdown = true,
            )
            else -> throw DaemonFailure(
                code = "UNKNOWN_COMMAND",
                message = "Unsupported command '${request.command}'.",
                recovery = "Use an analysis command, verify_method, verify_class, index_stats, index_list, index_verify, index_gc, index_prewarm, trim_cache, ping, or shutdown.",
            )
        }
    }

    private fun dispatchForApks(
        args: Arguments,
        operation: (Arguments) -> DispatchResult,
    ): DispatchResult {
        val apks = requestedApks(args)
        val table = args.boolean("table", false)
        if (apks.size == 1) {
            val result = operation(args.forApk(apks.single()))
            return if (table) {
                DispatchResult(result.structured, compactBatchTable(listOf(BatchCompactRow(apks.single(), true, result.compact))))
            } else {
                result
            }
        }

        val structuredResults = ArrayList<Map<String, Any?>>(apks.size)
        val compactResults = ArrayList<String>(apks.size)
        val tableRows = ArrayList<BatchCompactRow>(apks.size)
        try {
            apks.forEach { apk ->
                try {
                    val result = operation(args.forApk(apk))
                    structuredResults += linkedMapOf(
                        "apk" to apk,
                        "ok" to true,
                        "result" to result.structured,
                        "error" to null,
                    )
                    compactResults += batchCompactResult(apk, result.compact)
                    tableRows += BatchCompactRow(apk, true, result.compact)
                } catch (error: Exception) {
                    val failure = classifyFailure(error)
                    structuredResults += linkedMapOf(
                        "apk" to apk,
                        "ok" to false,
                        "result" to null,
                        "error" to linkedMapOf(
                            "code" to failure.code,
                            "message" to failure.message,
                            "recovery" to failure.recovery,
                            "status" to failure.status,
                            "retryable" to failure.retryable,
                            "diagnostics" to failure.diagnostics,
                        ),
                    )
                    compactResults += batchCompactFailure(apk, failure)
                    tableRows += BatchCompactRow(apk, false, "${failure.code}: ${failure.message}")
                } finally {
                    // A multi-APK item is complete before the next one starts.
                    // Indexed queries have no live DEX graph, while exact
                    // bytecode/resource paths release their one-item model.
                    if (apks.size > 1) clearAnalysisCaches()
                }
            }
        } finally {
            clearAnalysisCaches()
        }

        return DispatchResult(
            structured = structuredResults,
            compact = if (table) compactBatchTable(tableRows) else compactResults.joinToString("\n\n---\n\n"),
        )
    }

    private data class BatchCompactRow(val apk: String, val ok: Boolean, val result: String)

    private fun compactBatchTable(rows: List<BatchCompactRow>): String = buildString {
        append("APK\tSTATUS\tRESULT\n")
        rows.forEach { row ->
            append(row.apk).append('\t')
                .append(if (row.ok) "OK" else "ERROR")
                .append('\t')
                .append(row.result.replace('\t', ' ').replace('\n', ' '))
                .append('\n')
        }
        trimTrailingNewline(this)
    }

    private fun requestedApks(args: Arguments): List<String> {
        if (args.contains("apk") && args.contains("apks")) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "Provide either apk or apks, not both.",
                recovery = "Use apk for one APK or apks for a list of APK paths.",
            )
        }

        val values = if (args.contains("apks")) {
            args.stringList("apks")
        } else {
            listOf(args.requiredString("apk"))
        }
        if (values.isEmpty()) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "apks must contain at least one APK path.",
                recovery = "Provide one or more explicit APK paths.",
            )
        }
        if (values.size > MAX_BATCH_APKS) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "apks contains ${values.size} APKs, exceeding the maximum of $MAX_BATCH_APKS.",
                recovery = "Provide at most $MAX_BATCH_APKS APK paths in one request.",
            )
        }

        val normalized = values.map(::normalizeApk)
        if (normalized.size != normalized.toSet().size) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "apks contains duplicate paths after normalization.",
                recovery = "Provide each APK path only once.",
            )
        }
        return normalized
    }

    private fun batchCompactResult(apk: String, compact: String): String = buildString {
        append("# apk: ").append(apk).append('\n')
        append(compact.ifEmpty { "OK" })
    }

    private fun batchCompactFailure(apk: String, failure: FailureInfo): String = buildString {
        append("# apk: ").append(apk).append('\n')
        append("ERR ").append(failure.status).append(' ')
            .append(failure.code).append(": ").append(failure.message)
        if (failure.recovery.isNotBlank()) append('\n').append(failure.recovery)
    }

    private fun clearAnalysisCaches() {
        dexRepository.clearCache()
        resolveResource.clearCache()
    }

    private fun dispatchTrimCache(): DispatchResult {
        clearAnalysisCaches()
        System.gc()
        return DispatchResult(
            structured = linkedMapOf("status" to "CACHE_CLEARED"),
            compact = "CACHE_CLEARED",
        )
    }

    private fun dispatchIndexStats(): DispatchResult {
        val result = dexRepository.persistentIndex.stats()
        return DispatchResult(result, compactIndexResult(result))
    }

    private fun dispatchIndexList(): DispatchResult {
        val result = dexRepository.persistentIndex.list()
        return DispatchResult(result, compactIndexResult(result))
    }

    private fun dispatchIndexVerify(args: Arguments): DispatchResult {
        val apk = args.optionalString("apk")?.let(::normalizeApk)
        val scope = args.optionalString("scope")?.let(::parseIndexScope)
        val result = dexRepository.persistentIndex.verify(apk, scope)
        return DispatchResult(result, compactIndexResult(result))
    }

    private fun dispatchIndexGc(args: Arguments): DispatchResult {
        if (args.contains("apk") || args.contains("scope")) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "index_gc does not take apk or scope.",
                recovery = "Use index_verify for an APK or scope; use index_gc only with dry_run, legacy, or stale_temp.",
            )
        }
        val result = dexRepository.persistentIndex.gc(
            dryRun = args.boolean("dry_run", false),
            legacy = args.boolean("legacy", false),
            staleTemp = args.boolean("stale_temp", false),
        )
        return DispatchResult(result, compactIndexResult(result))
    }

    private fun dispatchIndexPrewarm(args: Arguments): DispatchResult {
        val apk = requiredApk(args)
        val scopes = args.optionalStringList("scopes")?.map(::parseIndexScope).orEmpty()
        val result = dexRepository.persistentIndex.prewarm(apk, scopes)
        return DispatchResult(result, compactIndexResult(result))
    }

    private fun parseIndexScope(value: String): SqliteIndexStore.Scope {
        val normalized = value.trim().lowercase(Locale.ROOT).replace('-', '_')
        return SqliteIndexStore.Scope.entries.firstOrNull { scope ->
            scope.fileName == normalized ||
                scope.metadataName == value.trim().lowercase(Locale.ROOT) ||
                scope.name.lowercase(Locale.ROOT) == normalized
        } ?: throw DaemonFailure(
            code = "INVALID_ARGUMENT",
            message = "Unknown V3 index scope '$value'.",
            recovery = "Use one of: ${SqliteIndexStore.Scope.entries.joinToString { it.fileName }}.",
        )
    }

    private fun compactIndexResult(result: Any?): String = try {
        mapper.writeValueAsString(result)
    } catch (error: JsonProcessingException) {
        "index diagnostics unavailable: ${safeMessage(error)}"
    }

    private fun dispatchSearchClasses(args: Arguments): DispatchResult {
        val response = searchClasses.search(
            SearchClasses.Request(
                apk = requiredApk(args),
                query = args.optionalString("query"),
                matchMode = parseEnum(args.optionalString("match_mode"), SearchClasses.MatchMode.CONTAINS),
                packageFilter = args.optionalString("package_filter"),
                superclass = args.optionalString("superclass"),
                implementsInterface = args.optionalString("implements_interface"),
                includeInnerClasses = args.boolean("include_inner_classes", true),
                offset = args.int("offset", 0),
                limit = args.int("limit", SearchClasses.DEFAULT_LIMIT),
                format = OutputFormat.COMPACT,
            ),
        )
        val compact = compactNoMatches(response.classes.joinToString("\n"), args.boolean("table", false))
        return DispatchResult(response.toStructuredContent(), compact)
    }

    private fun dispatchInspectClass(args: Arguments): DispatchResult {
        val response = inspectClass.inspect(
            InspectClass.Request(
                apk = requiredApk(args),
                classDescriptor = classDescriptorArgument(args),
                includeFields = args.boolean("include_fields", true),
                includeMethods = args.boolean("include_methods", true),
                memberFilter = args.optionalString("member_filter"),
                offset = args.int("offset", 0),
                limit = args.int("limit", InspectClass.DEFAULT_LIMIT),
                format = OutputFormat.COMPACT,
            ),
        )
        val compact = (response as? InspectClass.Inspection)?.let(::compactInspectClass)
            ?: mapper.writeValueAsString(response.toStructuredContent())
        return DispatchResult(response.toStructuredContent(), compact)
    }

    private fun dispatchSmali(args: Arguments): DispatchResult {
        val apks = requestedApks(args)
        if (apks.size != 1) {
            throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "smali requires exactly one APK.",
                recovery = "Provide one APK path, either positionally or with --apk.",
            )
        }
        val response = dumpClassSmali.dump(
            DumpClassSmali.Request(
                apk = apks.single(),
                classDescriptor = classDescriptorArgument(args),
            ),
        )
        return DispatchResult(response.toStructuredContent(), response.smali)
    }

    private fun dispatchManifest(args: Arguments): DispatchResult {
        val targetType = if (args.boolean("xml", false)) {
            InspectManifest.TargetType.XML
        } else {
            parseEnum(
                args.optionalString("type", "target_type", "targetType"),
                InspectManifest.TargetType.ALL,
            )
        }
        val response = inspectManifest.inspect(
            InspectManifest.Request(
                apk = requiredApk(args),
                targetType = targetType,
                actionFilter = args.optionalString("action", "action_filter", "actionFilter"),
                schemeFilter = args.optionalString("scheme", "scheme_filter", "schemeFilter"),
                query = args.optionalString("query"),
                format = OutputFormat.COMPACT,
            ),
        )
        return DispatchResult(response.toStructuredContent(), response.toCompactString())
    }

    private fun dispatchInspectMethod(args: Arguments): DispatchResult {
        val method = splitMethodArguments(args)
        val response = inspectMethod.inspect(
            InspectMethod.Request(
                apk = requiredApk(args),
                classDescriptor = method.classDescriptor,
                methodSignature = method.signature,
                aroundOffset = args.optionalInt("around_offset"),
                limit = args.optionalInt("limit"),
                cursor = args.optionalInt("cursor"),
                format = OutputFormat.COMPACT,
                pattern = args.optionalString("pattern", "filter"),
                contextLines = args.optionalInt("context_lines")
                    ?: args.optionalInt("context")
                    ?: InspectMethod.DEFAULT_CONTEXT_LINES,
                all = args.boolean("all", false),
                includeInstructionDetails = args.boolean("include_instruction_details", true),
                enumCases = args.boolean("enum_cases", false),
            ),
        )
        val compact = (response as? InspectMethod.CompactInspection)?.let(::compactInspectMethod)
            ?: mapper.writeValueAsString(response.toStructuredContent())
        return DispatchResult(response.toStructuredContent(), compact)
    }

    private fun dispatchVerifyHook(args: Arguments): DispatchResult {
        val method = splitMethodArguments(args)
        val result = verifyHook.verify(
            VerifyHook.Request(
                apk = requiredApk(args),
                classDescriptor = method.classDescriptor,
                methodSignature = method.signature,
                expectations = args.stringList("expect"),
                atIndex = args.optionalInt("at_index"),
            ),
        )
        return DispatchResult(result.toStructuredContent(), result.toCompactString())
    }

    private fun dispatchStack(args: Arguments): DispatchResult {
        val result = deobfuscateStackTrace.deobfuscate(
            DeobfuscateStackTrace.Request(
                apk = requiredApk(args),
                text = args.requiredString("stack_trace", "text"),
            ),
        )
        return DispatchResult(result.toStructuredContent(), result.output)
    }

    private fun dispatchEnum(args: Arguments): DispatchResult {
        val result = enumInspection.inspect(
            EnumInspection.Request(
                apk = requiredApk(args),
                classDescriptor = classDescriptorArgument(args),
            ),
        )
        val compact = result.constants.joinToString("\n") { "${it.ordinal}\t${it.name}\t${it.field}" }
        return DispatchResult(result.toMap(), compact.ifEmpty { "NO_CONSTANTS" })
    }

    private fun dispatchTraceArgument(args: Arguments): DispatchResult {
        val method = splitMethodArguments(args)
        val result = traceArgument.trace(
            TraceArgument.Request(
                apk = requiredApk(args),
                classDescriptor = method.classDescriptor,
                methodSignature = method.signature,
                atOffset = args.optionalInt("at_offset_code_units") ?: args.optionalInt("at_offset"),
                atIndex = args.optionalInt("at_index"),
                register = args.int("register", 0, required = true),
            ),
        )
        val compact = buildString {
            append("# method ").append(result.classDescriptor).append("->").append(result.methodSignature)
                .append(" @ index ").append(result.instructionIndex)
                .append(" offset 0x").append(result.codeOffset.toString(16)).append('\n')
            append("# register: v").append(result.register)
            if (result.width == 2) append("..v").append(result.register + 1)
            append(" (live=").append(result.liveRegisters.joinToString(",")).append(")\n")
            result.definitions.forEachIndexed { index, definition ->
                append("path ").append(index + 1).append(':')
                definition.chain.forEach { step -> append(" ").append(step).append(";") }
                append(" source=").append(definition.source).append('\n')
            }
            if (result.definitions.isEmpty()) append("NO_REACHING_DEFINITION")
            trimTrailingNewline(this)
        }
        return DispatchResult(result.toMap(), compact)
    }

    private fun dispatchConstructorFields(args: Arguments): DispatchResult {
        val result = constructorFields.inspect(
            ConstructorFields.Request(
                apk = requiredApk(args),
                classDescriptor = classDescriptorArgument(args),
            ),
        )
        val compact = buildString {
            result.constructors.forEachIndexed { constructorIndex, constructor ->
                if (constructorIndex > 0) append('\n')
                append("# constructor ").append(result.classDescriptor).append("->").append(constructor.signature).append('\n')
                constructor.parameters.forEach { parameter ->
                    append(parameter.alias).append(':').append(parameter.descriptor).append(" -> ")
                    append(parameter.fields.joinToString(", ").ifEmpty { "<unmapped>" }).append('\n')
                }
            }
            trimTrailingNewline(this)
        }
        return DispatchResult(result.toMap(), compact)
    }

    private fun dispatchGrepInstructions(args: Arguments): DispatchResult {
        val result = grepInstructions.search(
            GrepInstructions.Request(
                apk = requiredApk(args),
                packagePrefix = args.requiredString("package_prefix", "package"),
                classFilter = args.optionalString("class_filter"),
                methodName = args.optionalString("method_name"),
                pattern = args.requiredString("pattern"),
                limit = args.int("limit", GrepInstructions.DEFAULT_LIMIT),
                allowBroad = args.boolean("allow_broad", false),
            ),
        )
        val compact = result.matches.joinToString("\n", transform = GrepInstructions.Match::toCompact)
        return DispatchResult(result.toMap(), compact.ifEmpty { "NO_MATCH" })
    }

    private fun dispatchDiffMethods(args: Arguments): DispatchResult {
        val values = args.asMutableMap().also { map ->
            map.remove("apk")
            if (!map.containsKey("source_apk")) map["source_apk"] = map.remove("sourceApk")
            if (!map.containsKey("target_apk")) map["target_apk"] = map.remove("targetApk")
            val legacyMethod = map.remove("method")
            if (!map.containsKey("source_method")) map["source_method"] = map.remove("sourceMethod") ?: legacyMethod
            if (!map.containsKey("target_method")) map["target_method"] = map.remove("targetMethod") ?: map["source_method"] ?: legacyMethod
            (map["source_apk"] as? String)?.let { map["source_apk"] = normalizeApk(it) }
            (map["target_apk"] as? String)?.let { map["target_apk"] = normalizeApk(it) }
        }

        val sourceClass = (values["source_class"] as? String)?.let(::normalizeClassDescriptor)
        values.remove("source_class")
        val sourceMethod = values["source_method"] as? String
            ?: throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "source_method must be provided.",
                recovery = "Provide a full Lclass;->method(args)return descriptor.",
            )
        values["source_method"] = normalizeFullMethodDescriptor(sourceMethod, sourceClass)

        val targetClass = (values["target_class"] as? String)?.let(::normalizeClassDescriptor)
        values.remove("target_class")
        (values["target_method"] as? String)?.let { raw ->
            values["target_method"] = normalizeFullMethodDescriptor(raw, targetClass)
        }

        val fingerprint = values["target_fingerprint"]
        if (fingerprint is Map<*, *>) {
            val normalizedFingerprint = linkedMapOf<String, Any?>()
            fingerprint.forEach { (key, value) -> normalizedFingerprint[key.toString()] = value }
            (normalizedFingerprint["defining_class"] as? String)?.let {
                normalizedFingerprint["defining_class"] = normalizeClassSelector(it)
            }
            (normalizedFingerprint["return_type"] as? String)?.let {
                normalizedFingerprint["return_type"] = normalizeTypeDescriptor(it)
            }
            (normalizedFingerprint["parameters"] as? List<*>)?.let { parameters ->
                normalizedFingerprint["parameters"] = parameters.mapIndexed { index, parameter ->
                    if (parameter !is String) {
                        throw DaemonFailure(
                            code = "INVALID_ARGUMENT",
                            message = "target_fingerprint.parameters[$index] must be a string.",
                            recovery = "Provide Dalvik type descriptors or parameter wildcards.",
                        )
                    }
                    normalizeTypeDescriptor(parameter)
                }
            }
            values["target_fingerprint"] = normalizedFingerprint
        }

        val request = parseDiffMethodsRequest(values)
        val response = diffMethods.diff(request)
        return DispatchResult(response.toStructuredContent(), compactDiff(response))
    }

    private fun dispatchSearchAnchors(args: Arguments): DispatchResult {
        val kind = args.optionalString("kind")?.let(::parseAnchorKind)
            ?: when {
                args.contains("string") -> SearchAnchors.Kind.STRING
                args.contains("type") -> SearchAnchors.Kind.TYPE
                args.contains("method") -> SearchAnchors.Kind.METHOD
                args.contains("integer") || args.contains("resource_id") -> SearchAnchors.Kind.INTEGER
                else -> parseAnchorKind(args.requiredString("kind"))
            }
        val anchor = args.optionalStringOrNumber("anchor", "query")
            ?: when (kind) {
                SearchAnchors.Kind.STRING -> args.requiredString("string")
                SearchAnchors.Kind.TYPE -> args.requiredString("type")
                SearchAnchors.Kind.METHOD -> args.requiredString("method")
                SearchAnchors.Kind.INTEGER -> args.optionalStringOrNumber("integer", "resource_id") ?: throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "integer must be provided.",
                    recovery = "Provide --int with a valid integer.",
                )
            }
        val response = searchAnchors.search(
            SearchAnchors.Request(
                apk = requiredApk(args),
                kind = kind,
                anchor = anchor,
                packageFilter = args.optionalString("package_filter"),
                limit = args.int("limit", SearchAnchors.DEFAULT_LIMIT),
                cursor = args.int("cursor", 0),
            ),
        )
        val structured = linkedMapOf<String, Any?>(
            "matches" to response.matches.map { match ->
                linkedMapOf<String, Any?>(
                    "class" to match.classDescriptor,
                    "method" to match.method,
                    "code_offset" to match.codeOffset,
                    "opcode" to match.opcode,
                ).apply {
                    match.literal?.let {
                        put("literal", it)
                        put("width_bits", match.literalWidthBits)
                    }
                }
            },
            "next_cursor" to response.nextCursor,
        )
        val compact = compactNoMatches(response.matches.joinToString("\n") { match ->
            val literal = match.literal?.let { " $it${match.literalWidthBits?.let { bits -> " (${bits}-bit)" } ?: ""}" }.orEmpty()
            "${match.classDescriptor}->${match.method} @ 0x${match.codeOffset.toString(16)} ${match.opcode}$literal"
        }, args.boolean("table", false))
        return DispatchResult(structured, compact)
    }

    private fun dispatchFindReferences(args: Arguments): DispatchResult {
        if (args.optionalString("kind")?.equals("string", ignoreCase = true) == true) {
            val direction = args.optionalString("direction")?.lowercase(Locale.ROOT) ?: "incoming"
            if (direction != "incoming") {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "String xrefs support incoming lookup only.",
                    recovery = "Use search_anchors with kind string, or xref with a method, field, type, or all target.",
                )
            }
            val response = searchAnchors.search(
                SearchAnchors.Request(
                    apk = requiredApk(args),
                    kind = SearchAnchors.Kind.STRING,
                    anchor = args.requiredString("target"),
                    packageFilter = args.optionalString("package_filter"),
                    limit = args.int("limit", SearchAnchors.DEFAULT_LIMIT),
                    cursor = args.int("offset", 0),
                ),
            )
            val structured = linkedMapOf<String, Any?>(
                "matches" to response.matches.map { match ->
                    linkedMapOf(
                        "class" to match.classDescriptor,
                        "method" to match.method,
                        "code_offset" to match.codeOffset,
                        "opcode" to match.opcode,
                    )
                },
                "next_cursor" to response.nextCursor,
            )
            val compact = compactNoMatches(response.matches.joinToString("\n") { match ->
                "${match.classDescriptor}->${match.method} @ 0x${match.codeOffset.toString(16)} ${match.opcode}"
            }, args.boolean("table", false))
            return DispatchResult(structured, compact)
        }
        val response = findReferences.find(
            FindReferences.Request(
                apk = requiredApk(args),
                target = args.requiredString("target"),
                direction = parseEnum(args.optionalString("direction"), FindReferences.Direction.INCOMING),
                kind = parseEnum(args.optionalString("kind"), FindReferences.Kind.AUTO),
                opcodeFilter = args.stringList("opcode_filter"),
                packageFilter = args.optionalString("package_filter"),
                offset = args.int("offset", FindReferences.DEFAULT_OFFSET),
                limit = args.int("limit", FindReferences.DEFAULT_LIMIT),
                format = OutputFormat.COMPACT,
            ),
        )
        val compact = compactNoMatches(
            response.references.joinToString("\n") { it.toCompact() },
            args.boolean("table", false),
        )
        return DispatchResult(response.toStructuredContent(), compact)
    }

    private fun dispatchCheckAnchorStability(args: Arguments): DispatchResult {
        val response = checkAnchorStability.check(
            CheckAnchorStability.Request(
                apks = args.stringList("apks").map(::normalizeApk).ifEmpty {
                    listOf(requiredApk(args))
                },
                kind = CheckAnchorStability.Kind.parse(args.requiredString("kind")),
                anchor = args.requiredString("anchor", "query"),
                packageFilter = args.optionalString("package_filter"),
            ),
        )
        return DispatchResult(response.toStructuredContent(), compactStability(response))
    }

    private fun dispatchDryRunFingerprint(args: Arguments): DispatchResult {
        val filters = if (!args.contains("filters")) {
            null
        } else {
            args.rawList("filters", allowNull = false).mapIndexed { index, raw ->
                val filter = raw as? Map<*, *> ?: throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "filters[$index] must be an object.",
                    recovery = "Provide filter objects with opcode, string, literal, method_call, field_access, or location.",
                )
                DryRunFingerprint.Filter(
                    opcode = mapOptionalString(filter, "opcode"),
                    string = mapOptionalString(filter, "string"),
                    literal = if (filter.containsKey("literal")) filter["literal"] else null,
                    methodCall = mapOptionalString(filter, "method_call"),
                    fieldAccess = mapOptionalString(filter, "field_access"),
                    location = mapOptionalString(filter, "location"),
                )
            }
        }
        val apks = if (args.contains("apks")) {
            args.stringList("apks").map(::normalizeApk)
        } else {
            listOf(requiredApk(args))
        }
        val response = dryRunFingerprint.evaluate(
            DryRunFingerprint.Request(
                apks = apks,
                definingClass = args.optionalString("defining_class")?.let(::normalizeClassSelector),
                name = args.optionalString("name"),
                accessFlags = args.optionalStringList("access_flags"),
                returnType = args.optionalString("return_type")?.let(::normalizeTypeDescriptor),
                parameters = args.optionalStringList("parameters")?.map(::normalizeTypeDescriptor),
                strings = args.optionalStringList("strings"),
                filters = filters,
                limit = args.int("limit", DryRunFingerprint.DEFAULT_LIMIT),
            ),
        )
        val structured = response.map { it.toStructuredContent() }
        val compact = if (args.boolean("table", false)) {
            compactDryRunTable(response)
        } else {
            response.joinToString("\n") { compactDryRunResult(it) }
        }
        return DispatchResult(structured, compact)
    }

    private fun dispatchAnalyzeRegisters(args: Arguments): DispatchResult {
        // Keep the pre-analysis registers alias usable for callers that only
        // send its legacy target/override fields. The new wire contract is
        // selected as soon as one of its analysis fields is present.
        val hasRegisterAnalysisFields = listOf(
            "mode",
            "at_index",
            "at_offset_code_units",
            "exclude_registers",
            "exclude_registers_raw",
            "simulate_alloc",
            "liveness",
        ).any(args::contains)
        if (!hasRegisterAnalysisFields && listOf("target_param_index", "override_value", "override").any(args::contains)) {
            val method = splitMethodArguments(args)
            val response = analyzeRegisters.analyze(
                AnalyzeRegisters.Request(
                    apk = requiredApk(args),
                    classDescriptor = method.classDescriptor,
                    methodSignature = method.signature,
                    targetParamIndex = args.optionalInt("target_param_index"),
                    overrideValue = args.optionalString("override_value")
                        ?: args.optionalString("override")
                        ?: AnalyzeRegisters.DEFAULT_OVERRIDE_VALUE,
                    timeoutMillis = args.optionalInt("timeout_millis")?.toLong()
                        ?: AnalyzeRegisters.DEFAULT_TIMEOUT_MILLIS,
                ),
            )
            val structured = response.toStructuredContent()
            return DispatchResult(structured, compactRegisterAnalysis(structured))
        }

        val method = splitMethodArguments(args)
        val mode = (args.optionalString("mode") ?: "sound").lowercase(Locale.ROOT)
        if (mode !in setOf("register_provider", "sound")) {
            throw registerAnalysisInvalid("mode must be register_provider or sound.")
        }

        val atIndex = optionalRegisterAnalysisInt(args, "at_index")
        val atOffset = optionalRegisterAnalysisInt(args, "at_offset_code_units")
        if (atIndex != null && atIndex < 0) {
            throw registerAnalysisInvalid("at_index must be non-negative.")
        }
        if (atOffset != null && atOffset < 0) {
            throw registerAnalysisInvalid("at_offset_code_units must be non-negative.")
        }

        val excludeRegisters = parseRegisterAnalysisExclusions(args)
        val simulateAlloc = args.optionalInt("simulate_alloc")?.also { value ->
            if (value <= 0) throw registerAnalysisInvalid("simulate_alloc must be greater than zero.")
        }
        if (simulateAlloc != null && mode != "register_provider") {
            throw registerAnalysisInvalid("simulate_alloc requires mode register_provider.")
        }
        // Sound mode always includes its trace; retain liveness as a validated
        // compatibility request bit until the client makes it output-selective.
        args.boolean("liveness", false)

        val apk = requiredApk(args)
        val resolved = resolveRegisterAnalysisMethod(apk, method)
        val implementation = try {
            resolved.second.implementation
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid(
                "Could not read the method implementation: ${safeMessage(error)}",
            )
        } ?: throw registerAnalysisInvalid(
            "Method '${method.signature}' in class '${method.classDescriptor}' has no inspectable bytecode implementation.",
        )

        val locatedInstructions = collectRegisterAnalysisInstructions(implementation)
        val registers = buildRegisterAnalysisFrame(resolved.second, implementation, locatedInstructions)
        val focus = resolveRegisterAnalysisFocus(
            locatedInstructions = locatedInstructions,
            atIndex = atIndex,
            atOffset = atOffset,
        )
        val methodDescriptor = "${resolved.first.type}->${registerMethodSignature(resolved.second)}"

        val registerProvider = if (mode == "register_provider") {
            runRegisterProvider(
                implementation = implementation,
                startIndex = focus["at_index"] as? Int ?: 0,
                requestedCount = simulateAlloc ?: 1,
                excludeRegisters = excludeRegisters,
                methodLabel = methodDescriptor,
            )
        } else {
            null
        }
        val sound = if (mode == "sound") {
            runSound(
                implementation = implementation,
                excludeRegisters = excludeRegisters,
            )
        } else {
            null
        }
        val structured = app.dexscope.analysis.buildRegisterAnalysisResponse(
            method = methodDescriptor,
            mode = mode,
            registers = registers,
            focus = focus,
            excludeRegisters = excludeRegisters,
            registerProvider = registerProvider,
            sound = sound,
        )
        return DispatchResult(structured, compactRegisterAnalysisRpc(structured))
    }

    private fun optionalRegisterAnalysisInt(args: Arguments, name: String): Int? =
        args.optionalInt(name)

    private fun parseRegisterAnalysisExclusions(args: Arguments): List<Int> {
        val parsed = if (args.contains("exclude_registers")) {
            parseRegisterAnalysisList(args.rawList("exclude_registers"), "exclude_registers", allowBare = true)
        } else {
            null
        }
        val raw = if (args.contains("exclude_registers_raw")) {
            parseRegisterAnalysisList(args.rawList("exclude_registers_raw"), "exclude_registers_raw", allowBare = false)
        } else {
            null
        }
        if (parsed != null && raw != null && parsed != raw) {
            throw registerAnalysisInvalid("exclude_registers and exclude_registers_raw must describe the same list.")
        }
        return parsed ?: raw ?: emptyList()
    }

    private fun parseRegisterAnalysisList(
        values: List<Any?>,
        name: String,
        allowBare: Boolean,
    ): List<Int> = values.flatMapIndexed { index, value ->
        when (value) {
            is String -> value.split(',').mapIndexed { tokenIndex, token ->
                parseRegisterAnalysisToken(
                    token = token.trim(),
                    name = "$name[$index]${if (value.contains(',')) "[$tokenIndex]" else ""}",
                    allowBare = allowBare,
                )
            }
            is Byte, is Short, is Int, is Long, is BigInteger, is BigDecimal -> listOf(
                parseRegisterAnalysisToken(value.toString(), "$name[$index]", allowBare = true),
            )
            else -> throw registerAnalysisInvalid("$name[$index] must be a physical register.")
        }
    }

    private fun parseRegisterAnalysisToken(token: String, name: String, allowBare: Boolean): Int {
        val digits = when {
            token.startsWith("v") && token.length > 1 -> token.substring(1)
            allowBare && token.isNotEmpty() -> token
            else -> ""
        }
        if (digits.isEmpty() || digits.any { it !in '0'..'9' }) {
            throw registerAnalysisInvalid("$name must be a physical register in vN form.")
        }
        val value = digits.toLongOrNull()
            ?: throw registerAnalysisInvalid("$name register '$token' is out of range.")
        if (value > Int.MAX_VALUE) {
            throw registerAnalysisInvalid("$name register '$token' is out of range.")
        }
        return value.toInt()
    }

    private fun resolveRegisterAnalysisMethod(
        apk: String,
        method: MethodParts,
    ): Pair<com.android.tools.smali.dexlib2.iface.ClassDef, com.android.tools.smali.dexlib2.iface.Method> {
        val loadedApk = dexRepository.load(apk)
        val classes = loadedApk.findClasses(method.classDescriptor)
        val classDef = when {
            classes.isEmpty() -> throw registerAnalysisInvalid(
                "Class '${method.classDescriptor}' was not found in APK '$apk'.",
            )
            classes.size > 1 -> throw registerAnalysisInvalid(
                "Class '${method.classDescriptor}' appears in multiple DEX entries in APK '$apk'.",
            )
            else -> classes.single()
        }
        val matches = try {
            classDef.methods.filter { registerMethodSignature(it) == method.signature }
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid(
                "Could not resolve method '${method.signature}': ${safeMessage(error)}",
            )
        }
        val resolvedMethod = when {
            matches.isEmpty() -> throw registerAnalysisInvalid(
                "Method '${method.signature}' was not found in class '${method.classDescriptor}'.",
            )
            matches.size > 1 -> throw registerAnalysisInvalid(
                "Multiple methods with signature '${method.signature}' were found in class '${method.classDescriptor}'.",
            )
            else -> matches.single()
        }
        return classDef to resolvedMethod
    }

    private fun registerMethodSignature(method: com.android.tools.smali.dexlib2.iface.Method): String =
        method.name + "(" + method.parameterTypes.joinToString("") + ")" + method.returnType

    private fun collectRegisterAnalysisInstructions(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
    ): List<Triple<Int, com.android.tools.smali.dexlib2.iface.instruction.Instruction, Int>> {
        val result = ArrayList<Triple<Int, com.android.tools.smali.dexlib2.iface.instruction.Instruction, Int>>()
        var index = 0
        var offset = 0
        try {
            for (instruction in implementation.instructions) {
                val codeUnits = instruction.codeUnits
                if (codeUnits <= 0) {
                    throw IllegalStateException("Instruction at index $index has invalid width $codeUnits")
                }
                val isPayload = isRegisterAnalysisPayload(instruction)
                result += Triple(index, instruction, if (isPayload) -1 else offset)
                index = Math.addExact(index, 1)
                if (!isPayload) offset = Math.addExact(offset, codeUnits)
            }
        } catch (error: DaemonFailure) {
            throw error
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid("Could not walk the method instruction list: ${safeMessage(error)}")
        }
        return result
    }

    private fun buildRegisterAnalysisFrame(
        method: com.android.tools.smali.dexlib2.iface.Method,
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        locatedInstructions: List<Triple<Int, com.android.tools.smali.dexlib2.iface.instruction.Instruction, Int>>,
    ): Map<String, Any?> {
        val registersSize = implementation.registerCount
        if (registersSize < 0) throw registerAnalysisInvalid("DEX reported a negative register count.")
        val insSize = readRegisterAnalysisCodeItemUshort(implementation, 2, "ins_size")
        val outsSize = readRegisterAnalysisCodeItemUshort(implementation, 4, "outs_size")
        if (insSize > registersSize) {
            throw registerAnalysisInvalid("code_item ins_size $insSize exceeds registers_size $registersSize.")
        }
        val parameterRegisterCount = try {
            com.android.tools.smali.dexlib2.util.MethodUtil.getParameterRegisterCount(method)
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid("Could not calculate the method parameter register count: ${safeMessage(error)}")
        }
        if (parameterRegisterCount != insSize) {
            throw registerAnalysisInvalid(
                "code_item ins_size $insSize does not match dexlib2 parameter register count $parameterRegisterCount.",
            )
        }

        val locals = registersSize - insSize
        val pToV = linkedMapOf<String, Any?>()
        val wideSpans = mutableListOf<List<Int>>()
        var nextRegister = locals
        var nextAlias = 0

        fun addParameter(width: Int) {
            val end = try {
                Math.addExact(nextRegister, width)
            } catch (error: ArithmeticException) {
                throw registerAnalysisInvalid("Parameter register layout overflowed.")
            }
            if (width <= 0 || end > registersSize) {
                throw registerAnalysisInvalid(
                    "Parameter layout v$nextRegister..v${end - 1} exceeds registers_size $registersSize.",
                )
            }
            val span = (nextRegister until end).toList()
            pToV["p$nextAlias"] = span
            if (width == 2) wideSpans += span
            nextRegister = end
            nextAlias += width
        }

        val isStatic = try {
            com.android.tools.smali.dexlib2.util.MethodUtil.isStatic(method)
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid("Could not determine whether the method is static: ${safeMessage(error)}")
        }
        if (!isStatic) addParameter(1)
        method.parameterTypes.forEach { descriptor ->
            val width = try {
                if (com.android.tools.smali.dexlib2.util.TypeUtils.isWideType(descriptor.toString())) 2 else 1
            } catch (error: RuntimeException) {
                throw registerAnalysisInvalid(
                    "Could not determine the width of parameter '$descriptor': ${safeMessage(error)}",
                )
            }
            addParameter(width)
        }
        if (nextRegister != registersSize || nextAlias != insSize) {
            throw registerAnalysisInvalid(
                "Parameter layout ended at v$nextRegister/p$nextAlias, expected v$registersSize/p$insSize.",
            )
        }
        collectRegisterAnalysisInstructionWideSpans(
            locatedInstructions = locatedInstructions,
            registerCount = registersSize,
            target = wideSpans,
        )

        return linkedMapOf(
            "registers_size" to registersSize,
            "ins_size" to insSize,
            "outs_size" to outsSize,
            "locals" to locals,
            "p_to_v" to pToV,
            "wide_spans" to wideSpans,
        )
    }

    private fun collectRegisterAnalysisInstructionWideSpans(
        locatedInstructions: List<Triple<Int, com.android.tools.smali.dexlib2.iface.instruction.Instruction, Int>>,
        registerCount: Int,
        target: MutableList<List<Int>>,
    ) {
        locatedInstructions.forEach { item ->
            val instruction = item.second
            if (isRegisterAnalysisPayload(instruction)) return@forEach
            val opcode = instruction.opcode.name.lowercase(Locale.ROOT).replace('_', '-')

            if (instruction.opcode.setsWideRegister()) {
                addRegisterAnalysisWideSpan(firstRegisterAnalysisOperand(instruction), registerCount, target)
            }

            when (opcode) {
                "move-wide", "move-wide-from16", "move-wide-16" ->
                    addRegisterAnalysisWideSpan(twoRegisterAnalysisOperand(instruction, source = true), registerCount, target)
                "return-wide", "sput-wide" ->
                    addRegisterAnalysisWideSpan(oneRegisterAnalysisOperand(instruction), registerCount, target)
                "aput-wide" ->
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 0), registerCount, target)
                "iput-wide" ->
                    addRegisterAnalysisWideSpan(twoRegisterAnalysisOperand(instruction, source = false), registerCount, target)
                "long-to-int", "long-to-float", "long-to-double",
                "double-to-int", "double-to-float", "double-to-long" ->
                    addRegisterAnalysisWideSpan(twoRegisterAnalysisOperand(instruction, source = true), registerCount, target)
                "cmp-long", "cmpl-double", "cmpg-double" -> {
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 1), registerCount, target)
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 2), registerCount, target)
                }
                "neg-long", "not-long", "neg-double" ->
                    addRegisterAnalysisWideSpan(twoRegisterAnalysisOperand(instruction, source = true), registerCount, target)
                "add-long", "sub-long", "mul-long", "div-long", "rem-long",
                "and-long", "or-long", "xor-long", "add-double", "sub-double",
                "mul-double", "div-double", "rem-double" -> {
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 1), registerCount, target)
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 2), registerCount, target)
                }
                "add-long-2addr", "sub-long-2addr", "mul-long-2addr", "div-long-2addr",
                "rem-long-2addr", "and-long-2addr", "or-long-2addr", "xor-long-2addr",
                "add-double-2addr", "sub-double-2addr", "mul-double-2addr",
                "div-double-2addr", "rem-double-2addr" ->
                    addRegisterAnalysisWideSpan(twoRegisterAnalysisOperand(instruction, source = true), registerCount, target)
                "shl-long", "shr-long", "ushr-long" ->
                    addRegisterAnalysisWideSpan(threeRegisterAnalysisOperand(instruction, 1), registerCount, target)
            }

            if (opcode == "filled-new-array" || opcode == "filled-new-array-range" ||
                opcode.startsWith("invoke-")
            ) {
                app.dexscope.analysis.SoundCfgMapper.wideValueStarts(instruction).forEach { register ->
                    addRegisterAnalysisWideSpan(register, registerCount, target)
                }
            }
        }
    }

    private fun addRegisterAnalysisWideSpan(
        register: Int?,
        registerCount: Int,
        target: MutableList<List<Int>>,
    ) {
        if (register == null) return
        val end = try {
            Math.addExact(register, 2)
        } catch (_: ArithmeticException) {
            return
        }
        if (register < 0 || end > registerCount) return
        val span = listOf(register, register + 1)
        if (span !in target) target += span
    }

    private fun firstRegisterAnalysisOperand(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
    ): Int? = when (instruction) {
        is com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction -> instruction.registerA
        is com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction -> instruction.registerA
        is com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction -> instruction.registerA
        is com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction -> instruction.registerC
        is com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction -> instruction.startRegister
        else -> null
    }

    private fun oneRegisterAnalysisOperand(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
    ): Int? = (instruction as? com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction)?.registerA

    private fun twoRegisterAnalysisOperand(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
        source: Boolean,
    ): Int? = (instruction as? com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction)?.let {
        if (source) it.registerB else it.registerA
    }

    private fun threeRegisterAnalysisOperand(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
        operand: Int,
    ): Int? = (instruction as? com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction)?.let {
        when (operand) {
            0 -> it.registerA
            1 -> it.registerB
            else -> it.registerC
        }
    }

    private fun readRegisterAnalysisCodeItemUshort(
        implementation: Any,
        fieldOffset: Int,
        fieldName: String,
    ): Int {
        try {
            val codeOffset = registerAnalysisReflectiveField(implementation.javaClass, "codeOffset")
                .let { field ->
                    field.trySetAccessible()
                    (field.get(implementation) as Number).toInt()
                }
            val dexFile = registerAnalysisReflectiveField(implementation.javaClass, "dexFile")
                .let { field ->
                    field.trySetAccessible()
                    field.get(implementation)
                }
            val dataBufferMethod = dexFile.javaClass.methods.firstOrNull {
                it.name == "getDataBuffer" && it.parameterCount == 0
            } ?: throw IllegalStateException("dexlib2 did not expose the DEX data buffer")
            val dataBuffer = dataBufferMethod.invoke(dexFile)
            val readUshortMethod = dataBuffer.javaClass.methods.firstOrNull {
                it.name == "readUshort" && it.parameterCount == 1
            } ?: throw IllegalStateException("dexlib2 did not expose unsigned code-item reads")
            return (readUshortMethod.invoke(dataBuffer, Math.addExact(codeOffset, fieldOffset)) as Number).toInt()
        } catch (error: DaemonFailure) {
            throw error
        } catch (error: ReflectiveOperationException) {
            throw registerAnalysisInvalid(
                "Could not read the encoded code_item $fieldName from dexlib2: ${safeMessage(error)}",
            )
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid(
                "Could not read the encoded code_item $fieldName from dexlib2: ${safeMessage(error)}",
            )
        }
    }

    private fun registerAnalysisReflectiveField(type: Class<*>, name: String): java.lang.reflect.Field {
        var current: Class<*>? = type
        while (current != null) {
            try {
                return current.getDeclaredField(name)
            } catch (_: NoSuchFieldException) {
                current = current.superclass
            }
        }
        throw IllegalStateException("dexlib2 implementation has no $name field")
    }

    private fun resolveRegisterAnalysisFocus(
        locatedInstructions: List<Triple<Int, com.android.tools.smali.dexlib2.iface.instruction.Instruction, Int>>,
        atIndex: Int?,
        atOffset: Int?,
    ): Map<String, Any?> {
        if (atIndex != null && atIndex !in locatedInstructions.indices) {
            throw registerAnalysisInvalid(
                "at_index $atIndex is outside the original instruction range 0..${locatedInstructions.size - 1}.",
            )
        }
        if (atIndex != null && isRegisterAnalysisPayload(locatedInstructions[atIndex].second)) {
            throw registerAnalysisInvalid(
                "at_index $atIndex selects a payload instruction; focus requires a non-payload instruction.",
            )
        }

        val offsetIndex = atOffset?.let { offset ->
            locatedInstructions.indexOfFirst { item ->
                item.third == offset && !isRegisterAnalysisPayload(item.second)
            }.takeIf { it >= 0 }
        }
        if (atOffset != null && offsetIndex == null) {
            if (atIndex != null) {
                throw registerAnalysisFocusConflict(
                    "--at-offset $atOffset does not resolve to an exact non-payload instruction.",
                )
            }
            throw registerAnalysisInvalid(
                "at_offset_code_units $atOffset does not resolve to an exact non-payload instruction.",
            )
        }
        if (atIndex != null && atOffset != null && offsetIndex != atIndex) {
            throw registerAnalysisFocusConflict(
                "--at-index $atIndex resolves to offset ${locatedInstructions[atIndex].third}, but " +
                    "--at-offset $atOffset resolves to instruction ${offsetIndex ?: "none"}.",
            )
        }

        val selectedIndex = atIndex ?: offsetIndex
        val selectedOffset = selectedIndex?.let { locatedInstructions[it].third }
        return linkedMapOf(
            "at_index" to selectedIndex,
            "at_offset_code_units" to selectedOffset,
            "edge" to "before_instruction",
        )
    }

    private fun isRegisterAnalysisPayload(
        instruction: com.android.tools.smali.dexlib2.iface.instruction.Instruction,
    ): Boolean = instruction.opcode.format.isPayloadFormat

    private fun registerAnalysisFocusConflict(message: String): DaemonFailure = DaemonFailure(
        code = "INVALID_ARGUMENT",
        message = "focus-conflict: $message",
        recovery = "Use an instruction index and code-unit offset that identify the same original instruction.",
    )

    private fun registerAnalysisInvalid(message: String): DaemonFailure = DaemonFailure(
        code = "INVALID_ARGUMENT",
        message = message,
        recovery = "Correct the register-analysis arguments and retry.",
    )

    private fun compactRegisterAnalysisRpc(structured: Map<String, Any?>): String = buildString {
        append("# method ").append(structured["method"])
            .append(" mode=").append(structured["mode"])
        val registers = structured["registers"] as? Map<*, *>
        if (registers != null) {
            append(" registers=").append(registers["registers_size"])
                .append(" ins=").append(registers["ins_size"])
                .append(" outs=").append(registers["outs_size"])
                .append(" locals=").append(registers["locals"])
        }
        val focus = structured["focus"] as? Map<*, *>
        focus?.let {
            append("\n# focus: index=").append(it["at_index"])
                .append(" offset=").append(it["at_offset_code_units"])
                .append(" edge=").append(it["edge"])
        }
        append("\n# exclude_registers: ").append(structured["exclude_registers"])
    }

    private fun runRegisterProvider(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        startIndex: Int,
        requestedCount: Int,
        excludeRegisters: List<Int>,
        methodLabel: String,
    ): Map<String, Any?> {
        val insns = registerAnalysisProviderInsns(implementation)
        val result = app.dexscope.analysis.RegisterProvider.emulate(
            registerCount = implementation.registerCount,
            insns = insns,
            startIndex = startIndex,
            requestedCount = requestedCount,
            excludeRegisters = excludeRegisters,
            methodLabel = methodLabel,
        )
        return registerAnalysisEngineResultMap(result)
    }

    private fun runSound(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        excludeRegisters: List<Int>,
    ): Map<String, Any?> {
        val mapping = registerAnalysisSoundMapping(implementation)
        val result = invokeSoundLivenessAnalyze(
            registerCount = implementation.registerCount,
            insns = mapping.insns,
            formatOf = mapping::formatOf,
            excludeRegisters = excludeRegisters,
        )
        return registerAnalysisEngineResultMap(result)
    }

    private fun registerAnalysisProviderInsns(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
    ): List<app.dexscope.analysis.ProviderInsn> =
        app.dexscope.analysis.RegisterInsnMapper.toProviderInsns(implementation)

    private fun registerAnalysisSoundInsns(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
    ): List<app.dexscope.analysis.SoundInsn> =
        app.dexscope.analysis.SoundCfgMapper.toSoundInsns(implementation)

    private fun registerAnalysisSoundMapping(
        implementation: com.android.tools.smali.dexlib2.iface.MethodImplementation,
    ): app.dexscope.analysis.SoundCfgMapper.SoundCfgMapping =
        app.dexscope.analysis.SoundCfgMapper.toSoundInsnsWithFormats(implementation)

    private fun invokeSoundLivenessAnalyze(
        registerCount: Int,
        insns: List<app.dexscope.analysis.SoundInsn>,
        formatOf: (Int) -> String,
        excludeRegisters: List<Int>,
    ): Any {
        return app.dexscope.analysis.SoundLiveness.analyze(
            registerCount = registerCount,
            insns = insns,
            formatOf = formatOf,
            excludeRegisters = excludeRegisters,
        )
    }

    private fun registerAnalysisEngineResultMap(value: Any): Map<String, Any?> {
        if (value is Map<*, *>) {
            return value.entries.associate { entry -> entry.key.toString() to entry.value }
        }
        try {
            value.javaClass.methods.firstOrNull { method ->
                method.name == "toMap" && method.parameterCount == 0
            }?.let { method ->
                @Suppress("UNCHECKED_CAST")
                return method.invoke(value) as? Map<String, Any?>
                    ?: throw IllegalStateException("toMap returned a non-map value")
            }
            val facadeName = when (value) {
                is app.dexscope.analysis.RegisterProviderResult -> "app.dexscope.analysis.RegisterProviderKt"
                is app.dexscope.analysis.SoundResult -> "app.dexscope.analysis.SoundLivenessKt"
                else -> null
            } ?: throw IllegalStateException("No register-analysis serializer for ${value.javaClass.name}")
            val facade = Class.forName(facadeName)
            val serializer = facade.methods.firstOrNull { method ->
                method.name == "toMap" && method.parameterCount == 1
            } ?: throw IllegalStateException("$facadeName.toMap is unavailable")
            @Suppress("UNCHECKED_CAST")
            return serializer.invoke(null, value) as? Map<String, Any?>
                ?: throw IllegalStateException("$facadeName.toMap returned a non-map value")
        } catch (error: ReflectiveOperationException) {
            throw registerAnalysisInvalid("Could not serialize register-analysis engine result: ${safeMessage(error)}")
        } catch (error: RuntimeException) {
            throw registerAnalysisInvalid("Could not serialize register-analysis engine result: ${safeMessage(error)}")
        }
    }

    private fun dispatchIntrospectDataClass(args: Arguments): DispatchResult {
        val method = splitMethodArguments(
            args,
            defaultMethod = IntrospectDataClass.DEFAULT_METHOD_SIGNATURE,
            methodKeys = arrayOf("method_signature", "method"),
        )
        val response = introspectDataClass.introspect(
            IntrospectDataClass.Request(
                apk = requiredApk(args),
                classDescriptor = method.classDescriptor,
                methodSignature = method.signature,
                labels = args.optionalStringList("labels"),
            ),
        )
        return DispatchResult(response.toStructuredContent(), compactDataClass(response))
    }

    private fun dispatchResolveResource(args: Arguments): DispatchResult {
        val apk = requiredApk(args)
        when (args.optionalString("operation")?.lowercase(Locale.ROOT)) {
            "values" -> {
                val response = resolveResource.inspectValues(
                    ResolveResource.ValuesRequest(
                        apk = apk,
                        query = args.requiredString("target", "query", "resource"),
                        flattenStyle = args.boolean("flatten", false),
                    ),
                )
                return DispatchResult(response.toStructuredContent(), compactResourceValues(response))
            }
            "references", "refs" -> {
                val response = resolveResource.findReferences(
                    apk = apk,
                    query = args.requiredString("target", "query", "resource"),
                )
                return DispatchResult(response.toStructuredContent(), compactResourceReferences(response))
            }
            "search" -> {
                val response = resolveResource.searchValues(
                    apk = apk,
                    value = args.requiredString("value", "query"),
                    type = args.optionalString("type"),
                )
                return DispatchResult(response.toStructuredContent(), compactResourceValueSearch(response))
            }
            null -> Unit
            else -> throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "Unknown resource operation '${args.optionalString("operation")}'.",
                recovery = "Use res values, res refs, or res search; omit operation for legacy resource lookup.",
            )
        }

        val by = parseEnum(args.optionalString("by"), ResolveResource.By.AUTO)
        val type = args.optionalString("type")
        val limit = args.int("limit", ResolveResource.DEFAULT_LIMIT)

        if (args.contains("queries")) {
            if (args.contains("query") || args.contains("resource")) {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "Provide either query or queries, not both.",
                    recovery = "Send one query string or a queries array.",
                )
            }
            val response = resolveResource.resolveBatch(
                ResolveResource.BatchRequest(
                    apk = apk,
                    queries = args.stringList("queries"),
                    by = by,
                    matchMode = parseEnum(args.optionalString("match_mode"), ResolveResource.MatchMode.EXACT),
                    type = type,
                    limit = limit,
                ),
            )
            return DispatchResult(response.toStructuredContent(), compactResources(response.results))
        }

        val response = resolveResource.resolve(
            ResolveResource.Request(
                apk = apk,
                query = args.requiredString("query", "resource"),
                by = by,
                matchMode = parseEnum(args.optionalString("match_mode"), ResolveResource.MatchMode.CONTAINS),
                type = type,
                limit = limit,
            ),
        )
        return DispatchResult(response.toStructuredContent(), compactResources(response.resources))
    }

    private fun dispatchColor(args: Arguments): DispatchResult {
        val result = colorSearch.search(
            ColorSearch.Request(
                apk = requiredApk(args),
                color = args.requiredString("color"),
                limit = args.int("limit", ColorSearch.DEFAULT_LIMIT),
            ),
        )
        return DispatchResult(result.toStructuredContent(), colorSearch.compact(result))
    }

    private fun compactResources(resources: List<ResolveResource.Resource>): String {
        if (resources.isEmpty()) return "NO_MATCH"
        return resources.joinToString("\n") { resource ->
            val values = resource.values.joinToString(" | ")
            "${resource.hexId} ${resource.packageName}:${resource.type}/${resource.name}" +
                if (values.isEmpty()) "" else " = $values"
        }
    }

    private fun compactResourceValues(result: ResolveResource.ValuesResult): String = buildString {
        if (result.resources.isEmpty()) {
            append("NO_MATCH")
            return@buildString
        }
        result.resources.forEachIndexed { resourceIndex, resource ->
            if (resourceIndex > 0) append('\n')
            append(resource.hexId).append(' ').append(resource.packageName).append(':')
                .append(resource.type).append('/').append(resource.name)
            resource.configurations.forEach { config ->
                append('\n').append("  ").append(config.configuration).append(" = ").append(config.value)
                if (config.reference != null && config.resolvedValue != null) {
                    append(" -> ").append(config.resolvedValue)
                }
                config.parent?.let { append(" parent=").append(it) }
                config.fileEncoding?.let { file ->
                    append(" [binary XML payload in ").append(file.bundleAsset)
                        .append("; XZ compressed; offset=").append(file.offset)
                        .append(" size=").append(file.size).append(" crc16=").append(file.crc16).append(']')
                }
                config.items.forEach { item ->
                    append('\n').append("    ")
                    if (item.inherited) append("(inherited) ")
                    append(item.name).append('(').append(item.id).append(") = ").append(item.value)
                    if (item.reference != null && item.resolvedValue != null) {
                        append(" -> ").append(item.resolvedValue)
                    }
                }
            }
        }
    }

    private fun compactResourceReferences(result: ResolveResource.ReferencesResult): String = buildString {
        if (result.references.isEmpty()) append("NO_REFERENCES")
        result.references.forEachIndexed { index, reference ->
            if (index > 0) append('\n')
            append(reference.sourceName).append(' ').append(reference.configuration).append(' ')
                .append(reference.location).append(" -> ").append(reference.reference)
        }
        append("\n# XML files scanned: ").append(result.xmlFilesScanned)
        if (result.xmlFilesSkipped > 0) append("; skipped: ").append(result.xmlFilesSkipped)
    }

    private fun compactResourceValueSearch(result: ResolveResource.ValueSearchResult): String {
        if (result.matches.isEmpty()) return "NO_MATCH"
        return result.matches.joinToString("\n") { match ->
            buildString {
                append(match.hexId).append(' ').append(match.type).append('/').append(match.name)
                    .append(' ').append(match.configuration).append(" = ").append(match.value)
                if (match.reference != null && match.resolvedValue != null) {
                    append(" -> ").append(match.resolvedValue)
                }
            }
        }
    }

    private fun dispatchJadx(args: Arguments): DispatchResult {
        val apk = requiredApk(args)
        val descriptor = classDescriptorArgument(args)
        val response = inspectSourceJadx.inspect(
            InspectSourceJadx.Request(
                apk = apk,
                classDescriptor = descriptor,
                aroundMethod = args.optionalString("around_method"),
                aroundLine = args.optionalInt("around_line"),
                lineStart = args.optionalInt("line_start") ?: 1,
                limit = args.optionalInt("limit") ?: InspectSourceJadx.DEFAULT_LIMIT,
            ),
        )
        return DispatchResult(response.toStructuredContent(), response.source)
    }

    private fun dispatchVerifyMethod(args: Arguments): DispatchResult {
        val method = splitMethodArguments(args)
        val result = verifyBytecode.verifyMethod(
            VerifyBytecode.Request(
                apk = requiredApk(args),
                classDescriptor = method.classDescriptor,
                methodSignature = method.signature,
                timeoutMillis = args.optionalInt("timeout_millis")?.toLong()
                    ?: VerifyBytecode.DEFAULT_TIMEOUT_MILLIS,
            ),
        )
        return DispatchResult(result.toStructuredContent(), compactVerification(result))
    }

    private fun dispatchVerifyClass(args: Arguments): DispatchResult {
        val result = verifyBytecode.verifyClass(
            VerifyBytecode.ClassRequest(
                apk = requiredApk(args),
                classDescriptor = classDescriptorArgument(args),
                timeoutMillis = args.optionalInt("timeout_millis")?.toLong()
                    ?: VerifyBytecode.DEFAULT_TIMEOUT_MILLIS,
            ),
        )
        return DispatchResult(result.toStructuredContent(), compactVerification(result))
    }

    private fun dispatchVerifyDiff(args: Arguments): DispatchResult {
        val values = args.asMutableMap()
        val source = (values["source_apk"] ?: values["sourceApk"] ?: values["apk1"] ?: values["original_apk"]) as? String
            ?: throw DaemonFailure("INVALID_ARGUMENT", "source_apk must be provided.", "Provide source and target APKs.")
        val target = (values["target_apk"] ?: values["targetApk"] ?: values["apk2"] ?: values["patched_apk"] ?: values["apk"]) as? String
            ?: throw DaemonFailure("INVALID_ARGUMENT", "target_apk must be provided.", "Provide source and target APKs.")
        val result = verifyBytecode.verifyDiff(
            VerifyBytecode.DiffRequest(
                sourceApk = normalizeApk(source),
                targetApk = normalizeApk(target),
                timeoutMillis = args.optionalInt("timeout_millis")?.toLong()
                    ?: VerifyBytecode.DEFAULT_TIMEOUT_MILLIS,
            ),
        )
        return DispatchResult(result.toStructuredContent(), compactVerification(result))
    }

    private fun dispatchChurn(args: Arguments): DispatchResult {
        val result = churnApk.churn(
            ChurnApk.Request(
                apk = requiredApk(args),
                output = args.requiredString("output"),
                modes = ChurnApk.Mode.parseAll(args.stringList("modes")),
                scopes = args.stringList("scopes"),
                seed = args.long("seed", ChurnApk.DEFAULT_SEED),
                repackTo = args.optionalString("repack_to"),
                map = args.optionalString("map"),
                touchedFrom = args.optionalString("touched_from")?.let(::normalizeApk),
            ),
        )
        return DispatchResult(result.toStructuredContent(), result.toCompact())
    }

    private fun dispatchHookDiff(args: Arguments): DispatchResult {
        val result = hookDiff.diff(
            HookDiff.Request(
                baselineApk = normalizeApk(args.requiredString("baseline_apk")),
                churnedApk = normalizeApk(args.requiredString("churned_apk")),
                map = args.requiredString("map"),
                hookPrefix = args.requiredString("hook_prefix"),
                excludedHooks = args.stringList("exclude_hooks"),
                limit = args.int("limit", HookDiff.DEFAULT_LIMIT),
            ),
        )
        return DispatchResult(result.toStructuredContent(), result.toCompact())
    }

    private fun dispatchTestPatch(args: Arguments): DispatchResult {
        val patch = validatePatchPath(args.requiredString("patch"))
        val apk = validateApkPathForPatch(args.requiredString("apk"))
        throw DaemonFailure(
            code = "PATCH_ENGINE_UNSUPPORTED",
            message = "test-patch cannot apply a validated patch: no patch engine is installed in this release.",
            recovery = "Apply the patch with the owning tool, then run verify-method or verify-class against the resulting APK. Use diff to compare APK versions.",
            diagnostics = mapOf(
                "patch_engine" to "unavailable",
                "patch_path_validated" to true,
                "apk_path_validated" to true,
                "patch_applied" to false,
            ),
            status = 501,
        )
    }

    private fun validateApkPathForPatch(raw: String): String {
        return try {
            apkPathResolver.resolve(raw).toString()
        } catch (failure: DexAnalysisFailure) {
            throw DaemonFailure(
                code = "PATCH_APK_INVALID",
                message = "APK path is invalid or is not a regular readable file.",
                recovery = "Provide a regular readable APK/container path for validation.",
            )
        }
    }

    private fun validatePatchPath(raw: String): String {
        val path = try {
            apkPathResolver.resolve(raw)
        } catch (failure: DexAnalysisFailure) {
            throw DaemonFailure(
                code = when (failure.code) {
                    "INVALID_ARGUMENT" -> "PATCH_INVALID_PATH"
                    "APK_NOT_READABLE" -> "PATCH_NOT_READABLE"
                    else -> "PATCH_NOT_FOUND"
                },
                message = "Patch path was not found or is not a regular readable file.",
                recovery = if (failure.code == "APK_NOT_READABLE") "Check patch file permissions and retry." else "Provide a regular readable patch file path.",
            )
        }
        return path.toString()
    }

    private fun compactInspectClass(result: InspectClass.Inspection): String = buildString {
        append("# class ")
        append(result.classDescriptor)
        if (result.accessFlags.isNotEmpty()) {
            append(" (")
            append(result.accessFlags.joinToString(" "))
            append(')')
        }
        append('\n')
        result.superclass?.let {
            append("# super: ")
            append(it)
            append('\n')
        }
        if (result.interfaces.isNotEmpty()) {
            append("# interfaces: ")
            append(result.interfaces.joinToString(", "))
            append('\n')
        }
        result.sourceFile?.let {
            append("# source: ")
            append(it)
            append('\n')
        }
        append("# dex: ")
        append(result.dexEntry)
        append('\n')
        result.fields?.let { fields ->
            append("[fields]\n")
            fields.forEach { append("  ").append(it).append('\n') }
        }
        result.methods?.let { methods ->
            append("[methods]\n")
            methods.forEach { append("  ").append(it).append('\n') }
        }
        if (result.pagination?.hasMore == true) {
            append("# next_offset: ")
            append(result.pagination.nextOffset)
            append('\n')
        }
        trimTrailingNewline(this)
    }

    private fun compactInspectMethod(result: InspectMethod.CompactInspection): String = buildString {
        append("# method ")
        append(result.method.classDescriptor)
        append("->")
        append(result.method.signature)
        append('\n')
        val registers = result.method.registers
        append("# registers: total=")
        append(registers.total)
        append(" params=")
        append(registers.parameters)
        append(" locals=")
        append(registers.locals)
        append('\n')
        registers.receiver?.let {
            append("# receiver: ").append(it).append('\n')
        }
        registers.params.forEach { append("# param: ").append(it).append('\n') }
        result.instructions.forEach { append(it).append('\n') }
        result.nextCursor?.let { append("# next_cursor: ").append(it).append('\n') }
        trimTrailingNewline(this)
    }

    private fun compactDiff(result: DiffMethods.DiffResult): String = buildString {
        append("# source: ").append(result.source.method).append(" [").append(result.source.apk).append("]\n")
        append("# target: ").append(result.target.method).append(" [").append(result.target.apk).append("]\n")
        append("# similarity: ").append(String.format(Locale.ROOT, "%.4f", result.similarityScore)).append('\n')
        append("# delta: registers=").append(result.metricDiff.registerCountDelta)
            .append(" instructions=").append(result.metricDiff.instructionCountDelta)
            .append(" code_units=").append(result.metricDiff.codeUnitsDelta).append('\n')
        when (result.diff.mode) {
            DiffMethods.DiffMode.SUMMARY -> Unit
            DiffMethods.DiffMode.UNIFIED -> result.diff.unifiedHunks.forEach { hunk ->
                append("@@ -").append(hunk.sourceStart).append(',').append(hunk.sourceLength)
                    .append(" +").append(hunk.targetStart).append(',').append(hunk.targetLength).append(" @@\n")
                hunk.lines.forEach { append(it).append('\n') }
            }
            DiffMethods.DiffMode.SIDE_BY_SIDE -> result.diff.sideBySideRows.forEach { row ->
                append(row.sourceLine ?: "").append(" | ").append(row.targetLine ?: "").append('\n')
            }
        }
        if (result.diff.truncated) append("# diff truncated; omitted_hunks=").append(result.diff.hunksOmitted).append('\n')
        trimTrailingNewline(this)
    }

    private fun compactStability(result: CheckAnchorStability.StabilityResult): String = buildString {
        append(result.summary.entries.joinToString(" ") { "${it.key}=${it.value}" })
        result.results.forEach { entry ->
            append('\n').append(entry["apk"]).append(' ').append(entry["status"])
            entry["target"]?.let { append(" target=").append(it) }
            append(" matches=").append(entry["match_count"])
        }
    }

    private fun compactDryRunResult(result: DryRunFingerprint.Result): String = buildString {
        append(result.apk).append(' ').append(result.cardinality).append(" matches=").append(result.matchCount)
        result.matches.forEach { match ->
            append('\n').append("  ").append(match.classDescriptor).append("->").append(match.methodSignature)
        }
        result.diagnostics?.summary?.let { append('\n').append("  ").append(it) }
    }

    private fun compactDryRunTable(results: List<DryRunFingerprint.Result>): String = buildString {
        append("APK\tCARDINALITY\tMATCHES\n")
        results.forEach { result ->
            append(result.apk).append('\t')
                .append(result.cardinality).append('\t')
                .append(result.matchCount).append('\n')
        }
        trimTrailingNewline(this)
    }

    private fun compactVerification(result: VerifyBytecode.MethodResult): String = buildString {
        append(result.classDescriptor).append("->").append(result.methodSignature)
            .append(": ").append(result.status.name)
        if (result.diagnostics.isNotEmpty()) {
            append('\n')
            result.diagnostics.forEach { issue ->
                append("  ").append(issue.severity).append(": ").append(issue.message)
                issue.codeOffset?.let { append(" @ offset 0x").append(it.toString(16)) }
                append('\n')
            }
        }
        trimTrailingNewline(this)
    }

    private fun compactVerification(result: VerifyBytecode.ClassResult): String = buildString {
        append(result.classDescriptor).append(": ").append(result.status.name)
            .append(" methods=").append(result.methods.size)
        result.methods.forEach { method ->
            append('\n').append("  ").append(method.methodSignature).append(": ").append(method.status.name)
            (method.diagnostics.firstOrNull { it.severity == "error" } ?: method.diagnostics.firstOrNull())?.let { diagnostic ->
                append(" — ").append(diagnostic.code).append(": ").append(diagnostic.message)
            }
        }
        if (result.skippedMethods > 0) append('\n').append("  skipped=").append(result.skippedMethods)
        trimTrailingNewline(this)
    }

    private fun compactVerification(result: VerifyBytecode.DiffResult): String = buildString {
        if (result.status == VerifyBytecode.Status.INVALID) {
            append("FAILED: ").append(result.invalidMethodsCount).append(" invalid method(s) found across ")
                .append(result.sourceApk).append(" -> ").append(result.targetApk)
                .append(" (").append(result.modifiedMethodsCount).append(" modified methods: ")
                .append(result.invalidMethodsCount).append(" invalid, ")
                .append(result.inconclusiveMethodsCount).append(" inconclusive, ")
                .append(result.validMethodsCount).append(" valid):\n")
            result.invalidMethods.take(32).forEach { method ->
                append("  ").append(method.classDescriptor).append("->").append(method.methodSignature)
                    .append(": ").append(method.status.name).append('\n')
                method.diagnostics.take(5).forEach { diag ->
                    append("    ").append(diag.severity).append(": ").append(diag.message)
                    diag.codeOffset?.let { append(" @ offset 0x").append(it.toString(16)) }
                    append('\n')
                }
            }
            if (result.invalidMethods.size > 32) {
                append("  ... and ").append(result.invalidMethods.size - 32).append(" more invalid method(s)\n")
            }
        } else {
            append("Verified ").append(result.modifiedMethodsCount).append(" modified method(s) across ")
                .append(result.sourceApk).append(" -> ").append(result.targetApk)
                .append(": ").append(result.status.name)
                .append(" (").append(result.validMethodsCount).append(" valid, ")
                .append(result.inconclusiveMethodsCount).append(" inconclusive, 0 invalid)")
            if (result.inconclusiveMethodsCount > 0 && result.sampleMethods.any { it.status == VerifyBytecode.Status.INCONCLUSIVE }) {
                append('\n')
                result.sampleMethods.filter { it.status == VerifyBytecode.Status.INCONCLUSIVE }.take(10).forEach { method ->
                    append("  ").append(method.classDescriptor).append("->").append(method.methodSignature)
                        .append(": INCONCLUSIVE")
                    method.diagnostics.firstOrNull()?.let { diag ->
                        append(" — ").append(diag.code).append(": ").append(diag.message)
                    }
                    append('\n')
                }
                if (result.inconclusiveMethodsCount > 10) {
                    append("  ... and ").append(result.inconclusiveMethodsCount - 10).append(" more inconclusive methods\n")
                }
            }
        }
        trimTrailingNewline(this)
    }


    private fun compactRegisterAnalysis(structured: Map<String, Any?>): String = buildString {
        val method = structured["method"] as? Map<*, *>
        if (method != null) {
            append("# method ").append(method["class"]).append("->").append(method["signature"])
            append(" registers=").append(method["total_registers"])
                .append(" params=").append(method["parameter_registers"])
                .append(" locals=").append(method["local_registers"])
            val receiver = method["receiver"] as? Map<*, *>
            receiver?.let {
                append('\n').append("# receiver: ")
                    .append(it["name"]).append(" = v").append(it["register"])
                    .append(" (").append(it["descriptor"]).append(')')
            }
            val parameters = method["parameters"] as? List<*>
            parameters?.let { values ->
                values.take(MAX_COMPACT_REGISTER_LIST).forEach { value ->
                    val parameter = value as? Map<*, *> ?: return@forEach
                    append('\n').append("# param: ")
                        .append(parameter["name"]).append(" = v").append(parameter["register"])
                        .append(" (").append(parameter["descriptor"])
                        .append(if (parameter["is_wide"] == true) ", wide" else "")
                        .append(if (parameter["is_4bit"] == true) ", 4-bit" else ", >4-bit")
                        .append(if (parameter["is_8bit"] == true) ", 8-bit" else ", >8-bit")
                        .append(')')
                }
                if (values.size > MAX_COMPACT_REGISTER_LIST) {
                    append('\n').append("# params: ... (")
                        .append(values.size - MAX_COMPACT_REGISTER_LIST)
                        .append(" more omitted)")
                }
            }
        }
        val diagnostics = structured["diagnostics"] as? Map<*, *>
        val safeScratch = diagnostics?.get("safe_scratch_registers") as? List<*>
        if (safeScratch != null) {
            append('\n').append("# safe_scratch: ")
                .append(formatCompactRegisters(safeScratch))
        }
        val warnings = diagnostics?.get("safety_warnings") as? List<*>
        warnings?.let { values ->
            values.take(MAX_COMPACT_REGISTER_LIST).forEach { append('\n').append("WARNING: ").append(it) }
            if (values.size > MAX_COMPACT_REGISTER_LIST) {
                append('\n').append("WARNING: ... (")
                    .append(values.size - MAX_COMPACT_REGISTER_LIST)
                    .append(" more warnings omitted)")
            }
        }
        val defaults = structured["kotlin_defaults"] as? Map<*, *>
        if (defaults?.get("is_compose_method") == true) append('\n').append("KOTLIN_COMPOSE")
        val target = structured["target_param_analysis"] as? Map<*, *>
        target?.let {
            append('\n').append("# target_param=").append(it["index"]).append(" register=v").append(it["register"])
            append(" descriptor=").append(it["descriptor"])
            val recipe = it["injection_recipe"] as? Map<*, *>
            recipe?.let { injection ->
                append('\n').append("# additional_registers=")
                    .append(injection["recommended_register_expansion"] ?: 0)
                append('\n').append("# injection_recipe:")
                injection["suggested_smali"]?.toString()?.split('\n')?.let { lines ->
                    lines.take(MAX_COMPACT_REGISTER_LIST).forEach { line ->
                        append('\n').append("  ").append(line)
                    }
                    if (lines.size > MAX_COMPACT_REGISTER_LIST) {
                        append('\n').append("  ... (")
                            .append(lines.size - MAX_COMPACT_REGISTER_LIST)
                            .append(" more recipe lines omitted)")
                    }
                }
                injection["warning"]?.let { warning -> append('\n').append("WARNING: ").append(warning) }
            }
        }
    }

    private fun formatCompactRegisters(values: List<*>): String {
        val shown = values.take(MAX_COMPACT_REGISTER_LIST).joinToString(", ") { "v$it" }
        return if (values.size > MAX_COMPACT_REGISTER_LIST) {
            "$shown, ... (${values.size - MAX_COMPACT_REGISTER_LIST} more)"
        } else {
            shown.ifEmpty { "none" }
        }
    }

    private fun compactDataClass(result: IntrospectDataClass.Result): String = buildString {
        append("# ").append(result.classDescriptor).append("->").append(result.methodSignature)
        result.fields.forEach { field ->
            append('\n').append(field.label).append(" -> ")
                .append(field.definingClass).append("->").append(field.fieldName).append(':').append(field.fieldType)
                .append(" [").append(field.opcode).append(']')
        }
        if (result.unmappedLabels.isNotEmpty()) {
            append('\n').append("unmapped: ").append(result.unmappedLabels.joinToString(", "))
        }
    }

    private fun encodeSuccess(id: JsonNode?, format: WireFormat, result: DispatchResult): String {
        if (format == WireFormat.COMPACT) {
            return if (result.compact.isEmpty()) "OK 200" else "OK 200\n${result.compact}"
        }
        return mapper.writeValueAsString(
            jsonEnvelope(id, ok = true, status = 200, result = result.structured, error = null),
        )
    }

    private fun encodeFailure(id: JsonNode?, format: WireFormat, failure: FailureInfo): String {
        if (format == WireFormat.COMPACT) {
            return buildString {
                append("ERR ").append(failure.status).append(' ').append(failure.code).append(": ").append(failure.message)
                if (failure.recovery.isNotBlank()) append("\n").append(failure.recovery)
            }
        }
        return mapper.writeValueAsString(
            jsonEnvelope(
                id,
                ok = false,
                status = failure.status,
                result = null,
                error = linkedMapOf(
                    "code" to failure.code,
                    "message" to failure.message,
                    "recovery" to failure.recovery,
                    "retryable" to failure.retryable,
                    "diagnostics" to failure.diagnostics,
                ),
            ),
        )
    }

    private fun jsonEnvelope(
        id: JsonNode?,
        ok: Boolean,
        status: Int,
        result: Any?,
        error: Any?,
    ): Map<String, Any?> = linkedMapOf(
        "id" to (id ?: NullNode.getInstance()),
        "ok" to ok,
        "status" to status,
        "result" to result,
        "error" to error,
    )

    private fun classifyFailure(error: Throwable): FailureInfo = when (error) {
        is DaemonFailure -> FailureInfo(error.code, error.message ?: error.code, error.recovery, error.status, false, error.diagnostics)
        is DexAnalysisFailure -> FailureInfo(error.code, error.message, error.recovery, 400, error.retryable, error.diagnostics)
        is DiffMethods.ToolFailure -> FailureInfo(error.code, error.message, error.recovery, 400, error.retryable, error.diagnostics)
        is JsonProcessingException -> FailureInfo("INVALID_JSON", "Request is not valid JSON: ${safeMessage(error)}", "Send exactly one JSON object per line.", 400, false, null)
        is IllegalArgumentException -> FailureInfo("INVALID_ARGUMENT", safeMessage(error), "Correct the command arguments and retry.", 400, false, null)
        else -> {
            logger.error("Unhandled daemon request failure [{}]", error.javaClass.simpleName)
            FailureInfo("INTERNAL_ERROR", "Request failed unexpectedly: ${safeMessage(error)}", "Retry the request; if it persists, inspect the daemon log.", 500, false, null)
        }
    }

    private fun canonicalCommand(command: String): String = when (command.lowercase(Locale.ROOT).replace('-', '_')) {
        "search_classes" -> "search_classes"
        "inspect_class" -> "inspect_class"
        "inspect_method" -> "inspect_method"
        "verify_hook" -> "verify_hook"
        "stack" -> "stack"
        "enum", "inspect_enum" -> "enum"
        "trace_arg" -> "trace_arg"
        "ctor_fields" -> "ctor_fields"
        "grep_insns" -> "grep_insns"
        "diff", "diff_methods" -> "diff_methods"
        "search_anchors", "anchors" -> "search_anchors"
        "find_references", "xref" -> "find_references"
        "check_anchor_stability", "check_stability" -> "check_anchor_stability"
        "dry_run_fingerprint", "dry_run" -> "dry_run_fingerprint"
        "analyze_registers", "registers" -> "analyze_registers"
        "verify_method" -> "verify_method"
        "verify_class" -> "verify_class"
        "introspect_data_class", "data_class" -> "introspect_data_class"
        "resolve_resource", "res" -> "resolve_resource"
        "search_color", "color" -> "search_color"
        else -> command.lowercase(Locale.ROOT).replace('-', '_')
    }

    private fun classDescriptorArgument(args: Arguments): String =
        normalizeClassDescriptor(args.requiredString("class_descriptor", "class", "descriptor"))

    private fun requiredApk(args: Arguments): String =
        normalizeApk(args.requiredString("apk"))

    private fun normalizeApk(apk: String): String =
        apkPathResolver.normalize(apk).toString()

    private fun splitMethodArguments(
        args: Arguments,
        defaultMethod: String? = null,
        methodKeys: Array<String> = arrayOf("method_signature", "method"),
    ): MethodParts {
        val classValue = args.optionalString("class_descriptor", "class")
        val rawMethod = args.optionalString(*methodKeys)
            ?: defaultMethod
            ?: throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "method_signature or method must be provided.",
                recovery = "Provide a method name or a full Lclass;->method(args)return descriptor.",
            )
        val separator = rawMethod.indexOf("->")
        return if (separator > 0) {
            val embeddedClass = normalizeClassDescriptor(rawMethod.substring(0, separator))
            val signature = rawMethod.substring(separator + 2)
            if (classValue != null && normalizeClassDescriptor(classValue) != embeddedClass) {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "class_descriptor and method's defining class disagree.",
                    recovery = "Use one consistent class descriptor.",
                )
            }
            MethodParts(embeddedClass, signature)
        } else if (separator == 0) {
            MethodParts(
                normalizeClassDescriptor(
                    classValue ?: throw DaemonFailure(
                        code = "INVALID_ARGUMENT",
                        message = "class_descriptor is required for a ->method signature.",
                        recovery = "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                    ),
                ),
                rawMethod.substring(2),
            )
        } else if (classValue == null) {
            val openParen = rawMethod.indexOf('(')
            val methodPrefix = if (openParen > 0) rawMethod.substring(0, openParen) else ""
            val dot = methodPrefix.lastIndexOf('.')
            if (dot > 0) {
                MethodParts(
                    normalizeClassDescriptor(methodPrefix.substring(0, dot)),
                    methodPrefix.substring(dot + 1) + rawMethod.substring(openParen),
                )
            } else {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "class_descriptor is required when method is not fully qualified.",
                    recovery = "Provide class_descriptor or use Lclass;->method or Lclass;->method(args)return syntax.",
                )
            }
        } else {
            MethodParts(normalizeClassDescriptor(classValue), rawMethod.removePrefix("->"))
        }
    }

    private fun normalizeFullMethodDescriptor(value: String, fallbackClass: String?): String {
        val separator = value.indexOf("->")
        return if (separator > 0) {
            "${normalizeClassDescriptor(value.substring(0, separator))}->${value.substring(separator + 2)}"
        } else if (separator == 0) {
            val classDescriptor = fallbackClass ?: throw DaemonFailure(
                code = "INVALID_ARGUMENT",
                message = "A defining class is required for a ->method descriptor.",
                recovery = "Use Lclass;->method(args)return syntax or provide the defining class.",
            )
            "$classDescriptor->${value.substring(2)}"
        } else if (fallbackClass != null) {
            "$fallbackClass->${value.removePrefix("->")}"
        } else {
            val openParen = value.indexOf('(')
            val methodPrefix = if (openParen > 0) value.substring(0, openParen) else ""
            val dot = methodPrefix.lastIndexOf('.')
            if (dot <= 0) {
                throw DaemonFailure(
                    code = "INVALID_ARGUMENT",
                    message = "A full method descriptor is required.",
                    recovery = "Use Lclass;->method(args)return syntax or provide the defining class.",
                )
            }
            "${normalizeClassDescriptor(methodPrefix.substring(0, dot))}->" +
                methodPrefix.substring(dot + 1) + value.substring(openParen)
        }
    }

    private fun normalizeClassDescriptor(value: String): String {
        val trimmed = value.trim()
        if (trimmed.startsWith("L") && trimmed.endsWith(";")) {
            return trimmed.replace('.', '/')
        }
        if (trimmed.startsWith("L")) return "$trimmed;".replace('.', '/')
        if (trimmed.endsWith(";")) return "L${trimmed.dropLast(1).replace('.', '/')};"
        return "L${trimmed.replace('.', '/')};"
    }

    /** Dry-run fingerprints intentionally accept class prefixes such as Lcom/example/. */
    private fun normalizeClassSelector(value: String): String {
        val trimmed = value.trim()
        return if (trimmed.startsWith("L") && !trimmed.endsWith(";")) {
            trimmed.replace('.', '/')
        } else {
            normalizeClassDescriptor(trimmed)
        }
    }

    private fun normalizeTypeDescriptor(value: String): String {
        val trimmed = value.trim()
        if (trimmed.length == 1 && trimmed[0] in "VZBSCIJFD") return trimmed
        if (trimmed == "*" || trimmed == "?") return trimmed
        if (trimmed == "L" || (trimmed.startsWith("L") && !trimmed.endsWith(";"))) {
            return trimmed.replace('.', '/')
        }
        return if (trimmed.startsWith("[")) {
            trimmed.replace('.', '/')
        } else if (trimmed.startsWith("L") || trimmed.endsWith(";")) {
            normalizeClassDescriptor(trimmed)
        } else {
            trimmed
        }
    }

    private fun parseAnchorKind(value: String): SearchAnchors.Kind = when (value.lowercase(Locale.ROOT)) {
        "string" -> SearchAnchors.Kind.STRING
        "type" -> SearchAnchors.Kind.TYPE
        "method" -> SearchAnchors.Kind.METHOD
        "integer", "resource_id", "id" -> SearchAnchors.Kind.INTEGER
        else -> throw DaemonFailure(
            code = "INVALID_ARGUMENT",
            message = "kind must be string, type, method, or integer.",
            recovery = "Use one of string, type, method, or integer.",
        )
    }

    private inline fun <reified T : Enum<T>> parseEnum(value: String?, default: T): T {
        if (value == null) return default
        val normalized = value.lowercase(Locale.ROOT).replace('-', '_')
        return enumValues<T>().firstOrNull {
            it.name.lowercase(Locale.ROOT) == normalized
        } ?: throw DaemonFailure(
            code = "INVALID_ARGUMENT",
            message = "Invalid ${T::class.simpleName} value '$value'.",
            recovery = "Use one of: ${enumValues<T>().joinToString { it.name.lowercase(Locale.ROOT) }}.",
        )
    }

    private fun mapOptionalString(map: Map<*, *>, name: String): String? {
        if (!map.containsKey(name) || map[name] == null) return null
        return map[name] as? String ?: throw DaemonFailure(
            code = "INVALID_ARGUMENT",
            message = "$name must be a string when provided.",
            recovery = "Correct the filter property type and retry.",
        )
    }

    private fun trimTrailingNewline(builder: StringBuilder) {
        if (builder.endsWith("\n")) builder.setLength(builder.length - 1)
    }

    private fun safeMessage(error: Throwable): String =
        error.message?.take(MAX_DIAGNOSTIC_LENGTH)?.ifEmpty { error.javaClass.simpleName }
            ?: error.javaClass.simpleName

    private fun closeQuietly(channel: SocketChannel) {
        try {
            channel.close()
        } catch (_: IOException) {
            // Best effort during shutdown.
        }
    }

    private fun closeQuietly(channel: ServerSocketChannel) {
        try {
            channel.close()
        } catch (_: IOException) {
            // Best effort during shutdown.
        }
    }

    private fun closeQuietly(channel: FileChannel?) {
        try {
            channel?.close()
        } catch (_: IOException) {
            // Best effort during shutdown.
        }
    }

    private data class ParsedRequest(
        val id: JsonNode?,
        val command: String,
        val arguments: Map<String, Any?>,
        val format: WireFormat,
    )

    private data class DispatchResult(
        val structured: Any?,
        val compact: String,
        val shutdown: Boolean = false,
    )

    private data class WireResponse(val payload: String, val shutdown: Boolean)

    private data class FailureInfo(
        val code: String,
        val message: String,
        val recovery: String,
        val status: Int,
        val retryable: Boolean,
        val diagnostics: Map<String, Any?>?,
    )

    private data class MethodParts(val classDescriptor: String, val signature: String)

    private enum class WireFormat { COMPACT, JSON }

    private class DaemonFailure(
        val code: String,
        override val message: String,
        val recovery: String,
        val diagnostics: Map<String, Any?>? = null,
        val status: Int = 400,
    ) : RuntimeException(message)

    private class WireLimitException(
        val code: String,
        override val message: String,
        val recovery: String,
        val status: Int,
    ) : IOException(message)

    private class Arguments(private val values: Map<String, Any?>) {
        fun asMutableMap(): MutableMap<String, Any?> = LinkedHashMap(values)

        fun contains(name: String): Boolean = values.containsKey(name)

        fun forApk(apk: String): Arguments = asMutableMap().let { singleApk ->
            singleApk.remove("apks")
            singleApk["apk"] = apk
            Arguments(singleApk)
        }

        fun requiredString(vararg names: String): String {
            val found = names.firstOrNull(values::containsKey)
                ?: throw invalid("${names.first()} must be provided.")
            val value = values[found]
            if (value !is String || value.isBlank()) throw invalid("$found must be a non-empty string.")
            return value
        }

        fun optionalString(vararg names: String): String? {
            val found = names.firstOrNull(values::containsKey) ?: return null
            val value = values[found] ?: return null
            if (value !is String) throw invalid("$found must be a string when provided.")
            if (value.isBlank()) throw invalid("$found must be non-empty when provided.")
            return value
        }

        fun optionalStringOrNumber(vararg names: String): String? {
            val found = names.firstOrNull(values::containsKey) ?: return null
            val value = values[found] ?: return null
            return when (value) {
                is String -> value.ifBlank { throw invalid("$found must be non-empty when provided.") }
                is Number -> value.toString()
                else -> throw invalid("$found must be a string or number when provided.")
            }
        }

        fun optionalInt(name: String): Int? = if (values.containsKey(name) && values[name] != null) int(name, 0, required = true) else null

        fun int(name: String, default: Int, required: Boolean = false): Int {
            if (!values.containsKey(name)) {
                if (required) throw invalid("$name must be provided.")
                return default
            }
            val value = values[name]
            if (value == null) {
                if (required) throw invalid("$name must be an integer.")
                return default
            }
            val parsed = when (value) {
                is Byte, is Short, is Int, is Long, is BigInteger -> value.toString().toLongOrNull()
                is BigDecimal -> value.toLongExactOrNull()
                is Number -> value.toString().toLongOrNull()
                is String -> value.toLongOrNull()
                else -> null
            } ?: throw invalid("$name must be an integer.")
            return parsed.toIntOrNull() ?: throw invalid("$name is outside the supported integer range.")
        }

        fun long(name: String, default: Long): Long = when (val value = values[name]) {
            null -> default
            is Byte, is Short, is Int, is Long -> (value as Number).toLong()
            is String -> value.toLongOrNull()
            else -> null
        } ?: throw invalid("$name must be a 64-bit integer.")

        fun boolean(name: String, default: Boolean): Boolean {
            if (!values.containsKey(name) || values[name] == null) return default
            return values[name] as? Boolean ?: throw invalid("$name must be a boolean.")
        }

        fun rawList(name: String, allowNull: Boolean = true): List<Any?> {
            if (!values.containsKey(name) || values[name] == null) return emptyList()
            val value = values[name]
            if (value !is List<*>) throw invalid("$name must be an array.")
            if (!allowNull && value.any { it == null }) throw invalid("$name must not contain null values.")
            return value
        }

        fun stringList(name: String): List<String> = rawList(name).mapIndexed { index, value ->
            if (value !is String || value.isBlank()) throw invalid("$name[$index] must be a non-empty string.")
            value
        }

        fun optionalStringList(name: String): List<String>? = if (!contains(name) || values[name] == null) {
            null
        } else {
            stringList(name)
        }

        private fun invalid(message: String): Nothing = throw DaemonFailure(
            code = "INVALID_ARGUMENT",
            message = message,
            recovery = "Correct the command arguments and retry.",
        )
    }

    companion object {
        val DEFAULT_IDLE_TIMEOUT: Duration = Duration.ofMinutes(30)
        private const val MAX_REQUEST_LINE_BYTES = 256 * 1024
        private const val MAX_JSON_DEPTH = 32
        private const val MAX_JSON_OBJECT_FIELDS = 128
        private const val MAX_JSON_ARRAY_ITEMS = 256
        private const val MAX_JSON_STRING_CHARS = 16 * 1024
        private const val MAX_JSON_NUMBER_CHARS = 128
        private const val MAX_WORKER_THREADS = 4
        private const val MAX_PENDING_CONNECTIONS = 8
        private const val REQUEST_READ_TIMEOUT_MILLIS = 30_000L
        private const val MAX_BATCH_APKS = 10
        private const val MAX_DIAGNOSTIC_LENGTH = 500
        private const val MAX_COMPACT_REGISTER_LIST = 64
        private const val MAX_RESPONSE_BYTES = 64 * 1024 * 1024
        private const val MAX_RESPONSE_CHARS = (MAX_RESPONSE_BYTES - 1) / 4

        @JvmStatic
        fun socketPathFor(userName: String?): Path {
            val safeUser = userName?.trim()?.takeIf { it.isNotEmpty() && !it.contains('/') && !it.contains('\\') }
            return try {
                if (safeUser == null) Path.of("/tmp/dexscope.sock") else Path.of("/tmp/dexscope-$safeUser.sock")
            } catch (_: RuntimeException) {
                Path.of("/tmp/dexscope.sock")
            }
        }

    }
}

private fun resolveSocketPath(configured: Path): Path {
    val candidate = configured.toAbsolutePath().normalize()
    var current = candidate.root ?: throw IOException("daemon socket path must be absolute")
    val parts = candidate.iterator().asSequence().toList()
    for ((index, part) in parts.withIndex()) {
        current = current.resolve(part)
        if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
            return parts.drop(index + 1).fold(current) { parent, next -> parent.resolve(next) }.normalize()
        }
        if (Files.isSymbolicLink(current)) {
            if (!trustedSystemAlias(current)) throw IOException("daemon socket path may not use a user-controlled symlink: $current")
        }
    }
    return current
}

private fun trustedSystemAlias(alias: Path): Boolean {
    if (!Files.isSymbolicLink(alias) || alias.parent != alias.root) return false
    return try {
        val target = alias.toRealPath()
        if (!Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) return false
        val aliasOwner = Files.getOwner(alias, LinkOption.NOFOLLOW_LINKS).name
        val targetOwner = Files.getOwner(target, LinkOption.NOFOLLOW_LINKS).name
        val rootPermissions = Files.getPosixFilePermissions(alias.root, LinkOption.NOFOLLOW_LINKS)
        aliasOwner == "root" && targetOwner == "root" &&
            PosixFilePermission.GROUP_WRITE !in rootPermissions &&
            PosixFilePermission.OTHERS_WRITE !in rootPermissions
    } catch (_: UnsupportedOperationException) {
        false
    } catch (_: IOException) {
        false
    }
}

private fun defaultSocketPath(): Path = try {
    System.getenv("DEXSCOPE_SOCKET")?.takeIf { it.isNotBlank() }?.let { Path.of(it) }
        ?: DaemonServer.socketPathFor(System.getProperty("user.name"))
} catch (_: SecurityException) {
    DaemonServer.socketPathFor(null)
}

private fun namedThreadFactory(prefix: String, sequence: AtomicInteger): ThreadFactory = ThreadFactory { runnable ->
    Thread(runnable, "$prefix-${sequence.incrementAndGet()}").apply {
        isDaemon = false
    }
}

private fun BigDecimal.toLongExactOrNull(): Long? = try {
    longValueExact()
} catch (_: ArithmeticException) {
    null
}

private fun Long.toIntOrNull(): Int? = if (this in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) toInt() else null
