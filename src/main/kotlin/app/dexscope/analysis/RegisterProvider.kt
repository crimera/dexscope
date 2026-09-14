package app.dexscope.analysis

/**
 * The small part of a decoded instruction observed by the register provider.
 *
 * The register lists and the optional write register are already expressed in
 * the same terms as the provider's instruction model. In particular, callers must
 * not add the second word of a wide value to [registersUsed].
 */
data class ProviderInsn(
    val isReturnOrThrow: Boolean = false,
    val isSwitch: Boolean = false,
    val isGoto: Boolean = false,
    val isConditional: Boolean = false,
    val branchOffsetCodeUnits: Int = 0,
    val codeUnits: Int = 1,
    val registersUsed: List<Int> = emptyList(),
    val writeRegister: Int? = null,
    val isPayload: Boolean = false,
)

data class RegisterProviderException(
    val type: String,
    val message: String,
) {
    fun toMap(): Map<String, Any?> = linkedMapOf(
        "type" to type,
        "message" to message,
    )
}

data class RegisterProviderPop(
    val api: String = "getFreeRegister4Bit",
    val register: Int?,
    val accepted: Boolean,
    val exception: RegisterProviderException? = null,
) {
    val exceptionType: String?
        get() = exception?.type

    val exceptionMessage: String?
        get() = exception?.message

    fun toMap(): Map<String, Any?> = linkedMapOf<String, Any?>(
        "api" to api,
        "register" to register,
        "accepted" to accepted,
    ).also { result ->
        exception?.let { result["exception"] = it.toMap() }
    }
}

/**
 * The observable provider result.  [candidateQueue] is the queue immediately
 * after construction; [allocatedRegisters] records candidates removed by the
 * simulated calls, including a high register removed just before a 4-bit
 * rejection.
 */
data class RegisterProviderResult(
    val requestedCount: Int,
    val candidateQueue: List<Int>,
    val pops: List<RegisterProviderPop>,
    val allocatedRegisters: List<Int>,
    val threshold4bitCount: Int,
    val constructorStatus: String,
    val directException: RegisterProviderException?,
    val status: String,
) {
    /** The construction-time exception, when construction did not succeed. */
    val constructorException: RegisterProviderException?
        get() = if (constructorStatus == CONSTRUCTOR_SUCCESS) null else directException

    /** Short alias for consumers that treat the direct provider error as an exception. */
    val exception: RegisterProviderException?
        get() = directException

    companion object {
        const val CONSTRUCTOR_SUCCESS: String = "SUCCESS"
        const val CONSTRUCTOR_FAILED: String = "FAILED"
        const val STATUS_SUCCESS: String = "SUCCESS"
        const val STATUS_CONSTRUCTOR_FAILED: String = "CONSTRUCTOR_FAILED"
        const val STATUS_ALLOCATION_FAILED: String = "ALLOCATION_FAILED"
    }
}

/**
 * A dexlib-free register-allocation compatibility provider.
 */
object RegisterProvider {
    private const val FOUR_BIT_LIMIT = 16
    private const val GET_FREE_REGISTER = "getFreeRegister"
    private const val GET_FREE_REGISTER_4_BIT = "getFreeRegister4Bit"

    fun emulate(
        registerCount: Int,
        insns: List<ProviderInsn>,
        startIndex: Int,
        requestedCount: Int,
        excludeRegisters: List<Int>,
        // Callers with a decoded Method pass method.toString() so failures can
        // identify the method without exposing any filesystem path.
        methodLabel: String = "",
    ): RegisterProviderResult {
        val validationFailure = validate(startIndex, requestedCount, insns.size)
        if (validationFailure != null) {
            return failedConstructionResult(requestedCount, validationFailure)
        }

        return try {
            val offsetArray = buildOffsetArray(insns)
            val search = Search(
                registerCount = registerCount,
                insns = insns,
                requestedCount = requestedCount,
                offsetArray = offsetArray,
                methodLabel = methodLabel,
            )
            val discovered = search.scan(
                startIndex = startIndex,
                currentDepth = 0,
                usedRegisters = LinkedHashSet(excludeRegisters),
            )
            if (discovered.isEmpty()) {
                throw IllegalArgumentException(
                    "Could not find a free register from startIndex: " +
                        "$startIndex excluding: $excludeRegisters",
                )
            }

            val candidateQueue = stableFourBitFirst(discovered)
            val allocation = simulateFourBitPops(candidateQueue, requestedCount)
            RegisterProviderResult(
                requestedCount = requestedCount,
                candidateQueue = candidateQueue,
                pops = allocation.pops,
                allocatedRegisters = allocation.allocatedRegisters,
                threshold4bitCount = candidateQueue.count { it < FOUR_BIT_LIMIT },
                constructorStatus = RegisterProviderResult.CONSTRUCTOR_SUCCESS,
                directException = allocation.directException,
                status = if (allocation.directException == null) {
                    RegisterProviderResult.STATUS_SUCCESS
                } else {
                    RegisterProviderResult.STATUS_ALLOCATION_FAILED
                },
            )
        } catch (failure: RuntimeException) {
            failedConstructionResult(requestedCount, failure.toProviderException())
        }
    }

    private fun validate(
        startIndex: Int,
        requestedCount: Int,
        instructionCount: Int,
    ): RegisterProviderException? {
        return when {
            startIndex !in 0 until instructionCount ->
                IllegalStateException(
                    "startIndex out of bounds: $startIndex methodInstructionCount: $instructionCount",
                ).toProviderException()

            requestedCount <= 0 ->
                IllegalStateException(
                    "numberOfFreeRegistersNeeded must be greater than zero: $requestedCount",
                ).toProviderException()

            else -> null
        }
    }

    private fun failedConstructionResult(
        requestedCount: Int,
        failure: RegisterProviderException,
    ): RegisterProviderResult = RegisterProviderResult(
        requestedCount = requestedCount,
        candidateQueue = emptyList(),
        pops = emptyList(),
        allocatedRegisters = emptyList(),
        threshold4bitCount = 0,
        constructorStatus = RegisterProviderResult.CONSTRUCTOR_FAILED,
        directException = failure,
        status = RegisterProviderResult.STATUS_CONSTRUCTOR_FAILED,
    )

    /**
     * The offset array gives payload entries no offset and does not add
     * their size to the running code-unit offset.
     */
    private fun buildOffsetArray(insns: List<ProviderInsn>): IntArray {
        val offsets = IntArray(insns.size) { -1 }
        var currentOffset = 0
        insns.forEachIndexed { index, instruction ->
            if (!instruction.isPayload) {
                offsets[index] = currentOffset
                currentOffset += if (instruction.codeUnits > 0) instruction.codeUnits else 1
            }
        }
        return offsets
    }

    private fun stableFourBitFirst(discovered: List<Int>): List<Int> =
        discovered.filter { it < FOUR_BIT_LIMIT } + discovered.filter { it >= FOUR_BIT_LIMIT }

    private data class Allocation(
        val pops: List<RegisterProviderPop>,
        val allocatedRegisters: List<Int>,
        val directException: RegisterProviderException?,
    )

    /**
     * Keep the existing 4-bit simulation API, but route it through the raw
     * getFreeRegister deque operation first.  The 4-bit check is deliberately
     * applied only after that operation has removed and allocated the value.
     */
    private fun simulateFourBitPops(
        candidateQueue: List<Int>,
        requestedCount: Int,
    ): Allocation = simulateFreeRegisterPops(
        candidateQueue = candidateQueue,
        requestedCount = requestedCount,
        api = GET_FREE_REGISTER_4_BIT,
        checkFourBit = true,
    )

    /** Simulate the unbounded getFreeRegister() deque API. */
    private fun simulateFreeRegisterPops(
        candidateQueue: List<Int>,
        requestedCount: Int,
        api: String = GET_FREE_REGISTER,
        checkFourBit: Boolean = false,
    ): Allocation {
        val remaining = ArrayDeque(candidateQueue)
        val pops = mutableListOf<RegisterProviderPop>()
        val allocatedRegisters = mutableListOf<Int>()
        var directException: RegisterProviderException? = null

        for (callIndex in 0 until requestedCount) {
            val register = try {
                getFreeRegister(remaining, allocatedRegisters)
            } catch (failure: IllegalStateException) {
                val providerFailure = failure.toProviderException()
                pops += RegisterProviderPop(
                    api = api,
                    register = null,
                    accepted = false,
                    exception = providerFailure,
                )
                directException = providerFailure
                break
            }

            if (checkFourBit && register >= FOUR_BIT_LIMIT) {
                val failure = IllegalStateException(
                    "Lowest free register is: $register",
                ).toProviderException()
                pops += RegisterProviderPop(
                    api = api,
                    register = register,
                    accepted = false,
                    exception = failure,
                )
                directException = failure
                break
            }

            pops += RegisterProviderPop(
                api = api,
                register = register,
                accepted = true,
            )
        }

        return Allocation(
            pops = pops,
            allocatedRegisters = allocatedRegisters,
            directException = directException,
        )
    }

    /** The provider's unbounded deque pop, including allocation before return. */
    private fun getFreeRegister(
        remaining: ArrayDeque<Int>,
        allocatedRegisters: MutableList<Int>,
    ): Int {
        if (remaining.isEmpty()) {
            throw IllegalStateException("No free registers available")
        }
        val register = remaining.removeFirst()
        allocatedRegisters += register
        return register
    }

    private class Search(
        private val registerCount: Int,
        private val insns: List<ProviderInsn>,
        private val requestedCount: Int,
        private val offsetArray: IntArray,
        private val methodLabel: String,
    ) {
        /** The compatibility cache is mutable and keyed only by instruction index. */
        private val foundFreeRegistersAtIndex = mutableMapOf<Int, LinkedHashSet<Int>>()

        fun scan(
            startIndex: Int,
            currentDepth: Int,
            usedRegisters: Set<Int>,
        ): List<Int> {
            check(startIndex >= 0 && startIndex < insns.size) {
                "startIndex out of bounds: $startIndex methodInstructionCount: ${insns.size}"
            }
            check(requestedCount > 0) {
                "numberOfFreeRegistersNeeded must be greater than zero: $requestedCount"
            }

            if (foundFreeRegistersAtIndex.containsKey(startIndex)) {
                val cachedResult = LinkedHashSet<Int>()
                for (register in foundFreeRegistersAtIndex.getValue(startIndex)) {
                    if (register !in usedRegisters) {
                        cachedResult += register
                    }
                }
                return cachedResult.toList()
            }

            val freeRegisters = LinkedHashSet<Int>()
            foundFreeRegistersAtIndex[startIndex] = freeRegisters
            val usedRegistersForPath = LinkedHashSet(usedRegisters)

            for (index in startIndex until insns.size) {
                val instruction = insns[index]
                val instructionRegisters = instruction.registersUsed
                val writeRegister = instruction.writeRegister

                if (
                    writeRegister != null &&
                    writeRegister !in usedRegistersForPath &&
                    instructionRegisters.count { it == writeRegister } <= 1
                ) {
                    freeRegisters.add(writeRegister)
                    if (
                        currentDepth == 0 &&
                        freeRegisters.count { it < FOUR_BIT_LIMIT } >= requestedCount
                    ) {
                        return freeRegisters.toList()
                    }
                }

                usedRegistersForPath.addAll(instructionRegisters)

                if (instruction.isReturnOrThrow) {
                    for (register in 0 until registerCount) {
                        if (register !in usedRegistersForPath) {
                            freeRegisters += register
                        }
                    }
                    return freeRegisters.toList()
                }

                if (instruction.isSwitch) {
                    return freeRegisters.toList()
                }

                if (instruction.isGoto) {
                    val targetIndex = resolveBranchTarget(index)
                    return merge(
                        freeRegisters,
                        scan(targetIndex, currentDepth, LinkedHashSet(usedRegistersForPath)),
                    )
                }

                if (instruction.isConditional) {
                    val targetIndex = resolveBranchTarget(index)
                    val branchFreeRegisters = scan(
                        startIndex = targetIndex,
                        currentDepth = currentDepth + 1,
                        usedRegisters = LinkedHashSet(usedRegistersForPath),
                    )
                    val fallThroughFreeRegisters = scan(
                        startIndex = index + 1,
                        currentDepth = currentDepth + 1,
                        usedRegisters = LinkedHashSet(usedRegistersForPath),
                    )
                    val intersection = LinkedHashSet<Int>()
                    for (register in branchFreeRegisters) {
                        if (register in fallThroughFreeRegisters) {
                            intersection.add(register)
                        }
                    }
                    return merge(freeRegisters, intersection)
                }
            }

            throw IllegalArgumentException(
                "Start index is outside normal control flow: $startIndex",
            )
        }

        private fun resolveBranchTarget(index: Int): Int {
            check(index > 0 && index < offsetArray.size) {
                "Invalid index: $index"
            }

            val targetOffset = offsetArray[index] + insns[index].branchOffsetCodeUnits
            return insns.indices.firstOrNull { candidateIndex ->
                !insns[candidateIndex].isPayload && offsetArray[candidateIndex] == targetOffset
            } ?: throw IllegalArgumentException(
                "Could not find exact instruction offset for method: " +
                    "$methodLabel at offset: $targetOffset. Please file a bug report",
            )
        }

        private fun merge(first: Collection<Int>, second: Collection<Int>): List<Int> {
            val merged = LinkedHashSet<Int>()
            merged.addAll(first)
            merged.addAll(second)
            return merged.toList()
        }
    }

    private fun RuntimeException.toProviderException(): RegisterProviderException =
        RegisterProviderException(
            type = this::class.simpleName ?: "RuntimeException",
            message = message.orEmpty(),
        )
}

/** Returns the nested `register_provider` object described by the register-analysis schema. */
fun RegisterProviderResult.toMap(): Map<String, Any?> {
    val constructor = linkedMapOf<String, Any?>(
        "status" to constructorStatus,
        "candidate_queue" to candidateQueue,
    )
    constructorException?.let { constructor["exception"] = it.toMap() }

    return linkedMapOf(
        "requested_count" to requestedCount,
        "threshold_4bit_count" to threshold4bitCount,
        "constructor" to constructor,
        "pops" to pops.map { it.toMap() },
        "allocated_registers" to allocatedRegisters,
        "status" to status,
    )
}
