package bg.openwallet.androidwallet

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

enum class PoaEpochKind { INITIAL, DAILY }
enum class PoaLeg { SVC_ATTEST_C_NONCE, SVC_WP_WIA_KA, SVC_PID_TOKEN_REFRESH, SVC_PID_DERIVATION_GRANT, SVC_ATTEST_CREDENTIAL, SVC_STATUS_RETIREMENT }
enum class PoaExchangeOutcome { SUCCESS, AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS, AMBIGUOUS_AFTER_SEND }
enum class PoaEpochState { RUNNING, WAITING_NONCE_RESTART, WAITING_AMBIGUITY_RECOVERY, WAITING_RETIREMENT_BARRIER, COMMITTED, TERMINATED }
enum class PoolEntryState { AVAILABLE, RESERVED, CONSUMING, CONSUMED }

data class PoaTargetKey(val ordinal: Int, val jkt: String)

data class PoaExchange(
    val leg: PoaLeg,
    val epochId: String,
    val runId: String,
    val dedicatedFamilyDpopJkt: String,
    val orderedTargetKeys: List<PoaTargetKey>,
    val remainingSeconds: Long,
    val requestBody: ByteArray,
    val responseBody: ByteArray,
    val bindingDigest: String,
)

/**
 * `targetKeyCount` is LIVE INVENTORY: how many target keys the epoch still
 * holds. Retirement and teardown are supposed to drive it to zero.
 *
 * `requestedCredentialCount` and `issuedCredentialCount` are the ISSUANCE
 * OPERATION's own facts - how many credentials this epoch asked for, and how
 * many it had actually issued. They are latched by the producer when the
 * operation states them and cleanup never rewrites them, so the two kinds of
 * number deliberately diverge once the keys are destroyed. Both are plain
 * counts: no key, thumbprint, ordinal or per-credential mechanic is retained
 * by them.
 */
data class PoaEpochSnapshot(
    val state: PoaEpochState,
    val nextLeg: PoaLeg?,
    val normalConnectionCount: Int,
    val recoveryConnectionCount: Int,
    val invalidNonceRestartCount: Int,
    val targetKeyCount: Int,
    val requestedCredentialCount: Int,
    val issuedCredentialCount: Int,
)

object ProofOfAgeContract {
    const val CONTRACT_ID = "CTR-026"
    const val STATUS_CONTRACT_ID = "CTR-010"
    const val KEY_COUNT = 30
    const val MAX_INVALID_NONCE_RESTARTS = 1
    const val DAILY_DRAINING_BARRIER_SECONDS = 120L
    const val BATCH_REQUEST_BYTES = 65_536
    const val BATCH_RESPONSE_BYTES = 1_048_576
    val initialLegs = listOf(
        PoaLeg.SVC_ATTEST_C_NONCE,
        PoaLeg.SVC_WP_WIA_KA,
        PoaLeg.SVC_PID_TOKEN_REFRESH,
        PoaLeg.SVC_PID_DERIVATION_GRANT,
        PoaLeg.SVC_ATTEST_CREDENTIAL,
    )
    val dailyLegs = initialLegs + PoaLeg.SVC_STATUS_RETIREMENT
    val initialRemainingTimeGates = listOf(150L, 120L, 90L, 60L, 30L)
    val dailyRemainingTimeGates = listOf(300L, 270L, 240L, 210L, 180L, 30L)
}

class ProofOfAgeEpochClient(
    private val kind: PoaEpochKind,
    private val epochId: String,
    private val runId: String,
    private val ordinaryDpopJkt: String,
    private val dedicatedFamilyDpopJkt: String,
    initialTargetKeys: List<PoaTargetKey>,
    initialTargetKeyMaterial: EphemeralProtocolSecrets,
    startRemainingSeconds: Long,
) {
    private var keys = emptyList<PoaTargetKey>()
    // The issuance operation's own numbers, kept apart from `keys` on purpose:
    // `keys` is inventory that retirement and teardown destroy, while these two
    // record what this epoch asked for and what it had already issued. Nothing
    // outside the producer can set them - there is no caller-supplied count.
    private var requestedCredentialKeys = 0
    private var issuedCredentialKeys = 0
    private var targetKeyMaterial: EphemeralProtocolSecrets? = initialTargetKeyMaterial
    private var retiredTargetJkts = emptySet<String>()
    private var legIndex = 0
    private var normalConnections = 0
    private var recoveryConnections = 0
    private var restartCount = 0
    private var recoveryMode = false
    private var ambiguousRequest: ByteArray? = null
    private var committedAmbiguousResponse: ByteArray? = null
    private var cutoverAt: Long? = null
    var state: PoaEpochState = PoaEpochState.RUNNING
        private set

    init {
        terminalValidation { requireId128(epochId, "PoA epoch_id") }
        terminalValidation { requireId128(runId, "run_id") }
        terminalValidation { requireChallenge256(ordinaryDpopJkt, "ordinary DPoP JKT") }
        terminalValidation { requireChallenge256(dedicatedFamilyDpopJkt, "dedicated PoA DPoP JKT") }
        terminalRequire(ordinaryDpopJkt != dedicatedFamilyDpopJkt) { "PoA requires a dedicated DPoP family key" }
        keys = validateKeys(initialTargetKeys)
        // The validated operation input, latched once the keys are accepted.
        requestedCredentialKeys = keys.size
        terminalRequire(initialTargetKeyMaterial.retainedMaterialCount() == ProofOfAgeContract.KEY_COUNT) {
            "PoA epoch must own exactly 30 target private keys"
        }
        val worstCase = if (kind == PoaEpochKind.INITIAL) 150L else 300L
        terminalRequire(startRemainingSeconds > worstCase) { "insufficient teardown time to start PoA epoch" }
    }

    fun submit(exchange: PoaExchange, outcome: PoaExchangeOutcome, monotonicNow: Long = 0) {
        terminalRequire(state == PoaEpochState.RUNNING || state == PoaEpochState.WAITING_RETIREMENT_BARRIER) {
            "PoA epoch is not runnable"
        }
        terminalRequire(legIndex in legs().indices) { "PoA epoch has no remaining leg" }
        val expectedLeg = legs()[legIndex]
        terminalRequire(exchange.leg == expectedLeg) { "PoA exchange order violation" }
        validateExchange(exchange)
        val gate = gates()[legIndex]
        terminalRequire(exchange.remainingSeconds >= gate) { "insufficient teardown time for PoA leg" }
        if (expectedLeg == PoaLeg.SVC_STATUS_RETIREMENT) {
            val barrierStart = cutoverAt ?: terminalFailure("retirement has no cutover")
            terminalRequire(monotonicNow == barrierStart + ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS) {
                "retirement must occur at exact cutover plus 120 seconds"
            }
        }
        if (recoveryMode) recoveryConnections++ else normalConnections++

        when (outcome) {
            PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS -> {
                terminalRequire(expectedLeg == PoaLeg.SVC_ATTEST_CREDENTIAL) {
                    "invalid_nonce recovery applies only to Credential Endpoint"
                }
                if (restartCount >= ProofOfAgeContract.MAX_INVALID_NONCE_RESTARTS) {
                    terminalFailure("second PoA invalid_nonce terminates epoch")
                }
                retireTargetKeys()
                state = PoaEpochState.WAITING_NONCE_RESTART
                return
            }
            PoaExchangeOutcome.AMBIGUOUS_AFTER_SEND -> {
                terminalRequire(expectedLeg == PoaLeg.SVC_ATTEST_CREDENTIAL) {
                    "only credential ambiguity has byte recovery"
                }
                ambiguousRequest = exchange.requestBody.copyOf()
                state = PoaEpochState.WAITING_AMBIGUITY_RECOVERY
                return
            }
            PoaExchangeOutcome.SUCCESS -> Unit
        }
        legIndex++
        if (expectedLeg == PoaLeg.SVC_ATTEST_CREDENTIAL && kind == PoaEpochKind.DAILY) {
            cutoverAt = monotonicNow
            state = PoaEpochState.WAITING_RETIREMENT_BARRIER
        }
        if (legIndex == legs().size) commitEpoch()
        else if (state != PoaEpochState.WAITING_RETIREMENT_BARRIER) state = PoaEpochState.RUNNING
    }

    fun restartAfterInvalidNonce(
        newTargetKeys: List<PoaTargetKey>,
        newTargetKeyMaterial: EphemeralProtocolSecrets,
        remainingSeconds: Long,
    ) {
        try {
            terminalRequire(state == PoaEpochState.WAITING_NONCE_RESTART) {
                "no authenticated invalid_nonce restart pending"
            }
            if (restartCount >= ProofOfAgeContract.MAX_INVALID_NONCE_RESTARTS) {
                terminalFailure("second PoA invalid_nonce terminates epoch")
            }
            val replacement = validateKeys(newTargetKeys)
            terminalRequire(newTargetKeyMaterial.retainedMaterialCount() == ProofOfAgeContract.KEY_COUNT) {
                "PoA nonce restart must own exactly 30 replacement private keys"
            }
            terminalRequire(replacement.map(PoaTargetKey::jkt).toSet().intersect(retiredTargetJkts).isEmpty()) {
                "PoA nonce restart reused old target key material"
            }
            val required = if (kind == PoaEpochKind.INITIAL) 150L else 300L
            terminalRequire(remainingSeconds >= required) { "insufficient teardown time for full PoA nonce restart" }
            keys = replacement
            // A restart re-states the SAME operation with fresh key material,
            // so the requested count is re-latched from the replacement rather
            // than reset. A restart is only reachable before the batch commits,
            // so nothing already issued can be reached from here.
            requestedCredentialKeys = replacement.size
            targetKeyMaterial = newTargetKeyMaterial
            retiredTargetJkts = emptySet()
            restartCount++
            recoveryMode = true
            legIndex = 0
            state = PoaEpochState.RUNNING
        } catch (error: RuntimeException) {
            newTargetKeyMaterial.destroy()
            throw error
        }
    }

    fun recoverAmbiguousBatch(originalRequest: ByteArray, committedResponse: ByteArray, monotonicNow: Long = 0): ByteArray {
        terminalRequire(state == PoaEpochState.WAITING_AMBIGUITY_RECOVERY || committedAmbiguousResponse != null) {
            "no ambiguous PoA batch to recover"
        }
        val expectedRequest = ambiguousRequest ?: terminalFailure("missing durable ambiguous request")
        terminalRequire(originalRequest.contentEquals(expectedRequest)) { "PoA ambiguity retry changed request bytes" }
        terminalRequire(originalRequest.size == ProofOfAgeContract.BATCH_REQUEST_BYTES) { "wrong PoA recovery request size" }
        terminalRequire(committedResponse.size == ProofOfAgeContract.BATCH_RESPONSE_BYTES) { "wrong PoA recovery response size" }
        val prior = committedAmbiguousResponse
        if (prior != null) {
            terminalRequire(prior.contentEquals(committedResponse)) { "PoA ambiguity retry changed committed response bytes" }
            return prior.copyOf()
        }
        committedAmbiguousResponse = committedResponse.copyOf()
        recoveryConnections++
        legIndex++
        if (kind == PoaEpochKind.INITIAL) {
            commitEpoch()
        } else {
            cutoverAt = monotonicNow
            state = PoaEpochState.WAITING_RETIREMENT_BARRIER
        }
        return committedResponse.copyOf()
    }

    fun snapshot(): PoaEpochSnapshot = PoaEpochSnapshot(
        state,
        if (state == PoaEpochState.COMMITTED || state == PoaEpochState.TERMINATED) null else legs().getOrNull(legIndex),
        normalConnections,
        recoveryConnections,
        restartCount,
        keys.size,
        requestedCredentialKeys,
        issuedCredentialKeys,
    )

    /**
     * The epoch commits the whole batch it asked for, so the issued count
     * becomes the requested count at exactly this point and never moves again.
     * Cleanup afterwards destroys key material and live inventory; it does not
     * un-issue credentials this epoch had already issued.
     */
    private fun commitEpoch() {
        issuedCredentialKeys = requestedCredentialKeys
        state = PoaEpochState.COMMITTED
    }

    internal fun failClosed() {
        terminate()
    }

    fun terminate() {
        targetKeyMaterial?.destroy()
        targetKeyMaterial = null
        keys = emptyList()
        ambiguousRequest?.fill(0)
        ambiguousRequest = null
        committedAmbiguousResponse?.fill(0)
        committedAmbiguousResponse = null
        state = PoaEpochState.TERMINATED
    }

    private fun validateExchange(exchange: PoaExchange) {
        terminalRequire(exchange.epochId == epochId && exchange.runId == runId) { "PoA epoch/run binding mismatch" }
        terminalRequire(exchange.dedicatedFamilyDpopJkt == dedicatedFamilyDpopJkt) { "PoA exchange used wrong DPoP family key" }
        terminalRequire(exchange.orderedTargetKeys == keys) { "PoA ordered target-key set mismatch" }
        terminalValidation { requireDigest(exchange.bindingDigest, "PoA exchange binding") }
        if (exchange.leg == PoaLeg.SVC_ATTEST_CREDENTIAL) {
            terminalRequire(exchange.requestBody.size == ProofOfAgeContract.BATCH_REQUEST_BYTES) {
                "PoA batch request must be 65536 bytes"
            }
            terminalRequire(exchange.responseBody.size == ProofOfAgeContract.BATCH_RESPONSE_BYTES) {
                "PoA batch response must be 1048576 bytes"
            }
        }
    }

    private fun validateKeys(candidate: List<PoaTargetKey>): List<PoaTargetKey> {
        terminalRequire(candidate.size == ProofOfAgeContract.KEY_COUNT) { "PoA batch requires exactly 30 keys" }
        terminalRequire(candidate.map(PoaTargetKey::ordinal) == (0 until ProofOfAgeContract.KEY_COUNT).toList()) {
            "PoA keys must be ordered 0..29"
        }
        candidate.forEach { terminalValidation { requireChallenge256(it.jkt, "PoA key JKT") } }
        terminalRequire(candidate.map(PoaTargetKey::jkt).distinct().size == ProofOfAgeContract.KEY_COUNT) {
            "PoA target keys must be distinct"
        }
        return candidate.toList()
    }

    /**
     * Destroys the target key material and empties the live inventory. It
     * deliberately leaves `requestedCredentialKeys` and `issuedCredentialKeys`
     * alone: a request that was really made, and credentials that were really
     * issued, remain facts after their keys are gone. The same holds for
     * [terminate].
     */
    private fun retireTargetKeys() {
        retiredTargetJkts = keys.map(PoaTargetKey::jkt).toSet()
        targetKeyMaterial?.destroy()
        targetKeyMaterial = null
        keys = emptyList()
    }

    private fun terminalRequire(condition: Boolean, message: () -> String) {
        if (!condition) terminalFailure(message())
    }

    private fun terminalValidation(validation: () -> Unit) {
        try {
            validation()
        } catch (error: IllegalArgumentException) {
            failClosed()
            throw error
        }
    }

    private fun terminalFailure(message: String): Nothing {
        failClosed()
        throw IllegalStateException(message)
    }

    private fun legs() = if (kind == PoaEpochKind.INITIAL) ProofOfAgeContract.initialLegs else ProofOfAgeContract.dailyLegs
    private fun gates() = if (kind == PoaEpochKind.INITIAL) ProofOfAgeContract.initialRemainingTimeGates else ProofOfAgeContract.dailyRemainingTimeGates
}

data class PoaGeneration(
    val generationId: Long,
    val statusReferences: List<String>,
    val entries: MutableMap<Int, PoolEntryState>,
)

data class PoaRetirementBinding(
    val predecessorGenerationId: Long,
    val successorGenerationId: Long,
    val orderedStatusReferences: List<String>,
    val targetStatus: String,
    val familyDpopJkt: String,
    val receiptDigest: String,
    val responseBytes: ByteArray,
)

data class PoaGenerationSnapshot(
    val activeGenerationId: Long,
    val drainingGenerationId: Long?,
    val selectableGenerationCount: Int,
    val retirementConfirmed: Boolean,
)

class ProofOfAgeGenerationStore(
    initial: PoaGeneration,
    private val remoteJournal: PoaRemoteConsumptionJournal? = null,
) {
    private var active = validateGeneration(initial)
    private var draining: PoaGeneration? = null
    private var cutoverAt = 0L
    private var retirementResponse: ByteArray? = null
    private var committedRetirement: PoaRetirementBinding? = null

    @Synchronized
    fun cutover(successor: PoaGeneration, monotonicNow: Long) {
        require(draining == null) { "prior generation retirement still pending" }
        val staged = validateGeneration(successor)
        require(staged.generationId == active.generationId + 1) { "generation IDs must be monotonic" }
        val predecessor = active
        active = staged
        draining = predecessor
        cutoverAt = monotonicNow
        retirementResponse = null
        committedRetirement = null
    }

    @Synchronized
    fun reserve(ordinal: Int) {
        require(active.entries[ordinal] == PoolEntryState.AVAILABLE) { "credential is not available" }
        active.entries[ordinal] = PoolEntryState.RESERVED
    }

    @Synchronized
    fun cancelBeforeConsuming(ordinal: Int) {
        require(active.entries[ordinal] == PoolEntryState.RESERVED) { "only reserved credential can be released" }
        active.entries[ordinal] = PoolEntryState.AVAILABLE
    }

    @Synchronized
    fun beginConsuming(ordinal: Int) {
        require(active.entries[ordinal] == PoolEntryState.RESERVED) { "credential is not reserved" }
        commitConsuming(active, ordinal)
    }

    @Synchronized
    fun crashRecovery(ordinal: Int) {
        require(active.entries[ordinal] == PoolEntryState.CONSUMING) { "crash recovery requires consuming state" }
        active.entries[ordinal] = PoolEntryState.CONSUMED
    }

    @Synchronized
    fun retirePrior(binding: PoaRetirementBinding, monotonicNow: Long): ByteArray {
        val priorBinding = committedRetirement
        val priorResponse = retirementResponse
        if (priorBinding != null && priorResponse != null) {
            require(binding.sameRetirementAs(priorBinding)) { "retirement replay changed committed binding" }
            return priorResponse.copyOf()
        }
        val predecessor = requireNotNull(draining) { "no draining generation" }
        require(monotonicNow == cutoverAt + ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS) { "wrong retirement barrier" }
        require(binding.predecessorGenerationId == predecessor.generationId && binding.successorGenerationId == active.generationId) {
            "retirement generation binding mismatch"
        }
        require(binding.orderedStatusReferences == predecessor.statusReferences && binding.orderedStatusReferences.size == ProofOfAgeContract.KEY_COUNT) {
            "retirement must bind all 30 predecessor status references"
        }
        require(binding.targetStatus == "INVALID") { "retirement target must be INVALID" }
        requireChallenge256(binding.familyDpopJkt, "retirement family DPoP JKT")
        requireDigest(binding.receiptDigest, "retirement receipt")
        require(binding.responseBytes.size == 32_768) { "retirement response must be 32768 bytes" }
        require(predecessor.entries.values.none { it == PoolEntryState.RESERVED || it == PoolEntryState.CONSUMING }) {
            "old generation has nonterminal leases"
        }
        predecessor.entries.replaceAll { _, _ -> PoolEntryState.CONSUMED }
        committedRetirement = binding.copy(
            orderedStatusReferences = binding.orderedStatusReferences.toList(),
            responseBytes = binding.responseBytes.copyOf(),
        )
        retirementResponse = binding.responseBytes.copyOf()
        draining = null
        return binding.responseBytes.copyOf()
    }

    @Synchronized
    fun snapshot() = PoaGenerationSnapshot(active.generationId, draining?.generationId, 1, committedRetirement != null)

    @Synchronized
    internal fun reserveRemote(expectedGenerationId: Long, ordinal: Int): Long {
        requireNotNull(remoteJournal) { "remote proof requires a durable consumption journal" }
        require(active.generationId == expectedGenerationId) { "wrong proof generation" }
        require(!remoteJournal.wasConsuming(expectedGenerationId, ordinal)) { "credential is already spent" }
        reserve(ordinal)
        return active.generationId
    }

    @Synchronized
    internal fun cancelRemote(generationId: Long, ordinal: Int) {
        val generation = generation(generationId)
        check(generation.entries[ordinal] == PoolEntryState.RESERVED)
        generation.entries[ordinal] = if (generation === active) PoolEntryState.AVAILABLE else PoolEntryState.CONSUMED
    }

    @Synchronized
    internal fun beginRemote(generationId: Long, ordinal: Int) {
        val generation = generation(generationId)
        check(generation.entries[ordinal] == PoolEntryState.RESERVED)
        commitConsuming(generation, ordinal)
    }

    private fun commitConsuming(generation: PoaGeneration, ordinal: Int) {
        generation.entries[ordinal] = PoolEntryState.CONSUMING
        try {
            remoteJournal?.commitConsuming(generation.generationId, ordinal)
        } catch (failure: Throwable) {
            // A failed write can still have committed a marker.
            generation.entries[ordinal] = PoolEntryState.CONSUMED
            throw failure
        }
    }

    @Synchronized
    internal fun finishRemote(generationId: Long, ordinal: Int) {
        val generation = generation(generationId)
        check(generation.entries[ordinal] == PoolEntryState.CONSUMING)
        generation.entries[ordinal] = PoolEntryState.CONSUMED
    }

    private fun generation(generationId: Long): PoaGeneration =
        if (active.generationId == generationId) active
        else requireNotNull(draining?.takeIf { it.generationId == generationId })

    private fun validateGeneration(generation: PoaGeneration): PoaGeneration {
        require(generation.generationId > 0) { "generation ID must be positive" }
        require(generation.statusReferences.size == ProofOfAgeContract.KEY_COUNT) { "generation requires 30 status references" }
        require(generation.statusReferences.distinct().size == ProofOfAgeContract.KEY_COUNT) { "status references must be distinct" }
        require(generation.entries.keys.toList().sorted() == (0 until ProofOfAgeContract.KEY_COUNT).toList()) { "generation requires ordinals 0..29" }
        val entries = generation.entries.toMutableMap()
        remoteJournal?.let { journal ->
            entries.replaceAll { ordinal, state ->
                if (journal.wasConsuming(generation.generationId, ordinal) || state == PoolEntryState.CONSUMING) {
                    PoolEntryState.CONSUMED
                } else state
            }
        }
        return generation.copy(statusReferences = generation.statusReferences.toList(), entries = entries)
    }
}

private fun PoaRetirementBinding.sameRetirementAs(other: PoaRetirementBinding): Boolean =
    predecessorGenerationId == other.predecessorGenerationId &&
        successorGenerationId == other.successorGenerationId &&
        orderedStatusReferences == other.orderedStatusReferences &&
        targetStatus == other.targetStatus &&
        familyDpopJkt == other.familyDpopJkt &&
        receiptDigest == other.receiptDigest &&
        responseBytes.contentEquals(other.responseBytes)

object BgowPadV1 {
    private val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)

    fun encode(inner: ByteArray, exactSize: Int, padding: ByteArray): ByteArray {
        require(exactSize >= 12 + inner.size) { "padded envelope is too small" }
        require(padding.size == exactSize - 12 - inner.size) { "wrong padding length" }
        return ByteBuffer.allocate(exactSize).put(magic).putInt(inner.size).put(inner).put(padding).array()
    }

    fun decode(envelope: ByteArray, exactSize: Int): ByteArray {
        require(envelope.size == exactSize) { "wrong padded envelope size" }
        val buffer = ByteBuffer.wrap(envelope)
        val actualMagic = ByteArray(8).also(buffer::get)
        require(actualMagic.contentEquals(magic)) { "wrong padded envelope magic" }
        val length = buffer.int
        require(length >= 0 && length <= envelope.size - 12) { "wrong padded inner length" }
        return ByteArray(length).also(buffer::get)
    }
}
