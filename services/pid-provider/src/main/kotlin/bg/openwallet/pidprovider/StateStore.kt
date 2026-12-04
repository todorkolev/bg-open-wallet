package bg.openwallet.pidprovider

import bg.openwallet.statusservice.PidStatusLists
import java.security.SecureRandom

import io.r2dbc.spi.Row
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import reactor.core.publisher.Mono
import java.time.Clock
import java.time.Instant

private const val MAX_OUTSTANDING_ISSUER_NONCES = 4096
internal const val MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE = 64
private const val ISSUER_NONCE_PURGE_BATCH = 256
private const val MAX_MEMORY_REPLAY_ADMISSIONS = 16_384
private const val DPOP_REPLAY_PURGE_BATCH = 256

/**
 * Nonce admission bucket for a client address: an exact IPv4 address, or the IPv6 /64 prefix (one
 * subscriber allocation can rotate interface identifiers freely). IPv4-mapped IPv6 collapses to IPv4.
 * Values that are not IP literals (for example "unknown") are kept verbatim.
 */
internal fun normalizedNonceSource(source: String?): String? {
    if (source == null) return null
    val literal = source.substringBefore('%')
    if (literal.isEmpty() || !literal.all { it in "0123456789abcdefABCDEF:." } || ':' !in literal && literal.count { it == '.' } != 3) {
        return source
    }
    val address = try {
        java.net.InetAddress.ofLiteral(literal)
    } catch (_: IllegalArgumentException) {
        return source
    }
    return when (address) {
        is java.net.Inet6Address -> {
            val prefix = address.address.copyOf(16).also { it.fill(0, 8, 16) }
            java.net.InetAddress.getByAddress(prefix).hostAddress + "/64"
        }
        else -> address.hostAddress
    }
}

data class StoredReceipt(
    val issuanceId: String,
    val requestDigest: String,
    val result: ActivationResult,
)

internal enum class PersistenceOutcome {
    APPLIED,
    ISSUANCE_EXISTS,
    ISSUANCE_MISSING,
    WIA_EXISTS,
    NONCE_EXISTS,
    NONCE_CAPACITY,
    NONCE_MISSING,
    NONCE_USED,
    NONCE_EXPIRED,
    ARTIFACT_EXISTS,
    REPLAY_EXISTS,
    PREMISE_EXPIRED,
    ARTIFACT_EXPIRED,
    CHALLENGE_EXPIRED,
    RUN_EXPIRED,
    PREMISE_CHANGED,
    RECEIPT_EXISTS,
    STATUS_OUTBOX_EXISTS,
    STATUS_OUTBOX_MISSING,
    PREDECESSOR_MISSING,
    SNAPSHOT_CHANGED,
    STATUS_INDEX_EXISTS,
}

internal data class CommitPremises(
    val evaluatedAt: Instant,
    val validUntil: Instant? = null,
    val expiryOutcome: PersistenceOutcome = PersistenceOutcome.PREMISE_EXPIRED,
    val replayReservations: List<ReplayReservation> = emptyList(),
    val admissionCutoff: RunAdmissionCutoff? = null,
    val clock: Clock? = null,
)

internal class RunAdmissionCutoff(private val clock: Clock, private val teardown: Instant) {
    fun now(): Instant = clock.instant()
    fun isClosed(): Boolean = !now().isBefore(teardown)
}

internal data class InvalidNoncePremise(
    val nonce: String,
    val artifactDigests: Set<String>,
)

internal data class NegativePremiseReservation(val namespace: String, val value: String) {
    val lockIdentity: String get() = "bgow-pid:$namespace:$value"
}

/** Shared lock identities make absence a held premise across every route that can end it. */
internal object NegativePremiseReservations {
    // PID identity tables and the purge are scoped to one deployment database.
    val admission = listOf(NegativePremiseReservation("run", "admission"))
    private fun artifact(value: String) = NegativePremiseReservation("issuance-artifact", value)
    private fun nonceReservation(value: String) = NegativePremiseReservation("issuer-nonce", value)

    fun credential(nonce: String, artifactDigests: Set<String>): List<NegativePremiseReservation> =
        artifactDigests.sorted().map(::artifact) + nonceReservation(nonce)

    fun invalidNonce(premise: InvalidNoncePremise): List<NegativePremiseReservation> =
        credential(premise.nonce, premise.artifactDigests)

    fun nonceCreation(value: String): List<NegativePremiseReservation> = listOf(nonceReservation(value))
}

internal interface PidPersistence {
    fun create(transaction: Transaction): PersistenceOutcome
    fun createWithWia(transaction: Transaction, premises: CommitPremises): PersistenceOutcome
    fun load(issuanceId: String): Transaction?
    fun allTransactions(): List<Transaction>
    fun findByRequestUri(requestUri: String): Transaction?
    fun findByConsentChallenge(digest: String): Transaction?
    fun findByCode(code: String): Transaction?
    fun findByAccessToken(accessToken: String): Transaction?
    fun findByPoaRefreshTokenDigest(digest: String): Transaction?
    fun findByPoaAccessToken(accessToken: String): Transaction?
    fun reserveStatus(transaction: Transaction, configuration: PidConfiguration, random: SecureRandom): StatusIndexAllocation
    fun reserveBatchStatuses(transaction: Transaction, configuration: PidConfiguration, count: Int, random: SecureRandom): List<StatusIndexAllocation>
    fun statusSlots(runId: String, configuration: PidConfiguration): StatusListSlots
    fun rejectPartial(expected: Transaction): PersistenceOutcome
    fun save(
        transaction: Transaction,
        guards: List<Transaction> = emptyList(),
        premises: CommitPremises? = null,
        invalidNoncePremise: InvalidNoncePremise? = null,
    ): PersistenceOutcome
    fun createNonce(nonce: NonceState, cutoff: RunAdmissionCutoff? = null): PersistenceOutcome
    fun releaseUnusedNonce(value: String)
    fun loadNonce(value: String): NonceState?
    fun createDpopNonce(nonce: String, expiresAt: Instant, now: Instant): Boolean
    fun consumeDpopNonce(nonce: String, now: Instant): Boolean
    fun artifactUsed(digest: String): Boolean
    fun replaySeen(reservation: ReplayReservation): Boolean
    fun commitCredential(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndex: StatusIndexAllocation? = null,
    ): PersistenceOutcome
    fun commitBatchCredentials(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndices: List<StatusIndexAllocation>,
    ): PersistenceOutcome
    fun receipt(idempotencyKey: String): StoredReceipt?
    fun activateAtomically(
        transaction: Transaction,
        predecessor: Transaction?,
        idempotencyKey: String,
        requestDigest: String,
        result: ActivationResult,
        premises: CommitPremises,
    ): PersistenceOutcome
    fun commitStatusDecision(
        transaction: Transaction,
        commitReference: String,
        targetStatus: PairStatus,
        premises: CommitPremises,
    ): PersistenceOutcome
    fun purgeIdentityMaterial(): Int
}

/**
 * The only component that assigns protocol meaning to state conditions. Persistence adapters report
 * named mechanical outcomes and never manufacture a caller-facing refusal from a database failure.
 */
class PidStateStore internal constructor(private val persistence: PidPersistence) {
    fun create(transaction: Transaction) = requireApplied(persistence.create(transaction))
    internal fun createWithWia(transaction: Transaction, premises: CommitPremises) =
        requireApplied(persistence.createWithWia(transaction, premises))
    fun load(issuanceId: String): Transaction? = persistence.load(issuanceId)
    fun allTransactions(): List<Transaction> = persistence.allTransactions()
    fun findByRequestUri(requestUri: String): Transaction? = persistence.findByRequestUri(requestUri)
    internal fun findByConsentChallenge(digest: String): Transaction? = persistence.findByConsentChallenge(digest)
    fun findByCode(code: String): Transaction? = persistence.findByCode(code)
    fun findByAccessToken(accessToken: String): Transaction? = persistence.findByAccessToken(accessToken)
    fun findByPoaRefreshTokenDigest(digest: String): Transaction? = persistence.findByPoaRefreshTokenDigest(digest)
    fun findByPoaAccessToken(accessToken: String): Transaction? = persistence.findByPoaAccessToken(accessToken)
    internal fun reserveStatus(transaction: Transaction, configuration: PidConfiguration, random: SecureRandom): StatusIndexAllocation =
        persistence.reserveStatus(transaction, configuration, random)
    internal fun reserveBatchStatuses(
        transaction: Transaction,
        configuration: PidConfiguration,
        count: Int,
        random: SecureRandom,
    ): List<StatusIndexAllocation> = persistence.reserveBatchStatuses(transaction, configuration, count, random)

    internal fun rejectPartial(expected: Transaction) {
        if (!expected.hasFirstPidLegOnly()) return
        when (val outcome = persistence.rejectPartial(expected)) {
            PersistenceOutcome.APPLIED, PersistenceOutcome.ISSUANCE_MISSING, PersistenceOutcome.SNAPSHOT_CHANGED -> Unit
            else -> refuse(outcome)
        }
    }

    internal fun save(
        transaction: Transaction,
        guards: List<Transaction> = emptyList(),
        premises: CommitPremises? = null,
        invalidNoncePremise: InvalidNoncePremise? = null,
    ) = requireApplied(persistence.save(transaction, guards, premises, invalidNoncePremise))
    fun createNonce(nonce: NonceState) = requireApplied(persistence.createNonce(nonce))
    internal fun releaseUnusedNonce(value: String) = persistence.releaseUnusedNonce(value)
    internal fun createNonce(nonce: NonceState, cutoff: RunAdmissionCutoff) =
        requireApplied(persistence.createNonce(nonce, cutoff))
    fun loadNonce(value: String): NonceState? = persistence.loadNonce(value)
    internal fun createDpopNonce(nonce: String, expiresAt: Instant, now: Instant): Boolean =
        persistence.createDpopNonce(nonce, expiresAt, now)
    internal fun consumeDpopNonce(nonce: String, now: Instant): Boolean =
        persistence.consumeDpopNonce(nonce, now)
    fun receipt(idempotencyKey: String): StoredReceipt? = persistence.receipt(idempotencyKey)
    fun replaySeen(reservation: ReplayReservation): Boolean = persistence.replaySeen(reservation)
    internal fun purgeIdentityMaterial(): Int = persistence.purgeIdentityMaterial()

    /** Key/artifact reuse is deliberately classified before nonce availability. */
    fun requireCredentialReady(nonce: String, artifactDigests: Set<String>): NonceState {
        if (artifactDigests.any(persistence::artifactUsed)) refuse(PersistenceOutcome.ARTIFACT_EXISTS)
        val state = persistence.loadNonce(nonce) ?: refuse(PersistenceOutcome.NONCE_MISSING)
        if (state.used) refuse(PersistenceOutcome.NONCE_USED)
        return state.copy()
    }

    internal fun commitCredential(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndex: StatusIndexAllocation? = null,
    ): Boolean {
        val outcome = persistence.commitCredential(transaction, nonce, artifactDigests, premises, statusIndex)
        if (outcome == PersistenceOutcome.STATUS_INDEX_EXISTS) return false
        requireApplied(outcome)
        return true
    }

    internal fun commitBatchCredentials(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndices: List<StatusIndexAllocation>,
    ): Boolean {
        val outcome = persistence.commitBatchCredentials(transaction, nonce, artifactDigests, premises, statusIndices)
        if (outcome == PersistenceOutcome.STATUS_INDEX_EXISTS) return false
        requireApplied(outcome)
        return true
    }

    internal fun activateAtomically(
        transaction: Transaction,
        predecessor: Transaction?,
        idempotencyKey: String,
        requestDigest: String,
        result: ActivationResult,
        premises: CommitPremises,
    ) = requireApplied(persistence.activateAtomically(transaction, predecessor, idempotencyKey, requestDigest, result, premises))

    internal fun commitStatusDecision(transaction: Transaction, commitReference: String, targetStatus: PairStatus, premises: CommitPremises) =
        requireApplied(persistence.commitStatusDecision(transaction, commitReference, targetStatus, premises))

    private fun requireApplied(outcome: PersistenceOutcome) {
        if (outcome != PersistenceOutcome.APPLIED) refuse(outcome)
    }

    private fun refuse(outcome: PersistenceOutcome): Nothing = throw ProtocolFailure(when (outcome) {
        PersistenceOutcome.WIA_EXISTS -> FailureReason.WIA_REUSE
        PersistenceOutcome.NONCE_MISSING, PersistenceOutcome.NONCE_USED,
        PersistenceOutcome.NONCE_EXPIRED -> FailureReason.INVALID_NONCE
        PersistenceOutcome.ARTIFACT_EXISTS -> FailureReason.KEY_REUSE
        PersistenceOutcome.REPLAY_EXISTS -> FailureReason.REPLAY
        PersistenceOutcome.PREMISE_EXPIRED -> FailureReason.WRONG_TIME
        PersistenceOutcome.ARTIFACT_EXPIRED, PersistenceOutcome.CHALLENGE_EXPIRED,
        PersistenceOutcome.RUN_EXPIRED -> FailureReason.EXPIRED
        PersistenceOutcome.NONCE_CAPACITY -> FailureReason.NONCE_CAPACITY
        PersistenceOutcome.PREMISE_CHANGED -> FailureReason.CONFLICT
        PersistenceOutcome.ISSUANCE_EXISTS, PersistenceOutcome.ISSUANCE_MISSING,
        PersistenceOutcome.NONCE_EXISTS, PersistenceOutcome.RECEIPT_EXISTS,
        PersistenceOutcome.STATUS_OUTBOX_EXISTS, PersistenceOutcome.STATUS_OUTBOX_MISSING,
        PersistenceOutcome.PREDECESSOR_MISSING,
        PersistenceOutcome.SNAPSHOT_CHANGED -> FailureReason.CONFLICT
        PersistenceOutcome.STATUS_INDEX_EXISTS -> error("status-index collision must be retried internally")
        PersistenceOutcome.APPLIED -> error("an applied persistence outcome is not a refusal")
    })
}

internal class MemoryPidPersistence(
    private val nonceCapacity: Int = MAX_OUTSTANDING_ISSUER_NONCES,
    private val maxReplayAdmissions: Int = MAX_MEMORY_REPLAY_ADMISSIONS,
) : PidPersistence {
    private val transactions = linkedMapOf<String, Transaction>()
    private val wias = linkedMapOf<String, String>()
    private val nonces = linkedMapOf<String, NonceState>()
    private val artifacts = linkedSetOf<String>()
    private val replayAdmissions = linkedMapOf<String, Instant>()
    private val receipts = linkedMapOf<String, StoredReceipt>()
    private val statusOutbox = linkedSetOf<String>()
    private data class AssignedStatusList(val number: Int, val indices: MutableSet<Int> = mutableSetOf())

    init {
        require(maxReplayAdmissions > 0)
    }

    private val statusLists = mutableMapOf<Pair<String, PidConfiguration>, AssignedStatusList>()
    private val statusLayouts = mutableMapOf<String, ByteArray>()
    private val statusReservations = mutableMapOf<Pair<String, PidConfiguration>, StatusIndexAllocation>()
    private val statusLayoutRandom = SecureRandom()
    private val sagaIndex = mutableMapOf<SagaLookup, MutableSet<String>>()
    private val dpopNonces = LinkedHashMap<String, Instant>()

    @Synchronized override fun create(transaction: Transaction): PersistenceOutcome {
        if (transactions.containsKey(transaction.issuanceId)) return PersistenceOutcome.ISSUANCE_EXISTS
        persist(transaction.deepCopy())
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun createWithWia(transaction: Transaction, premises: CommitPremises): PersistenceOutcome {
        if (premises.admissionCutoff?.isClosed() == true) return PersistenceOutcome.RUN_EXPIRED
        if (transactions.containsKey(transaction.issuanceId)) return PersistenceOutcome.ISSUANCE_EXISTS
        if (wias.containsKey(transaction.wiaDigest)) return PersistenceOutcome.WIA_EXISTS
        checkPremises(premises)?.let { return it }
        persist(transaction.deepCopy())
        wias[transaction.wiaDigest] = transaction.issuanceId
        commitReplays(premises.replayReservations, premises.clock?.instant() ?: premises.evaluatedAt)
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun load(issuanceId: String): Transaction? = transactions[issuanceId]?.deepCopy()
    @Synchronized override fun allTransactions(): List<Transaction> = transactions.values.map(Transaction::deepCopy)
    @Synchronized override fun findByRequestUri(requestUri: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.REQUEST_URI, artifactDigest(requestUri)))

    @Synchronized override fun findByConsentChallenge(digest: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.BROWSER_CONSENT, digest))

    @Synchronized override fun findByCode(code: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.AUTHORIZATION_CODE, artifactDigest(code)))
    @Synchronized override fun findByAccessToken(accessToken: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.ACCESS, tokenDigest(accessToken)))

    @Synchronized override fun findByPoaRefreshTokenDigest(digest: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.POA_REFRESH, digest))

    @Synchronized override fun findByPoaAccessToken(accessToken: String): Transaction? =
        findByDigest(SagaLookup(LookupKind.POA_ACCESS, tokenDigest(accessToken)))

    private fun findByDigest(key: SagaLookup): Transaction? =
        sagaIndex[key]?.singleOrNull()?.let { transactions.getValue(it).deepCopy() }

    @Synchronized override fun reserveStatus(
        transaction: Transaction,
        configuration: PidConfiguration,
        random: SecureRandom,
    ): StatusIndexAllocation {
        if (transactions[transaction.issuanceId]?.revision != transaction.revision) throw ProtocolFailure(FailureReason.CONFLICT)
        val key = transaction.issuanceId to configuration
        return statusReservations.getOrPut(key) {
            val slots = statusSlots(transaction.runId, configuration)
            val uri = pidStatusUri(transaction.runId, configuration, slots.listNumber)
            val decoys = statusLayouts.getOrPut(uri) {
                PidStatusLists.newLayout(uri, configuration.statusListType, slots.assigned, statusLayoutRandom)
            }
            slots.reserve(transaction, configuration, decoys, random).also { allocation ->
                val namespace = transaction.runId to configuration
                val current = statusLists[namespace]?.takeIf { it.number == slots.listNumber }
                    ?: AssignedStatusList(slots.listNumber).also { statusLists[namespace] = it }
                current.indices.add(allocation.index)
            }
        }
    }

    @Synchronized override fun reserveBatchStatuses(
        transaction: Transaction,
        configuration: PidConfiguration,
        count: Int,
        random: SecureRandom,
    ): List<StatusIndexAllocation> {
        if (transactions[transaction.issuanceId]?.revision != transaction.revision) throw ProtocolFailure(FailureReason.CONFLICT)
        var slots = statusSlots(transaction.runId, configuration)
        var listNumber = slots.listNumber
        val assignedInList = slots.assigned.toMutableSet()
        val chosen = mutableListOf<StatusIndexAllocation>()
        repeat(count) {
            val nextList = openStatusList(listNumber, assignedInList.size)
            if (nextList != listNumber) {
                listNumber = nextList
                assignedInList.clear()
            }
            val uri = pidStatusUri(transaction.runId, configuration, listNumber)
            val decoys = statusLayouts.getOrPut(uri) {
                PidStatusLists.newLayout(uri, configuration.statusListType, assignedInList, statusLayoutRandom)
            }
            val index = PidStatusLists.reserve(uri, configuration.statusListType, decoys, assignedInList, random::nextInt)
            assignedInList.add(index)
            chosen.add(StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration, index, listNumber, reserved = false))
        }
        return chosen
    }

    @Synchronized internal fun statusLayout(uri: String): ByteArray =
        statusLayouts.getValue(uri).copyOf()

    @Synchronized override fun statusSlots(runId: String, configuration: PidConfiguration): StatusListSlots {
        val current = statusLists[runId to configuration] ?: return StatusListSlots(1, emptySet())
        val openList = openStatusList(current.number, current.indices.size)
        return StatusListSlots(openList, if (openList == current.number) current.indices.toSet() else emptySet())
    }

    @Synchronized override fun rejectPartial(expected: Transaction): PersistenceOutcome {
        val current = transactions[expected.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != expected.revision || !current.hasFirstPidLegOnly()) return PersistenceOutcome.SNAPSHOT_CHANGED
        persistNext(current.deepCopy().apply { rejectIssuance() })
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun save(
        transaction: Transaction,
        guards: List<Transaction>,
        premises: CommitPremises?,
        invalidNoncePremise: InvalidNoncePremise?,
    ): PersistenceOutcome {
        val current = transactions[transaction.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != transaction.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        guards.forEach { guard ->
            val guarded = transactions[guard.issuanceId] ?: return PersistenceOutcome.PREDECESSOR_MISSING
            if (guarded.revision != guard.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        }
        invalidNoncePremise?.let { invalid ->
            if (invalid.artifactDigests.any(artifacts::contains)) return PersistenceOutcome.ARTIFACT_EXISTS
            val nonce = nonces[invalid.nonce]
            if (nonce != null && !nonce.used && premises != null && premises.evaluatedAt.isBefore(nonce.expiresAt)) {
                return PersistenceOutcome.PREMISE_CHANGED
            }
        }
        premises?.let { checkPremises(it)?.let { outcome -> return outcome } }
        persistNext(transaction)
        premises?.let { commitReplays(it.replayReservations, it.clock?.instant() ?: it.evaluatedAt) }
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun createNonce(nonce: NonceState, cutoff: RunAdmissionCutoff?): PersistenceOutcome {
        if (cutoff?.isClosed() == true) return PersistenceOutcome.RUN_EXPIRED
        val now = cutoff?.now() ?: Instant.now()
        nonces.values.removeIf { !now.isBefore(it.expiresAt) }
        if (nonces.containsKey(nonce.value)) return PersistenceOutcome.NONCE_EXISTS
        val active = nonces.values.asSequence().filterNot(NonceState::used)
        if (active.count() >= nonceCapacity || (nonce.sourceIp != null &&
                active.count { it.sourceIp == nonce.sourceIp } >= MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE)) {
            return PersistenceOutcome.NONCE_CAPACITY
        }
        nonces[nonce.value] = nonce.copy()
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun releaseUnusedNonce(value: String) {
        if (nonces[value]?.used == false) nonces.remove(value)
    }

    @Synchronized override fun loadNonce(value: String): NonceState? = nonces[value]?.copy()

    @Synchronized override fun createDpopNonce(nonce: String, expiresAt: Instant, now: Instant): Boolean {
        val iterator = dpopNonces.entries.iterator()
        while (iterator.hasNext()) {
            if (!now.isBefore(iterator.next().value)) iterator.remove()
        }
        while (dpopNonces.size >= MAX_OUTSTANDING_ISSUER_NONCES) {
            val eldest = dpopNonces.entries.iterator()
            if (eldest.hasNext()) {
                eldest.next()
                eldest.remove()
            }
        }
        if (dpopNonces.containsKey(nonce)) return false
        dpopNonces[nonce] = expiresAt
        return true
    }

    @Synchronized override fun consumeDpopNonce(nonce: String, now: Instant): Boolean {
        val iterator = dpopNonces.entries.iterator()
        while (iterator.hasNext()) {
            if (!now.isBefore(iterator.next().value)) iterator.remove()
        }
        val expiry = dpopNonces.remove(nonce)
        return expiry != null && now.isBefore(expiry)
    }
    @Synchronized override fun artifactUsed(digest: String): Boolean = digest in artifacts
    @Synchronized override fun replaySeen(reservation: ReplayReservation): Boolean = replayKey(reservation) in replayAdmissions

    @Synchronized override fun commitCredential(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndex: StatusIndexAllocation?,
    ): PersistenceOutcome {
        val namespace = statusIndex?.let { it.runId to it.configuration }
        val currentList = statusLists[namespace]
        if (statusIndex?.reserved == true) {
            if (statusReservations[transaction.issuanceId to statusIndex.configuration] != statusIndex) {
                return PersistenceOutcome.STATUS_INDEX_EXISTS
            }
        } else if (statusIndex != null) {
            val openList = openStatusList(currentList?.number ?: 1, currentList?.indices?.size ?: 0)
            if (statusIndex.listNumber != openList ||
                currentList?.let { it.number == openList && statusIndex.index in it.indices } == true) {
                return PersistenceOutcome.STATUS_INDEX_EXISTS
            }
        }
        if (artifactDigests.any(artifacts::contains)) return PersistenceOutcome.ARTIFACT_EXISTS
        val nonceState = nonces[nonce] ?: return PersistenceOutcome.NONCE_MISSING
        if (nonceState.used) return PersistenceOutcome.NONCE_USED
        if (!premises.evaluatedAt.isBefore(nonceState.expiresAt)) return PersistenceOutcome.NONCE_EXPIRED
        val current = transactions[transaction.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != transaction.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        checkPremises(premises)?.let { return it }
        artifacts.addAll(artifactDigests)
        if (statusIndex != null && !statusIndex.reserved && namespace != null) {
            val assigned = currentList?.takeIf { it.number == statusIndex.listNumber }
                ?: AssignedStatusList(statusIndex.listNumber).also { statusLists[namespace] = it }
            assigned.indices.add(statusIndex.index)
        }
        nonces[nonce] = nonceState.copy(used = true, sourceIp = null)
        persistNext(transaction)
        commitReplays(premises.replayReservations, premises.clock?.instant() ?: premises.evaluatedAt)
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun commitBatchCredentials(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndices: List<StatusIndexAllocation>,
    ): PersistenceOutcome {
        if (statusIndices.isEmpty()) return PersistenceOutcome.STATUS_INDEX_EXISTS
        if (statusIndices.map { it.listUri to it.index }.distinct().size != statusIndices.size) {
            return PersistenceOutcome.STATUS_INDEX_EXISTS
        }
        for (allocation in statusIndices) {
            val namespace = allocation.runId to allocation.configuration
            val currentList = statusLists[namespace]
            if (currentList != null && currentList.number == allocation.listNumber && allocation.index in currentList.indices) {
                return PersistenceOutcome.STATUS_INDEX_EXISTS
            }
            val decoys = statusLayouts[allocation.listUri]
            if (decoys != null && decoys[allocation.index] != 0.toByte()) {
                return PersistenceOutcome.STATUS_INDEX_EXISTS
            }
        }
        if (artifactDigests.any(artifacts::contains)) return PersistenceOutcome.ARTIFACT_EXISTS
        val nonceState = nonces[nonce] ?: return PersistenceOutcome.NONCE_MISSING
        if (nonceState.used) return PersistenceOutcome.NONCE_USED
        if (!premises.evaluatedAt.isBefore(nonceState.expiresAt)) return PersistenceOutcome.NONCE_EXPIRED
        val current = transactions[transaction.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != transaction.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        checkPremises(premises)?.let { return it }
        artifacts.addAll(artifactDigests)
        for (allocation in statusIndices) {
            val namespace = allocation.runId to allocation.configuration
            val assigned = statusLists[namespace]?.takeIf { it.number == allocation.listNumber }
                ?: AssignedStatusList(allocation.listNumber).also { statusLists[namespace] = it }
            assigned.indices.add(allocation.index)
        }
        nonces[nonce] = nonceState.copy(used = true, sourceIp = null)
        persistNext(transaction)
        commitReplays(premises.replayReservations, premises.clock?.instant() ?: premises.evaluatedAt)
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun receipt(idempotencyKey: String): StoredReceipt? = receipts[idempotencyKey]?.let {
        it.copy(result = it.result.copy())
    }

    @Synchronized override fun activateAtomically(
        transaction: Transaction,
        predecessor: Transaction?,
        idempotencyKey: String,
        requestDigest: String,
        result: ActivationResult,
        premises: CommitPremises,
    ): PersistenceOutcome {
        if (receipts.containsKey(idempotencyKey)) return PersistenceOutcome.RECEIPT_EXISTS
        val current = transactions[transaction.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != transaction.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        if (transaction.predecessor != null && (predecessor == null || predecessor.issuanceId != transaction.predecessor)) {
            return PersistenceOutcome.PREDECESSOR_MISSING
        }
        val currentPredecessor = predecessor?.let { transactions[it.issuanceId] }
        if (predecessor != null && currentPredecessor == null) return PersistenceOutcome.PREDECESSOR_MISSING
        if (predecessor != null && currentPredecessor!!.revision != predecessor.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        val statusCommit = transaction.statusOutboxCommit?.takeUnless { transaction.predecessor == null }
        if (transaction.predecessor != null && statusCommit == null) return PersistenceOutcome.STATUS_OUTBOX_MISSING
        if (transaction.reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT) {
            if (statusCommit == null || statusCommit !in statusOutbox || predecessor?.statusDecisionCommit != statusCommit) {
                return PersistenceOutcome.STATUS_OUTBOX_MISSING
            }
        } else if (statusCommit != null && statusCommit in statusOutbox) return PersistenceOutcome.STATUS_OUTBOX_EXISTS
        checkPremises(premises)?.let { return it }
        persistNext(transaction)
        predecessor?.let(::persistNext)
        if (transaction.reissuanceKind != ReissuanceKind.LOST_UNIT_REPLACEMENT) statusCommit?.let(statusOutbox::add)
        receipts[idempotencyKey] = StoredReceipt(transaction.issuanceId, requestDigest, result.copy())
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun commitStatusDecision(
        transaction: Transaction,
        commitReference: String,
        targetStatus: PairStatus,
        premises: CommitPremises,
    ): PersistenceOutcome {
        val current = transactions[transaction.issuanceId] ?: return PersistenceOutcome.ISSUANCE_MISSING
        if (current.revision != transaction.revision) return PersistenceOutcome.SNAPSHOT_CHANGED
        if (commitReference in statusOutbox) return PersistenceOutcome.STATUS_OUTBOX_EXISTS
        checkPremises(premises)?.let { return it }
        persistNext(transaction)
        statusOutbox.add(commitReference)
        return PersistenceOutcome.APPLIED
    }

    @Synchronized override fun purgeIdentityMaterial(): Int {
        val purged = transactions.size
        transactions.clear()
        wias.clear()
        nonces.clear()
        dpopNonces.clear()
        artifacts.clear()
        replayAdmissions.clear()
        receipts.clear()
        statusOutbox.clear()
        statusLists.clear()
        statusReservations.clear()
        sagaIndex.clear()
        return purged
    }

    private fun persistNext(transaction: Transaction) {
        val nextRevision = transaction.revision + 1
        persist(transaction.deepCopy().also { it.revision = nextRevision })
        transaction.revision = nextRevision
    }

    private fun persist(transaction: Transaction) {
        val id = transaction.issuanceId
        val previousKeys = transactions.put(id, transaction)?.sagaLookups().orEmpty()
        val keys = transaction.sagaLookups()
        for (key in previousKeys - keys) {
            val ids = sagaIndex.getValue(key)
            ids.remove(id)
            if (ids.isEmpty()) sagaIndex.remove(key)
        }
        for (key in keys - previousKeys) sagaIndex.getOrPut(key, ::mutableSetOf).add(id)
    }

    private fun checkPremises(premises: CommitPremises): PersistenceOutcome? {
        val now = premises.clock?.instant() ?: premises.evaluatedAt
        replayAdmissions.values.removeIf { !now.isBefore(it) }
        if (premises.validUntil != null && !now.isBefore(premises.validUntil)) return premises.expiryOutcome
        val keys = premises.replayReservations.map(::replayKey)
        if (keys.distinct().size != keys.size || keys.any(replayAdmissions::containsKey)) return PersistenceOutcome.REPLAY_EXISTS
        if (premises.replayReservations.any { !now.isBefore(it.validUntil) }) return PersistenceOutcome.PREMISE_EXPIRED
        if (replayAdmissions.size + keys.size > maxReplayAdmissions) return PersistenceOutcome.NONCE_CAPACITY
        return null
    }

    private fun commitReplays(reservations: List<ReplayReservation>, now: Instant) {
        replayAdmissions.values.removeIf { !now.isBefore(it) }
        reservations.forEach { replayAdmissions[replayKey(it)] = it.retainUntil }
    }

    @Synchronized internal fun replayAdmissionCount(): Int = replayAdmissions.size

    private fun replayKey(reservation: ReplayReservation): String = "${reservation.keyThumbprint}:${reservation.jti}"
}

internal class R2dbcPidPersistence(
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
    private val clock: Clock,
    private val sagaCipher: PidSagaCipher,
    private val nonceCapacity: Int = MAX_OUTSTANDING_ISSUER_NONCES,
) : PidPersistence {
    private class IdentifiedConstraint(val outcome: PersistenceOutcome) : RuntimeException(outcome.name)

    override fun create(transaction: Transaction): PersistenceOutcome = identifiedTransaction {
        insertSaga(transaction).requireOne(PersistenceOutcome.ISSUANCE_EXISTS)
    }

    override fun createWithWia(transaction: Transaction, premises: CommitPremises): PersistenceOutcome = identifiedTransaction {
        lockAdmission(premises.admissionCutoff)
            .then(insertSaga(transaction).requireOne(PersistenceOutcome.ISSUANCE_EXISTS)).then(
            database.sql("INSERT INTO pid_wia_admission(wia_digest,issuance_id,admitted_at) VALUES(:digest,:id,:at) ON CONFLICT (wia_digest) DO NOTHING")
                .bind("digest", transaction.wiaDigest).bind("id", transaction.issuanceId).bind("at", clock.instant())
                .fetch().rowsUpdated().requireOne(PersistenceOutcome.WIA_EXISTS),
        ).then(guardPremises(premises)).then(insertReplays(premises.replayReservations)).then(guardCurrentTime(premises))
    }

    override fun load(issuanceId: String): Transaction? =
        database.sql("SELECT run_id,issuance_id,revision,encrypted_saga FROM pid_issuance_saga WHERE issuance_id=:id")
            .bind("id", issuanceId).map { row, _ -> decodeSaga(row) }.one().block()

    override fun allTransactions(): List<Transaction> =
        database.sql("SELECT run_id,issuance_id,revision,encrypted_saga FROM pid_issuance_saga")
            .map { row, _ -> decodeSaga(row) }.all().collectList().block().orEmpty()

    override fun findByRequestUri(requestUri: String): Transaction? =
        findByDigest("request_uri_digest=:digest", artifactDigest(requestUri))

    override fun findByConsentChallenge(digest: String): Transaction? =
        findByDigest("browser_consent_challenge_digest=:digest", digest)

    override fun findByCode(code: String): Transaction? =
        findByDigest("authorization_code_digest=:digest", artifactDigest(code))
    override fun findByAccessToken(accessToken: String): Transaction? =
        findByDigest("access_token_digest=:digest", tokenDigest(accessToken))

    override fun findByPoaRefreshTokenDigest(digest: String): Transaction? =
        findByDigest("poa_current_refresh_digest=:digest OR poa_previous_refresh_digest=:digest", digest)

    override fun findByPoaAccessToken(accessToken: String): Transaction? =
        findByDigest("poa_access_token_digest=:digest", tokenDigest(accessToken))

    private fun findByDigest(predicate: String, digest: String): Transaction? =
        database.sql("SELECT run_id,issuance_id,revision,encrypted_saga FROM pid_issuance_saga WHERE $predicate LIMIT 2")
            .bind("digest", digest).map { row, _ -> decodeSaga(row) }.all().collectList().block()?.singleOrNull()

    private val statusLayoutRandom = SecureRandom()

    override fun statusSlots(runId: String, configuration: PidConfiguration): StatusListSlots =
        readStatusSlots(runId, configuration).block()!!

    private fun readStatusSlots(runId: String, configuration: PidConfiguration): Mono<StatusListSlots> = database.sql("""
            SELECT list_number,status_index FROM pid_status_index_allocation
            WHERE run_id=:run AND configuration=:configuration AND list_number=($latestListNumber)
        """.trimIndent()).bind("run", runId).bind("configuration", configuration.name)
            .map { row, _ -> (row.get("list_number") as Number).toInt() to (row.get("status_index") as Number).toInt() }
            .all().collectList().map { rows ->
                val latest = rows.firstOrNull()?.first ?: 1
                val openList = openStatusList(latest, rows.size)
                StatusListSlots(openList, if (openList == latest) rows.mapTo(mutableSetOf()) { it.second } else emptySet())
            }

    override fun reserveStatus(
        transaction: Transaction,
        configuration: PidConfiguration,
        random: SecureRandom,
    ): StatusIndexAllocation = try {
        transactions.execute {
            lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
                .then(lockStatusList(transaction.runId, configuration))
                .then(database.sql("""
                    SELECT list_number,status_index FROM pid_status_index_allocation
                    WHERE run_id=:run AND issuance_id=:id AND configuration=:configuration AND NOT credential_committed
                """.trimIndent()).bind("run", transaction.runId).bind("id", transaction.issuanceId)
                    .bind("configuration", configuration.name).map { row, _ ->
                        StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration,
                            (row.get("status_index") as Number).toInt(), (row.get("list_number") as Number).toInt(), reserved = true)
                    }.one())
                .switchIfEmpty(Mono.defer {
                    readStatusSlots(transaction.runId, configuration).flatMap { slots ->
                        val uri = pidStatusUri(transaction.runId, configuration, slots.listNumber)
                        statusLayout(transaction.runId, configuration, uri, slots.assigned).flatMap { decoys ->
                            val allocation = slots.reserve(transaction, configuration, decoys, random)
                            writeStatusAllocation(allocation).thenReturn(allocation)
                        }
                    }
                })
        }.single().block()!!
    } catch (failure: IdentifiedConstraint) {
        if (failure.outcome != PersistenceOutcome.ISSUANCE_MISSING &&
            failure.outcome != PersistenceOutcome.SNAPSHOT_CHANGED &&
            failure.outcome != PersistenceOutcome.STATUS_INDEX_EXISTS
        ) throw failure
        throw ProtocolFailure(FailureReason.CONFLICT)
    }

    override fun reserveBatchStatuses(
        transaction: Transaction,
        configuration: PidConfiguration,
        count: Int,
        random: SecureRandom,
    ): List<StatusIndexAllocation> = try {
        transactions.execute {
            lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
                .then(lockStatusList(transaction.runId, configuration))
                .then(readStatusSlots(transaction.runId, configuration))
                .flatMap { initialSlots ->
                    fun nextAlloc(
                        remaining: Int,
                        listNumber: Int,
                        assigned: MutableSet<Int>,
                        acc: MutableList<StatusIndexAllocation>,
                    ): Mono<List<StatusIndexAllocation>> {
                        if (remaining == 0) return Mono.just(acc)
                        val openList = openStatusList(listNumber, assigned.size)
                        val currentAssigned = if (openList == listNumber) assigned else mutableSetOf()
                        val uri = pidStatusUri(transaction.runId, configuration, openList)
                        return statusLayout(transaction.runId, configuration, uri, currentAssigned).flatMap { decoys ->
                            val index = PidStatusLists.reserve(uri, configuration.statusListType, decoys, currentAssigned, random::nextInt)
                            currentAssigned.add(index)
                            acc.add(StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration, index, openList, reserved = false))
                            nextAlloc(remaining - 1, openList, currentAssigned, acc)
                        }
                    }
                    nextAlloc(count, initialSlots.listNumber, initialSlots.assigned.toMutableSet(), mutableListOf())
                }
        }.single().block()!!
    } catch (failure: IdentifiedConstraint) {
        if (failure.outcome != PersistenceOutcome.ISSUANCE_MISSING &&
            failure.outcome != PersistenceOutcome.SNAPSHOT_CHANGED &&
            failure.outcome != PersistenceOutcome.STATUS_INDEX_EXISTS
        ) throw failure
        throw ProtocolFailure(FailureReason.CONFLICT)
    }

    private fun statusLayout(
        runId: String,
        configuration: PidConfiguration,
        uri: String,
        assigned: Set<Int>,
    ): Mono<ByteArray> = database.sql("SELECT decoys FROM pid_status_list_layout WHERE list_id=:uri")
        .bind("uri", uri).map { row, _ -> checkNotNull(row.get("decoys", ByteArray::class.java)) }.one()
        .switchIfEmpty(Mono.defer {
            val decoys = PidStatusLists.newLayout(uri, configuration.statusListType, assigned, statusLayoutRandom)
            database.sql("""
                INSERT INTO pid_status_list_layout(list_id,run_id,configuration,decoys) VALUES(:uri,:run,:configuration,:decoys)
            """.trimIndent()).bind("uri", uri).bind("run", runId).bind("configuration", configuration.name)
                .bind("decoys", decoys).fetch().rowsUpdated().requireOne(PersistenceOutcome.STATUS_INDEX_EXISTS)
                .thenReturn(decoys)
        })

    override fun rejectPartial(expected: Transaction): PersistenceOutcome = identifiedTransaction {
        database.sql("""
            SELECT run_id,issuance_id,revision,encrypted_saga FROM pid_issuance_saga
            WHERE issuance_id=:id AND revision=:expected AND state='READY_TO_ISSUE' FOR UPDATE
        """.trimIndent()).bind("id", expected.issuanceId).bind("expected", expected.revision)
            .map { row, _ -> decodeSaga(row) }.one()
            .filter(Transaction::hasFirstPidLegOnly)
            .switchIfEmpty(Mono.error(IdentifiedConstraint(PersistenceOutcome.SNAPSHOT_CHANGED)))
            .flatMap { current ->
                current.rejectIssuance()
                updateSaga(current).requireOne(PersistenceOutcome.SNAPSHOT_CHANGED)
                    .then(updatePublicationStatus(current.runId, current.issuanceId, PairStatus.INVALID))
            }
    }

    override fun save(
        transaction: Transaction,
        guards: List<Transaction>,
        premises: CommitPremises?,
        invalidNoncePremise: InvalidNoncePremise?,
    ): PersistenceOutcome {
        val outcome = identifiedTransaction {
            var chain = lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
            guards.forEach { guard -> chain = chain.then(lockSnapshot(guard, PersistenceOutcome.PREDECESSOR_MISSING)) }
            invalidNoncePremise?.let { invalid -> chain = chain.then(assertInvalidNonce(invalid, premises)) }
            premises?.let { commit -> chain = chain.then(guardPremises(commit)).then(insertReplays(commit.replayReservations)) }
            chain.then(updateSaga(transaction, premises).requireOne(premises?.expiryOutcome ?: PersistenceOutcome.SNAPSHOT_CHANGED))
                .let { update ->
                    if (transaction.state == PairState.REJECTED) update.then(updatePublicationStatus(transaction.runId, transaction.issuanceId, PairStatus.INVALID))
                    else update
                }
        }
        if (outcome == PersistenceOutcome.APPLIED) transaction.revision += 1
        return outcome
    }

    override fun createNonce(nonce: NonceState, cutoff: RunAdmissionCutoff?): PersistenceOutcome = transactionOutcome {
        reserve(NegativePremiseReservations.admission)
            .then(reserve(NegativePremiseReservations.nonceCreation(nonce.value)))
            .then(checkAdmissionCutoff(cutoff)).then(Mono.defer {
            val now = cutoff?.now() ?: clock.instant()
            database.sql("""
                WITH expired AS (
                    SELECT nonce FROM pid_issuer_nonce WHERE expires_at <= :now
                    ORDER BY expires_at, nonce LIMIT :batch FOR UPDATE SKIP LOCKED
                )
                DELETE FROM pid_issuer_nonce WHERE nonce IN (SELECT nonce FROM expired)
            """.trimIndent()).bind("now", now).bind("batch", ISSUER_NONCE_PURGE_BATCH).fetch().rowsUpdated().then(
                database.sql("""
                    INSERT INTO pid_issuer_nonce(nonce,expires_at,used,source_ip)
                    SELECT :nonce,:expiry,false,NULLIF(:source, '') WHERE (
                        SELECT count(*) FROM (
                            SELECT 1 FROM pid_issuer_nonce WHERE NOT used AND expires_at > :now LIMIT :capacity
                        ) active
                    ) < :capacity AND (
                        SELECT count(*) FROM (
                            SELECT 1 FROM pid_issuer_nonce WHERE NOT used AND expires_at > :now
                                AND source_ip = NULLIF(:source, '') LIMIT :sourceCapacity
                        ) active_source
                    ) < :sourceCapacity
                    ON CONFLICT (nonce) DO NOTHING
                """.trimIndent()).bind("nonce", nonce.value).bind("expiry", nonce.expiresAt)
                    .bind("now", now).bind("capacity", nonceCapacity).bind("source", nonce.sourceIp.orEmpty())
                    .bind("sourceCapacity", MAX_OUTSTANDING_ISSUER_NONCES_PER_SOURCE).fetch().rowsUpdated(),
            ).flatMap { inserted ->
                if (inserted == 1L) Mono.just(PersistenceOutcome.APPLIED)
                else database.sql("SELECT EXISTS(SELECT 1 FROM pid_issuer_nonce WHERE nonce=:nonce) AS present")
                    .bind("nonce", nonce.value).map { row, _ ->
                        if (row.get("present") == true) PersistenceOutcome.NONCE_EXISTS else PersistenceOutcome.NONCE_CAPACITY
                    }.one()
            }
        })
    }

    override fun releaseUnusedNonce(value: String) {
        database.sql("DELETE FROM pid_issuer_nonce WHERE nonce=:nonce AND NOT used")
            .bind("nonce", value).fetch().rowsUpdated().block()
    }

    override fun loadNonce(value: String): NonceState? = database.sql("SELECT expires_at,used,source_ip FROM pid_issuer_nonce WHERE nonce=:nonce")
        .bind("nonce", value).map { row, _ ->
            NonceState(value, row.get("expires_at", Instant::class.java)!!, row.get("used") as Boolean, row.get("source_ip", String::class.java))
        }.one().block()

    override fun createDpopNonce(nonce: String, expiresAt: Instant, now: Instant): Boolean = transactions.execute {
        database.sql(
            """DELETE FROM pid_dpop_nonce WHERE nonce IN (
               SELECT nonce FROM pid_dpop_nonce WHERE expires_at <= :now ORDER BY expires_at LIMIT :limit)""",
        ).bind("now", now).bind("limit", ISSUER_NONCE_PURGE_BATCH).fetch().rowsUpdated()
            .then(
                database.sql("SELECT count(*) AS count FROM pid_dpop_nonce")
                    .map { row, _ -> (row.get("count") as Number).toLong() }.one(),
            )
            .flatMap { currentCount ->
                if (currentCount >= MAX_OUTSTANDING_ISSUER_NONCES) {
                    val excess = (currentCount - MAX_OUTSTANDING_ISSUER_NONCES + 1L).coerceAtLeast(1L)
                    database.sql(
                        """DELETE FROM pid_dpop_nonce WHERE nonce IN (
                           SELECT nonce FROM pid_dpop_nonce ORDER BY expires_at ASC, nonce ASC LIMIT :excess)""",
                    ).bind("excess", excess).fetch().rowsUpdated().then()
                } else {
                    Mono.empty()
                }
            }
            .then(
                database.sql(
                    "INSERT INTO pid_dpop_nonce(nonce,expires_at) VALUES(:nonce,:expiresAt) ON CONFLICT (nonce) DO NOTHING",
                ).bind("nonce", nonce).bind("expiresAt", expiresAt).fetch().rowsUpdated().map { it == 1L },
            )
    }.single().block() ?: false

    override fun consumeDpopNonce(nonce: String, now: Instant): Boolean = transactions.execute {
        database.sql("DELETE FROM pid_dpop_nonce WHERE nonce = :nonce AND expires_at > :now")
            .bind("nonce", nonce).bind("now", now).fetch().rowsUpdated().map { it == 1L }
    }.single().block() ?: false

    override fun artifactUsed(digest: String): Boolean = database.sql("SELECT EXISTS(SELECT 1 FROM pid_used_issuance_artifact WHERE artifact_digest=:digest)")
        .bind("digest", digest).map { row, _ -> row.get(0) as? Boolean ?: false }.one().block() == true

    override fun replaySeen(reservation: ReplayReservation): Boolean = database.sql(
        "SELECT EXISTS(SELECT 1 FROM pid_dpop_replay WHERE key_thumbprint=:jkt AND jti=:jti)",
    ).bind("jkt", reservation.keyThumbprint).bind("jti", reservation.jti)
        .map { row, _ -> row.get(0) as? Boolean ?: false }.one().block() == true

    override fun commitCredential(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndex: StatusIndexAllocation?,
    ): PersistenceOutcome {
        val outcome = identifiedTransaction {
            val artifactsAbsent = artifactDigests.sorted().fold(Mono.empty<Void>()) { chain, digest ->
                chain.then(database.sql("SELECT EXISTS(SELECT 1 FROM pid_used_issuance_artifact WHERE artifact_digest=:digest)")
                    .bind("digest", digest).map { row, _ -> row.get(0) as? Boolean ?: false }.one()
                    .flatMap { exists -> if (exists) Mono.error(IdentifiedConstraint(PersistenceOutcome.ARTIFACT_EXISTS)) else Mono.empty() })
            }
            val lockNonce = database.sql("SELECT used,expires_at FROM pid_issuer_nonce WHERE nonce=:nonce FOR UPDATE")
                .bind("nonce", nonce).map { row, _ ->
                    (row.get("used") as Boolean) to row.get("expires_at", Instant::class.java)!!
                }.one()
                .switchIfEmpty(Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_MISSING)))
                .flatMap { (used, expiresAt) -> when {
                    used -> Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_USED))
                    !premises.evaluatedAt.isBefore(expiresAt) -> Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_EXPIRED))
                    else -> Mono.empty()
                } }
            val inserts = artifactDigests.sorted().fold(Mono.empty<Void>()) { chain, digest ->
                chain.then(database.sql("INSERT INTO pid_used_issuance_artifact(artifact_digest,issuance_id,committed_at) VALUES(:digest,:id,:at) ON CONFLICT (artifact_digest) DO NOTHING")
                    .bind("digest", digest).bind("id", transaction.issuanceId).bind("at", clock.instant())
                    .fetch().rowsUpdated().requireOne(PersistenceOutcome.ARTIFACT_EXISTS))
            }
            lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
                .then(reserve(NegativePremiseReservations.credential(nonce, artifactDigests)))
                .then(artifactsAbsent).then(lockNonce)
                .then(guardPremises(premises))
                .then(statusIndex?.let(::commitStatusAllocation) ?: Mono.empty())
                .then(insertReplays(premises.replayReservations)).then(inserts)
                .then(database.sql("UPDATE pid_issuer_nonce SET used=true,source_ip=NULL WHERE nonce=:nonce AND used=false AND expires_at > clock_timestamp()")
                .bind("nonce", nonce).fetch().rowsUpdated().requireOne(PersistenceOutcome.NONCE_EXPIRED))
                .then(updateSaga(transaction, premises).requireOne(premises.expiryOutcome))
        }
        if (outcome == PersistenceOutcome.APPLIED) transaction.revision += 1
        return outcome
    }

    override fun commitBatchCredentials(
        transaction: Transaction,
        nonce: String,
        artifactDigests: Set<String>,
        premises: CommitPremises,
        statusIndices: List<StatusIndexAllocation>,
    ): PersistenceOutcome {
        if (statusIndices.isEmpty() || statusIndices.map { it.listUri to it.index }.distinct().size != statusIndices.size) {
            return PersistenceOutcome.STATUS_INDEX_EXISTS
        }
        val outcome = identifiedTransaction {
            val artifactsAbsent = artifactDigests.sorted().fold(Mono.empty<Void>()) { chain, digest ->
                chain.then(database.sql("SELECT EXISTS(SELECT 1 FROM pid_used_issuance_artifact WHERE artifact_digest=:digest)")
                    .bind("digest", digest).map { row, _ -> row.get(0) as? Boolean ?: false }.one()
                    .flatMap { exists -> if (exists) Mono.error(IdentifiedConstraint(PersistenceOutcome.ARTIFACT_EXISTS)) else Mono.empty() })
            }
            val lockNonce = database.sql("SELECT used,expires_at FROM pid_issuer_nonce WHERE nonce=:nonce FOR UPDATE")
                .bind("nonce", nonce).map { row, _ ->
                    (row.get("used") as Boolean) to row.get("expires_at", Instant::class.java)!!
                }.one()
                .switchIfEmpty(Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_MISSING)))
                .flatMap { (used, expiresAt) -> when {
                    used -> Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_USED))
                    !premises.evaluatedAt.isBefore(expiresAt) -> Mono.error(IdentifiedConstraint(PersistenceOutcome.NONCE_EXPIRED))
                    else -> Mono.empty()
                } }
            val inserts = artifactDigests.sorted().fold(Mono.empty<Void>()) { chain, digest ->
                chain.then(database.sql("INSERT INTO pid_used_issuance_artifact(artifact_digest,issuance_id,committed_at) VALUES(:digest,:id,:at) ON CONFLICT (artifact_digest) DO NOTHING")
                    .bind("digest", digest).bind("id", transaction.issuanceId).bind("at", clock.instant())
                    .fetch().rowsUpdated().requireOne(PersistenceOutcome.ARTIFACT_EXISTS))
            }
            val statusCommits = statusIndices.fold(Mono.empty<Void>()) { chain, allocation ->
                chain.then(commitStatusAllocation(allocation))
            }
            lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
                .then(reserve(NegativePremiseReservations.credential(nonce, artifactDigests)))
                .then(artifactsAbsent).then(lockNonce)
                .then(guardPremises(premises))
                .then(statusCommits)
                .then(insertReplays(premises.replayReservations)).then(inserts)
                .then(database.sql("UPDATE pid_issuer_nonce SET used=true,source_ip=NULL WHERE nonce=:nonce AND used=false AND expires_at > clock_timestamp()")
                    .bind("nonce", nonce).fetch().rowsUpdated().requireOne(PersistenceOutcome.NONCE_EXPIRED))
                .then(updateSaga(transaction, premises).requireOne(premises.expiryOutcome))
        }
        if (outcome == PersistenceOutcome.APPLIED) transaction.revision += 1
        return outcome
    }

    private val latestListNumber = """
        SELECT max(list_number) FROM pid_status_index_allocation WHERE run_id=:run AND configuration=:configuration
    """.trimIndent()

    private fun lockStatusList(runId: String, configuration: PidConfiguration): Mono<Void> =
        reserve(listOf(NegativePremiseReservation("status-list", "$runId:${configuration.name}")))

    private fun commitStatusAllocation(allocation: StatusIndexAllocation): Mono<Void> {
        if (allocation.reserved) {
            return database.sql("""
                UPDATE pid_status_index_allocation SET credential_committed=true
                WHERE run_id=:run AND list_id=:list AND status_index=:index AND issuance_id=:id
                  AND configuration=:configuration AND NOT credential_committed
            """.trimIndent()).bind("run", allocation.runId).bind("list", allocation.listUri)
                .bind("index", allocation.index).bind("id", allocation.issuanceId).bind("configuration", allocation.configuration.name)
                .fetch().rowsUpdated().requireOne(PersistenceOutcome.STATUS_INDEX_EXISTS)
        }
        return lockStatusList(allocation.runId, allocation.configuration)
            .then(readStatusSlots(allocation.runId, allocation.configuration))
            .flatMap { slots ->
                if (allocation.listNumber != slots.listNumber || allocation.index in slots.assigned) {
                    return@flatMap Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_INDEX_EXISTS))
                }
                statusLayout(allocation.runId, allocation.configuration, allocation.listUri, slots.assigned + allocation.index)
                    .flatMap { decoys ->
                        if (decoys[allocation.index] == 0.toByte()) writeStatusAllocation(allocation)
                        else Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_INDEX_EXISTS))
                    }
            }
    }

    private fun writeStatusAllocation(allocation: StatusIndexAllocation): Mono<Void> = database.sql("""
        WITH allocated AS (
            INSERT INTO pid_status_index_allocation(run_id,list_id,list_number,status_index,issuance_id,configuration,assigned_at,credential_committed)
            VALUES(:run,:list,:number,:index,:id,:configuration,:at,:committed)
            ON CONFLICT (run_id,list_id,status_index) DO NOTHING
            RETURNING list_id,status_index
        )
        INSERT INTO pid_status_publication_slot(list_id,status_index,status_value)
        SELECT list_id,status_index,0 FROM allocated
        ON CONFLICT (list_id,status_index) DO NOTHING
    """.trimIndent()).bind("run", allocation.runId).bind("list", allocation.listUri).bind("number", allocation.listNumber)
        .bind("index", allocation.index).bind("id", allocation.issuanceId).bind("configuration", allocation.configuration.name)
        .bind("at", clock.instant()).bind("committed", !allocation.reserved)
        .fetch().rowsUpdated().requireOne(PersistenceOutcome.STATUS_INDEX_EXISTS)

    override fun receipt(idempotencyKey: String): StoredReceipt? = database.sql("SELECT issuance_id,canonical_request_digest,exact_compact_jws,activated_at,expires_at FROM pid_activation_receipt WHERE idempotency_key=:key")
        .bind("key", idempotencyKey).map { row, _ -> StoredReceipt(
            row.get("issuance_id", String::class.java)!!,
            row.get("canonical_request_digest", String::class.java)!!,
            ActivationResult(row.get("exact_compact_jws", String::class.java)!!, row.get("activated_at", Instant::class.java)!!, row.get("expires_at", Instant::class.java)!!, false),
        ) }.one().block()

    override fun activateAtomically(
        transaction: Transaction,
        predecessor: Transaction?,
        idempotencyKey: String,
        requestDigest: String,
        result: ActivationResult,
        premises: CommitPremises,
    ): PersistenceOutcome {
        val outcome = identifiedTransaction {
        val lockedCurrent = database.sql("SELECT revision FROM pid_issuance_saga WHERE issuance_id=:id FOR UPDATE")
            .bind("id", transaction.issuanceId).map { row, _ -> (row.get("revision") as Number).toLong() }.one()
            .switchIfEmpty(Mono.error(IdentifiedConstraint(PersistenceOutcome.ISSUANCE_MISSING)))
        receiptExists(idempotencyKey).then(lockedCurrent).flatMap { currentRevision ->
            if (currentRevision != transaction.revision) Mono.error(IdentifiedConstraint(PersistenceOutcome.SNAPSHOT_CHANGED)) else Mono.empty()
        }.then(if (transaction.predecessor == null) Mono.empty() else {
            val expected = predecessor?.takeIf { it.issuanceId == transaction.predecessor }
                ?: return@identifiedTransaction Mono.error(IdentifiedConstraint(PersistenceOutcome.PREDECESSOR_MISSING))
            lockSnapshot(expected, PersistenceOutcome.PREDECESSOR_MISSING)
        }).then(if (transaction.predecessor == null) Mono.empty() else {
            val reference = transaction.statusOutboxCommit
                ?: return@identifiedTransaction Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_OUTBOX_MISSING))
            if (transaction.reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT) {
                if (predecessor?.statusDecisionCommit != reference) Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_OUTBOX_MISSING))
                else statusOutboxPresent(reference)
            } else statusOutboxAbsent(reference)
        }).then(guardPremises(premises))
            .then(updateSaga(transaction, premises).requireOne(premises.expiryOutcome)).let { initial ->
                if (predecessor == null) initial else initial.then(updateSaga(predecessor, premises).requireOne(premises.expiryOutcome))
            }.let { initial ->
                if (transaction.predecessor == null || transaction.reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT) initial else initial.then(database.sql("INSERT INTO pid_pair_status_outbox(commit_reference,issuance_id,predecessor_reference,mdoc_target_status,sd_jwt_target_status,committed_at) VALUES(:commit,:id,:predecessor,1,1,:at) ON CONFLICT (commit_reference) DO NOTHING")
                .bind("commit", checkNotNull(transaction.statusOutboxCommit)).bind("id", transaction.issuanceId).bind("predecessor", checkNotNull(transaction.predecessor))
                .bind("at", result.activatedAt).fetch().rowsUpdated().requireOne(PersistenceOutcome.STATUS_OUTBOX_EXISTS))
                    .then(updatePublicationStatus(transaction.runId, checkNotNull(transaction.predecessor), PairStatus.INVALID))
            }.then(guardPremises(premises)).then(database.sql("INSERT INTO pid_activation_receipt(idempotency_key,canonical_request_digest,issuance_id,exact_compact_jws,activated_at,expires_at) VALUES(:key,:digest,:id,:jws,:at,:expiry) ON CONFLICT (idempotency_key) DO NOTHING")
            .bind("key", idempotencyKey).bind("digest", requestDigest).bind("id", transaction.issuanceId).bind("jws", result.receipt)
            .bind("at", result.activatedAt).bind("expiry", result.expiresAt).fetch().rowsUpdated().requireOne(PersistenceOutcome.RECEIPT_EXISTS))
        }
        if (outcome == PersistenceOutcome.APPLIED) {
            transaction.revision += 1
            predecessor?.let { it.revision += 1 }
        }
        return outcome
    }

    override fun commitStatusDecision(
        transaction: Transaction,
        commitReference: String,
        targetStatus: PairStatus,
        premises: CommitPremises,
    ): PersistenceOutcome {
        val outcome = identifiedTransaction {
            lockSnapshot(transaction, PersistenceOutcome.ISSUANCE_MISSING)
                .then(statusOutboxAbsent(commitReference))
                .then(guardPremises(premises))
                .then(updateSaga(transaction, premises).requireOne(premises.expiryOutcome))
                .then(database.sql("INSERT INTO pid_pair_status_outbox(commit_reference,issuance_id,predecessor_reference,mdoc_target_status,sd_jwt_target_status,committed_at) VALUES(:commit,:id,:predecessor,:status,:status,:at) ON CONFLICT (commit_reference) DO NOTHING")
                    .bind("commit", commitReference).bind("id", transaction.issuanceId).bind("predecessor", transaction.issuanceId)
                    .bind("status", targetStatus.statusValue).bind("at", premises.evaluatedAt).fetch().rowsUpdated()
                    .requireOne(PersistenceOutcome.STATUS_OUTBOX_EXISTS))
                .then(updatePublicationStatus(transaction.runId, transaction.issuanceId, targetStatus))
        }
        if (outcome == PersistenceOutcome.APPLIED) transaction.revision += 1
        return outcome
    }

    private fun updatePublicationStatus(runId: String, issuanceId: String, status: PairStatus): Mono<Void> = database.sql("""
        UPDATE pid_status_publication_slot slot SET status_value=:status
        FROM pid_status_index_allocation allocation
        WHERE allocation.run_id=:run AND allocation.issuance_id=:id
          AND slot.list_id=allocation.list_id AND slot.status_index=allocation.status_index
    """.trimIndent()).bind("run", runId).bind("id", issuanceId).bind("status", status.statusValue)
        .fetch().rowsUpdated().then()

    private val PairStatus.statusValue: Int get() = when (this) {
        PairStatus.VALID -> 0
        PairStatus.INVALID -> 1
        PairStatus.SUSPENDED -> 2
    }

    override fun purgeIdentityMaterial(): Int = transactions.execute {
        reserve(NegativePremiseReservations.admission).then(
            database.sql("SELECT count(*) AS count FROM pid_issuance_saga")
                .map { row, _ -> (row.get("count") as Number).toInt() }.one(),
        )
            .flatMap { purged ->
                database.sql("DELETE FROM pid_activation_receipt").fetch().rowsUpdated()
                    .then(database.sql("DELETE FROM pid_pair_status_outbox").fetch().rowsUpdated())
                    // The anonymous publication slots must survive for the final tombstone.
                    .then(database.sql("DELETE FROM pid_status_index_allocation").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_used_issuance_artifact").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_wia_admission").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_issuer_nonce").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_dpop_nonce").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_dpop_replay").fetch().rowsUpdated())
                    .then(database.sql("DELETE FROM pid_issuance_saga").fetch().rowsUpdated())
                    .thenReturn(purged)
            }
    }.single().block() ?: 0

    private fun insertSaga(transaction: Transaction) = database.sql("""
        INSERT INTO pid_issuance_saga(issuance_id,profile_id,run_id,state,revision,canonical_request_digest,encrypted_saga,updated_at,
            access_token_digest,poa_access_token_digest,poa_current_refresh_digest,poa_previous_refresh_digest,
            request_uri_digest,authorization_code_digest,browser_consent_challenge_digest)
        VALUES(:id,:profile,:run,:state,:revision,:digest,:saga,:updated,:access,:poaAccess,:refresh,:previousRefresh,:requestUri,:authorizationCode,:browserConsent)
        ON CONFLICT (issuance_id) DO NOTHING
    """.trimIndent()).bind("id", transaction.issuanceId).bind("profile", CanonicalPidProfile.profileId).bind("run", transaction.runId)
        .bind("state", transaction.state.name).bind("revision", transaction.revision).bind("digest", transaction.wiaDigest)
        .bind("saga", sagaCipher.encrypt(transaction)).bind("updated", clock.instant())
        .bindSagaDigests(transaction).fetch().rowsUpdated()

    private fun updateSaga(transaction: Transaction, premises: CommitPremises? = null): Mono<Long> {
        val expiryPredicate = if (premises?.validUntil == null) "" else " AND clock_timestamp() < :validUntil"
        var statement = database.sql("""
            UPDATE pid_issuance_saga SET state=:state,revision=:next,encrypted_saga=:saga,updated_at=:updated,
                access_token_digest=:access,poa_access_token_digest=:poaAccess,
                poa_current_refresh_digest=:refresh,poa_previous_refresh_digest=:previousRefresh,
                request_uri_digest=:requestUri,authorization_code_digest=:authorizationCode,
                browser_consent_challenge_digest=:browserConsent
            WHERE issuance_id=:id AND revision=:expected$expiryPredicate
        """.trimIndent()).bind("state", transaction.state.name).bind("next", transaction.revision + 1)
            .bind("saga", sagaCipher.encrypt(transaction.copy(revision = transaction.revision + 1))).bind("updated", clock.instant())
            .bind("id", transaction.issuanceId).bind("expected", transaction.revision)
        if (premises?.validUntil != null) statement = statement.bind("validUntil", premises.validUntil)
        return statement.bindSagaDigests(transaction).fetch().rowsUpdated()
    }

    private fun DatabaseClient.GenericExecuteSpec.bindSagaDigests(transaction: Transaction): DatabaseClient.GenericExecuteSpec =
        bindDigest("access", transaction.accessToken?.let(::tokenDigest))
            .bindDigest("poaAccess", transaction.poaAccessTokenSha256)
            .bindDigest("refresh", transaction.poaCurrentRefreshTokenSha256)
            .bindDigest("previousRefresh", transaction.poaPreviousRefreshTokenSha256)
            .bindDigest("requestUri", transaction.requestUriDigest())
            .bindDigest("authorizationCode", transaction.authorizationCodeDigest())
            .bindDigest("browserConsent", transaction.browserConsentLookupDigest())

    private fun DatabaseClient.GenericExecuteSpec.bindDigest(name: String, digest: String?): DatabaseClient.GenericExecuteSpec =
        if (digest == null) bindNull(name, String::class.java) else bind(name, digest)

    private fun decodeSaga(row: Row): Transaction = sagaCipher.decrypt(
        row.get("encrypted_saga", ByteArray::class.java)!!,
        row.get("run_id", String::class.java)!!,
        row.get("issuance_id", String::class.java)!!,
        (row.get("revision") as Number).toLong(),
    )

    private fun lockSnapshot(transaction: Transaction, missing: PersistenceOutcome): Mono<Void> =
        database.sql("SELECT revision FROM pid_issuance_saga WHERE issuance_id=:id FOR UPDATE")
            .bind("id", transaction.issuanceId).map { row, _ -> (row.get("revision") as Number).toLong() }.one()
            .switchIfEmpty(Mono.error(IdentifiedConstraint(missing))).flatMap { revision ->
                if (revision == transaction.revision) Mono.empty() else Mono.error(IdentifiedConstraint(PersistenceOutcome.SNAPSHOT_CHANGED))
            }

    private fun receiptExists(idempotencyKey: String): Mono<Void> = database.sql(
        "SELECT EXISTS(SELECT 1 FROM pid_activation_receipt WHERE idempotency_key=:key)",
    ).bind("key", idempotencyKey).map { row, _ -> row.get(0) as? Boolean ?: false }.one().flatMap { exists ->
        if (exists) Mono.error(IdentifiedConstraint(PersistenceOutcome.RECEIPT_EXISTS)) else Mono.empty()
    }

    private fun statusOutboxAbsent(reference: String): Mono<Void> = database.sql(
        "SELECT EXISTS(SELECT 1 FROM pid_pair_status_outbox WHERE commit_reference=:reference)",
    ).bind("reference", reference).map { row, _ -> row.get(0) as? Boolean ?: false }.one().flatMap { exists ->
        if (exists) Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_OUTBOX_EXISTS)) else Mono.empty()
    }

    private fun statusOutboxPresent(reference: String): Mono<Void> = database.sql(
        "SELECT EXISTS(SELECT 1 FROM pid_pair_status_outbox WHERE commit_reference=:reference)",
    ).bind("reference", reference).map { row, _ -> row.get(0) as? Boolean ?: false }.one().flatMap { exists ->
        if (exists) Mono.empty() else Mono.error(IdentifiedConstraint(PersistenceOutcome.STATUS_OUTBOX_MISSING))
    }

    private fun guardPremises(premises: CommitPremises): Mono<Void> {
        var chain = guardCurrentTime(premises)
        premises.replayReservations.forEach { reservation ->
            chain = chain.then(database.sql(
                "SELECT EXISTS(SELECT 1 FROM pid_dpop_replay WHERE key_thumbprint=:jkt AND jti=:jti) AS present",
            ).bind("jkt", reservation.keyThumbprint).bind("jti", reservation.jti)
                .map { row, _ -> row.get("present") as Boolean }.one().flatMap { present ->
                    if (present) Mono.error(IdentifiedConstraint(PersistenceOutcome.REPLAY_EXISTS)) else Mono.empty()
                })
        }
        return chain
    }

    private fun guardCurrentTime(premises: CommitPremises): Mono<Void> {
        val expiries = listOfNotNull(premises.validUntil) + premises.replayReservations.map { it.validUntil }
        return expiries.fold(Mono.empty<Void>()) { current, expiry ->
            current.then(database.sql("SELECT clock_timestamp() < :expiry AS current")
                .bind("expiry", expiry).map { row, _ -> row.get("current") as Boolean }.one()
                .flatMap { currentAtCommit ->
                    if (currentAtCommit) Mono.empty() else Mono.error(IdentifiedConstraint(premises.expiryOutcome))
                })
        }
    }

    private fun insertReplays(reservations: List<ReplayReservation>): Mono<Void> {
        val identities = reservations.map { it.keyThumbprint to it.jti }
        if (identities.distinct().size != identities.size) return Mono.error(IdentifiedConstraint(PersistenceOutcome.REPLAY_EXISTS))
        if (reservations.isEmpty()) return Mono.empty()
        // L1: retire a bounded batch of DPoP replay rows whose retention elapsed. A retired jti is no longer
        // presentable because its proof window (validUntil < retainUntil) has closed.
        val purge = database.sql("""
            WITH expired AS (
                SELECT key_thumbprint,jti FROM pid_dpop_replay WHERE retain_until <= clock_timestamp()
                ORDER BY retain_until LIMIT :batch FOR UPDATE SKIP LOCKED
            )
            DELETE FROM pid_dpop_replay r USING expired e WHERE r.key_thumbprint=e.key_thumbprint AND r.jti=e.jti
        """.trimIndent()).bind("batch", DPOP_REPLAY_PURGE_BATCH).fetch().rowsUpdated().then()
        return reservations.fold(purge) { chain, reservation ->
            chain.then(database.sql(
                "INSERT INTO pid_dpop_replay(key_thumbprint,jti,retain_until) VALUES(:jkt,:jti,:until) ON CONFLICT (key_thumbprint,jti) DO NOTHING",
            ).bind("jkt", reservation.keyThumbprint).bind("jti", reservation.jti).bind("until", reservation.retainUntil)
                .fetch().rowsUpdated().requireOne(PersistenceOutcome.REPLAY_EXISTS))
        }
    }

    private fun assertInvalidNonce(invalid: InvalidNoncePremise, premises: CommitPremises?): Mono<Void> {
        var chain = reserve(NegativePremiseReservations.invalidNonce(invalid))
        chain = invalid.artifactDigests.sorted().fold(chain) { current, digest ->
            current.then(database.sql("SELECT EXISTS(SELECT 1 FROM pid_used_issuance_artifact WHERE artifact_digest=:digest) AS present")
                .bind("digest", digest).map { row, _ -> row.get("present") as Boolean }.one().flatMap { present ->
                    if (present) Mono.error(IdentifiedConstraint(PersistenceOutcome.ARTIFACT_EXISTS)) else Mono.empty()
                })
        }
        val evaluatedAt = premises?.evaluatedAt ?: clock.instant()
        chain = chain.then(database.sql("SELECT used,expires_at FROM pid_issuer_nonce WHERE nonce=:nonce FOR UPDATE")
            .bind("nonce", invalid.nonce).map { row, _ ->
                (row.get("used") as Boolean) to row.get("expires_at", Instant::class.java)!!
            }.one().flatMap { (used, expiresAt) ->
                if (used || !evaluatedAt.isBefore(expiresAt)) Mono.empty<Void>()
                else Mono.error<Void>(IdentifiedConstraint(PersistenceOutcome.PREMISE_CHANGED))
            }.switchIfEmpty(Mono.empty<Void>()))
        return chain
    }

    private fun lockAdmission(cutoff: RunAdmissionCutoff?): Mono<Void> =
        reserve(NegativePremiseReservations.admission).then(checkAdmissionCutoff(cutoff))

    private fun checkAdmissionCutoff(cutoff: RunAdmissionCutoff?): Mono<Void> = Mono.defer {
        if (cutoff?.isClosed() == true) Mono.error(IdentifiedConstraint(PersistenceOutcome.RUN_EXPIRED))
        else Mono.empty()
    }

    private fun reserve(reservations: List<NegativePremiseReservation>): Mono<Void> =
        reservations.fold(Mono.empty<Void>()) { chain, reservation ->
            chain.then(database.sql(
                "SELECT pg_advisory_xact_lock(hashtextextended(:reservation, 0))",
            ).bind("reservation", reservation.lockIdentity).fetch().all().then())
        }

    private fun Mono<Long>.requireOne(outcome: PersistenceOutcome): Mono<Void> = flatMap { changed ->
        if (changed == 1L) Mono.empty() else Mono.error(IdentifiedConstraint(outcome))
    }

    private fun identifiedTransaction(operation: () -> Mono<Void>): PersistenceOutcome =
        transactionOutcome { operation().thenReturn(PersistenceOutcome.APPLIED) }

    private fun transactionOutcome(operation: () -> Mono<PersistenceOutcome>): PersistenceOutcome {
        return try {
            transactions.execute { operation() }.single().block() ?: error("missing persistence outcome")
        } catch (failure: RuntimeException) {
            var cursor: Throwable? = failure
            var identified: IdentifiedConstraint? = null
            while (cursor != null && identified == null) {
                identified = cursor as? IdentifiedConstraint
                cursor = cursor.cause
            }
            identified?.outcome ?: throw failure
        }
    }
}

private fun Transaction.hasFirstPidLegOnly(): Boolean =
    state == PairState.READY_TO_ISSUE && issued.size == 1 && PidConfiguration.MDOC in issued

private enum class LookupKind { ACCESS, POA_ACCESS, POA_REFRESH, REQUEST_URI, AUTHORIZATION_CODE, BROWSER_CONSENT }

private data class SagaLookup(val kind: LookupKind, val digest: String)

private fun tokenDigest(accessToken: String): String = sha256Hex(accessToken.toByteArray(Charsets.US_ASCII))

private fun artifactDigest(value: String): String = sha256Hex(value.toByteArray(Charsets.UTF_8))

internal fun Transaction.requestUriDigest(): String? =
    if (state == PairState.PROOFING_PENDING) artifactDigest(requestUri) else null

internal fun Transaction.authorizationCodeDigest(): String? =
    if (state == PairState.SOURCE_PENDING) authorizationCode?.let(::artifactDigest) else null

private fun Transaction.browserConsentLookupDigest(): String? =
    browserConsentChallengeDigest.takeIf { state == PairState.PROOFING_PENDING }

private fun Transaction.sagaLookups(): Set<SagaLookup> = buildSet {
    requestUriDigest()?.let { add(SagaLookup(LookupKind.REQUEST_URI, it)) }
    browserConsentLookupDigest()?.let { add(SagaLookup(LookupKind.BROWSER_CONSENT, it)) }
    authorizationCodeDigest()?.let { add(SagaLookup(LookupKind.AUTHORIZATION_CODE, it)) }
    accessToken?.let { add(SagaLookup(LookupKind.ACCESS, tokenDigest(it))) }
    poaAccessTokenSha256?.let { add(SagaLookup(LookupKind.POA_ACCESS, it)) }
    poaCurrentRefreshTokenSha256?.let { add(SagaLookup(LookupKind.POA_REFRESH, it)) }
    poaPreviousRefreshTokenSha256?.let { add(SagaLookup(LookupKind.POA_REFRESH, it)) }
}
