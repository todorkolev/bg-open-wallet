package bg.openwallet.statusservice

import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

val LIFECYCLE_CASCADE_SLA: Duration = Duration.ofHours(24)
val DEFAULT_CASCADE_CHECK_INTERVAL: Duration = Duration.ofMinutes(15)
/** First retry spacing after a transiently unverifiable upstream read; doubles per consecutive failure. */
val UNVERIFIABLE_RETRY_BACKOFF: Duration = Duration.ofMinutes(1)
val UNVERIFIABLE_RETRY_BACKOFF_MAX: Duration = Duration.ofMinutes(32)
/** Wall time one sweep may spend on upstream reads; the rest of the due window is taken by the next sweep. */
val DEFAULT_CASCADE_SWEEP_BUDGET: Duration = Duration.ofSeconds(60)

/** 1, 2, 4, ... minutes up to [UNVERIFIABLE_RETRY_BACKOFF_MAX]. */
internal fun unverifiableBackoff(consecutiveFailures: Int): Duration =
    minOf(UNVERIFIABLE_RETRY_BACKOFF.multipliedBy(1L shl consecutiveFailures.coerceIn(0, 10)), UNVERIFIABLE_RETRY_BACKOFF_MAX)

interface AssociationRepository {
    fun register(association: LifecycleAssociation): LifecycleAssociation
    fun due(
        at: Instant,
        checkInterval: Duration = DEFAULT_CASCADE_CHECK_INTERVAL,
        limit: Int = DEFAULT_DUE_LIMIT,
    ): List<DueAssociation>
    fun completeValidCheck(associationId: String, at: Instant)
    /**
     * Durably defers an association after a transient UNVERIFIABLE read: [due] omits it until
     * [retryAt] and then orders it by [retryAt], so stuck associations never occupy the due window
     * ahead of other associations. Increments the consecutive failure count.
     */
    fun deferUnverifiable(associationId: String, retryAt: Instant)
    fun cascade(association: LifecycleAssociation, at: Instant): CascadeResult
    fun retire(associationId: String, ordered: List<PoaStatusReference>, at: Instant): CascadeResult

    companion object {
        const val DEFAULT_DUE_LIMIT: Int = 256
    }
}

class InMemoryAssociationRepository : AssociationRepository {
    private val associations = linkedMapOf<String, LifecycleAssociation>()
    private val cascadeResults = linkedMapOf<String, CascadeResult>()
    private val lastChecks = linkedMapOf<String, Instant>()
    private val nextChecks = linkedMapOf<String, Instant>()
    private val failures = linkedMapOf<String, Int>()

    @Synchronized override fun register(association: LifecycleAssociation): LifecycleAssociation {
        validateAssociation(association)
        val existing = associations[association.associationId]
        if (existing != null) {
            if (existing != association) throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
            return existing
        }
        associations[association.associationId] = association
        lastChecks[association.associationId] = association.createdAt
        return association
    }

    @Synchronized override fun due(at: Instant, checkInterval: Duration, limit: Int): List<DueAssociation> {
        require(!checkInterval.isNegative && !checkInterval.isZero && checkInterval <= LIFECYCLE_CASCADE_SLA) {
            "checkInterval must be in (0, 24h]"
        }
        require(limit > 0) { "limit must be positive" }
        val checkCutoff = at.minus(checkInterval)
        return associations.values.filter {
            cascadeResults[it.associationId] == null && it.poa.any { row -> row.credentialValidUntil > at } &&
                nextChecks[it.associationId]?.isAfter(at) != true
        }.mapNotNull { association ->
            val lastCheck = lastChecks.getValue(association.associationId)
            val deadline = lastCheck.plus(LIFECYCLE_CASCADE_SLA)
            DueAssociation(association, deadline, failures[association.associationId] ?: 0)
                .takeIf { !lastCheck.isAfter(checkCutoff) }
        }.sortedWith(compareBy<DueAssociation> {
            nextChecks[it.association.associationId] ?: lastChecks.getValue(it.association.associationId)
        }.thenBy { it.association.associationId }).take(limit)
    }

    @Synchronized override fun completeValidCheck(associationId: String, at: Instant) {
        if (associations[associationId] == null || cascadeResults[associationId] != null) {
            throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
        }
        lastChecks[associationId] = at
        nextChecks.remove(associationId)
        failures.remove(associationId)
    }

    @Synchronized override fun deferUnverifiable(associationId: String, retryAt: Instant) {
        if (associations[associationId] == null || cascadeResults[associationId] != null) {
            throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
        }
        nextChecks[associationId] = retryAt
        failures[associationId] = (failures[associationId] ?: 0) + 1
    }

    @Synchronized override fun cascade(association: LifecycleAssociation, at: Instant): CascadeResult {
        cascadeResults[association.associationId]?.let { return it.copy(newlyCommitted = false) }
        val refs = association.poa.filter { it.credentialValidUntil > at }
            .map { StatusReference(it.listUri, it.statusIndex) }
        val result = CascadeResult(association.associationId, refs, true)
        cascadeResults[association.associationId] = result
        return result
    }

    private val retiredAssociations = mutableSetOf<String>()

    @Synchronized override fun retire(associationId: String, ordered: List<PoaStatusReference>, at: Instant): CascadeResult {
        val association = associations[associationId] ?: throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        if (ordered != association.poa) throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        val result = CascadeResult(associationId, ordered.map { StatusReference(it.listUri, it.statusIndex) },
            retiredAssociations.add(associationId))
        cascadeResults[associationId] = result
        return result
    }
}

fun validateAssociation(association: LifecycleAssociation) {
    val id = runCatching { decodeB64(association.associationId) }.getOrNull()
    if (id?.size != 16 || association.poa.size != 30 || association.poa.map(PoaStatusReference::credentialOrdinal) != (0..29).toList() ||
        association.poa.map { it.listUri to it.statusIndex }.distinct().size != 30 || association.expiresAt < association.createdAt ||
        association.expiresAt != association.poa.maxOf(PoaStatusReference::credentialValidUntil)
    ) throw StatusRefusal(RefusalCode.ASSOCIATION_PARTIAL)
}

fun newAssociationId(random: SecureRandom = SecureRandom()): String = ByteArray(16).also(random::nextBytes).let(B64::encodeToString)

fun interface UpstreamStatusReader {
    /** No device handle or callback exists in this interface, removing phone-home as a possible cascade dependency. */
    fun status(reference: StatusReference): UpstreamState

    /** Reads status bound strictly to the expected upstream status-list namespace (WIA vs KA). */
    fun status(expectedType: StatusListType, reference: StatusReference): UpstreamState = status(reference)

    /** A view for exactly one sweep; remote readers fetch each status list at most once through it. */
    fun sweep(): UpstreamStatusReader = this
}

class LifecycleCascadeService(
    private val repository: AssociationRepository,
    private val upstream: UpstreamStatusReader,
    private val operationSeal: PrivateOperationSeal,
    private val checkInterval: Duration = DEFAULT_CASCADE_CHECK_INTERVAL,
    private val sweepBudget: Duration = DEFAULT_CASCADE_SWEEP_BUDGET,
    private val nanoTime: () -> Long = System::nanoTime,
    private val clock: Clock? = null,
) {
    init {
        require(!sweepBudget.isNegative && !sweepBudget.isZero) { "sweepBudget must be positive" }
        require(!checkInterval.isNegative && !checkInterval.isZero && checkInterval <= LIFECYCLE_CASCADE_SLA) {
            "checkInterval must be in (0, 24h]"
        }
    }

    internal fun isOperationOpen(): Boolean = operationSeal.isOpen()

    fun register(association: LifecycleAssociation): LifecycleAssociation {
        operationSeal.requireOpen()
        return repository.register(association)
    }

    fun checkDue(at: Instant): List<CascadeResult> {
        if (!operationSeal.isOpen()) return emptyList()
        var firstFailure: StatusRefusal? = null
        val results = mutableListOf<CascadeResult>()
        val started = nanoTime()
        val sweep = upstream.sweep()
        for (due in repository.due(at, checkInterval)) {
            if (!operationSeal.isOpen()) break
            // Unvisited associations keep their position and lead the next sweep.
            if (nanoTime() - started >= sweepBudget.toNanos()) break
            val startNow = clock?.instant()?.let { maxOf(at, it) } ?: at
            val deadlineMissed = startNow > due.deadline
            if (deadlineMissed && firstFailure == null) {
                firstFailure = StatusRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED)
            }
            val association = due.association
            if (deadlineMissed) {
                // Contract: missing the 24h upstream lifecycle check deadline always invalidates all
                // unexpired associated PoA indices fail-closed, even if upstream later reports VALID.
                results += repository.cascade(association, startNow)
                continue
            }
            val wia = runCatching { sweep.status(StatusListType.WIA_CLIENT_STATUS, association.wia) }.getOrDefault(UpstreamState.UNVERIFIABLE)
            val ka = runCatching { sweep.status(StatusListType.KA_KEY_STORAGE_STATUS, association.ka) }.getOrDefault(UpstreamState.UNVERIFIABLE)
            if (!operationSeal.isOpen()) break
            // Re-sample the clock AFTER upstream WIA/KA fetches complete so a sweep that began just
            // before the 24h deadline cannot renew an association once completion crosses the deadline.
            val elapsedSeconds = Duration.ofNanos((nanoTime() - started).coerceAtLeast(0L)).seconds
            val completedAt = clock?.instant()?.let { maxOf(startNow, it) } ?: at.plusSeconds(elapsedSeconds)
            if (completedAt > due.deadline) {
                if (firstFailure == null) {
                    firstFailure = StatusRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED)
                }
                results += repository.cascade(association, completedAt)
                continue
            }
            when {
                wia == UpstreamState.VALID && ka == UpstreamState.VALID ->
                    repository.completeValidCheck(association.associationId, completedAt)
                // Confirmed invalidity of either source cascades immediately.
                wia == UpstreamState.INVALID || ka == UpstreamState.INVALID ->
                    results += repository.cascade(association, completedAt)
                // An unverifiable read cascades only once the 24h deadline is reached or missed.
                !completedAt.isBefore(due.deadline) -> results += repository.cascade(association, completedAt)
                // A transient unverifiable read before the deadline is not evidence of invalidity:
                // last_upstream_check_at (and so the deadline) stays unchanged, but next_check_at is
                // persisted so the association leaves the due window until the (doubling, bounded) backoff
                // elapses, counted from the read rather than from a slow sweep's start. The retry never
                // lands after the deadline, where an unverifiable read cascades.
                else -> repository.deferUnverifiable(
                    association.associationId,
                    minOf(
                        completedAt.plus(unverifiableBackoff(due.consecutiveFailures)),
                        due.deadline,
                    ),
                )
            }
        }
        firstFailure?.let { throw it }
        return results
    }
}

fun interface RetirementReceiptVerifier {
    fun verify(receipt: String, dpop: String, association: LifecycleAssociation, at: Instant)
}

class PoaRetirementService(
    private val repository: AssociationRepository,
    private val verifier: RetirementReceiptVerifier,
    private val plannedTeardown: Instant,
    private val operationSeal: PrivateOperationSeal,
) {
    fun retire(
        paddedRequest: ByteArray,
        receipt: String,
        dpop: String,
        association: LifecycleAssociation,
        ordered: List<PoaStatusReference>,
        cutover: Instant,
        at: Instant,
    ): Pair<CascadeResult, ByteArray> {
        operationSeal.requireOpen()
        val marker = ascii("bgow-pad-v1")
        if (paddedRequest.size != 32_768 || !paddedRequest.copyOfRange(0, marker.size).contentEquals(marker) ||
            paddedRequest.copyOfRange(marker.size, paddedRequest.size).any { it != 0.toByte() } ||
            ordered.size != 30 || ordered.map(PoaStatusReference::credentialOrdinal) != (0..29).toList() ||
            at < cutover.plusSeconds(120) || at >= plannedTeardown
        ) {
            throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        }
        verifier.verify(receipt, dpop, association, at)
        val result = repository.retire(association.associationId, ordered, at)
        val response = ByteArray(32_768)
        marker.copyInto(response)
        return result to response
    }
}

/**
 * Authenticates acknowledgements only from commits produced by the two real
 * lifecycle owners. The caller cannot mint a PoA acknowledgement without the
 * exact durable SVC-STATUS cascade commit.
 */
class StatusLifecycleAcknowledgementService(secret: ByteArray) {
    private val key = secret.copyOf()
    init { require(key.size >= 32) }

    fun acknowledgeWalletSourceCommit(
        commandId: String,
        committedSubjects: List<String>,
        observedAt: Instant,
    ): List<StatusLifecycleAcknowledgement> {
        require(committedSubjects.isNotEmpty() && committedSubjects.distinct().size == committedSubjects.size)
        return committedSubjects.mapIndexed { index, subject ->
            acknowledgement("status-source-$index", commandId, "SOURCE_INVALIDATED", subject, observedAt)
        }
    }

    fun acknowledgeCascadeCommit(
        commandId: String,
        commit: DurableCascadeCommit,
        expectedSubjects: List<String>,
    ): List<StatusLifecycleAcknowledgement> {
        val committedSubjects = commit.invalidated.map { "PROOF_OF_AGE_STATUS:${it.listUri}#${it.statusIndex}" }
        if (committedSubjects != expectedSubjects || committedSubjects.size != 30 || committedSubjects.distinct().size != 30) {
            throw StatusRefusal(RefusalCode.OUTBOX_COMMIT_INVALID)
        }
        return committedSubjects.mapIndexed { index, subject ->
            acknowledgement("status-poa-$index", commandId, "POA_INVALIDATED", subject, commit.committedAt)
        }
    }

    private fun acknowledgement(
        receiptId: String,
        commandId: String,
        kind: String,
        subject: String,
        observedAt: Instant,
    ): StatusLifecycleAcknowledgement {
        listOf(receiptId, commandId, kind, subject).forEach { field ->
            require(field.none { it == '\n' || it == '\r' || it == '\u0000' }) {
                "control character in acknowledgement field"
            }
        }
        val authenticated = listOf("BGOW_DOWNSTREAM_RECEIPT_V1", receiptId, commandId, kind, subject, observedAt.toString())
            .joinToString(separator = "\n") { field -> "${field.toByteArray(Charsets.UTF_8).size}:$field" }
            .toByteArray(Charsets.UTF_8)
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(authenticated)
        }
        return StatusLifecycleAcknowledgement(receiptId, commandId, kind, subject, observedAt, mac)
    }
}
