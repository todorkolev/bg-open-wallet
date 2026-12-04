package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Duration
import java.time.Instant

class TrustedTimeAnchorService(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val signer: ProjectionSigner,
    persistence: ChainPersistence,
    private val clock: Clock,
    expectedGenesisDigest: String? = null,
) {
    private val engine = ChainEngine(profile, profile.trustedTime, context, listOf(signer), persistence, clock)
    private val operationSeal = PrivateSigningSeal(context.runStart, context.teardown, clock, engine)
    @Volatile private var finalProjection: TrustProjectionService? = null
    @Volatile private var acknowledgedDigest: String? = null

    init {
        require(signer.logicalKeyId == profile.trustedTime.logicalKeyId)
        val heads = engine.all()
        val first = heads.firstOrNull() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (first.sequence != 0L || first.issuedAt != context.runStart ||
            expectedGenesisDigest?.let { it != sha256Hex(first.compact.bytes()) } == true
        ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        acknowledgedDigest = engine.acknowledgedTimeDigest()
            ?: if (heads.size == 1) sha256Hex(first.compact.bytes()) else null
        if (heads.size > 1 && acknowledgedDigest != sha256Hex(heads.last().compact.bytes())) {
            runCatching { reconcileBrokerHead() }
        }
    }

    internal fun bindFinalProjection(projections: TrustProjectionService) {
        check(finalProjection?.let { it === projections } != false)
        finalProjection = projections
    }

    /** Allows the final-set publisher to read back exact prepared bytes by content digest. */
    fun preparedFinalByDigest(digest: String): ProjectionHead? =
        engine.preparedFinalAnchor()?.takeIf { sha256Hex(it.compact.bytes()) == digest }

    private fun committedFinal(): ProjectionHead? = finalProjection?.committedFinalTimeDigest()?.let {
        preparedFinalByDigest(it) ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    }

    fun current(): ProjectionHead {
        val final = committedFinal()
        if (final == null && engine.isFinalized()) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return engine.current(final, keepThroughTeardownSecond = true)
    }

    fun chainPage(first: Long, target: Long): ObjectNode {
        val final = committedFinal()
        if (final == null && engine.isFinalized() && target == engine.all().last().sequence)
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return engine.chainPage(first, target, final)
    }

    fun earlyShutdownAt(): Instant? = operationSeal.sealedAt()

    @Synchronized fun earlyOperationalShutdown(at: Instant) = operationSeal.seal(at)

    internal fun requirePrivateSigningAllowed() = operationSeal.requireOpen()

    @Synchronized fun heartbeatIfDue(): Boolean {
        val now = operationSeal.ordinarySigningSecond() ?: return false
        val head = engine.all().last()
        val due = now >= head.issuedAt.plus(Duration.ofMinutes(profile.trustedTime.heartbeatMinutes))
        val reconciled = try {
            reconcileBrokerHead()
        } catch (failure: Exception) {
            if (!due) throw failure
            false
        }
        if (!due) return reconciled
        val committed = try {
            engine.append(now, null, signer)
        } catch (failure: Exception) {
            if (!isBrokerTimeSeedMissing(failure)) throw failure
            resubmitCurrentHeadToBroker()
            engine.append(now, null, signer)
        }
        deliverToBroker(committed)
        return true
    }

    /** Persists the anchor for digest retrieval. Its current head is selected by the trust CAS. */
    @Synchronized fun prepareFinalAtTeardown(): ProjectionHead {
        runCatching { reconcileBrokerHead() }
        return try {
            engine.prepareFinalAnchor(signer)
        } catch (failure: Exception) {
            if (!isBrokerTimeSeedMissing(failure)) throw failure
            resubmitCurrentHeadToBroker()
            engine.prepareFinalAnchor(signer)
        }
    }

    /** Re-submits the durable current head to re-seed a restarted broker whose in-memory time anchor is absent. */
    @Synchronized internal fun resubmitCurrentHeadToBroker() {
        val last = engine.all().last()
        val compact = last.compact.bytes()
        signer.onCommittedTimeAnchor(compact.toString(Charsets.US_ASCII))
        markAcknowledged(sha256Hex(compact))
    }

    private fun deliverToBroker(committed: ProjectionHead) {
        val compact = committed.compact.bytes()
        signer.onCommittedTimeAnchor(compact.toString(Charsets.US_ASCII))
        markAcknowledged(sha256Hex(compact))
    }

    private fun reconcileBrokerHead(): Boolean {
        val heads = engine.all()
        val last = heads.last()
        val lastDigest = sha256Hex(last.compact.bytes())
        if (acknowledgedDigest == lastDigest) return false
        if (last.sequence == 0L) {
            markAcknowledged(lastDigest)
            return false
        }
        val startIndex = acknowledgedDigest?.let { ack ->
            val idx = heads.indexOfFirst { sha256Hex(it.compact.bytes()) == ack }
            if (idx >= 0) idx + 1 else heads.lastIndex
        } ?: heads.lastIndex
        if (startIndex > heads.lastIndex) {
            markAcknowledged(lastDigest)
            return false
        }
        val links = heads.subList(startIndex, heads.size).map { it.compact.bytes().toString(Charsets.US_ASCII) }
        if (links.size == 1) signer.onCommittedTimeAnchor(links.single()) else signer.onCommittedTimeChain(links)
        markAcknowledged(lastDigest)
        return true
    }

    private fun markAcknowledged(digest: String) {
        acknowledgedDigest = digest
        runCatching { engine.recordAcknowledgedTimeDigest(digest) }
    }

    /** Compatibility entry point with the same preparation-only behavior. */
    fun finalizeAtTeardown(): ProjectionHead = prepareFinalAtTeardown()
}

internal fun isBrokerTimeSeedMissing(failure: Throwable): Boolean {
    var cursor: Throwable? = failure
    val seen = HashSet<Throwable>()
    while (cursor != null && seen.add(cursor)) {
        if (cursor is KeyBrokerRefusalException && cursor.reason == KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            return true
        }
        cursor = cursor.cause
    }
    return false
}
