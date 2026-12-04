package bg.openwallet.trustpublication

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

    init {
        require(signer.logicalKeyId == profile.trustedTime.logicalKeyId)
        val first = engine.all().firstOrNull() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (first.sequence != 0L || first.issuedAt != context.runStart ||
            expectedGenesisDigest?.let { it != sha256Hex(first.compact.bytes()) } == true
        ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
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
        val now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        if (operationSeal.isSealed() || now < context.runStart || now >= context.teardown || engine.isFinalized()) return false
        val head = engine.all().last()
        if (now < head.issuedAt.plus(Duration.ofMinutes(profile.trustedTime.heartbeatMinutes))) return false
        val committed = engine.append(now, null, signer)
        signer.onCommittedTimeAnchor(committed.compact.bytes().toString(Charsets.US_ASCII))
        return true
    }

    /** Persists the anchor for digest retrieval. Its current head is selected by the trust CAS. */
    @Synchronized fun prepareFinalAtTeardown(): ProjectionHead = engine.prepareFinalAnchor(signer)

    /** Compatibility entry point with the same preparation-only behavior. */
    fun finalizeAtTeardown(): ProjectionHead = prepareFinalAtTeardown()
}
