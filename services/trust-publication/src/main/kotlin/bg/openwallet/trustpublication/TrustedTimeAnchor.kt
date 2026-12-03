package bg.openwallet.trustpublication

import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Duration

class TrustedTimeAnchorService(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val signer: ProjectionSigner,
    persistence: ChainPersistence,
    private val clock: Clock,
) {
    private val engine = ChainEngine(profile, profile.trustedTime, context, listOf(signer), persistence, clock)
    private val operationSeal = PrivateSigningSeal(context.runStart, context.teardown, clock)

    init {
        require(signer.logicalKeyId == profile.trustedTime.logicalKeyId)
        if (engine.isEmpty()) {
            if (clock.instant() != context.runStart) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            engine.append(context.runStart, null, signer)
        } else {
            val first = engine.all().first()
            if (first.sequence != 0L || first.issuedAt != context.runStart) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
    }

    fun current(): ProjectionHead = engine.current()
    fun chainPage(first: Long, target: Long): ObjectNode = engine.chainPage(first, target)
    fun earlyShutdownAt(): java.time.Instant? = operationSeal.sealedAt()

    fun earlyOperationalShutdown(at: java.time.Instant) = operationSeal.seal(at)

    internal fun requirePrivateSigningAllowed() = operationSeal.requireOpen()

    @Synchronized fun heartbeatIfDue(): Boolean {
        val now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        if (operationSeal.isSealed() || now < context.runStart || now >= context.teardown || engine.isFinalized()) return false
        val head = engine.all().last()
        if (now < head.issuedAt.plus(Duration.ofMinutes(profile.trustedTime.heartbeatMinutes))) return false
        engine.append(now, null, signer)
        return true
    }

    @Synchronized fun finalizeAtTeardown(): ProjectionHead {
        if (clock.instant().epochSecond != context.teardown.epochSecond || engine.isFinalized()) throw TrustRefusal(RefusalCode.FINALIZED)
        return engine.append(context.teardown, null, signer, profile.finalTeardownValidityHours, finalize = true)
    }
}
