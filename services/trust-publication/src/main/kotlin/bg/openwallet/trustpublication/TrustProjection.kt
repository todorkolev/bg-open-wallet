package bg.openwallet.trustpublication

import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Duration
import java.time.Instant

class TrustProjectionService(
    private val profile: CanonicalTrustProfile,
    private val bootstrap: VerifiedBootstrap,
    private val currentSigner: ProjectionSigner,
    private val successorSigner: ProjectionSigner,
    initialDecision: ObjectNode,
    persistence: ChainPersistence,
    private val clock: Clock,
) {
    private val context = bootstrap.context
    private val cutover = context.runStart.plus(Duration.ofHours(profile.rotationHours))
    private val engine = ChainEngine(profile, profile.projection, context, listOf(currentSigner, successorSigner), persistence, clock)
    private val operationSeal = PrivateSigningSeal(context.runStart, context.teardown, clock)
    private var decision: ObjectNode = initialDecision.deepCopy()
    @Volatile private var failedRotationEvidence = false

    init {
        require(currentSigner.logicalKeyId == profile.projection.logicalKeyId && successorSigner.logicalKeyId == profile.projection.logicalKeyId)
        require(currentSigner.keyVersionId == bootstrap.initialProjectionSignerKeyVersionId)
        require(currentSigner.keyVersionId != successorSigner.keyVersionId)
        validateDecision(decision, preCutover = true)
        if (engine.isEmpty()) {
            if (clock.instant() != context.runStart) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            engine.append(context.runStart, decision.deepCopy(), currentSigner)
        } else {
            val heads = engine.all()
            val first = heads.first()
            if (first.sequence != 0L || first.issuedAt != context.runStart || first.signerKeyVersionId != currentSigner.keyVersionId) invalid()
            if (engine.isFinalized() != (heads.last().issuedAt == context.teardown)) invalid()
            heads.forEachIndexed { index, head ->
                if (head.issuedAt < context.runStart || head.issuedAt > context.teardown ||
                    head.signerKeyVersionId != (if (head.issuedAt < cutover) currentSigner else successorSigner).keyVersionId) invalid()
                val recovered = parseDecision(head)
                if (head.issuedAt == context.teardown) {
                    if (index != heads.lastIndex || recovered["final_teardown_publication"] !is ObjectNode) invalid()
                    recovered.put("final_teardown_publication", "NONE")
                }
                validateDecision(recovered, preCutover = head.issuedAt < cutover)
            }
            decision = parseDecision(heads.last())
        }
    }

    fun current(): ProjectionHead = engine.current()
    fun chainPage(first: Long, target: Long): ObjectNode = engine.chainPage(first, target)
    fun failedRotationRecorded(): Boolean = failedRotationEvidence
    fun earlyShutdownAt(): Instant? = operationSeal.sealedAt()

    fun earlyOperationalShutdown(at: Instant) = operationSeal.seal(at)

    @Synchronized fun publishDecisionChange(at: Instant, nextDecision: ObjectNode): ProjectionHead {
        operationSeal.requireOpen()
        requireMutable(at)
        val preCutover = at < cutover
        validateDecision(nextDecision, preCutover)
        if (Jcs.encode(nextDecision).contentEquals(Jcs.encode(decision))) return heartbeat(at)
        val signer = if (preCutover) currentSigner else successorSigner
        val head = engine.append(at, nextDecision.deepCopy(), signer)
        decision = nextDecision.deepCopy()
        return head
    }

    @Synchronized fun heartbeatIfDue(): Boolean {
        val now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        if (operationSeal.isSealed() || now < context.runStart || now >= context.teardown || engine.isFinalized()) return false
        if (now == cutover) return rotateIfDue() != null
        val head = engine.all().last()
        if (now < head.issuedAt.plus(Duration.ofMinutes(profile.projection.heartbeatMinutes))) return false
        heartbeat(now)
        return true
    }

    @Synchronized fun rotateIfDue(): ProjectionHead? {
        operationSeal.requireOpen()
        val now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        if (engine.all().any { it.issuedAt >= cutover && it.signerKeyVersionId == successorSigner.keyVersionId }) return null
        if (now < cutover) return null
        if (now != cutover) {
            failedRotationEvidence = true
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        validateDecision(decision, preCutover = true)
        val rotated = decision.deepCopy()
        val history = rotated["key_history"] as ArrayNode
        history.forEach { node ->
            val row = node as ObjectNode
            when (row.text("key_version_id")) {
                currentSigner.keyVersionId -> row.put("state", "RETIRED_VALIDATION_ONLY")
                successorSigner.keyVersionId -> row.put("state", "CURRENT")
            }
        }
        validateDecision(rotated, preCutover = false)
        val result = engine.append(cutover, rotated, successorSigner)
        decision = rotated
        return result
    }

    @Synchronized fun finalizeAtTeardown(statusDigests: List<String>, pidSnapshotDigest: String, trustedTimeDigest: String): ProjectionHead {
        if (clock.instant() != context.teardown || engine.isFinalized()) throw TrustRefusal(RefusalCode.FINALIZED)
        if (engine.all().none { it.issuedAt == cutover && it.signerKeyVersionId == successorSigner.keyVersionId }) {
            failedRotationEvidence = true
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        validateDecision(decision, preCutover = false)
        require(statusDigests.isNotEmpty() && statusDigests == statusDigests.sorted() && statusDigests.toSet().size == statusDigests.size)
        require((statusDigests + pidSnapshotDigest + trustedTimeDigest).all { it.matches(Regex("^[0-9a-f]{64}$")) })
        val finalDecision = decision.deepCopy()
        finalDecision.set("final_teardown_publication", JSON.createObjectNode()
            .put("teardown_at", context.teardown.toString())
            .set("status_digests", JSON.createArrayNode().also { array -> statusDigests.forEach(array::add) })
            .put("pid_snapshot_digest", pidSnapshotDigest).put("trusted_time_anchor_digest", trustedTimeDigest))
        val result = engine.append(context.teardown, finalDecision, successorSigner, profile.finalTeardownValidityHours, finalize = true)
        decision = finalDecision
        return result
    }

    private fun heartbeat(at: Instant): ProjectionHead {
        requireMutable(at)
        val signer = if (at < cutover) currentSigner else successorSigner
        return engine.append(at, decision.deepCopy(), signer)
    }

    private fun requireMutable(at: Instant) {
        if (engine.isFinalized() || at >= context.teardown) throw TrustRefusal(RefusalCode.FINALIZED)
        if (at == cutover) rotateIfDue()
        if (at > cutover && engine.all().none { it.issuedAt >= cutover && it.signerKeyVersionId == successorSigner.keyVersionId }) {
            failedRotationEvidence = true
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
    }

    private fun validateDecision(candidate: ObjectNode, preCutover: Boolean) {
        if (candidate.propertyNames().toSet() != profile.projectionDecisionFields.toSet() || candidate["schema_version"]?.asLong() != 1L ||
            candidate.text("profile_id") != context.profileId || candidate.text("run_id") != context.runId ||
            candidate.text("bootstrap_digest") != bootstrap.compactDigest ||
            !Jcs.encode(candidate["trust_domains"]).contentEquals(bootstrap.trustRoots.bytes())
        ) invalid()
        val history = candidate["key_history"] as? ArrayNode ?: invalid()
        val rows = (0 until history.size()).map { index -> history[index] as? ObjectNode ?: invalid() }
        val current = rows.filter { it.text("logical_key_id") == profile.projection.logicalKeyId && it.text("state") == "CURRENT" }
        val next = rows.filter { it.text("state") == "NEXT" }
        val old = rows.singleOrNull { it.text("key_version_id") == currentSigner.keyVersionId } ?: invalid()
        val successor = rows.singleOrNull { it.text("key_version_id") == successorSigner.keyVersionId } ?: invalid()
        if (old.instant("signing_not_after") != cutover || successor.instant("signing_not_before") != cutover ||
            !successor.instant("signing_not_after").isAfter(cutover) || successor.instant("signing_not_after") > context.teardown
        ) invalid()
        if (preCutover) {
            if (current.singleOrNull()?.text("key_version_id") != currentSigner.keyVersionId ||
                next.singleOrNull()?.text("key_version_id") != successorSigner.keyVersionId) invalid()
        } else if (current.singleOrNull()?.text("key_version_id") != successorSigner.keyVersionId || next.isNotEmpty()) invalid()
        val bootstrapRows = rows.filter { it.text("logical_key_id") == profile.bootstrapLogicalKeyId }
        if (bootstrapRows.singleOrNull()?.text("state") != "RETIRED_VALIDATION_ONLY") invalid()
        val final = candidate["final_teardown_publication"]
        if (final == null || !final.isString || final.asString() != "NONE") invalid()
    }

    private fun parseDecision(head: ProjectionHead): ObjectNode = JSON.readTree(requireNotNull(head.decisionPayload).bytes()) as? ObjectNode ?: invalid()
    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
}

internal class PrivateSigningSeal(
    private val runStart: Instant,
    private val plannedTeardown: Instant,
    private val clock: Clock,
) {
    @Volatile private var value: Instant? = null

    @Synchronized fun seal(at: Instant) {
        if (at != clock.instant() || at < runStart || at >= plannedTeardown) throw TrustRefusal(RefusalCode.FINALIZED)
        value?.let { sealedAt ->
            if (sealedAt != at) throw TrustRefusal(RefusalCode.FINALIZED)
            return
        }
        value = at
    }

    fun requireOpen() { if (value != null) throw TrustRefusal(RefusalCode.FINALIZED) }
    fun isSealed(): Boolean = value != null
    fun sealedAt(): Instant? = value
}
