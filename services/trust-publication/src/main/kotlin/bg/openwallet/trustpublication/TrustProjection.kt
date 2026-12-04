package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.RunHorizon
import bg.openwallet.infra.keys.requireBootstrapPinnedKeyHistory
import bg.openwallet.infra.keys.requireProjectionTrustDomains
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

class TrustProjectionService(
    private val profile: CanonicalTrustProfile,
    private val bootstrap: VerifiedBootstrap,
    private val currentSigner: ProjectionSigner,
    private val successorSigner: ProjectionSigner,
    initialDecision: ObjectNode,
    persistence: ChainPersistence,
    private val clock: Clock,
    private val finalStatus: FinalStatusPublicationSource? = null,
    private val anchors: TrustedTimeAnchorService? = null,
) {
    private val context = bootstrap.context
    private val horizon = RunHorizon(
        context.profileId,
        profile.executionOverlay,
        context.runId,
        (JSON.readTree(bootstrap.payload.bytes()) as ObjectNode).instant("generated_at"),
        context.runStart,
        context.teardown,
    )
    private val cutover = profile.cutoverAt(context)
    private val engine = ChainEngine(profile, profile.projection, context, listOf(currentSigner, successorSigner), persistence, clock)
    private val operationSeal = PrivateSigningSeal(context.runStart, context.teardown, clock, engine)
    private var decision: ObjectNode = initialDecision.deepCopy()
    @Volatile private var failedRotationEvidence = false
    @Volatile private var missedTeardown: MissedTeardownFinding? = engine.missedTeardownFinding()

    init {
        require(currentSigner.logicalKeyId == profile.projection.logicalKeyId && successorSigner.logicalKeyId == profile.projection.logicalKeyId)
        require(currentSigner.keyVersionId == bootstrap.initialProjectionSignerKeyVersionId)
        require(currentSigner.keyVersionId != successorSigner.keyVersionId)
        anchors?.registerTimeConsumer(currentSigner)
        anchors?.registerTimeConsumer(successorSigner)
        validateDecision(decision, preCutover = true)
        if (!engine.isEmpty() && !engine.isFinalized() && clock.instant().epochSecond > context.teardown.epochSecond) {
            recordMissedTeardown("TEARDOWN_SECOND_MISSED")
        }
        try {
            recoverPending()
        } catch (failure: Exception) {
            if (!engine.isEmpty() && !engine.isFinalized() && clock.instant().epochSecond >= context.teardown.epochSecond) {
                try {
                    recordMissedTeardownFailure(failure)
                } catch (persistFailure: Exception) {
                    failure.addSuppressed(persistFailure)
                }
            }
            throw failure
        }
        if (engine.isEmpty()) {
            if (clock.instant().epochSecond != context.runStart.epochSecond) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            withTrustBrokerTimeRecovery(currentSigner) {
                engine.append(context.runStart, decision.deepCopy(), currentSigner)
            }
        } else {
            val heads = engine.all()
            val first = heads.first()
            if (first.sequence != 0L || first.issuedAt != context.runStart || first.signerKeyVersionId != currentSigner.keyVersionId) invalid()
            if (engine.isFinalized() != (heads.last().issuedAt == context.teardown)) invalid()
            heads.forEachIndexed { index, head ->
                if (head.issuedAt < context.runStart || head.issuedAt > context.teardown ||
                    head.signerKeyVersionId != signerAt(head.issuedAt).keyVersionId) invalid()
                if (index > 0 && heads[index - 1].issuedAt < cutover && head.issuedAt >= cutover && head.issuedAt != cutover) invalid()
                val recovered = parseDecision(head)
                if (head.issuedAt == context.teardown) {
                    if (index != heads.lastIndex) invalid()
                    val binding = recovered["final_teardown_publication"] as? ObjectNode ?: invalid()
                    requireFinalBinding(binding)
                    if (finalStatus != null) requirePreparedFinal(recovered)
                    else if (anchors != null && anchors.preparedFinalByDigest(binding.text("final_trusted_time_anchor_digest")) == null) invalid()
                    recovered.put("final_teardown_publication", "NONE")
                }
                validateDecision(recovered, preCutover = head.issuedAt < cutover)
            }
            decision = parseDecision(heads.last())
        }
        if (!engine.isFinalized() && clock.instant().epochSecond > context.teardown.epochSecond) {
            recordMissedTeardown("TEARDOWN_SECOND_MISSED")
        }
        anchors?.bindFinalProjection(this)
    }

    fun current(): ProjectionHead {
        if (!engine.isFinalized() && clock.instant().epochSecond > context.teardown.epochSecond) {
            recordMissedTeardown("TEARDOWN_SECOND_MISSED")
        }
        return engine.current(keepThroughTeardownSecond = true)
    }
    fun chainPage(first: Long, target: Long): ObjectNode = engine.chainPage(first, target)
    fun failedRotationRecorded(): Boolean = failedRotationEvidence ||
        operationSeal.sealedAt()?.let { it < cutover } == true
    fun missedTeardownRecorded(): Boolean = missedTeardown != null
    fun missedTeardownFinding(): MissedTeardownFinding? = missedTeardown

    @Synchronized internal fun recordMissedTeardownFailure(failure: Throwable) {
        val label = (failure as? TrustRefusal)?.code?.name ?: failure::class.simpleName ?: "FAILURE"
        recordMissedTeardown("FINALIZATION_FAILED:$label")
    }

    @Synchronized private fun recordMissedTeardown(reason: String) {
        if (engine.isFinalized() || missedTeardown != null) return
        val finding = MissedTeardownFinding(context.teardown, clock.nowSecond(), reason)
        engine.recordMissedTeardownFinding(finding)
        missedTeardown = engine.missedTeardownFinding() ?: finding
    }

    internal fun committedFinalTimeDigest(): String? {
        val head = engine.all().lastOrNull() ?: return null
        if (head.issuedAt != context.teardown) return null
        return (parseDecision(head)["final_teardown_publication"] as? ObjectNode)?.text("final_trusted_time_anchor_digest") ?: invalid()
    }
    fun earlyShutdownAt(): Instant? = operationSeal.sealedAt()

    @Synchronized fun earlyOperationalShutdown(at: Instant) = operationSeal.seal(at)

    @Synchronized fun publishDecisionChange(at: Instant, nextDecision: ObjectNode): ProjectionHead {
        operationSeal.requireOpen()
        recoverPending()
        requireMutable(at)
        val preCutover = at < cutover
        validateDecision(nextDecision, preCutover)
        if (Jcs.encode(nextDecision).contentEquals(Jcs.encode(decision))) return heartbeat(at)
        val signer = signerAt(at)
        val head = withTrustBrokerTimeRecovery(signer) {
            engine.append(at, nextDecision.deepCopy(), signer)
        }
        decision = nextDecision.deepCopy()
        return head
    }

    @Synchronized fun heartbeatIfDue(): Boolean {
        val now = operationSeal.ordinarySigningSecond() ?: return false
        if (recoverPending()) return true
        if (now == cutover) return rotateIfDue() != null
        val head = engine.all().last()
        if (now < head.issuedAt.plus(Duration.ofMinutes(profile.projection.heartbeatMinutes))) return false
        heartbeat(now)
        return true
    }

    @Synchronized fun rotateIfDue(): ProjectionHead? {
        operationSeal.requireOpen()
        val recovered = recoverPending()
        val now = clock.nowSecond()
        if (rotationHeads().isNotEmpty()) {
            return if (recovered && engine.all().last().issuedAt == cutover) engine.all().last() else null
        }
        if (now < cutover) return null
        if (now != cutover) failedRotation()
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
        val result = try {
            withTrustBrokerTimeRecovery(successorSigner) {
                engine.append(cutover, rotated, successorSigner)
            }
        } catch (failure: TrustRefusal) {
            if (clock.instant().epochSecond != cutover.epochSecond) failedRotationEvidence = true
            throw failure
        }
        decision = rotated
        return result
    }

    @Synchronized fun finalizeAtTeardownIfDue(): Boolean {
        if (engine.isFinalized()) return false
        val nowSecond = clock.instant().epochSecond
        if (nowSecond > context.teardown.epochSecond) {
            recordMissedTeardown("TEARDOWN_SECOND_MISSED")
            return false
        }
        if (nowSecond < context.teardown.epochSecond) return false
        try {
            recoverPending()
            if (engine.isFinalized()) return true
            val status = finalStatus ?: return false
            val timeService = anchors ?: return false
            val prepared = status.discoverPreparedFinal() ?: return false
            val finalTime = timeService.prepareFinalAtTeardown()
            finalizeAtTeardown(prepared.statusDigests, prepared.pidSnapshotDigest, sha256Hex(finalTime.compact.bytes()))
            return true
        } catch (failure: Exception) {
            try {
                recordMissedTeardownFailure(failure)
            } catch (persistFailure: Exception) {
                failure.addSuppressed(persistFailure)
            }
            throw failure
        }
    }

    @Synchronized fun finalizeAtTeardown(statusDigests: List<FinalStatusListDigest>, pidSnapshotDigest: String, trustedTimeDigest: String): ProjectionHead {
        if (!atTeardownSecond() || engine.isFinalized()) throw TrustRefusal(RefusalCode.FINALIZED)
        recoverPending()
        if (engine.isFinalized()) return engine.current()
        if (rotationHeads().none { it.issuedAt == cutover }) failedRotation()
        validateDecision(decision, preCutover = false)
        FinalStatusListDigest.requireOrdered(statusDigests, context.runId)
        require(pidSnapshotDigest.matches(digestPattern) && trustedTimeDigest.matches(digestPattern))
        val finalDecision = decision.deepCopy()
        finalDecision.set("final_teardown_publication", JSON.createObjectNode()
            .put("teardown_at", context.teardown.toString())
            .put("final_pid_status_snapshot_digest", pidSnapshotDigest)
            .put("final_trusted_time_anchor_digest", trustedTimeDigest)
            .set("final_status_list_digests", JSON.createArrayNode().also { array ->
                statusDigests.forEach { row ->
                    array.addObject().put("status_type", row.statusType).put("list_uri", row.listUri)
                        .put("compact_jwt_sha256", row.compactJwtSha256)
                }
            }))
        requirePreparedFinal(finalDecision)
        anchors?.preparedFinalByDigest(trustedTimeDigest)?.let { preparedTime ->
            anchors.deliverPreparedFinalTo(successorSigner, preparedTime)
        }
        val result = engine.append(context.teardown, finalDecision, successorSigner, finalize = true) {
            requirePreparedFinal(finalDecision)
        }
        decision = finalDecision
        return result
    }

    private fun recoverPending(): Boolean = withTrustBrokerTimeRecovery(signerAt(clock.nowSecond())) {
        engine.recoverPending(!operationSeal.isSealed(), ::requirePreparedFinal) { payload, kid, finalize ->
            val issuedAt = payload.instant("issued_at")
            if (kid != signerAt(issuedAt).keyVersionId) invalid()
            val candidate = payload["payload"] as? ObjectNode ?: invalid()
            if (finalize) {
                requirePreparedFinal(candidate)
                val base = candidate.deepCopy().put("final_teardown_publication", "NONE")
                if (!Jcs.encode(base).contentEquals(requireNotNull(engine.all().last().decisionPayload).bytes())) invalid()
                validateDecision(base, preCutover = false)
            } else validateDecision(candidate, preCutover = issuedAt < cutover)
        }
    }.also { recovered ->
        if (recovered) decision = parseDecision(engine.all().last())
    }

    private inline fun <T> withTrustBrokerTimeRecovery(signer: ProjectionSigner, operation: () -> T): T =
        try {
            operation()
        } catch (failure: Exception) {
            val timeService = anchors
            if (timeService == null || !isBrokerTimeSeedMissing(failure)) throw failure
            timeService.reseedConsumerBroker(signer)
            operation()
        }

    private fun requirePreparedFinal(candidate: ObjectNode) {
        val binding = candidate["final_teardown_publication"] as? ObjectNode ?: invalid()
        val rows = requireFinalBinding(binding)
        val status = finalStatus ?: invalid()
        if (anchors?.preparedFinalByDigest(binding.text("final_trusted_time_anchor_digest")) == null) invalid()
        verifyFinalStatusPublication(
            status, profile, context, candidate, rows, binding.text("final_pid_status_snapshot_digest"),
            bootstrap.keyHistory, bootstrap.genesisDigests["STATUS_PID_PAIR_SNAPSHOT"],
        )
    }

    private fun requireFinalBinding(binding: ObjectNode): List<FinalStatusListDigest> =
        requireFinalTeardownBinding(binding, context)

    private fun heartbeat(at: Instant): ProjectionHead {
        requireMutable(at)
        val signer = signerAt(at)
        return withTrustBrokerTimeRecovery(signer) {
            engine.append(at, decision.deepCopy(), signer)
        }
    }

    /** The one signer rule: the initial signer strictly before the cutover second, the successor from it on. */
    private fun signerAt(at: Instant): ProjectionSigner = if (at < cutover) currentSigner else successorSigner

    /** Heads the successor signed from the cutover second on: non-empty once the rotation committed. */
    private fun rotationHeads(): List<ProjectionHead> =
        engine.all().filter { it.issuedAt >= cutover && it.signerKeyVersionId == successorSigner.keyVersionId }

    /** A missed or failed rotation is durable evidence: it is recorded before the refusal. */
    private fun failedRotation(): Nothing {
        failedRotationEvidence = true
        throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    }

    private fun atTeardownSecond(): Boolean = clock.instant().epochSecond == context.teardown.epochSecond

    private fun requireMutable(at: Instant) {
        if (engine.isFinalized() || at >= context.teardown) throw TrustRefusal(RefusalCode.FINALIZED)
        if (at == cutover) rotateIfDue()
        if (at > cutover && rotationHeads().isEmpty()) failedRotation()
    }

    private fun validateDecision(candidate: ObjectNode, preCutover: Boolean) {
        if (candidate.propertyNames().toSet() != profile.projectionDecisionFields.toSet() || candidate["schema_version"]?.asLong() != 1L ||
            candidate.text("profile_id") != context.profileId || candidate.text("run_id") != context.runId ||
            candidate.text("bootstrap_digest") != bootstrap.compactDigest
        ) invalid()
        val history = candidate["key_history"] as? ArrayNode ?: invalid()
        try {
            val encodedHistory = Jcs.encode(history)
            requireProjectionTrustDomains(bootstrap.trustRoots.bytes(), Jcs.encode(candidate["trust_domains"]), encodedHistory)
            requireBootstrapPinnedKeyHistory(
                bootstrapKeyHistory = bootstrap.keyHistory.bytes(),
                candidateKeyHistory = encodedHistory,
                horizon = horizon,
                currentVersion = currentSigner.keyVersionId,
                currentSpki = currentSigner.publicKeySpki(),
                nextVersion = successorSigner.keyVersionId,
                nextSpki = successorSigner.publicKeySpki(),
                preCutover = preCutover,
            )
        } catch (failure: Exception) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
        val rows = (0 until history.size()).map { index -> history[index] as? ObjectNode ?: invalid() }
        val current = rows.filter { it.text("logical_key_id") == profile.projection.logicalKeyId && it.text("state") == "CURRENT" }
        val next = rows.filter { it.text("state") == "NEXT" }
        val old = rows.singleOrNull { it.text("key_version_id") == currentSigner.keyVersionId &&
            it.text("logical_key_id") == profile.projection.logicalKeyId } ?: invalid()
        val successor = rows.singleOrNull { it.text("key_version_id") == successorSigner.keyVersionId &&
            it.text("logical_key_id") == profile.projection.logicalKeyId } ?: invalid()
        val successorJwk = successor["public_jwk"] as? ObjectNode ?: invalid()
        val successorSpki = BootstrapVerifier(profile).verifyJwk(successorJwk)
        val finalValidity = context.teardown.plus(Duration.ofHours(profile.finalTeardownValidityHours))
        if (old.text("spki_sha256") != sha256Hex(currentSigner.publicKeySpki()) ||
            successor.text("spki_sha256") != sha256Hex(successorSigner.publicKeySpki()) ||
            !successorSpki.contentEquals(successorSigner.publicKeySpki()) ||
            old.instant("signing_not_after") != cutover || successor.instant("signing_not_before") != cutover ||
            !successor.instant("signing_not_after").isAfter(cutover) || successor.instant("signing_not_after") != context.teardown ||
            successor.instant("valid_from") != context.runStart ||
            successor.instant("valid_until") != finalValidity
        ) invalid()
        if (preCutover) {
            if (current.singleOrNull()?.text("key_version_id") != currentSigner.keyVersionId ||
                next.singleOrNull()?.text("key_version_id") != successorSigner.keyVersionId) invalid()
        } else if (current.singleOrNull()?.text("key_version_id") != successorSigner.keyVersionId ||
            old.text("state") != "RETIRED_VALIDATION_ONLY" || next.isNotEmpty()) invalid()
        val bootstrapRows = rows.filter { it.text("logical_key_id") == profile.bootstrapLogicalKeyId }
        if (bootstrapRows.singleOrNull()?.text("state") != "RETIRED_VALIDATION_ONLY") invalid()
        val final = candidate["final_teardown_publication"]
        if (final == null || !final.isString || final.asString() != "NONE") invalid()
    }

    private fun parseDecision(head: ProjectionHead): ObjectNode = JSON.readTree(requireNotNull(head.decisionPayload).bytes()) as? ObjectNode ?: invalid()
    private companion object {
        val digestPattern = Regex("[0-9a-f]{64}")
    }
    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
}

internal class PrivateSigningSeal(
    private val runStart: Instant,
    private val plannedTeardown: Instant,
    private val clock: Clock,
    private val engine: ChainEngine,
) {
    @Volatile private var value: Instant? = engine.earlyShutdownAt()?.also {
        val itSecond = it.truncatedTo(ChronoUnit.SECONDS)
        if (itSecond < runStart || itSecond >= plannedTeardown || itSecond > clock.nowSecond()) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
    }

    @Synchronized fun seal(at: Instant) {
        val atSecond = at.truncatedTo(ChronoUnit.SECONDS)
        if (atSecond != clock.nowSecond() || atSecond < runStart || atSecond >= plannedTeardown) throw TrustRefusal(RefusalCode.FINALIZED)
        value?.let { sealedAt ->
            if (sealedAt.truncatedTo(ChronoUnit.SECONDS) != atSecond) throw TrustRefusal(RefusalCode.FINALIZED)
            return
        }
        engine.recordEarlyShutdown(atSecond)
        value = atSecond
    }

    /** The current second while ordinary (heartbeat) signing is open: unsealed, in `[run_start, teardown)`, not final. */
    fun ordinarySigningSecond(): Instant? = clock.nowSecond().takeUnless { now ->
        value != null || now < runStart || now >= plannedTeardown || engine.isFinalized()
    }

    fun requireOpen() { if (value != null) throw TrustRefusal(RefusalCode.FINALIZED) }
    fun isSealed(): Boolean = value != null
    fun sealedAt(): Instant? = value
}
