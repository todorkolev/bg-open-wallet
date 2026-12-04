package bg.openwallet.trustpublication

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

/** The projection signer rotates exactly once, at run start plus the profile's rotation hours (the cutover second). */
internal fun CanonicalTrustProfile.cutoverAt(context: RunContext): Instant = context.runStart.plus(Duration.ofHours(rotationHours))

/** A link's signed validity: the final teardown link carries the final validity, every other link the contract's. */
internal fun CanonicalTrustProfile.linkValidity(contract: ArtifactContract, final: Boolean): Duration =
    Duration.ofHours(if (final) finalTeardownValidityHours else contract.signedValidityHours)

/** The latest `issued_at` a link may carry against the clock reading [now]: the profile's issued-at skew. */
internal fun CanonicalTrustProfile.latestIssuedAt(now: Instant): Instant = now.plus(Duration.ofMinutes(issuedAtSkewMinutes))

internal class ChainEngine(
    private val profile: CanonicalTrustProfile,
    private val contract: ArtifactContract,
    private val context: RunContext,
    signers: Collection<ProjectionSigner>,
    private val persistence: ChainPersistence,
    private val clock: Clock,
) {
    private val namespace = ProjectionNamespace(contract.artifactId, context.profileId, context.runId)
    private val cutover = profile.cutoverAt(context)
    private val codec = ProjectionCodec(profile, contract, signers)
    private var persisted: PersistedChain? = persistence.load(namespace)
    private var heads: List<ProjectionHead> = persisted?.let(::recoverStored).orEmpty()
    private var conflicted = false

    fun isEmpty(): Boolean = heads.isEmpty()
    @Synchronized fun isFinalized(): Boolean = persisted?.finalized == true
    @Synchronized fun all(): List<ProjectionHead> = heads
    fun earlyShutdownAt(): Instant? = persistence.earlyShutdownAt(namespace)
    fun recordEarlyShutdown(at: Instant) = persistence.recordEarlyShutdown(namespace, at)
    fun acknowledgedTimeDigest(): String? = persistence.acknowledgedTimeDigest(namespace)
    fun recordAcknowledgedTimeDigest(digest: String) = persistence.recordAcknowledgedTimeDigest(namespace, digest)
    fun missedTeardownFinding(): MissedTeardownFinding? = persistence.missedTeardownFinding(namespace)
    fun recordMissedTeardownFinding(finding: MissedTeardownFinding) = persistence.recordMissedTeardownFinding(namespace, finding)

    @Synchronized fun prepareFinalAnchor(signer: ProjectionSigner): ProjectionHead {
        requireHealthy()
        requireFinalSecond()
        preparedFinalAnchor()?.let { return it }
        if (isFinalized() || contract.artifactId != profile.trustedTime.artifactId) invalid()
        val prior = heads.lastOrNull() ?: invalid()
        val digest = sha256Hex(prior.compact.bytes())
        val payload = envelope(context.teardown, null, final = true, prior.sequence + 1, digest)
        val input = codec.signingInput(payload, signer)
        val head = signHead(input, payload, signer.keyVersionId, finalize = true)
        requireFinalSecond()
        if (!persistence.storePreparedFinal(namespace, digest, head.compact)) conflict()
        return head
    }

    @Synchronized fun preparedFinalAnchor(): ProjectionHead? {
        requireHealthy()
        if (isFinalized()) return heads.last()
        val compact = persistence.preparedFinal(namespace) ?: return null
        val prior = heads.lastOrNull() ?: invalid()
        val bytes = compact.bytes()
        if (bytes.size > profile.chainObjectMaximumBytes) invalid()
        val (payload, kid) = codec.verify(bytes)
        if (!Jcs.encode(payload).contentEquals(Jcs.encode(envelope(context.teardown, null,
                final = true, prior.sequence + 1, sha256Hex(prior.compact.bytes()))))) invalid()
        return ProjectionHead(prior.sequence + 1, context.teardown, payload.instant("expires_at"), compact, null, kid)
    }

    private fun requireFinalSecond() {
        if (clock.instant().epochSecond != context.teardown.epochSecond) invalid()
    }

    private fun isFirstPostCutover(issued: Instant): Boolean =
        contract.artifactId == profile.projection.artifactId &&
            issued == cutover &&
            heads.lastOrNull()?.issuedAt?.let { it < cutover } == true

    private fun requireCutoverSecond() {
        if (clock.instant().epochSecond != cutover.epochSecond) invalid()
    }

    private fun envelope(at: Instant, decision: ObjectNode?, final: Boolean, sequence: Long,
        previous: String): ObjectNode {
        val payload = JSON.createObjectNode().put("profile_id", context.profileId).put("run_id", context.runId)
            .put("sequence", sequence).put("issued_at", at.toString())
            .put("expires_at", at.plus(profile.linkValidity(contract, final)).toString()).put("previous_digest", previous)
        if (decision != null) payload.put("payload_digest", sha256Hex(Jcs.encode(decision))).set("payload", decision)
        return payload
    }

    @Synchronized fun append(at: Instant, decision: ObjectNode?, signer: ProjectionSigner,
        finalize: Boolean = false, beforeFinalCommit: () -> Unit = {}): ProjectionHead {
        requireHealthy()
        if (isFinalized()) throw TrustRefusal(RefusalCode.FINALIZED)
        val issued = at.truncatedTo(ChronoUnit.SECONDS)
        if (at != issued || heads.lastOrNull()?.issuedAt?.let { issued < it } == true ||
            issued > profile.latestIssuedAt(clock.instant())
        ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val sequence = heads.size.toLong()
        val previous = heads.lastOrNull()?.compact?.bytes()?.let(::sha256Hex) ?: profile.emptyChainValue
        val payload = envelope(issued, decision, finalize, sequence, previous)
        val input = codec.signingInput(payload, signer)
        if (input.size + 87 > profile.chainObjectMaximumBytes) invalid()
        // The ordinary trust broker advances its head before returning the signature.
        // Persist the exact input first so a retry never varies the sequence or timestamp.
        val pending = if (contract.artifactId == profile.projection.artifactId && sequence != 0L) {
            PendingChainLink(ExactBytes(input), previous).also {
                if (!persistence.prepare(namespace, it)) conflict()
            }
        } else null
        return signAndCommit(input, payload, signer.keyVersionId, finalize, pending, beforeFinalCommit)
    }

    @Synchronized fun recoverPending(allowOrdinary: Boolean, beforeFinalCommit: (ObjectNode) -> Unit, validate: (ObjectNode, String, Boolean) -> Unit): Boolean {
        val pending = persistence.pending(namespace) ?: return false
        val input = pending.signingInput.bytes()
        val last = heads.lastOrNull() ?: invalid()
        val storedInput = last.compact.bytes().toString(StandardCharsets.US_ASCII).substringBeforeLast('.')
        if (storedInput == input.toString(StandardCharsets.US_ASCII)) {
            // The archive CAS was durable before the earlier process could remove the journal.
            persistence.clearPending(namespace, pending)
            return false
        }
        if (isFinalized() || input.size + 87 > profile.chainObjectMaximumBytes) invalid()
        val (payload, kid) = codec.parseSigningInput(input)
        val issued = payload.instant("issued_at")
        val previous = sha256Hex(last.compact.bytes())
        val finalize = issued == context.teardown
        if (!finalize && !allowOrdinary) return false
        if (payload.propertyNames().toSet() != contract.payloadFields.toSet() ||
            payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
            payload["sequence"]?.takeIf { it.isIntegralNumber }?.asLong() != last.sequence + 1 ||
            payload.text("previous_digest") != previous || pending.previousDigest != previous ||
            issued < last.issuedAt || issued > context.teardown ||
            payload.instant("expires_at") != issued.plus(profile.linkValidity(contract, finalize))) invalid()
        val decision = payload["payload"] as? ObjectNode ?: invalid()
        if (payload.text("payload_digest") != sha256Hex(Jcs.encode(decision))) invalid()
        validate(payload, kid, finalize)
        signAndCommit(input, payload, kid, finalize, pending) { beforeFinalCommit(decision) }
        return true
    }

    private fun signHead(input: ByteArray, payload: ObjectNode, kid: String, finalize: Boolean): ProjectionHead {
        val compact = codec.sign(input, kid, finalize)
        try {
            codec.verify(compact.bytes())
        } catch (failure: TrustRefusal) {
            throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
        }
        return ProjectionHead(heads.size.toLong(), payload.instant("issued_at"), payload.instant("expires_at"), compact,
            payload["payload"]?.let { ExactBytes(Jcs.encode(it)) }, kid)
    }

    private fun signAndCommit(
        input: ByteArray, payload: ObjectNode, kid: String, finalize: Boolean, pending: PendingChainLink?,
        beforeFinalCommit: () -> Unit,
    ): ProjectionHead {
        val cutoverLink = isFirstPostCutover(payload.instant("issued_at"))
        if (finalize) requireFinalSecond()
        if (cutoverLink) requireCutoverSecond()
        val nextHead = signHead(input, payload, kid, finalize)
        val nextState = PersistedChain(persisted?.objects.orEmpty() + nextHead.compact, finalize)
        val expectedDigest = persisted?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
        val committed = persistence.compareAndSwap(namespace, expectedDigest, persisted, nextState) {
            if (finalize) {
                beforeFinalCommit()
                requireFinalSecond()
            }
            if (cutoverLink) requireCutoverSecond()
        }
        if (!committed) conflict()
        persisted = nextState
        heads = heads + nextHead
        // The CAS accepted the decision. Cleanup is retried before staging the next successor.
        pending?.let { runCatching { persistence.clearPending(namespace, it) } }
        return nextHead
    }

    private fun conflict(): Nothing {
        conflicted = true
        invalid()
    }

    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)

    @Synchronized fun current(committedFinal: ProjectionHead? = null, keepThroughTeardownSecond: Boolean = false): ProjectionHead {
        requireHealthy()
        val head = committedFinal ?: heads.lastOrNull() ?: invalid()
        val now = clock.instant()
        val waitingForCommit = keepThroughTeardownSecond && now.epochSecond == context.teardown.epochSecond
        if (now < context.runStart || now >= head.expiresAt || now >= context.teardown && !isFinalized() && committedFinal == null && !waitingForCommit ||
            head.compact.bytes().size > profile.currentResponseMaximumBytes) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        return head
    }

    @Synchronized fun chainPage(firstSequence: Long, targetSequence: Long, committedFinal: ProjectionHead? = null): ObjectNode {
        requireHealthy()
        if (clock.instant() < context.runStart) invalid()
        val visible = if (committedFinal != null && !isFinalized()) heads + committedFinal else heads
        if (firstSequence < 0 || targetSequence < firstSequence || targetSequence >= visible.size) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val target = visible[targetSequence.toInt()]
        val page = JSON.createObjectNode().put("schema_version", 1).put("artifact_id", contract.artifactId)
            .put("profile_id", context.profileId).put("run_id", context.runId).put("first_sequence", firstSequence)
            .put("last_sequence", firstSequence).put("target_head_sequence", targetSequence)
            .put("target_head_digest", sha256Hex(target.compact.bytes())).put("has_more", firstSequence < targetSequence)
            .set("objects", JSON.createArrayNode())
        val objects = page["objects"] as ArrayNode
        val maximumLast = minOf(targetSequence, firstSequence + profile.chainObjectCardinalityMaximum - 1)
        for (sequence in firstSequence..maximumLast) {
            val compact = visible[sequence.toInt()].compact.bytes()
            if (compact.size > profile.chainObjectMaximumBytes) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            objects.add(compact.toString(StandardCharsets.US_ASCII))
            page.put("last_sequence", sequence).put("has_more", sequence < targetSequence)
            if (Jcs.encode(page).size > profile.chainResponseMaximumBytesPerPage) {
                objects.remove(objects.size() - 1)
                if (objects.isEmpty) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
                page.put("last_sequence", sequence - 1).put("has_more", true)
                break
            }
        }
        if (page.propertyNames().toList() != profile.chainResponseFields) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return page
    }

    private fun recoverStored(stored: PersistedChain): List<ProjectionHead> {
        if (stored.objects.isEmpty()) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        var previous: ByteArray? = null
        var priorIssued: Instant? = null
        return stored.objects.mapIndexed { index, exact ->
            val compact = exact.bytes()
            if (compact.size > profile.chainObjectMaximumBytes) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val (payload, kid) = codec.verify(compact)
            if (payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
                payload["sequence"]?.asLong() != index.toLong()) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val issued = payload.instant("issued_at")
            val expires = payload.instant("expires_at")
            val final = stored.finalized && index == stored.objects.lastIndex
            if (priorIssued?.let { issued < it } == true || issued > profile.latestIssuedAt(clock.instant()) ||
                issued < context.runStart || issued > context.teardown || final != (issued == context.teardown) ||
                expires != issued.plus(profile.linkValidity(contract, final))
            ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val expectedPrior = previous?.let(::sha256Hex) ?: profile.emptyChainValue
            if (payload.text("previous_digest") != expectedPrior || (index == 0) != (expectedPrior == profile.emptyChainValue)) {
                throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            val decision = payload["payload"]?.let(Jcs::encode)
            if ((contract.artifactId == profile.projection.artifactId) != (decision != null) ||
                decision != null && payload.text("payload_digest") != sha256Hex(decision)
            ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            previous = compact.copyOf()
            priorIssued = issued
            ProjectionHead(index.toLong(), issued, expires, exact, decision?.let(::ExactBytes), kid)
        }
    }

    private fun requireHealthy() { if (conflicted) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID) }

}

/** Consumer-side all-or-nothing bounded-page recovery. Expired links authenticate history only. */
class ChainRecovery(
    private val profile: CanonicalTrustProfile,
    private val contract: ArtifactContract,
    private val context: RunContext,
    signers: Collection<ProjectionSigner>,
    private val expectedGenesisDigest: String,
    private val clock: Clock,
) {
    private val codec = ProjectionCodec(profile, contract, signers)
    private val verifier = ChainPageVerifier(profile, contract, context, expectedGenesisDigest, codec::verify)
    @Volatile private var accepted: ProjectionHead? = null

    fun acceptedHead(): ProjectionHead? = accepted

    @Synchronized fun accept(pageBytes: List<ByteArray>, capturedSequence: Long, capturedDigest: String): ProjectionHead =
        verifier.verify(pageBytes, capturedSequence, capturedDigest, accepted, clock.instant()).also { accepted = it }
}

/** Verifies a candidate without advancing any consumer state. */
internal class ChainPageVerifier(
    private val profile: CanonicalTrustProfile,
    private val contract: ArtifactContract,
    private val context: RunContext,
    private val expectedGenesisDigest: String,
    private val verifyCompact: (ByteArray) -> Pair<ObjectNode, String>,
) {
    fun verify(
        pageBytes: List<ByteArray>,
        capturedSequence: Long,
        capturedDigest: String,
        prior: ProjectionHead?,
        at: Instant,
    ): ProjectionHead {
        try {
            if (pageBytes.isEmpty() || !capturedDigest.matches(Regex("^[0-9a-f]{64}$"))) invalid()
            var expectedSequence = prior?.sequence?.plus(1) ?: 0L
            var previousDigest = prior?.compact?.bytes()?.let(::sha256Hex) ?: profile.emptyChainValue
            var previous = prior
            var final: ProjectionHead? = null
            pageBytes.forEachIndexed { pageIndex, raw ->
                if (raw.size > profile.chainResponseMaximumBytesPerPage || !raw.contentEquals(Jcs.encodeRaw(raw))) invalid()
                val page = parseExactObject(raw, profile.chainResponseFields.toSet())
                if (page.chainInteger("schema_version") != 1L || page.text("artifact_id") != contract.artifactId ||
                    page.text("profile_id") != context.profileId || page.text("run_id") != context.runId ||
                    page.chainInteger("first_sequence") != expectedSequence ||
                    page.chainInteger("target_head_sequence") != capturedSequence || page.text("target_head_digest") != capturedDigest
                ) invalid()
                val objects = page["objects"] as? ArrayNode ?: invalid()
                val last = page.chainInteger("last_sequence")
                val hasMore = page["has_more"].takeIf { it.isBoolean }?.asBoolean() ?: invalid()
                if (objects.isEmpty || objects.size() > profile.chainObjectCardinalityMaximum ||
                    last != expectedSequence + objects.size() - 1 || last > capturedSequence ||
                    hasMore != (last < capturedSequence) || hasMore != (pageIndex < pageBytes.lastIndex)
                ) invalid()
                objects.forEach { node ->
                    val compact = node.takeIf { it.isString }?.asString()?.toByteArray(StandardCharsets.US_ASCII) ?: invalid()
                    if (compact.size > profile.chainObjectMaximumBytes) invalid()
                    val (payload, kid) = verifyCompact(compact)
                    if (payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
                        payload.chainInteger("sequence") != expectedSequence || payload.text("previous_digest") != previousDigest
                    ) invalid()
                    val issued = payload.instant("issued_at")
                    val expires = payload.instant("expires_at")
                    if (previous?.let { issued < it.issuedAt || it.issuedAt == context.teardown } == true ||
                        expectedSequence == 0L && issued != context.runStart ||
                        issued > profile.latestIssuedAt(at) ||
                        issued < context.runStart || issued > context.teardown ||
                        expires != issued.plus(profile.linkValidity(contract, final = issued == context.teardown))
                    ) invalid()
                    val decision = payload["payload"]?.let(Jcs::encode)
                    if (decision != null && payload.text("payload_digest") != sha256Hex(decision)) invalid()
                    if (contract.artifactId == profile.projection.artifactId) {
                        verifyProjectionSigner(payload["payload"] as? ObjectNode ?: invalid(), kid, issued, previous)
                    }
                    val head = ProjectionHead(expectedSequence, issued, expires, ExactBytes(compact), decision?.let(::ExactBytes), kid)
                    final = head
                    previous = head
                    previousDigest = sha256Hex(compact)
                    if (expectedSequence == 0L && previousDigest != expectedGenesisDigest) invalid()
                    expectedSequence++
                }
            }
            val result = final ?: invalid()
            if (result.sequence != capturedSequence || previousDigest != capturedDigest || at >= result.expiresAt) invalid()
            return result
        } catch (failure: TrustRefusal) {
            if (failure.code == RefusalCode.RECOVERY_CHAIN_INVALID) throw failure
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        } catch (failure: Exception) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
    }

    private fun verifyProjectionSigner(decision: ObjectNode, kid: String, issued: Instant, previous: ProjectionHead?) {
        val cutover = profile.cutoverAt(context)
        val finalValidity = context.teardown.plus(Duration.ofHours(profile.finalTeardownValidityHours))
        fun signerRows(value: ObjectNode): List<ObjectNode> {
            val history = value["key_history"] as? ArrayNode ?: invalid()
            return history.toList().map { it as? ObjectNode ?: invalid() }.filter { it.text("logical_key_id") == contract.logicalKeyId }
        }
        val rows = signerRows(decision)
        if (rows.size != 2 || rows.map { it.text("key_version_id") }.toSet().size != 2) invalid()
        val predecessor = rows.single { it.chainInteger("activation_sequence") == 1L }
        val successor = rows.single { it.chainInteger("activation_sequence") == 2L }
        val preCutover = issued < cutover
        val signer = if (preCutover) predecessor else successor
        if (predecessor.text("state") != if (preCutover) "CURRENT" else "RETIRED_VALIDATION_ONLY") invalid()
        if (successor.text("state") != if (preCutover) "NEXT" else "CURRENT") invalid()
        if (predecessor.instant("signing_not_after") != cutover || successor.instant("signing_not_before") != cutover ||
            successor.instant("signing_not_after") <= cutover ||
            successor.instant("signing_not_after") != context.teardown ||
            successor.instant("valid_from") != context.runStart ||
            successor.instant("valid_until") != finalValidity ||
            kid != signer.text("key_version_id") || issued < signer.instant("signing_not_before") ||
            issued > signer.instant("signing_not_after") ||
            issued != context.teardown && issued == signer.instant("signing_not_after") ||
            issued < signer.instant("valid_from") || issued >= signer.instant("valid_until")
        ) invalid()
        val finalPublication = decision["final_teardown_publication"] ?: invalid()
        if (issued == context.teardown) {
            val binding = finalPublication as? ObjectNode ?: invalid()
            requireFinalTeardownBinding(binding, context)
        } else if (!finalPublication.isString || finalPublication.asString() != "NONE") {
            invalid()
        }
        if (previous != null) {
            val priorDecision = JSON.readTree(previous.decisionPayload?.bytes() ?: invalid()) as? ObjectNode ?: invalid()
            val oldRows = signerRows(priorDecision).associateBy { it.text("key_version_id") }
            if (previous.issuedAt < cutover && !preCutover && issued != cutover) invalid()
            for (row in rows) {
                val priorRow = oldRows[row.text("key_version_id")] ?: invalid()
                if (priorRow.deepCopy().put("state", row.text("state")) != row) invalid()
            }
        }
    }

    private fun ObjectNode.chainInteger(field: String): Long =
        get(field)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong() ?: invalid()

    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
}
