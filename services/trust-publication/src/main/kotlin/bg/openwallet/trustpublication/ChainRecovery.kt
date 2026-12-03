package bg.openwallet.trustpublication

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

internal class ChainEngine(
    private val profile: CanonicalTrustProfile,
    private val contract: ArtifactContract,
    private val context: RunContext,
    signers: Collection<ProjectionSigner>,
    private val persistence: ChainPersistence,
    private val clock: Clock,
) {
    private val namespace = ProjectionNamespace(contract.artifactId, context.profileId, context.runId)
    private val codec = ProjectionCodec(profile, contract, signers)
    private var persisted: PersistedChain? = persistence.load(namespace)
    private var heads: List<ProjectionHead> = persisted?.let(::recoverStored).orEmpty()
    private var conflicted = false

    fun isEmpty(): Boolean = heads.isEmpty()
    fun isFinalized(): Boolean = persisted?.finalized == true
    fun all(): List<ProjectionHead> = heads

    @Synchronized fun append(at: Instant, decision: ObjectNode?, signer: ProjectionSigner, validityHours: Long = contract.signedValidityHours,
        finalize: Boolean = false): ProjectionHead {
        requireHealthy()
        if (isFinalized()) throw TrustRefusal(RefusalCode.FINALIZED)
        val issued = at.truncatedTo(ChronoUnit.SECONDS)
        if (at != issued || heads.lastOrNull()?.issuedAt?.let { issued < it } == true ||
            issued > clock.instant().plus(Duration.ofMinutes(profile.issuedAtSkewMinutes))
        ) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val sequence = heads.size.toLong()
        val previous = heads.lastOrNull()?.compact?.bytes()?.let(::sha256Hex) ?: profile.emptyChainValue
        val payload = JSON.createObjectNode().put("profile_id", context.profileId).put("run_id", context.runId)
            .put("sequence", sequence).put("issued_at", issued.toString())
            .put("expires_at", issued.plus(Duration.ofHours(validityHours)).toString()).put("previous_digest", previous)
        val decisionBytes = decision?.let(Jcs::encode)
        if (decision != null) payload.put("payload_digest", sha256Hex(requireNotNull(decisionBytes))).set("payload", decision)
        val input = codec.signingInput(payload, signer)
        if (input.size + 87 > profile.chainObjectMaximumBytes) invalid()
        // The ordinary trust broker advances its head before returning the signature.
        // Persist the exact input first so a retry never varies the sequence or timestamp.
        val pending = if (contract.artifactId == profile.projection.artifactId && sequence != 0L) {
            PendingChainLink(ExactBytes(input), previous).also {
                if (!persistence.prepare(namespace, it)) conflict()
            }
        } else null
        return signAndCommit(input, payload, signer.keyVersionId, finalize, pending)
    }

    @Synchronized fun recoverPending(validate: (ObjectNode, String, Boolean) -> Unit): Boolean {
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
        val validityHours = if (finalize) profile.finalTeardownValidityHours else contract.signedValidityHours
        if (payload.propertyNames().toSet() != contract.payloadFields.toSet() ||
            payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
            payload["sequence"]?.takeIf { it.isIntegralNumber }?.asLong() != last.sequence + 1 ||
            payload.text("previous_digest") != previous || pending.previousDigest != previous ||
            issued < last.issuedAt || issued > context.teardown ||
            payload.instant("expires_at") != issued.plus(Duration.ofHours(validityHours))) invalid()
        val decision = payload["payload"] as? ObjectNode ?: invalid()
        if (payload.text("payload_digest") != sha256Hex(Jcs.encode(decision))) invalid()
        validate(payload, kid, finalize)
        signAndCommit(input, payload, kid, finalize, pending)
        return true
    }

    private fun signAndCommit(
        input: ByteArray, payload: ObjectNode, kid: String, finalize: Boolean, pending: PendingChainLink?,
    ): ProjectionHead {
        if (finalize && clock.instant().epochSecond != context.teardown.epochSecond) invalid()
        val compact = codec.sign(input, kid, finalize)
        try {
            codec.verify(compact.bytes())
        } catch (failure: TrustRefusal) {
            throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
        }
        val nextHead = ProjectionHead(heads.size.toLong(), payload.instant("issued_at"), payload.instant("expires_at"), compact,
            payload["payload"]?.let { ExactBytes(Jcs.encode(it)) }, kid)
        val nextState = PersistedChain(persisted?.objects.orEmpty() + compact, finalize)
        val expectedDigest = persisted?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
        val committed = persistence.compareAndSwap(namespace, expectedDigest, persisted, nextState) {
            if (finalize && clock.instant().epochSecond != context.teardown.epochSecond) invalid()
        }
        if (!committed) conflict()
        persisted = nextState
        heads = heads + nextHead
        pending?.let { persistence.clearPending(namespace, it) }
        return nextHead
    }

    private fun conflict(): Nothing {
        conflicted = true
        invalid()
    }

    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)

    @Synchronized fun current(): ProjectionHead {
        requireHealthy()
        val head = heads.lastOrNull() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val now = clock.instant()
        if (now >= head.expiresAt || now >= context.teardown && !isFinalized() ||
            head.compact.bytes().size > profile.currentResponseMaximumBytes) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        return head
    }

    @Synchronized fun chainPage(firstSequence: Long, targetSequence: Long): ObjectNode {
        requireHealthy()
        if (firstSequence < 0 || targetSequence < firstSequence || targetSequence >= heads.size) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val target = heads[targetSequence.toInt()]
        val page = JSON.createObjectNode().put("schema_version", 1).put("artifact_id", contract.artifactId)
            .put("profile_id", context.profileId).put("run_id", context.runId).put("first_sequence", firstSequence)
            .put("last_sequence", firstSequence).put("target_head_sequence", targetSequence)
            .put("target_head_digest", sha256Hex(target.compact.bytes())).put("has_more", firstSequence < targetSequence)
            .set("objects", JSON.createArrayNode())
        val objects = page["objects"] as ArrayNode
        val maximumLast = minOf(targetSequence, firstSequence + profile.chainObjectCardinalityMaximum - 1)
        for (sequence in firstSequence..maximumLast) {
            val compact = heads[sequence.toInt()].compact.bytes()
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
            if (priorIssued?.let { issued < it } == true || issued > clock.instant().plus(Duration.ofMinutes(profile.issuedAtSkewMinutes)) ||
                expires <= issued || expires > issued.plus(Duration.ofHours(profile.finalTeardownValidityHours))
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
            var priorIssued = prior?.issuedAt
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
                    val expectedValidityHours = if (issued == context.teardown) {
                        profile.finalTeardownValidityHours
                    } else {
                        contract.signedValidityHours
                    }
                    if (priorIssued?.let { issued < it } == true ||
                        issued > at.plus(Duration.ofMinutes(profile.issuedAtSkewMinutes)) ||
                        issued < context.runStart || issued > context.teardown ||
                        expires != issued.plus(Duration.ofHours(expectedValidityHours))
                    ) invalid()
                    val decision = payload["payload"]?.let(Jcs::encode)
                    if (decision != null && payload.text("payload_digest") != sha256Hex(decision)) invalid()
                    final = ProjectionHead(expectedSequence, issued, expires, ExactBytes(compact), decision?.let(::ExactBytes), kid)
                    previousDigest = sha256Hex(compact)
                    if (expectedSequence == 0L && previousDigest != expectedGenesisDigest) invalid()
                    priorIssued = issued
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

    private fun ObjectNode.chainInteger(field: String): Long =
        get(field)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong() ?: invalid()

    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
}
