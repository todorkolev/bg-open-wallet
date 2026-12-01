package bg.openwallet.verifier

import java.time.Clock
import java.time.Instant

private val GONE_BODY = "{\"error\":\"gone\"}".toByteArray(Charsets.US_ASCII)

class EphemeralVerifierStore(
    private val clock: Clock,
    private val destructionObserver: DestructionObserver = DestructionObserver { _, _ -> },
    private val maxReplayDigests: Int = MAX_REPLAY_DIGESTS,
) {
    internal class RawSlot(
        val raw: ByteArray,
        val key: ByteArray,
        val responseKeyId: String,
        val requestNonce: String,
        val presentationDigest: String,
        val expiresAt: Instant,
        var consumed: Boolean = false,
        val agreement: OnlineResponseAgreement? = null,
    )
    internal fun cancel(requestId: String) = synchronized(this) {
        terminalize(requestId)
        rawResponses.remove(requestId)?.let(::discardUnclaimed)
        results.remove(requestId)
        Unit
    }

    private data class ResultSlot(val result: MinimizedResult)

    private val sessions = linkedMapOf<String, RequestArtifact>()
    private val rawResponses = linkedMapOf<String, RawSlot>()
    private val results = linkedMapOf<String, ResultSlot>()
    private val replayDigests = linkedMapOf<String, Instant>()
    private val evidence = mutableListOf<EvidenceRecord>()

    @Synchronized
    fun createSession(artifact: RequestArtifact) {
        require(artifact.expiresAt == artifact.createdAt.plusSeconds(REQUEST_TTL_SECONDS)) { "request TTL mismatch" }
        check(sessions.putIfAbsent(artifact.requestId, artifact) == null) { "duplicate request identifier" }
    }

    @Synchronized
    fun fetch(method: String, requestId: String): FetchResponse {
        if (method != "GET") throw VerifierRefusal(RefusalCode.METHOD_NOT_ALLOWED)
        val artifact = sessions[requestId] ?: return gone()
        if (!clock.instant().isBefore(artifact.expiresAt)) {
            terminalize(requestId)
            return gone()
        }
        return FetchResponse(200, "application/oauth-authz-req+jwt", artifact.jar.copyOf())
    }

    @Synchronized
    fun receiveRaw(requestId: String, presentationDigest: String, encryptedRaw: ByteArray) {
        require(Regex("^[0-9a-f]{64}$").matches(presentationDigest)) { "presentation digest must be lowercase SHA-256" }
        require(presentationDigest == sha256Hex(encryptedRaw)) { "presentation digest does not match encrypted response" }
        require(encryptedRaw.isNotEmpty()) { "encrypted raw response is required" }
        purgeReplay(clock.instant())
        val artifact = sessions[requestId] ?: throw VerifierRefusal(RefusalCode.REQUEST_NOT_FOUND)
        val now = clock.instant()
        if (!now.isBefore(artifact.expiresAt)) {
            terminalize(requestId)
            throw VerifierRefusal(RefusalCode.REQUEST_EXPIRED)
        }
        if (presentationDigest in replayDigests) throw VerifierRefusal(RefusalCode.RESPONSE_REPLAY)
        if (replayDigests.size >= maxReplayDigests) throw VerifierRefusal(RefusalCode.REQUEST_TERMINAL)
        val agreement = artifact.responseAgreement
        val privateKey = if (agreement != null) byteArrayOf() else artifact.responseKeyPair?.private?.encoded?.copyOf()
            ?: throw VerifierRefusal(RefusalCode.RESPONSE_ENCRYPTION_INVALID)
        sessions.remove(requestId)
        runCatching { artifact.responseKeyPair?.private?.destroy() }
        replayDigests[presentationDigest] = if (agreement == null) now.plusSeconds(REPLAY_TTL_SECONDS) else artifact.expiresAt
        rawResponses[requestId] = RawSlot(
            encryptedRaw.copyOf(),
            privateKey,
            artifact.responseKeyId,
            artifact.nonce,
            presentationDigest,
            now.plusSeconds(RAW_RESPONSE_TTL_SECONDS),
            agreement = agreement,
        )
    }

    fun processRaw(
        requestId: String,
        findingCodes: Set<String>,
        parser: (ByteArray) -> ValidationObservation,
    ): MinimizedResult = processVerifiedRaw(requestId) { plaintext ->
        VerifiedPresentation(parser(plaintext), findingCodes)
    }

    private fun processVerifiedRaw(requestId: String, parser: (ByteArray) -> VerifiedPresentation): MinimizedResult {
        val slot = claimRaw(requestId)
        return try {
            commitVerified(requestId, slot, validateRaw(slot, parser)) {}
        } finally {
            synchronized(this) { rawResponses.remove(requestId, slot) }
        }
    }

    @Synchronized
    internal fun claimRaw(requestId: String): RawSlot {
        val slot = rawResponses[requestId] ?: throw VerifierRefusal(RefusalCode.RAW_RESPONSE_ALREADY_CONSUMED)
        if (slot.consumed) throw VerifierRefusal(RefusalCode.RAW_RESPONSE_ALREADY_CONSUMED)
        if (!clock.instant().isBefore(slot.expiresAt)) {
            rawResponses.remove(requestId)
            destroy(slot)
            throw VerifierRefusal(RefusalCode.RAW_RESPONSE_EXPIRED)
        }
        // The validator owns these buffers until it exits, including after cancellation.
        slot.consumed = true
        return slot
    }

    internal fun validateRaw(slot: RawSlot, parser: (ByteArray) -> VerifiedPresentation): VerifiedPresentation {
        var plaintext: ByteArray? = null
        try {
            plaintext = try {
                slot.agreement?.decrypt(slot.raw)
                    ?: ResponseEncryption.decrypt(slot.raw, slot.responseKeyId, slot.requestNonce, slot.key)
            } catch (_: Exception) {
                throw VerifierRefusal(RefusalCode.RESPONSE_ENCRYPTION_INVALID)
            }
            return parser(checkNotNull(plaintext))
        } finally {
            plaintext?.fill(0)
            destroy(slot)
        }
    }

    @Synchronized
    internal fun commitVerified(
        requestId: String, slot: RawSlot, verified: VerifiedPresentation, onCommit: () -> Unit,
    ): MinimizedResult {
        if (!rawResponses.remove(requestId, slot)) throw VerifierRefusal(RefusalCode.RAW_RESPONSE_ALREADY_CONSUMED)
        val now = clock.instant()
        if (!now.isBefore(slot.expiresAt)) throw VerifierRefusal(RefusalCode.RAW_RESPONSE_EXPIRED)
        val outcome = mapValidation(verified.observation)
        val findingCodes = verified.findingCodes
        val retainEvidence = slot.agreement == null
        val resultDigest = sha256Hex(
            CanonicalJson.bytes(
                mapOf(
                    "finding_codes" to findingCodes.sorted(),
                    "outcome" to outcome.name,
                    "presentation_digest" to slot.presentationDigest.takeIf { retainEvidence },
                    "request_id" to requestId,
                ),
            ),
        )
        val result = MinimizedResult(
            requestId,
            outcome,
            findingCodes.toSet(),
            resultDigest,
            now,
            now.plusSeconds(RESULT_TTL_SECONDS),
            if (outcome == ValidationOutcome.VALID) java.util.Map.copyOf(verified.claims) else emptyMap(),
            verified.ageProof.takeIf { outcome == ValidationOutcome.INDETERMINATE },
        )
        onCommit()
        results[requestId] = ResultSlot(result)
        if (retainEvidence) {
            evidence += EvidenceRecord(resultDigest, outcome)
            while (evidence.size > MAX_RETAINED_EVIDENCE) evidence.removeAt(0)
        }
        return result.copy(findingCodes = result.findingCodes.toSet())
    }

    @Synchronized
    fun deliver(requestId: String): MinimizedResult {
        val slot = results[requestId] ?: throw VerifierRefusal(RefusalCode.RESULT_ALREADY_DELIVERED)
        if (!clock.instant().isBefore(slot.result.expiresAt)) {
            results.remove(requestId)
            throw VerifierRefusal(RefusalCode.RESULT_EXPIRED)
        }
        results.remove(requestId)
        return slot.result.copy(findingCodes = slot.result.findingCodes.toSet())
    }

    @Synchronized
    internal fun pendingArtifact(requestId: String): RequestArtifact? = sessions[requestId]

    @Synchronized
    internal fun pendingResult(requestId: String): MinimizedResult? = results[requestId]?.result

    @Synchronized
    internal fun restoreResult(result: MinimizedResult) {
        check(results.putIfAbsent(result.requestId, ResultSlot(result)) == null)
    }

    @Synchronized
    internal fun hasResult(requestId: String): Boolean = results.containsKey(requestId)

    @Synchronized
    internal fun hasReceivedResponse(requestId: String): Boolean = requestId in rawResponses || requestId in results

    @Synchronized
    fun diagnostics(): StoreDiagnostics = StoreDiagnostics(
        sessions.size,
        rawResponses.size,
        results.size,
        replayDigests.size,
        evidence.toList(),
    )

    @Synchronized
    fun purgeExpired() {
        val now = clock.instant()
        val expiredSessions = sessions.values.filter { artifact -> !now.isBefore(artifact.expiresAt) }
        expiredSessions.forEach { artifact ->
            terminalize(artifact.requestId)
        }
        rawResponses.entries.removeIf { (_, slot) ->
            if (!now.isBefore(slot.expiresAt)) {
                discardUnclaimed(slot)
                true
            } else {
                false
            }
        }
        results.entries.removeIf { (_, slot) -> !now.isBefore(slot.result.expiresAt) }
        purgeReplay(now)
    }

    private fun purgeReplay(now: Instant) {
        replayDigests.entries.removeIf { (_, expiry) -> !now.isBefore(expiry) }
    }

    private fun discardUnclaimed(slot: RawSlot) {
        if (!slot.consumed) destroy(slot)
    }

    private fun destroy(slot: RawSlot) {
        slot.raw.fill(0)
        slot.key.fill(0)
        runCatching { slot.agreement?.discard() }
        destructionObserver.destroyed(slot.raw.all { it == 0.toByte() }, slot.key.all { it == 0.toByte() })
    }

    private fun gone(): FetchResponse = FetchResponse(410, "application/json", GONE_BODY.copyOf())

    private fun terminalize(requestId: String) {
        val artifact = sessions.remove(requestId) ?: return
        artifact.discardKey()
    }
}

private const val MAX_RETAINED_EVIDENCE = 4096
private const val MAX_REPLAY_DIGESTS = 16_384
