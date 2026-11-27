package bg.openwallet.trustpublication

import tools.jackson.databind.node.ObjectNode
import java.security.PublicKey
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant

class TrustedTimeRefreshService(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val anchors: TrustedTimeAnchorService,
    private val signer: ProjectionSigner,
    private val clock: Clock,
) {
    private val usedChallenges = linkedSetOf<String>()

    init { require(signer.logicalKeyId == profile.refreshLogicalKeyId && signer.keyVersionId.startsWith("${profile.refreshLogicalKeyId}.")) }

    @Synchronized fun refresh(rawRequest: ByteArray): ExactBytes {
        anchors.requirePrivateSigningAllowed()
        val now = clock.instant()
        if (now < context.runStart || now >= context.teardown) reject(RefusalCode.FINALIZED)
        val request = parseExactObject(rawRequest, setOf("profile_id", "run_id", "client_challenge"))
        if (!rawRequest.contentEquals(Jcs.encode(request)) || request.text("profile_id") != context.profileId ||
            request.text("run_id") != context.runId) reject(RefusalCode.WRONG_BODY)
        val challenge = request.text("client_challenge")
        if (decodeB64(challenge).size != profile.challengeOctets) reject(RefusalCode.WRONG_BODY)
        if (challenge in usedChallenges) reject(RefusalCode.REFRESH_REPLAY)
        val head = anchors.current()
        val payload = JSON.createObjectNode().put("profile_id", context.profileId).put("run_id", context.runId)
            .put("client_challenge", challenge).put("anchor_sequence", head.sequence)
            .put("anchor_digest", sha256Hex(head.compact.bytes())).put("server_time", now.toString())
            .put("expires_at", now.plusSeconds(profile.refreshExpirySeconds).toString())
        val compact = sign(payload)
        if (compact.bytes().size > profile.refreshResponseMaximumBytes) reject(RefusalCode.SIGNER_UNAVAILABLE)
        usedChallenges += challenge
        return compact
    }

    private fun sign(payload: ObjectNode): ExactBytes {
        val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", signer.keyVersionId).put("typ", profile.refreshTyp)
        val left = B64.encodeToString(Jcs.encode(header))
        val right = B64.encodeToString(Jcs.encode(payload))
        val signature = signer.signP1363(ascii("$left.$right"))
        if (signature.size != 64 || highS(signature)) reject(RefusalCode.SIGNER_UNAVAILABLE)
        return ExactBytes(ascii("$left.$right.${B64.encodeToString(signature)}"))
    }

    private fun reject(code: RefusalCode): Nothing = throw TrustRefusal(code)
}

class TrustedTimeConsumer(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val currentSignerVersion: String,
    signerPublicKeys: Map<String, PublicKey>,
    private val expectedGenesisDigest: String,
    private val wallClock: Clock,
) {
    private val keys = signerPublicKeys.toMap()
    private val currentKey = requireNotNull(keys[currentSignerVersion])
    private val acceptedChallenges = linkedSetOf<String>()
    @Volatile private var state: TrustedTimeState? = null
    @Volatile private var bootEpoch: String? = null

    init { require(expectedGenesisDigest.matches(Regex("^[0-9a-f]{64}$"))) }

    fun freshChallenge(random: SecureRandom = SecureRandom()): String = B64.encodeToString(ByteArray(profile.challengeOctets).also(random::nextBytes))

    @Synchronized fun verifyAndSeed(
        proof: ByteArray,
        expectedChallenge: String,
        capturedHead: ProjectionHead,
        requestMonotonicNanos: Long,
        responseMonotonicNanos: Long,
        currentMonotonicNanos: Long,
        currentBootEpoch: String,
        presentationExecution: Boolean = false,
    ): TrustedTimeState {
        val prior = state
        try {
            if (presentationExecution) reject(RefusalCode.ROUTE_ABSENT)
            if (expectedChallenge in acceptedChallenges) reject(RefusalCode.REFRESH_REPLAY)
            if (decodeB64(expectedChallenge).size != profile.challengeOctets) reject(RefusalCode.REFRESH_WRONG_CHALLENGE)
            if (responseMonotonicNanos < requestMonotonicNanos ||
                responseMonotonicNanos - requestMonotonicNanos > Duration.ofSeconds(profile.refreshRttSeconds).toNanos()) reject(RefusalCode.REFRESH_RTT)
            val (payload, kid) = verifyCompact(
                proof, profile.jwsHeaderFields.toSet(), profile.refreshPayloadFields.toSet(), profile.jwsAlgorithm,
                profile.refreshTyp, mapOf(currentSignerVersion to currentKey), RefusalCode.REFRESH_WRONG_SIGNER,
            )
            if (kid != currentSignerVersion) reject(RefusalCode.REFRESH_WRONG_SIGNER)
            if (payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
                payload.text("client_challenge") != expectedChallenge) reject(RefusalCode.REFRESH_WRONG_CHALLENGE)
            val anchorSequence = payload["anchor_sequence"]?.asLong() ?: reject(RefusalCode.REFRESH_WRONG_HEAD)
            val anchorDigest = payload.text("anchor_digest")
            if (anchorSequence != capturedHead.sequence || anchorDigest != sha256Hex(capturedHead.compact.bytes())) reject(RefusalCode.REFRESH_WRONG_HEAD)
            val (anchorPayload, anchorKid) = verifyCompact(
                capturedHead.compact.bytes(), profile.jwsHeaderFields.toSet(), profile.trustedTime.payloadFields.toSet(),
                profile.jwsAlgorithm, profile.trustedTime.typ, keys, RefusalCode.REFRESH_CHAIN_BREAK,
            )
            val anchorIssued = anchorPayload.instant("issued_at")
            val anchorExpires = anchorPayload.instant("expires_at")
            if (anchorKid != capturedHead.signerKeyVersionId || anchorPayload.text("profile_id") != context.profileId ||
                anchorPayload.text("run_id") != context.runId || anchorPayload["sequence"]?.asLong() != capturedHead.sequence ||
                anchorIssued != capturedHead.issuedAt || anchorExpires != capturedHead.expiresAt || capturedHead.decisionPayload != null ||
                anchorExpires <= anchorIssued || anchorExpires > anchorIssued.plus(Duration.ofHours(profile.finalTeardownValidityHours))
            ) reject(RefusalCode.REFRESH_CHAIN_BREAK)
            prior?.let {
                if (anchorSequence < it.anchorSequence) reject(RefusalCode.REFRESH_ROLLBACK)
                if (anchorSequence == it.anchorSequence && anchorDigest != it.anchorDigest) reject(RefusalCode.REFRESH_FORK)
            }
            val previousDigest = anchorPayload.text("previous_digest")
            val linked = when {
                anchorSequence == 0L -> previousDigest == profile.emptyChainValue && anchorDigest == expectedGenesisDigest
                prior == null -> false
                anchorSequence == prior.anchorSequence && anchorDigest == prior.anchorDigest -> previousDigest != profile.emptyChainValue
                else -> anchorSequence == prior.anchorSequence + 1L && previousDigest == prior.anchorDigest
            }
            if (!linked || (anchorSequence == 0L) != (previousDigest == profile.emptyChainValue)) {
                reject(RefusalCode.REFRESH_CHAIN_BREAK)
            }
            val serverTime = payload.instant("server_time")
            val expires = payload.instant("expires_at")
            if (expires != serverTime.plusSeconds(profile.refreshExpirySeconds) || wallClock.instant() >= expires) reject(RefusalCode.REFRESH_EXPIRED)
            if (Duration.between(wallClock.instant(), serverTime).abs() > Duration.ofMinutes(profile.issuedAtSkewMinutes)) reject(RefusalCode.REFRESH_SKEW)
            if (serverTime < context.runStart || serverTime >= context.teardown || serverTime >= capturedHead.expiresAt) reject(RefusalCode.REFRESH_STALE)
            if (currentMonotonicNanos < responseMonotonicNanos || currentBootEpoch.isBlank()) reject(RefusalCode.REFRESH_REBOOT)
            val candidate = TrustedTimeState(serverTime, currentMonotonicNanos, anchorSequence, anchorDigest)
            state = candidate
            bootEpoch = currentBootEpoch
            acceptedChallenges += expectedChallenge
            return candidate
        } catch (failure: TrustRefusal) {
            state = prior
            throw failure
        } catch (failure: Exception) {
            state = prior
            throw TrustRefusal(RefusalCode.REFRESH_CHAIN_BREAK, failure)
        }
    }

    fun trustedNow(currentMonotonicNanos: Long, currentBootEpoch: String, risk: String): Instant {
        val seed = state ?: reject(RefusalCode.REFRESH_REBOOT)
        if (bootEpoch != currentBootEpoch || currentMonotonicNanos < seed.monotonicReadingNanos) reject(RefusalCode.REFRESH_REBOOT)
        val elapsed = Duration.ofNanos(currentMonotonicNanos - seed.monotonicReadingNanos)
        val maximum = when (risk) {
            "LOW" -> Duration.ofHours(profile.lowFreshnessHours)
            "ELEVATED" -> Duration.ofHours(profile.elevatedFreshnessHours)
            "HIGH" -> reject(RefusalCode.REFRESH_STALE)
            else -> reject(RefusalCode.REFRESH_STALE)
        }
        if (elapsed > maximum) reject(RefusalCode.REFRESH_STALE)
        return seed.signedUtc.plus(elapsed)
    }

    fun diagnosticState(): TrustedTimeState? = state
    private fun reject(code: RefusalCode): Nothing = throw TrustRefusal(code)
}
