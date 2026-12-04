package bg.openwallet.trustpublication

import tools.jackson.databind.node.ObjectNode
import java.net.Inet6Address
import java.net.InetAddress
import java.security.PublicKey
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.PriorityQueue

class TrustedTimeRefreshService(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val anchors: TrustedTimeAnchorService,
    private val signer: ProjectionSigner,
    private val clock: Clock,
    private val maxActiveChallenges: Int = 4096,
    private val maxActiveChallengesPerSource: Int = 64,
    /** A-M3: budget shared by every /64 inside one IPv6 /56 (a typical residential delegation). */
    private val maxActiveChallengesPerIpv6Slash56: Int = (maxActiveChallengesPerSource * 4).coerceAtMost(maxActiveChallenges),
    /** A-M3: budget shared by every /64 inside one IPv6 /48 (a typical site delegation). */
    private val maxActiveChallengesPerIpv6Slash48: Int = (maxActiveChallengesPerSource * 16).coerceAtMost(maxActiveChallenges),
) {
    private data class AcceptedChallenge(val value: String, val sourceBuckets: List<String?>, val expiresAt: Instant)

    private val usedChallenges = mutableSetOf<String>()
    private val expirations = PriorityQueue(compareBy(AcceptedChallenge::expiresAt))
    private val activeBySource = mutableMapOf<String?, Int>()

    init {
        require(signer.logicalKeyId == profile.refreshLogicalKeyId && signer.keyVersionId.startsWith("${profile.refreshLogicalKeyId}."))
        require(maxActiveChallengesPerSource in 1 until maxActiveChallenges)
        require(maxActiveChallengesPerIpv6Slash56 in maxActiveChallengesPerSource..maxActiveChallenges)
        require(maxActiveChallengesPerIpv6Slash48 in maxActiveChallengesPerIpv6Slash56..maxActiveChallenges)
    }

    private fun budgetFor(bucket: String?): Int = when {
        bucket?.startsWith("v6/56:") == true -> maxActiveChallengesPerIpv6Slash56
        bucket?.startsWith("v6/48:") == true -> maxActiveChallengesPerIpv6Slash48
        else -> maxActiveChallengesPerSource
    }

    private fun anyBucketSaturated(buckets: List<String?>): Boolean =
        buckets.any { activeBySource.getOrDefault(it, 0) >= budgetFor(it) }

    @Synchronized fun refresh(rawRequest: ByteArray, source: InetAddress? = null): ExactBytes {
        anchors.requirePrivateSigningAllowed()
        val now = clock.instant()
        if (now < context.runStart || now >= context.teardown) reject(RefusalCode.FINALIZED)
        evictExpired(now)
        // Per-source-bucket admission is enforced before any parsing; global capacity is enforced after
        // the replay check. Both are enforced before any anchor lookup or signing work. IPv6 sources are
        // bucketed hierarchically by /64, /56 and /48 so neither rotating addresses inside one /64 nor
        // rotating /64s inside one /56 or /48 delegation can exhaust the global challenge cap.
        val buckets = refreshSourceBuckets(source)
        if (anyBucketSaturated(buckets)) reject(RefusalCode.REFRESH_CAPACITY)
        val request = parseExactObject(rawRequest, setOf("profile_id", "run_id", "client_challenge"))
        if (!rawRequest.contentEquals(Jcs.encode(request)) || request.text("profile_id") != context.profileId ||
            request.text("run_id") != context.runId) reject(RefusalCode.WRONG_BODY)
        val challenge = request.text("client_challenge")
        if (decodeB64(challenge).size != profile.challengeOctets) reject(RefusalCode.WRONG_BODY)
        if (challenge in usedChallenges) reject(RefusalCode.REFRESH_REPLAY)
        if (usedChallenges.size >= maxActiveChallenges || anyBucketSaturated(buckets)) {
            reject(RefusalCode.REFRESH_CAPACITY)
        }
        val head = anchors.current()
        val wireNow = now.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val wireExpiresAt = wireNow.plusSeconds(profile.refreshExpirySeconds)
        val expiresAt = now.plusSeconds(profile.refreshExpirySeconds)
        val payload = JSON.createObjectNode().put("profile_id", context.profileId).put("run_id", context.runId)
            .put("client_challenge", challenge).put("anchor_sequence", head.sequence)
            .put("anchor_digest", sha256Hex(head.compact.bytes())).put("server_time", wireNow.toString())
            .put("expires_at", wireExpiresAt.toString())
        val compact = sign(payload)
        if (compact.bytes().size > profile.refreshResponseMaximumBytes) reject(RefusalCode.SIGNER_UNAVAILABLE)
        usedChallenges += challenge
        expirations.add(AcceptedChallenge(challenge, buckets, expiresAt))
        buckets.forEach { activeBySource[it] = activeBySource.getOrDefault(it, 0) + 1 }
        return compact
    }

    private fun evictExpired(now: Instant) {
        while (expirations.peek()?.let { it.expiresAt <= now } == true) {
            val entry = expirations.remove()
            usedChallenges.remove(entry.value)
            for (bucket in entry.sourceBuckets) {
                val active = activeBySource.getValue(bucket)
                if (active == 1) activeBySource.remove(bucket) else activeBySource[bucket] = active - 1
            }
        }
    }

    private fun sign(payload: ObjectNode): ExactBytes {
        val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", signer.keyVersionId).put("typ", profile.refreshTyp)
        val left = B64.encodeToString(Jcs.encode(header))
        val right = B64.encodeToString(Jcs.encode(payload))
        val signingInput = ascii("$left.$right")
        val signature = try {
            signer.signP1363(signingInput)
        } catch (failure: Exception) {
            if (!isBrokerTimeSeedMissing(failure)) throw failure
            anchors.resubmitCurrentHeadToBroker()
            signer.signP1363(signingInput)
        }
        if (signature.size != 64 || highS(signature)) reject(RefusalCode.SIGNER_UNAVAILABLE)
        return ExactBytes(ascii("$left.$right.${B64.encodeToString(signature)}"))
    }

    private fun reject(code: RefusalCode): Nothing = throw TrustRefusal(code)
}

private const val DEFAULT_MAX_ACCEPTED_CHALLENGES = 4096

/**
 * Admission bucket for a refresh source: IPv4 (and IPv4-mapped IPv6) addresses are bucketed per
 * address; native IPv6 addresses are bucketed by their /64 prefix, since a single subscriber or
 * host typically controls an entire /64 and can rotate addresses within it freely.
 */
internal fun refreshSourceBucket(source: InetAddress?): String? {
    if (source == null) return null
    val bytes = source.address
    if (source is Inet6Address && bytes.size == 16) {
        val v4Mapped = (0..9).all { bytes[it] == 0.toByte() } && bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
        if (v4Mapped) {
            return "v4:" + (12..15).joinToString(".") { (bytes[it].toInt() and 0xFF).toString() }
        }
        return "v6/64:" + (0 until 8).joinToString("") { "%02x".format(bytes[it].toInt() and 0xFF) }
    }
    return "v4:" + bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
}

/**
 * All admission buckets a refresh source is charged against: the [refreshSourceBucket] (per IPv4
 * address or IPv6 /64) plus, for native IPv6, the enclosing /56 and /48 prefixes.
 */
internal fun refreshSourceBuckets(source: InetAddress?): List<String?> {
    val primary = refreshSourceBucket(source)
    if (primary == null || !primary.startsWith("v6/64:")) return listOf(primary)
    val hex = primary.removePrefix("v6/64:")
    return listOf(primary, "v6/56:" + hex.take(14), "v6/48:" + hex.take(12))
}

class TrustedTimeConsumer(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val currentSignerVersion: String,
    signerPublicKeys: Map<String, PublicKey>,
    private val expectedGenesisDigest: String,
    private val wallClock: Clock,
    private val maxAcceptedChallenges: Int = DEFAULT_MAX_ACCEPTED_CHALLENGES,
) {
    private val keys = signerPublicKeys.toMap()
    private val currentKey = requireNotNull(keys[currentSignerVersion])
    private val acceptedChallenges = linkedSetOf<String>()
    private val chainVerifier = ChainPageVerifier(profile, profile.trustedTime, context, expectedGenesisDigest, ::verifyAnchor)
    private data class Accepted(val seed: TrustedTimeState, val head: ProjectionHead, val bootEpoch: String)
    @Volatile private var accepted: Accepted? = null

    init {
        require(expectedGenesisDigest.matches(Regex("^[0-9a-f]{64}$")))
        require(maxAcceptedChallenges > 0)
    }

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
        chainPages: List<ByteArray> = emptyList(),
    ): TrustedTimeState {
        val prior = accepted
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
            val anchorSequence = payload["anchor_sequence"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
                ?: reject(RefusalCode.REFRESH_WRONG_HEAD)
            val anchorDigest = payload.text("anchor_digest")
            if (anchorSequence != capturedHead.sequence || anchorDigest != sha256Hex(capturedHead.compact.bytes())) reject(RefusalCode.REFRESH_WRONG_HEAD)
            val (anchorPayload, anchorKid) = verifyAnchor(capturedHead.compact.bytes())
            val anchorIssued = anchorPayload.instant("issued_at")
            val anchorExpires = anchorPayload.instant("expires_at")
            val signedSequence = anchorPayload["sequence"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
            if (anchorKid != capturedHead.signerKeyVersionId || anchorPayload.text("profile_id") != context.profileId ||
                anchorPayload.text("run_id") != context.runId || signedSequence != capturedHead.sequence ||
                anchorIssued != capturedHead.issuedAt || anchorExpires != capturedHead.expiresAt || capturedHead.decisionPayload != null ||
                anchorIssued < context.runStart || anchorIssued > context.teardown ||
                anchorExpires != anchorIssued.plus(profile.linkValidity(profile.trustedTime, final = anchorIssued == context.teardown))
            ) reject(RefusalCode.REFRESH_CHAIN_BREAK)
            prior?.seed?.let {
                if (anchorSequence < it.anchorSequence) reject(RefusalCode.REFRESH_ROLLBACK)
                if (anchorSequence == it.anchorSequence && anchorDigest != it.anchorDigest) reject(RefusalCode.REFRESH_FORK)
            }

            val serverTime = payload.instant("server_time")
            val expires = payload.instant("expires_at")
            if (currentMonotonicNanos < responseMonotonicNanos || currentBootEpoch.isBlank()) reject(RefusalCode.REFRESH_REBOOT)
            // The proof was issued after the challenge was sent. This bounds its age using monotonic time.
            val maximumProofAge = Duration.ofNanos(currentMonotonicNanos - requestMonotonicNanos)
            if (expires != serverTime.plusSeconds(profile.refreshExpirySeconds) ||
                maximumProofAge.isNegative || maximumProofAge >= Duration.between(serverTime, expires)) reject(RefusalCode.REFRESH_EXPIRED)
            val wallNow = wallClock.instant()
            if (Duration.between(wallNow, serverTime).abs() > Duration.ofMinutes(profile.issuedAtSkewMinutes)) reject(RefusalCode.REFRESH_SKEW)
            val verificationUtc = serverTime.plusNanos(currentMonotonicNanos - responseMonotonicNanos)
            if (serverTime < context.runStart || serverTime < anchorIssued ||
                verificationUtc >= context.teardown || verificationUtc >= anchorExpires) reject(RefusalCode.REFRESH_STALE)
            if (prior != null && prior.bootEpoch == currentBootEpoch) {
                if (currentMonotonicNanos < prior.seed.monotonicReadingNanos) reject(RefusalCode.REFRESH_REBOOT)
                if (responseMonotonicNanos < prior.seed.monotonicReadingNanos) reject(RefusalCode.REFRESH_ROLLBACK)
                val priorAtCurrent = prior.seed.signedUtc.plusNanos(currentMonotonicNanos - prior.seed.monotonicReadingNanos)
                val upperBoundAtCurrent = serverTime.plusNanos(currentMonotonicNanos - requestMonotonicNanos).plusSeconds(1)
                if (serverTime < prior.seed.signedUtc || upperBoundAtCurrent <= priorAtCurrent) reject(RefusalCode.REFRESH_ROLLBACK)
            }
            val previousDigest = anchorPayload.text("previous_digest")
            val head = if (chainPages.isNotEmpty()) {
                chainVerifier.verify(chainPages, anchorSequence, anchorDigest, prior?.head, verificationUtc)
            } else {
                val linked = when {
                    anchorSequence == 0L -> previousDigest == profile.emptyChainValue && anchorDigest == expectedGenesisDigest
                    prior == null -> false
                    anchorSequence == prior.seed.anchorSequence -> previousDigest != profile.emptyChainValue
                    else -> anchorSequence == prior.seed.anchorSequence + 1L && previousDigest == prior.seed.anchorDigest
                }
                if (!linked || (anchorSequence == 0L) != (previousDigest == profile.emptyChainValue) ||
                    prior?.head?.issuedAt?.let { anchorIssued < it } == true
                ) reject(RefusalCode.REFRESH_CHAIN_BREAK)
                capturedHead
            }
            val candidate = TrustedTimeState(serverTime, responseMonotonicNanos, anchorSequence, anchorDigest)
            if (acceptedChallenges.size >= maxAcceptedChallenges) {
                acceptedChallenges.iterator().let { iterator ->
                    if (iterator.hasNext()) {
                        iterator.next()
                        iterator.remove()
                    }
                }
            }
            acceptedChallenges += expectedChallenge
            accepted = Accepted(candidate, head, currentBootEpoch)
            return candidate
        } catch (failure: TrustRefusal) {
            if (failure.code != RefusalCode.RECOVERY_CHAIN_INVALID) throw failure
            throw TrustRefusal(RefusalCode.REFRESH_CHAIN_BREAK, failure)
        } catch (failure: Exception) {
            throw TrustRefusal(RefusalCode.REFRESH_CHAIN_BREAK, failure)
        }
    }

    private fun verifyAnchor(compact: ByteArray): Pair<ObjectNode, String> = verifyCompact(
        compact, profile.jwsHeaderFields.toSet(), profile.trustedTime.payloadFields.toSet(),
        profile.jwsAlgorithm, profile.trustedTime.typ, keys, RefusalCode.REFRESH_CHAIN_BREAK,
    )

    fun trustedNow(currentMonotonicNanos: Long, currentBootEpoch: String, risk: String): Instant {
        val current = accepted ?: reject(RefusalCode.REFRESH_REBOOT)
        val seed = current.seed
        if (current.bootEpoch != currentBootEpoch || currentMonotonicNanos < seed.monotonicReadingNanos) reject(RefusalCode.REFRESH_REBOOT)
        val elapsed = Duration.ofNanos(currentMonotonicNanos - seed.monotonicReadingNanos)
        val maximum = when (risk) {
            "LOW" -> Duration.ofHours(profile.lowFreshnessHours)
            "ELEVATED" -> Duration.ofHours(profile.elevatedFreshnessHours)
            "HIGH" -> reject(RefusalCode.REFRESH_STALE)
            else -> reject(RefusalCode.REFRESH_STALE)
        }
        if (elapsed.isNegative || elapsed > maximum) reject(RefusalCode.REFRESH_STALE)
        val now = seed.signedUtc.plus(elapsed)
        val anchorAge = Duration.between(current.head.issuedAt, now)
        if (anchorAge.isNegative || anchorAge > maximum || now >= current.head.expiresAt || now >= context.teardown) {
            reject(RefusalCode.REFRESH_STALE)
        }
        return now
    }

    fun diagnosticState(): TrustedTimeState? = accepted?.seed
    internal fun acceptedChallengeCount(): Int = synchronized(this) { acceptedChallenges.size }
    private fun reject(code: RefusalCode): Nothing = throw TrustRefusal(code)
}
