package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.JsonString
import bg.openwallet.androidwallet.X509Certificates
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

/** Authorized trusted-time signer history entry with lifecycle state and signing interval. */
data class TrustedTimeSigner(
    val publicKey: ECPublicKey,
    val state: String,
    val signingNotBefore: Instant,
    val signingNotAfter: Instant,
    val kid: String = VerifierTrustedTime.keyVersion(publicKey),
) {
    init {
        X509Certificates.requireP256(publicKey)
        require(state in VALID_STATES) { "Unsupported trusted-time signer state: $state" }
        require(signingNotBefore.isBefore(signingNotAfter)) { "Invalid trusted-time signer interval" }
        require(kid == VerifierTrustedTime.keyVersion(publicKey)) { "Trusted-time signer kid mismatch" }
    }

    companion object {
        const val STATE_CURRENT = "CURRENT"
        const val STATE_RETIRED_VALIDATION_ONLY = "RETIRED_VALIDATION_ONLY"
        const val STATE_NEXT = "NEXT"
        const val STATE_REVOKED = "REVOKED"
        private val VALID_STATES = setOf(STATE_CURRENT, STATE_RETIRED_VALIDATION_ONLY, STATE_NEXT, STATE_REVOKED)
    }
}

/**
 * Offline verifier trusted-time state machine (`synthetic-trusted-time-v1`).
 *
 * Enforces the profile acceptance order:
 * 1. Capture and structurally verify the anchor chain head BEFORE generating a challenge
 *    (deferring all time and signing-interval predicates).
 * 2. Generate a fresh 32-byte client challenge and record the monotonic start instant.
 * 3. Accept a `CURRENT`-signer refresh proof bound to that exact challenge and captured head,
 *    tentatively seed trusted UTC, evaluate every deferred signing-interval, lifetime, skew and
 *    freshness predicate, and atomically commit the binding only after all checks pass.
 */
class VerifierTrustedTime(
    private val runId: String,
    signers: List<TrustedTimeSigner>,
    private val genesisDigest: String,
    private val monotonicMillis: () -> Long,
    val plannedTeardown: Instant? = null,
) {
    private data class VerifiedAnchor(
        val head: Head,
        val signerKid: String,
        val signerSpki: ByteArray,
    )

    private data class AnchorSignerBinding(
        val signerKid: String,
        val signerSpki: ByteArray,
        val signedAt: Instant,
    )

    private data class CapturedChain(
        val anchors: List<VerifiedAnchor>,
        val head: Head,
        val baseHead: Head?,
    )

    private data class Request(
        val challenge: String,
        val started: Long,
        val captured: CapturedChain,
    )

    private data class Head(val sequence: Long, val digest: String, val from: Instant, val until: Instant)
    private data class Binding(
        val head: Head,
        val signedUtc: Instant,
        val received: Long,
        val proofSignerKid: String,
        val proofSignerSpki: ByteArray,
        val anchorBindings: List<AnchorSignerBinding>,
    )

    private var signerHistory: Map<String, TrustedTimeSigner> = indexSigners(signers)
    private var capturedChain: CapturedChain? = null
    private var request: Request? = null
    private var binding: Binding? = null
    private var observedMonotonic: Long? = null

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{22}")) && encoder.encodeToString(decoder.decode(runId)) == runId)
        require(genesisDigest.matches(digestPattern))
    }

    /**
     * Updates the authorized signer history (e.g. after a verified trust projection refresh),
     * invalidating any captured chain, pending request, or accepted time binding whose signer
     * was removed, revoked, or retired outside its signing interval.
     */
    @Synchronized
    fun updateSigners(signers: List<TrustedTimeSigner>) {
        signerHistory = indexSigners(signers)
        capturedChain?.let { captured ->
            if (!capturedSignersStillValid(captured)) {
                capturedChain = null
            }
        }
        request?.let { pending ->
            if (!capturedSignersStillValid(pending.captured)) {
                request = null
            }
        }
        binding?.let { current ->
            val proofValid = signerStillAuthorizedForTime(
                kid = current.proofSignerKid,
                spki = current.proofSignerSpki,
                signedAt = current.signedUtc,
                allowRetired = true,
            )
            val anchorsValid = current.anchorBindings.all { anchor ->
                signerStillAuthorizedForTime(
                    kid = anchor.signerKid,
                    spki = anchor.signerSpki,
                    signedAt = anchor.signedAt,
                    allowRetired = true,
                )
            }
            if (!proofValid || !anchorsValid) {
                binding = null
            }
        }
    }

    private fun capturedSignersStillValid(captured: CapturedChain): Boolean =
        captured.anchors.all { entry ->
            val signer = signerHistory[entry.signerKid] ?: return@all false
            signer.publicKey.encoded.contentEquals(entry.signerSpki) &&
                (signer.state == TrustedTimeSigner.STATE_CURRENT || signer.state == TrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY) &&
                !entry.head.from.isBefore(signer.signingNotBefore) &&
                entry.head.from.isBefore(signer.signingNotAfter)
        }

    private fun signerStillAuthorizedForTime(
        kid: String,
        spki: ByteArray,
        signedAt: Instant,
        allowRetired: Boolean,
    ): Boolean {
        val signer = signerHistory[kid] ?: return false
        if (!signer.publicKey.encoded.contentEquals(spki)) return false
        val stateAllowed = signer.state == TrustedTimeSigner.STATE_CURRENT ||
            (allowRetired && signer.state == TrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY)
        if (!stateAllowed) return false
        return !signedAt.isBefore(signer.signingNotBefore) && signedAt.isBefore(signer.signingNotAfter)
    }

    /**
     * Step 1: Capture and structurally verify the anchor chain (signatures, profile/run namespace,
     * sequence/digest links, and signer history structure) WITHOUT accepting the head and while
     * deferring all time predicates until the challenge-bound refresh proof arrives.
     */
    @Synchronized
    fun captureChain(anchorChain: List<String>) {
        require(anchorChain.size in 1..3_000) { "Trusted-time anchor chain length out of bounds" }
        val cached = binding?.head
        val verified = ArrayList<VerifiedAnchor>(anchorChain.size)
        var prior: Head? = null
        var sawCurrent = cached == null
        for (compact in anchorChain) {
            val (current, signer) = verifySigned(compact, "anchor", requireCurrentSigner = false)
            require(current.values.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest"))
            val head = Head(
                sequence = current.number("sequence"),
                digest = hex(sha256(compact.toByteArray(Charsets.US_ASCII))),
                from = Instant.parse(current.text("issued_at")),
                until = Instant.parse(current.text("expires_at")),
            )
            val previousDigest = current.text("previous_digest")
            val previous = prior
            if (previous == null) {
                if (head.sequence == 0L) {
                    require(head.digest == genesisDigest && previousDigest == "0".repeat(64))
                } else {
                    require(cached != null && head.sequence == cached.sequence + 1 && previousDigest == cached.digest)
                    sawCurrent = true
                }
            } else {
                require(head.sequence == previous.sequence + 1 && previousDigest == previous.digest)
            }
            if (head == cached) sawCurrent = true
            verified.add(VerifiedAnchor(head, signer.kid, signer.publicKey.encoded))
            prior = head
        }
        require(sawCurrent) { "Captured trusted-time chain does not link to accepted head" }
        capturedChain = CapturedChain(
            anchors = verified,
            head = checkNotNull(prior),
            baseHead = cached,
        )
    }

    /** Convenience overload: captures the newline-delimited anchor chain before generating the challenge. */
    @Synchronized
    fun begin(anchorChain: List<String>): ByteArray {
        captureChain(anchorChain)
        return begin()
    }

    /**
     * Step 2: Generate a fresh 32-byte client challenge and record the monotonic request instant.
     * Requires that [captureChain] has already captured and structurally verified the chain head.
     */
    @Synchronized
    fun begin(): ByteArray {
        val captured = checkNotNull(capturedChain) { "Trusted-time chain head must be captured before generating a challenge" }
        val challenge = encoder.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
        request = Request(challenge, observe(), captured)
        capturedChain = null
        return CanonicalJson.encode(
            CanonicalJson.obj(
                "profile_id" to JsonString(PoaVerifierTrust.PROFILE),
                "run_id" to JsonString(runId),
                "client_challenge" to JsonString(challenge),
            ),
        )
    }

    /**
     * Step 3: Accept a single compact JWS refresh proof bound to the pending challenge and the
     * independently captured chain head. All deferred signing-interval, lifetime, skew and
     * freshness predicates are evaluated against the tentative trusted time before atomic commit.
     */
    @Synchronized
    fun accept(refreshProofCompact: String) {
        val received = observe()
        val pending = checkNotNull(request)
        request = null
        require(received - pending.started in 0..30_000) { "Trusted-time refresh round trip exceeded 30 seconds" }
        val compact = refreshProofCompact.trim()
        require('\n' !in compact && '\r' !in compact) { "Refresh proof must be a single compact JWS without bundled chain" }

        val (proof, proofSigner) = verifySigned(compact, "refresh-proof", requireCurrentSigner = true)
        require(proof.values.keys == setOf("profile_id", "run_id", "client_challenge", "anchor_sequence", "anchor_digest", "server_time", "expires_at"))
        require(proof.text("client_challenge") == pending.challenge) { "Trusted-time client challenge mismatch" }
        val signedUtc = Instant.parse(proof.text("server_time"))
        val proofExpiresAt = Instant.parse(proof.text("expires_at"))
        require(proofExpiresAt == signedUtc.plusSeconds(60)) { "Refresh proof lifetime must be exactly 60 seconds" }

        val captured = pending.captured
        require(captured.head.sequence == proof.number("anchor_sequence") && captured.head.digest == proof.text("anchor_digest")) {
            "Refresh proof does not bind the independently captured chain head"
        }

        // Deferred signing-interval & time predicate evaluation against tentative trusted UTC.
        require(!signedUtc.isBefore(proofSigner.signingNotBefore) && signedUtc.isBefore(proofSigner.signingNotAfter)) {
            "Trusted-time refresh proof outside signer interval"
        }
        require(signedUtc.isBefore(proofExpiresAt)) { "Trusted-time refresh proof expired" }

        val maxFutureIssuedAt = signedUtc.plusSeconds(MAX_SKEW_SECONDS)
        var priorFrom: Instant? = if (captured.anchors.first().head.sequence > 0L) captured.baseHead?.from else null
        var sawFinalTeardown = false
        val anchorBindings = ArrayList<AnchorSignerBinding>(captured.anchors.size)
        for ((index, entry) in captured.anchors.withIndex()) {
            val anchor = entry.head
            val isLast = index == captured.anchors.lastIndex
            require(!sawFinalTeardown) { "No anchor may follow a final teardown anchor" }
            val currentAnchorSigner = signerHistory[entry.signerKid]
                ?: throw IllegalArgumentException("Captured anchor signer is no longer in signer history")
            require(currentAnchorSigner.publicKey.encoded.contentEquals(entry.signerSpki)) {
                "Captured anchor signer key mismatch"
            }
            require(
                currentAnchorSigner.state == TrustedTimeSigner.STATE_CURRENT ||
                    currentAnchorSigner.state == TrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY,
            ) { "Captured anchor signer state is no longer authorized: ${currentAnchorSigner.state}" }
            require(
                !anchor.from.isBefore(currentAnchorSigner.signingNotBefore) &&
                    anchor.from.isBefore(currentAnchorSigner.signingNotAfter),
            ) {
                "Trusted-time anchor outside signer interval"
            }
            require(!anchor.from.isAfter(maxFutureIssuedAt)) { "Trusted-time anchor issued beyond allowed clock skew" }
            priorFrom?.let { prev ->
                require(!anchor.from.isBefore(prev)) { "Trusted-time anchor issued_at regressed" }
            }
            val expectedUntil = if (plannedTeardown != null && anchor.from == plannedTeardown) {
                require(isLast) { "Final teardown anchor must be the terminal chain head" }
                sawFinalTeardown = true
                anchor.from.plusSeconds(FINAL_TEARDOWN_LIFETIME_SECONDS)
            } else {
                if (plannedTeardown != null) {
                    require(anchor.from.isBefore(plannedTeardown)) { "Ordinary anchor issued after planned teardown" }
                }
                anchor.from.plusSeconds(ORDINARY_LIFETIME_SECONDS)
            }
            require(anchor.until == expectedUntil) { "Trusted-time anchor lifetime does not match profile contract" }
            anchorBindings += AnchorSignerBinding(entry.signerKid, entry.signerSpki, anchor.from)
            priorFrom = anchor.from
        }

        val head = captured.head
        require(signedUtc.isBefore(head.until)) { "Captured trusted-time head has expired" }
        binding?.let { old ->
            val currentMonotonicNow = old.signedUtc.plusMillis(received - old.received)
            require(!signedUtc.isBefore(currentMonotonicNow) && head.sequence >= old.head.sequence) {
                "Trusted time or sequence regressed"
            }
        }
        binding = Binding(
            head = head,
            signedUtc = signedUtc,
            received = received,
            proofSignerKid = proofSigner.kid,
            proofSignerSpki = proofSigner.publicKey.encoded,
            anchorBindings = anchorBindings,
        )
    }

    /** Returns true when a challenge has been generated and is awaiting a refresh proof. */
    @Synchronized
    fun hasPendingRequest(): Boolean = request != null

    @Synchronized
    fun now(): Instant? {
        val tick = runCatching { observe() }.getOrNull() ?: return null
        val current = binding ?: return null
        val now = current.signedUtc.plusMillis(tick - current.received)
        return now.takeIf { it.isBefore(current.head.until) }
    }

    private fun observe(): Long {
        val tick = runCatching(monotonicMillis).getOrDefault(-1)
        if (tick < 0 || observedMonotonic?.let { tick < it } == true) {
            binding = null
            request = null
            capturedChain = null
            observedMonotonic = null
            error("Trusted monotonic time was reset")
        }
        observedMonotonic = tick
        return tick
    }

    private fun verifySigned(compact: String, type: String, requireCurrentSigner: Boolean): Pair<JsonObject, TrustedTimeSigner> {
        require(compact.length in 1..16_384)
        val pieces = compact.split('.')
        require(pieces.size == 3)
        val decoded = pieces.map { value -> decoder.decode(value).also { require(encoder.encodeToString(it) == value) } }
        val header = CanonicalJson.parseCanonical(decoded[0], "time header") as JsonObject
        require(header.values.keys == setOf("alg", "kid", "typ"))
        require(header.text("alg") == "ES256")
        require(header.text("typ") == "application/vnd.bg-open-wallet.trusted-time-$type.v1+jws")
        val kid = header.text("kid")
        val signer = signerHistory[kid] ?: throw IllegalArgumentException("Unknown trusted-time signer: $kid")
        if (requireCurrentSigner) {
            require(signer.state == TrustedTimeSigner.STATE_CURRENT) {
                "Trusted-time refresh proof must be signed by a CURRENT signer"
            }
        } else {
            require(signer.state == TrustedTimeSigner.STATE_CURRENT || signer.state == TrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY) {
                "Trusted-time anchor signer state is not authorized for validation: ${signer.state}"
            }
        }
        require(
            EcdsaP1363.verify(
                signer.publicKey,
                "${pieces[0]}.${pieces[1]}".toByteArray(Charsets.US_ASCII),
                decoded[2],
                requireLowS = true,
            ),
        ) {
            "Trusted-time signature verification failed"
        }
        val claims = (CanonicalJson.parseCanonical(decoded[1], "time claims") as JsonObject).also {
            require(it.text("profile_id") == PoaVerifierTrust.PROFILE && it.text("run_id") == runId)
        }
        return claims to signer
    }

    private fun indexSigners(signers: List<TrustedTimeSigner>): Map<String, TrustedTimeSigner> {
        require(signers.isNotEmpty()) { "At least one trusted-time signer is required" }
        val map = LinkedHashMap<String, TrustedTimeSigner>(signers.size)
        for (entry in signers) {
            require(map.put(entry.kid, entry) == null) { "Duplicate trusted-time signer kid: ${entry.kid}" }
        }
        return map
    }

    private fun JsonObject.text(name: String) = (values.getValue(name) as JsonString).value
    private fun JsonObject.number(name: String) = (values.getValue(name) as JsonNumber).value

    companion object {
        const val ORDINARY_LIFETIME_SECONDS = 86_400L
        const val FINAL_TEARDOWN_LIFETIME_SECONDS = 31L * 86_400L
        private const val MAX_SKEW_SECONDS = 300L
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val decoder = Base64.getUrlDecoder()
        private val digestPattern = Regex("[0-9a-f]{64}")
        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

        fun keyVersion(publicKey: ECPublicKey): String =
            "trusted-time-signer." + encoder.encodeToString(sha256(publicKey.encoded))

        /** Release-provisioned pins, validated as part of the verifier's trust assets. */
        fun fromRelease(encoded: String, monotonicMillis: () -> Long): VerifierTrustedTime {
            val pins = CanonicalJson.parse(encoded.toByteArray(Charsets.UTF_8), "trusted time pins") as JsonObject
            fun text(name: String) = (pins.values.getValue(name) as JsonString).value
            fun optText(name: String) = (pins.values[name] as? JsonString)?.value
            val teardown = optText("planned_teardown")?.let(Instant::parse)
            val signers = if ("key_history" in pins.values) {
                require(pins.values.keys.all { it in setOf("run_id", "key_history", "genesis_sha256", "planned_teardown") })
                (pins.values.getValue("key_history") as JsonArray).values.map { raw ->
                    val row = raw as JsonObject
                    val key = KeyFactory.getInstance("EC")
                        .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode((row.values.getValue("signer_spki") as JsonString).value))) as ECPublicKey
                    TrustedTimeSigner(
                        publicKey = key,
                        state = (row.values.getValue("state") as JsonString).value,
                        signingNotBefore = Instant.parse((row.values.getValue("signing_not_before") as JsonString).value),
                        signingNotAfter = Instant.parse((row.values.getValue("signing_not_after") as JsonString).value),
                        kid = (row.values["key_version_id"] as? JsonString)?.value ?: keyVersion(key),
                    )
                }
            } else {
                require(pins.values.keys.all { it in setOf("run_id", "signer_spki", "genesis_sha256", "signing_not_before", "signing_not_after", "planned_teardown") })
                require("signing_not_before" in pins.values && "signing_not_after" in pins.values) {
                    "Trusted-time release pins must declare explicit signing_not_before and signing_not_after"
                }
                val key = KeyFactory.getInstance("EC")
                    .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(text("signer_spki")))) as ECPublicKey
                listOf(
                    TrustedTimeSigner(
                        publicKey = key,
                        state = TrustedTimeSigner.STATE_CURRENT,
                        signingNotBefore = Instant.parse(text("signing_not_before")),
                        signingNotAfter = Instant.parse(text("signing_not_after")),
                    ),
                )
            }
            return VerifierTrustedTime(text("run_id"), signers, text("genesis_sha256"), monotonicMillis, teardown)
        }
    }
}
