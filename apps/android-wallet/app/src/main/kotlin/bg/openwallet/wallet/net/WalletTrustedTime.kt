package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.json
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

/** Authorized trusted-time signer history entry for `synthetic-trusted-time-v1`. */
internal data class WalletTrustedTimeSigner(
    val publicKey: ECPublicKey,
    val state: String,
    val signingNotBefore: Instant,
    val signingNotAfter: Instant,
    val kid: String = WalletTrustedTime.keyVersion(publicKey),
) {
    init {
        requireP256(publicKey)
        require(state in VALID_STATES) { "Unsupported trusted-time signer state: $state" }
        require(signingNotBefore.isBefore(signingNotAfter)) { "Invalid trusted-time signer interval" }
        require(kid == WalletTrustedTime.keyVersion(publicKey)) { "Trusted-time signer kid mismatch" }
    }

    companion object {
        const val STATE_CURRENT = "CURRENT"
        const val STATE_RETIRED_VALIDATION_ONLY = "RETIRED_VALIDATION_ONLY"
        const val STATE_NEXT = "NEXT"
        const val STATE_REVOKED = "REVOKED"
        private val VALID_STATES = setOf(STATE_CURRENT, STATE_RETIRED_VALIDATION_ONLY, STATE_NEXT, STATE_REVOKED)
        private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

        internal fun requireP256(key: ECPublicKey) {
            require(key.params.order == P256_ORDER && key.params.cofactor == 1) { "Expected P-256 EC public key" }
        }
    }
}

/**
 * Wallet-side `synthetic-trusted-time-v1` signed-UTC + OS monotonic clock state machine.
 *
 * Computes `trustedNow = signedUtc + (monotonicNow - receivedMonotonic)` and fails closed (`null`)
 * before online refresh, after anchor expiry, on monotonic reset/regression, or after signer revocation.
 * Never falls back to adjustable system wall-clock time.
 */
internal class WalletTrustedTime(
    val runId: String,
    signers: List<WalletTrustedTimeSigner>,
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

    private data class PendingRequest(
        val challenge: String,
        val startedMonotonic: Long,
        val captured: CapturedChain,
    )

    private data class Head(val sequence: Long, val digest: String, val from: Instant, val until: Instant)

    private data class Binding(
        val head: Head,
        val signedUtc: Instant,
        val receivedMonotonic: Long,
        val proofSignerKid: String,
        val proofSignerSpki: ByteArray,
        val anchorBindings: List<AnchorSignerBinding>,
    )

    private var signerHistory: Map<String, WalletTrustedTimeSigner> = indexSigners(signers)
    private var capturedChain: CapturedChain? = null
    private var pendingRequest: PendingRequest? = null
    private var binding: Binding? = null
    private var observedMonotonic: Long? = null

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{22}")) && encoder.encodeToString(decoder.decode(runId)) == runId)
        require(genesisDigest.matches(DIGEST_PATTERN))
    }

    @Synchronized
    fun updateSigners(signers: List<WalletTrustedTimeSigner>) {
        signerHistory = indexSigners(signers)
        capturedChain?.let { captured ->
            if (!capturedSignersValid(captured)) capturedChain = null
        }
        pendingRequest?.let { req ->
            if (!capturedSignersValid(req.captured)) pendingRequest = null
        }
        binding?.let { current ->
            val proofOk = signerAuthorized(current.proofSignerKid, current.proofSignerSpki, current.signedUtc, allowRetired = true)
            val anchorsOk = current.anchorBindings.all { anchor ->
                signerAuthorized(anchor.signerKid, anchor.signerSpki, anchor.signedAt, allowRetired = true)
            }
            if (!proofOk || !anchorsOk) binding = null
        }
    }

    @Synchronized
    fun acceptedHead(): Pair<Long, String>? = binding?.head?.let { it.sequence to it.digest }

    @Synchronized
    fun captureChain(anchorChain: List<String>) {
        require(anchorChain.size in 1..3_000) { "Trusted-time anchor chain length out of bounds" }
        val cached = binding?.head
        val verified = ArrayList<VerifiedAnchor>(anchorChain.size)
        var prior: Head? = null
        var sawCurrent = cached == null
        for (compact in anchorChain) {
            val (claims, signer) = verifySigned(compact, "anchor", requireCurrentSigner = false)
            require(claims.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest"))
            val head = Head(
                sequence = claims.num("sequence"),
                digest = hex(sha256(compact.trim().toByteArray(Charsets.US_ASCII))),
                from = Instant.parse(claims.str("issued_at")),
                until = Instant.parse(claims.str("expires_at")),
            )
            val previousDigest = claims.str("previous_digest")
            val previous = prior
            if (previous == null) {
                if (cached != null && head == cached) {
                    sawCurrent = true
                } else if (head.sequence == 0L) {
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
        capturedChain = CapturedChain(verified, checkNotNull(prior), cached)
    }

    @Synchronized
    fun begin(anchorChain: List<String>): ByteArray {
        captureChain(anchorChain)
        return begin()
    }

    @Synchronized
    fun begin(): ByteArray {
        val captured = checkNotNull(capturedChain) { "Trusted-time chain head must be captured before challenge" }
        val challenge = encoder.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
        pendingRequest = PendingRequest(challenge, observe(), captured)
        capturedChain = null
        return json(
            mapOf(
                "client_challenge" to challenge,
                "profile_id" to PROFILE,
                "run_id" to runId,
            ),
        )
    }

    @Synchronized
    fun accept(refreshProofCompact: String) {
        val received = observe()
        val req = checkNotNull(pendingRequest)
        pendingRequest = null
        require(received - req.startedMonotonic in 0..30_000) { "Trusted-time refresh round trip exceeded 30 seconds" }
        val compact = refreshProofCompact.trim()
        require('\n' !in compact && '\r' !in compact) { "Refresh proof must be a single compact JWS" }

        val (proof, proofSigner) = verifySigned(compact, "refresh-proof", requireCurrentSigner = true)
        require(
            proof.keys == setOf(
                "profile_id", "run_id", "client_challenge", "anchor_sequence",
                "anchor_digest", "server_time", "expires_at",
            ),
        )
        require(proof.str("client_challenge") == req.challenge) { "Trusted-time client challenge mismatch" }
        val signedUtc = Instant.parse(proof.str("server_time"))
        val proofExpiresAt = Instant.parse(proof.str("expires_at"))
        require(proofExpiresAt == signedUtc.plusSeconds(60)) { "Refresh proof lifetime must be exactly 60 seconds" }

        val captured = req.captured
        require(captured.head.sequence == proof.num("anchor_sequence") && captured.head.digest == proof.str("anchor_digest")) {
            "Refresh proof does not bind the captured chain head"
        }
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
            val currentSigner = signerHistory[entry.signerKid]
                ?: throw IllegalArgumentException("Captured anchor signer absent")
            require(currentSigner.publicKey.encoded.contentEquals(entry.signerSpki))
            require(
                currentSigner.state == WalletTrustedTimeSigner.STATE_CURRENT ||
                    currentSigner.state == WalletTrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY,
            )
            require(!anchor.from.isBefore(currentSigner.signingNotBefore) && anchor.from.isBefore(currentSigner.signingNotAfter))
            require(!anchor.from.isAfter(maxFutureIssuedAt))
            priorFrom?.let { prev -> require(!anchor.from.isBefore(prev)) }
            val expectedUntil = if (plannedTeardown != null && anchor.from == plannedTeardown) {
                require(isLast)
                sawFinalTeardown = true
                anchor.from.plusSeconds(FINAL_TEARDOWN_LIFETIME_SECONDS)
            } else {
                if (plannedTeardown != null) require(anchor.from.isBefore(plannedTeardown))
                anchor.from.plusSeconds(ORDINARY_LIFETIME_SECONDS)
            }
            require(anchor.until == expectedUntil)
            anchorBindings += AnchorSignerBinding(entry.signerKid, entry.signerSpki, anchor.from)
            priorFrom = anchor.from
        }

        val head = captured.head
        require(signedUtc.isBefore(head.until)) { "Captured trusted-time head has expired" }
        binding?.let { old ->
            val currentMonotonicNow = old.signedUtc.plusMillis(received - old.receivedMonotonic)
            require(!signedUtc.isBefore(currentMonotonicNow) && head.sequence >= old.head.sequence) {
                "Trusted time or sequence regressed"
            }
        }
        binding = Binding(
            head = head,
            signedUtc = signedUtc,
            receivedMonotonic = received,
            proofSignerKid = proofSigner.kid,
            proofSignerSpki = proofSigner.publicKey.encoded,
            anchorBindings = anchorBindings,
        )
    }

    @Synchronized
    fun now(): Instant? {
        val tick = runCatching { observe() }.getOrNull() ?: return null
        val current = binding ?: return null
        val computed = current.signedUtc.plusMillis(tick - current.receivedMonotonic)
        return computed.takeIf { it.isBefore(current.head.until) }
    }

    private fun observe(): Long {
        val tick = runCatching(monotonicMillis).getOrDefault(-1L)
        if (tick < 0L || observedMonotonic?.let { tick < it } == true) {
            binding = null
            pendingRequest = null
            capturedChain = null
            observedMonotonic = null
            error("Trusted monotonic time was reset")
        }
        observedMonotonic = tick
        return tick
    }

    private fun capturedSignersValid(captured: CapturedChain): Boolean =
        captured.anchors.all { entry ->
            signerAuthorized(entry.signerKid, entry.signerSpki, entry.head.from, allowRetired = true)
        }

    private fun signerAuthorized(kid: String, spki: ByteArray, signedAt: Instant, allowRetired: Boolean): Boolean {
        val signer = signerHistory[kid] ?: return false
        if (!signer.publicKey.encoded.contentEquals(spki)) return false
        val stateAllowed = signer.state == WalletTrustedTimeSigner.STATE_CURRENT ||
            (allowRetired && signer.state == WalletTrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY)
        return stateAllowed && !signedAt.isBefore(signer.signingNotBefore) && signedAt.isBefore(signer.signingNotAfter)
    }

    private fun verifySigned(
        compact: String,
        type: String,
        requireCurrentSigner: Boolean,
    ): Pair<Map<String, Any?>, WalletTrustedTimeSigner> {
        val trimmed = compact.trim()
        require(trimmed.length in 1..16_384)
        val pieces = trimmed.split('.')
        require(pieces.size == 3)
        val decoded = pieces.map { value -> decoder.decode(value).also { require(encoder.encodeToString(it) == value) } }
        val header = WalletWireJson.decodeResponseObject(decoded[0])
        require(header.keys == setOf("alg", "kid", "typ") && header.values.none { it == null })
        require(json(header.mapValues { it.value!! }).contentEquals(decoded[0])) { "Non-canonical time header JSON" }
        require(header.str("alg") == "ES256")
        require(header.str("typ") == "application/vnd.bg-open-wallet.trusted-time-$type.v1+jws")
        val kid = header.str("kid")
        val signer = signerHistory[kid] ?: throw IllegalArgumentException("Unknown trusted-time signer: $kid")
        if (requireCurrentSigner) {
            require(signer.state == WalletTrustedTimeSigner.STATE_CURRENT)
        } else {
            require(
                signer.state == WalletTrustedTimeSigner.STATE_CURRENT ||
                    signer.state == WalletTrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY,
            )
        }
        require(verifyLowSEs256(signer.publicKey, "${pieces[0]}.${pieces[1]}".toByteArray(Charsets.US_ASCII), decoded[2])) {
            "Trusted-time signature invalid or high-S"
        }
        val claims = WalletWireJson.decodeResponseObject(decoded[1])
        require(claims.values.none { it == null })
        require(json(claims.mapValues { it.value!! }).contentEquals(decoded[1])) { "Non-canonical time claims JSON" }
        require(claims.str("profile_id") == PROFILE && claims.str("run_id") == runId)
        return claims to signer
    }

    private fun indexSigners(signers: List<WalletTrustedTimeSigner>): Map<String, WalletTrustedTimeSigner> {
        require(signers.isNotEmpty()) { "At least one trusted-time signer is required" }
        val map = LinkedHashMap<String, WalletTrustedTimeSigner>(signers.size)
        for (entry in signers) {
            require(map.put(entry.kid, entry) == null) { "Duplicate trusted-time signer kid: ${entry.kid}" }
        }
        return map
    }

    private fun Map<String, Any?>.str(name: String): String =
        get(name) as? String ?: throw IllegalArgumentException("Missing string field: $name")

    private fun Map<String, Any?>.num(name: String): Long =
        when (val v = get(name)) {
            is Long -> v
            is Int -> v.toLong()
            else -> throw IllegalArgumentException("Missing integer field: $name")
        }

    companion object {
        const val PROFILE = "onboarding-synthetic-v1"
        const val SIGNED_CHAIN_OBJECT_MEDIA_TYPE = "application/vnd.bg-open-wallet.signed-chain-object.v1+jws"
        const val SIGNED_CHAIN_MEDIA_TYPE = "application/vnd.bg-open-wallet.signed-chain.v1+jcs"
        const val REFRESH_REQUEST_MEDIA_TYPE = "application/vnd.bg-open-wallet.trusted-time-refresh-request.v1+jcs"
        const val REFRESH_PROOF_MEDIA_TYPE = "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws"
        const val ORDINARY_LIFETIME_SECONDS = 86_400L
        const val FINAL_TEARDOWN_LIFETIME_SECONDS = 31L * 86_400L
        private const val MAX_SKEW_SECONDS = 300L
        private val P256_N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        private val P256_HALF_N = P256_N.shiftRight(1)
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val decoder = Base64.getUrlDecoder()
        private val DIGEST_PATTERN = Regex("[0-9a-f]{64}")

        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

        private fun verifyLowSEs256(publicKey: ECPublicKey, signingInput: ByteArray, rawSignature: ByteArray): Boolean {
            if (rawSignature.size != 64) return false
            val r = BigInteger(1, rawSignature.copyOfRange(0, 32))
            val s = BigInteger(1, rawSignature.copyOfRange(32, 64))
            if (r.signum() <= 0 || r >= P256_N || s.signum() <= 0 || s > P256_HALF_N) return false
            return runCatching {
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(publicKey)
                    update(signingInput)
                    verify(LiveCredentialProofs.p1363ToDer(rawSignature))
                }
            }.getOrDefault(false)
        }

        fun keyVersion(publicKey: ECPublicKey): String =
            "trusted-time-signer." + encoder.encodeToString(sha256(publicKey.encoded))

        fun fromRelease(encodedBase64OrJson: String, monotonicMillis: () -> Long): WalletTrustedTime? {
            val trimmed = encodedBase64OrJson.trim()
            if (trimmed.isEmpty()) return null
            return runCatching {
                val jsonBytes = if (trimmed.startsWith("{")) {
                    trimmed.toByteArray(Charsets.UTF_8)
                } else {
                    Base64.getDecoder().decode(trimmed)
                }
                val pins = WalletWireJson.decodeResponseObject(jsonBytes)
                fun str(name: String) = pins[name] as? String ?: throw IllegalArgumentException("Missing $name")
                fun optStr(name: String) = pins[name] as? String
                val teardown = optStr("planned_teardown")?.let(Instant::parse)
                val signers = if ("key_history" in pins) {
                    require(pins.keys.all { it in setOf("run_id", "key_history", "genesis_sha256", "planned_teardown") })
                    @Suppress("UNCHECKED_CAST")
                    (pins["key_history"] as List<Map<String, Any?>>).map { row ->
                        val spkiB64 = row["signer_spki"] as String
                        val key = KeyFactory.getInstance("EC")
                            .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(spkiB64))) as ECPublicKey
                        WalletTrustedTimeSigner(
                            publicKey = key,
                            state = row["state"] as String,
                            signingNotBefore = Instant.parse(row["signing_not_before"] as String),
                            signingNotAfter = Instant.parse(row["signing_not_after"] as String),
                            kid = (row["key_version_id"] as? String) ?: keyVersion(key),
                        )
                    }
                } else {
                    require(pins.keys.all { it in setOf("run_id", "signer_spki", "genesis_sha256", "signing_not_before", "signing_not_after", "planned_teardown") })
                    val key = KeyFactory.getInstance("EC")
                        .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(str("signer_spki")))) as ECPublicKey
                    listOf(
                        WalletTrustedTimeSigner(
                            publicKey = key,
                            state = WalletTrustedTimeSigner.STATE_CURRENT,
                            signingNotBefore = Instant.parse(str("signing_not_before")),
                            signingNotAfter = Instant.parse(str("signing_not_after")),
                        ),
                    )
                }
                WalletTrustedTime(str("run_id"), signers, str("genesis_sha256"), monotonicMillis, teardown)
            }.getOrNull()
        }
    }
}
