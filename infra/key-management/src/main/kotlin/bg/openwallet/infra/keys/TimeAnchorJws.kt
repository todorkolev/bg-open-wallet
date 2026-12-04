package bg.openwallet.infra.keys

import java.math.BigInteger
import java.security.MessageDigest
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal data class VerifiedTimeAnchor(
    val sequence: Long,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val digest: String,
)

/**
 * `monotonic_signed_chain_contract.expires_at_rule`: every chain object expires EXACTLY 24 h after its
 * `issued_at`. The one documented exception is the single final head signed at the exact planned
 * teardown (`issued_at == horizon.expiresAt`), which expires 31 days later.
 */
internal object ChainWindow {
    val validity: Duration = Duration.ofHours(24)
    val finalHeadValidity: Duration = Duration.ofDays(31)
    private val second = Regex("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")

    /** RFC3339 UTC seconds only (`…:SSZ`): the encoding every chain consumer requires; no fraction, no offset. */
    fun timestamp(text: String): Instant {
        require(text.matches(second)) { "timestamp must be RFC3339 UTC seconds" }
        return Instant.parse(text)
    }

    fun isFinalHead(issued: Instant, horizon: RunHorizon) = issued == horizon.expiresAt

    fun requireExact(issued: Instant, expires: Instant, horizon: RunHorizon) {
        require(issued <= horizon.expiresAt) { "chain object issued after the planned teardown" }
        require(expires == issued.plus(if (isFinalHead(issued, horizon)) finalHeadValidity else validity)) {
            "chain object validity is not exactly issued_at + 24 h (final head: + 31 d)"
        }
    }
}

/**
 * `TRUSTED_TIME_SIGNED_ANCHOR`: the only authority for a broker's post-verification
 * time. It is a chain link signed by the run's `trusted-time-signer`, whose public
 * key is read from the already verified bootstrap history, never from the request.
 */
internal object TimeAnchorJws {
    private const val TYP = "application/vnd.bg-open-wallet.trusted-time-anchor.v1+jws"
    private const val REFRESH_TYP = "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws"
    private val refreshFields = setOf("profile_id", "run_id", "client_challenge", "anchor_sequence",
        "anchor_digest", "server_time", "expires_at")
    private val zeros = "0".repeat(64)
    private val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()
    private val fields = setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest")

    /**
     * [bootstrap] is the accepted, already verified bootstrap payload (verified once per chain by the caller);
     * [headSequence]/[headDigest]/[headIssuedAt] describe the durably accepted chain head, if any.
     */
    fun verify(compact: String, bootstrap: JsonObject, binding: BootstrapBinding,
               headSequence: Long?, headDigest: String?, headIssuedAt: Instant?,
               allowCurrentReseed: Boolean = false): VerifiedTimeAnchor {
        require(compact.length in 1..16_384 && compact.all { it.code in 33..126 })
        val parts = compact.split('.')
        require(parts.size == 3 && parts.all(String::isNotEmpty))
        val headerBytes = decode(parts[0])
        val payloadBytes = decode(parts[1])
        val signature = decode(parts[2])
        val header = StrictJson.parse(headerBytes).objectValue()
        val payload = StrictJson.parse(payloadBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes) &&
            CanonicalJson.bytes(payload).contentEquals(payloadBytes))
        require(header.members.keys == setOf("alg", "kid", "typ") &&
            header.text("alg") == "ES256" && header.text("typ") == TYP)
        require(payload.members.keys == fields)
        val horizon = binding.horizon
        require(payload.text("profile_id") == horizon.profileId && payload.text("run_id") == horizon.runId)
        val sequence = payload.members.getValue("sequence").integerValue()
        val issued = timestamp(payload.text("issued_at"))
        val expires = timestamp(payload.text("expires_at"))
        require(sequence >= 0)
        ChainWindow.requireExact(issued, expires, horizon)
        val digest = sha(compact.toByteArray(Charsets.US_ASCII))
        if (allowCurrentReseed && headSequence != null && sequence == headSequence) {
            require(digest == headDigest && issued == headIssuedAt && !ChainWindow.isFinalHead(issued, horizon))
            if (sequence == 0L) {
                require(payload.text("previous_digest") == zeros && issued == horizon.runStart &&
                    digest == binding.sequenceZeroDigests.getValue("TRUSTED_TIME_SIGNED_ANCHOR"))
            } else {
                require(payload.text("previous_digest").matches(publicationDigestPattern) &&
                    payload.text("previous_digest") != zeros)
            }
        } else if (sequence == 0L) {
            require(headSequence == null && payload.text("previous_digest") == zeros &&
                issued == horizon.runStart &&
                digest == binding.sequenceZeroDigests.getValue("TRUSTED_TIME_SIGNED_ANCHOR"))
        } else {
            // GREATER_THAN_OR_EQUAL_PRIOR_ISSUED_AT; nothing may follow the single final head.
            require(headSequence != null && sequence == headSequence + 1 &&
                payload.text("previous_digest") == headDigest && issued >= headIssuedAt!! &&
                !ChainWindow.isFinalHead(headIssuedAt, horizon))
        }

        val row = bootstrap.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
            .single { it.text("logical_key_id") == "trusted-time-signer" }
        require(row.text("state") == "CURRENT" && header.text("kid") == row.text("key_version_id"))
        // Signing interval of the key row (inclusive start, exclusive end); it needs no tentative time, so it
        // is checked for every link, including the deferred intermediate ones.
        require(issued >= timestamp(row.text("signing_not_before")) &&
            issued < timestamp(row.text("signing_not_after")))
        val public = ReferenceProof.fromJwk(row.members.getValue("public_jwk").objectValue(), "ES256")
        require(sha(public.encoded) == row.text("spki_sha256"))
        require(signature.size == 64)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        require(s.signum() > 0 && s <= order.shiftRight(1))
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(public)
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        require(verifier.verify(signature)) { "trusted-time anchor signature mismatch" }
        return VerifiedTimeAnchor(sequence, issued, expires, digest)
    }

    /**
     * The exact signing input of the single final anchor, checked before the one-shot final operation is spent:
     * the next link of the durable chain, issued at the planned teardown and valid 31 days.
     */
    fun requireFinalHeadInput(signingInput: ByteArray, keyVersionId: String, horizon: RunHorizon,
                              headSequence: Long?, headDigest: String?) {
        require(headSequence != null && headDigest != null)
        val parts = String(signingInput, Charsets.US_ASCII).split('.')
        require(parts.size == 2 && parts.all(String::isNotEmpty))
        val headerBytes = decode(parts[0])
        val payloadBytes = decode(parts[1])
        val header = StrictJson.parse(headerBytes).objectValue()
        val payload = StrictJson.parse(payloadBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes) &&
            CanonicalJson.bytes(payload).contentEquals(payloadBytes))
        require(header.members.keys == setOf("alg", "kid", "typ") && header.text("alg") == "ES256" &&
            header.text("typ") == TYP && header.text("kid") == keyVersionId)
        require(payload.members.keys == fields)
        require(payload.text("profile_id") == horizon.profileId && payload.text("run_id") == horizon.runId)
        require(payload.members.getValue("sequence").integerValue() == headSequence + 1)
        val issued = timestamp(payload.text("issued_at"))
        require(ChainWindow.isFinalHead(issued, horizon) && payload.text("previous_digest") == headDigest)
        ChainWindow.requireExact(issued, timestamp(payload.text("expires_at")), horizon)
    }

    fun isTimeAnchorInput(input: ByteArray): Boolean =
        !input.contentEquals("BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray(Charsets.US_ASCII)) &&
            runCatching { publicationType(input) == TYP }.getOrDefault(false)

    fun requireOrdinaryInput(
        input: ByteArray,
        keyVersionId: String,
        horizon: RunHorizon,
        now: Instant,
        headSequence: Long?,
        headDigest: String?,
        headIssuedAt: Instant?,
        minIssuedAt: Instant? = null,
        requireFreshSuccessorAt: Instant? = null,
    ) {
        // The existing opaque key-identification probe is not a JWS signing input.
        if (input.contentEquals("BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray(Charsets.US_ASCII))) return
        require(input.size <= 16_384 - 87)
        if (publicationType(input) == REFRESH_TYP) {
            val proof = publicationSigningInput(input, keyVersionId, REFRESH_TYP)
            require(proof.members.keys == refreshFields &&
                proof.text("profile_id") == horizon.profileId && proof.text("run_id") == horizon.runId &&
                decode(proof.text("client_challenge")).size == 32 &&
                proof.members.getValue("anchor_sequence").integerValue() == headSequence &&
                proof.text("anchor_digest") == headDigest)
            val serverTime = timestamp(proof.text("server_time"))
            require(headIssuedAt != null && serverTime >= headIssuedAt &&
                serverTime >= horizon.runStart && serverTime < horizon.expiresAt &&
                serverTime < headIssuedAt.plus(ChainWindow.validity) &&
                Duration.between(now, serverTime).abs() <= Duration.ofMinutes(5) &&
                timestamp(proof.text("expires_at")) == serverTime.plusSeconds(60))
            return
        }
        val payload = publicationSigningInput(input, keyVersionId, TYP)
        require(payload.members.keys == fields &&
            payload.text("profile_id") == horizon.profileId && payload.text("run_id") == horizon.runId)
        require(headSequence != null && headDigest != null && headIssuedAt != null &&
            !ChainWindow.isFinalHead(headIssuedAt, horizon))
        val issued = timestamp(payload.text("issued_at"))
        val expires = timestamp(payload.text("expires_at"))
        require(issued >= horizon.runStart && issued < horizon.expiresAt &&
            issued >= headIssuedAt && (minIssuedAt == null || issued >= minIssuedAt) &&
            issued <= now.plusSeconds(300) &&
            (requireFreshSuccessorAt == null || (
                expires > requireFreshSuccessorAt &&
                    Duration.between(requireFreshSuccessorAt, issued).abs() <= Duration.ofMinutes(5)
                )) &&
            payload.members.getValue("sequence").integerValue() == Math.addExact(headSequence, 1) &&
            payload.text("previous_digest") == headDigest)
        ChainWindow.requireExact(issued, expires, horizon)
    }

    private fun timestamp(text: String): Instant = ChainWindow.timestamp(text)
    private fun decode(text: String): ByteArray {
        require(text.matches(Regex("[A-Za-z0-9_-]+")))
        val result = decoder.decode(text)
        require(encoder.encodeToString(result) == text)
        return result
    }
    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
