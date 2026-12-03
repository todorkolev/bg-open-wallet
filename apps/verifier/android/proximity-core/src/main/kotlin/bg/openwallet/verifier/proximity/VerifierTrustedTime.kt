package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.EcdsaP1363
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

/** An offline verifier can exchange the time request and signed reply through its operator. */
class VerifierTrustedTime(
    private val runId: String,
    private val signer: ECPublicKey,
    private val genesisDigest: String,
    private val monotonicMillis: () -> Long,
) {
    private data class Request(val challenge: String, val started: Long)
    private data class Head(val sequence: Long, val digest: String, val from: Instant, val until: Instant)
    private data class Binding(val head: Head, val signedUtc: Instant, val received: Long)

    private val kid = "trusted-time-signer." + encoder.encodeToString(sha256(signer.encoded))
    private var request: Request? = null
    private var binding: Binding? = null
    private var observedMonotonic: Long? = null

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{22}")) && encoder.encodeToString(decoder.decode(runId)) == runId)
        require(genesisDigest.matches(digestPattern))
        X509Certificates.requireP256(signer)
    }

    @Synchronized
    fun begin(): ByteArray {
        val challenge = encoder.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
        request = Request(challenge, observe())
        return CanonicalJson.encode(CanonicalJson.obj(
            "profile_id" to JsonString(PoaVerifierTrust.PROFILE), "run_id" to JsonString(runId),
            "client_challenge" to JsonString(challenge),
        ))
    }

    /** The reply contains the refresh proof and the signed anchor chain, one compact JWS per line. */
    @Synchronized
    fun accept(reply: String) {
        val received = observe()
        val pending = checkNotNull(request)
        request = null
        require(received - pending.started in 0..30_000)
        val lines = reply.trim().lines()
        require(lines.size in 2..3_000)
        val proof = signed(lines.first(), "refresh-proof")
        require(proof.values.keys == setOf("profile_id", "run_id", "client_challenge", "anchor_sequence", "anchor_digest", "server_time", "expires_at"))
        require(proof.text("client_challenge") == pending.challenge)
        val signedUtc = Instant.parse(proof.text("server_time"))
        require(Instant.parse(proof.text("expires_at")) == signedUtc.plusSeconds(60))

        var prior: Head? = null
        var sawCurrent = binding == null
        for (compact in lines.drop(1)) {
            val current = signed(compact, "anchor")
            require(current.values.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest"))
            val head = Head(current.number("sequence"), hex(sha256(compact.toByteArray(Charsets.US_ASCII))),
                Instant.parse(current.text("issued_at")), Instant.parse(current.text("expires_at")))
            val previousDigest = current.text("previous_digest")
            require(head.from < head.until && head.from <= signedUtc)
            val previous = prior
            if (previous == null) {
                val cached = binding?.head
                if (head.sequence == 0L) {
                    require(head.digest == genesisDigest && previousDigest == "0".repeat(64))
                } else {
                    require(cached != null && head.sequence == cached.sequence + 1 &&
                        previousDigest == cached.digest && head.from > cached.from)
                    sawCurrent = true
                }
            } else {
                require(head.sequence == previous.sequence + 1 && previousDigest == previous.digest && head.from > previous.from)
            }
            if (head == binding?.head) sawCurrent = true
            prior = head
        }
        val head = checkNotNull(prior)
        require(sawCurrent && head.sequence == proof.number("anchor_sequence") && head.digest == proof.text("anchor_digest"))
        require(signedUtc < head.until && signedUtc < head.from.plusSeconds(86_400))
        binding?.let { old ->
            require(signedUtc >= old.signedUtc && head.sequence >= old.head.sequence)
        }
        binding = Binding(head, signedUtc, received)
    }

    @Synchronized
    fun now(): Instant? {
        val tick = runCatching { observe() }.getOrNull() ?: return null
        val current = binding ?: return null
        val now = current.signedUtc.plusMillis(tick - current.received)
        return now.takeIf { it < current.head.until && it < current.head.from.plusSeconds(86_400) }
    }

    private fun observe(): Long {
        val tick = runCatching(monotonicMillis).getOrDefault(-1)
        if (tick < 0 || observedMonotonic?.let { tick < it } == true) {
            binding = null
            request = null
            observedMonotonic = null
            error("Trusted monotonic time was reset")
        }
        observedMonotonic = tick
        return tick
    }

    private fun signed(compact: String, type: String): JsonObject {
        require(compact.length in 1..16_384)
        val pieces = compact.split('.')
        require(pieces.size == 3)
        val decoded = pieces.map { value -> decoder.decode(value).also { require(encoder.encodeToString(it) == value) } }
        val header = CanonicalJson.parseCanonical(decoded[0], "time header") as JsonObject
        require(header.values == mapOf("alg" to JsonString("ES256"), "kid" to JsonString(kid),
            "typ" to JsonString("application/vnd.bg-open-wallet.trusted-time-$type.v1+jws")))
        require(EcdsaP1363.verify(signer, "${pieces[0]}.${pieces[1]}".toByteArray(Charsets.US_ASCII), decoded[2]))
        return (CanonicalJson.parseCanonical(decoded[1], "time claims") as JsonObject).also {
            require(it.text("profile_id") == PoaVerifierTrust.PROFILE && it.text("run_id") == runId)
        }
    }

    private fun JsonObject.text(name: String) = (values.getValue(name) as JsonString).value
    private fun JsonObject.number(name: String) = (values.getValue(name) as JsonNumber).value

    companion object {
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val decoder = Base64.getUrlDecoder()
        private val digestPattern = Regex("[0-9a-f]{64}")
        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

        /** Release-provisioned pins, validated as part of the verifier's trust assets. */
        fun fromRelease(encoded: String, monotonicMillis: () -> Long): VerifierTrustedTime {
            val pins = CanonicalJson.parse(encoded.toByteArray(Charsets.UTF_8), "trusted time pins") as JsonObject
            require(pins.values.keys == setOf("run_id", "signer_spki", "genesis_sha256"))
            fun text(name: String) = (pins.values.getValue(name) as JsonString).value
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(text("signer_spki")))) as ECPublicKey
            return VerifierTrustedTime(text("run_id"), key, text("genesis_sha256"), monotonicMillis)
        }
    }
}
