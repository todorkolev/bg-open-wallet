package bg.openwallet.verifier

import java.math.BigInteger
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.PublicKey
import java.security.Signature
import java.time.Clock
import java.time.Instant
import java.util.Base64

/** Locally accepts a contiguous RP registry chain. Refresh is driven by the run's trust publisher. */
class SignedRpRegistryProjection(
    private val runId: String,
    private val clock: Clock,
    private val signer: PublicKey,
) : RpRegistryProjection {
    private data class Head(
        val sequence: Long,
        val digest: String,
        val issuedAt: Instant,
        val expiresAt: Instant,
        val records: List<Map<*, *>>,
    )

    private val kid = "rp-projection-signer.${b64Url(sha256(requireP256(signer).encoded))}"
    private var head: Head? = null

    /** Update atomically, accepting genesis or successors of the locally accepted head. */
    @Synchronized
    fun accept(chain: List<ByteArray>) {
        require(chain.isNotEmpty())
        var next = head
        for (compact in chain) next = verified(compact, next)
        val current = checkNotNull(next)
        require(clock.instant().isBefore(current.expiresAt))
        head = current
    }

    @Synchronized
    override fun registeredBinding(runId: String, rpId: String): ProjectionBinding? {
        if (runId != this.runId) return null
        val current = head ?: return null
        val now = clock.instant()
        if (!now.isBefore(current.expiresAt)) return null
        val row = current.records.singleOrNull { it["rp_id"] == rpId } ?: return null
        return runCatching { binding(row, now) }.getOrNull()
    }

    private fun verified(compact: ByteArray, prior: Head?): Head {
        require(compact.size in 1..65_536)
        val parts = compact.toString(US_ASCII).split('.', limit = 4)
        require(parts.size == 3)
        val header = decode(parts[0])
        val body = decode(parts[1])
        val signature = decode(parts[2])
        require(signature.size == 64 && BigInteger(1, signature.copyOfRange(32, 64)) <= requireP256(signer).params.order.shiftRight(1))
        require(header.contentEquals(CanonicalJson.bytes(mapOf("alg" to "ES256", "kid" to kid,
            "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"))))
        require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(signer)
            update("${parts[0]}.${parts[1]}".toByteArray(US_ASCII))
            verify(signature)
        })
        val digest = sha256Hex(compact)
        if (prior?.digest == digest) return prior
        val envelope = StrictJson.objectValue(body)
        require(body.contentEquals(CanonicalJson.bytes(envelope)))
        require(envelope.keys == setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "payload_digest", "payload"))
        require(envelope["profile_id"] == "onboarding-synthetic-v1" && envelope["run_id"] == runId)
        val sequence = envelope["sequence"] as Long
        val issued = Instant.parse(envelope["issued_at"] as String)
        val expiry = Instant.parse(envelope["expires_at"] as String)
        require(sequence in 0..9_007_199_254_740_991L && sequence == (prior?.sequence ?: -1) + 1 &&
            envelope["previous_digest"] == (prior?.digest ?: "0".repeat(64)))
        require((prior == null || !issued.isBefore(prior.issuedAt)) && !issued.isAfter(clock.instant().plusSeconds(300)) &&
            expiry == issued.plusSeconds(86_400))
        val decision = envelope["payload"] as Map<*, *>
        require(envelope["payload_digest"] == sha256Hex(CanonicalJson.bytes(decision)))
        require(decision["registry_profile"] == "synthetic-rp-registry-v1" && decision["registration_certificate"] == "DISABLED")
        val records = (decision["records"] as List<*>).map { it as Map<*, *> }
        require(records.map { it["rp_id"] }.distinct().size == records.size)
        return Head(sequence, digest, issued, expiry, records)
    }

    private fun binding(row: Map<*, *>, now: Instant): ProjectionBinding {
        require(row["status"] == "REGISTERED")
        val rpId = row["rp_id"] as String
        val channel = row["channel"] as String
        require((rpId == "rp-syn-egov-login" && channel == "ONLINE_OPENID4VP" && row["use_case_id"] == "RP-SYN-EGOV-LOGIN") ||
            (rpId == "rp-syn-age-check" && channel == "PROXIMITY_ISO_18013_5" && row["use_case_id"] == "RP-SYN-AGE-CHECK"))
        val claims = (row["allowed_attributes"] as List<*>).map { it as String }
        require(claims.toSet() == ACTIVE_ROUTE_POLICIES.getValue(channel).claims && claims.distinct().size == claims.size)
        val access = row["access_certificate_reference"] as Map<*, *>
        require(access["status"] == "VALID" && access["issuer_key_id"] == "rp-access-ca" &&
            access["crl_distribution_point"] == "https://trust.bg-open-wallet.test/rp-access/$runId/crl.crl")
        if (channel == "ONLINE_OPENID4VP") require(access["leaf_key_id"] == "verifier-request-signer")
        val notBefore = Instant.parse(access["not_before"] as String)
        val notAfter = Instant.parse(access["not_after"] as String)
        val crlThisUpdate = Instant.parse(access["crl_this_update"] as String)
        val crlNextUpdate = Instant.parse(access["crl_next_update"] as String)
        require(!now.isBefore(notBefore) && now.isBefore(notAfter) && !now.isBefore(crlThisUpdate) && now.isBefore(crlNextUpdate))
        val fields = setOf("rp_id", "service_id", "service_instance_id", "intended_use", "policy_version")
        val binding = access["binding"] as Map<*, *>
        require(binding.keys == fields + "allowed_attributes_sha256" && fields.all { binding[it] == row[it] })
        require(binding["allowed_attributes_sha256"] == sha256Hex(CanonicalJson.bytes(mapOf(
            "domain" to "BGOW_RP_ALLOWED_ATTRIBUTES_V1", "allowed_attributes" to claims.sorted(),
        ))))
        val leaf = access["leaf_der_sha256"] as String
        val spki = access["leaf_spki_sha256"] as String
        require(listOf(leaf, spki, access["crl_sha256"]).all { it is String && it.matches(Regex("[0-9a-f]{64}")) })
        return ProjectionBinding(rpId, row["service_id"] as String, row["service_instance_id"] as String,
            row["intended_use"] as String, row["policy_version"] as String, claims.toSet(), leaf, spki)
    }

    private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { require(b64Url(it) == value) }
}
