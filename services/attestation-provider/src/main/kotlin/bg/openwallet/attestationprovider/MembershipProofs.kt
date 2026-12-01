package bg.openwallet.attestationprovider

import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.MEMBERSHIP_PROFILE
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

internal const val MEMBERSHIP_CREDENTIAL_ENDPOINT = "$MEMBERSHIP_ISSUER/credential"
internal const val MEMBERSHIP_DEFERRED_ENDPOINT = "$MEMBERSHIP_ISSUER/deferred_credential"

enum class MembershipMode(val cardinality: Int) {
    IMMEDIATE(1), DEFERRED(1), BATCH(2), USER_REISSUANCE(1), ISSUER_REISSUANCE(1),
}

enum class ReissuanceTrigger { USER, SCHEMA, STATUS, BATCH_POLICY }

enum class MembershipFailure {
    INVALID_REQUEST, INVALID_TOKEN, INVALID_PROOF, INVALID_NONCE, REPLAY, INVALID_OFFER,
    POLICY_REFUSED, INVALID_TRANSACTION_ID, EXPIRED_TRANSACTION, ISSUANCE_PENDING, CAPACITY, UNAVAILABLE,
}

class MembershipRefusal(val reason: MembershipFailure) : RuntimeException(reason.name)

internal fun membershipRefusal(reason: MembershipFailure): Nothing = throw MembershipRefusal(reason)

internal fun JsonNode.memberText(name: String): String =
    get(name)?.takeIf { it.isString && it.asString().isNotBlank() }?.asString()
        ?: membershipRefusal(MembershipFailure.INVALID_REQUEST)

private fun JsonNode.epoch(name: String): Instant = Instant.ofEpochSecond(
    get(name)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        ?: membershipRefusal(MembershipFailure.INVALID_REQUEST),
)

internal data class MembershipToken(
    val id: String, val offer: String, val mode: MembershipMode, val trigger: ReissuanceTrigger?,
    val expires: Instant, val dpopJkt: String, val wiaDigest: String, val kaDigests: List<String>,
    val snapshotReference: String,
) {
    val cardinality: Int get() = if (trigger == ReissuanceTrigger.BATCH_POLICY) 2 else mode.cardinality
}

internal data class MembershipBinding(
    val nonce: String, val keys: List<PublicJwk>, val expiresAt: Instant, val statuses: List<MembershipStatusReference>,
)

fun interface MembershipWalletStatus {
    /** Check against independently refreshed WIA/KA status. */
    fun requireValid(uri: String, index: Int, now: Instant)
}

/** Exact role-specific signer pins from the admitted wallet attestation trust configuration. */
class MembershipAttestationSigners(wiaSignerSpkis: Collection<ByteArray>, kaSignerSpkis: Collection<ByteArray>) {
    internal val wia = wiaSignerSpkis.map(ByteArray::copyOf)
    internal val ka = kaSignerSpkis.map(ByteArray::copyOf)

    init {
        require(wia.isNotEmpty() && ka.isNotEmpty() && (wia + ka).none { it.isEmpty() })
        require(wia.none { wiaSpki -> ka.any(wiaSpki::contentEquals) }) {
            "WIA and KA signers must have disjoint admitted SPKIs"
        }
    }
}

internal class MembershipProofs(
    private val authorizationIssuer: String,
    private val authorizationKey: PublicKey,
    private val walletAuthority: PublicKey,
    private val walletSigners: MembershipAttestationSigners,
    private val walletStatus: MembershipWalletStatus,
    private val runId: String,
    private val teardown: Instant,
    private val minimumKeyAssurance: AttestationKeyAssurance = AttestationKeyAssurance.HIGH,
) {
    fun token(compact: String, now: Instant): MembershipToken = guarded(MembershipFailure.INVALID_TOKEN) {
        val token = Jose.decode(compact)
        val data = token.payload
        Jose.exact(token.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(data, setOf("iss", "aud", "iat", "exp", "jti", "cnf", "scope", "run_id", "issuer_state",
            "mode", "trigger", "wia_sha256", "ka_sha256", "snapshot_reference"), FailureReason.WRONG_BODY)
        check(token.header.memberText("typ") == "at+jwt")
        check(token.header.memberText("kid") == deriveKeyVersionId("membership-authorisation-signer", authorizationKey))
        Jose.verify(token, authorizationKey)
        check(data.memberText("iss") == authorizationIssuer && data.memberText("aud") == MEMBERSHIP_ISSUER &&
            data.memberText("scope") == MEMBERSHIP_PROFILE && data.memberText("run_id") == runId)
        val expiration = data.epoch("exp")
        val iat = data.epoch("iat")
        check(iat <= now.plusSeconds(5) && expiration > maxOf(now, iat) && expiration <= minOf(iat.plusSeconds(900), teardown))
        val randomId = Regex("[A-Za-z0-9_-]{22}")
        val digest = Regex("[a-f0-9]{64}")
        val id = data.memberText("jti").also { check(randomId.matches(it)) }
        val offer = data.memberText("issuer_state")
        val mode = MembershipMode.valueOf(data.memberText("mode"))
        val trigger = data.memberText("trigger").takeUnless { it == "NONE" }?.let(ReissuanceTrigger::valueOf)
        check(when (mode) {
            MembershipMode.USER_REISSUANCE -> trigger == ReissuanceTrigger.USER
            MembershipMode.ISSUER_REISSUANCE -> trigger in setOf(ReissuanceTrigger.SCHEMA, ReissuanceTrigger.STATUS, ReissuanceTrigger.BATCH_POLICY)
            else -> trigger == null
        })
        val confirmation = data["cnf"] as ObjectNode
        Jose.exact(confirmation, setOf("jkt"), FailureReason.WRONG_BODY)
        val jkt = confirmation.memberText("jkt").also { check(decodeBase64Url(it).size == 32) }
        val wia = data.memberText("wia_sha256").also { check(digest.matches(it)) }
        val cardinality = if (trigger == ReissuanceTrigger.BATCH_POLICY) 2 else mode.cardinality
        val kaArray = data["ka_sha256"]
        check(kaArray.isArray && kaArray.size() == cardinality)
        val kas = (0 until cardinality).map { kaArray[it].asString().also { value -> check(digest.matches(value)) } }
        val snapshot = data.memberText("snapshot_reference").also { check(digest.matches(it)) }
        MembershipToken(id, offer, mode, trigger, expiration, jkt, wia, kas, snapshot)
    }

    fun dpop(compact: String, accessToken: String, token: MembershipToken, endpoint: String, now: Instant): String =
        guarded(MembershipFailure.INVALID_PROOF) {
            val proof = Jose.decode(compact)
            Jose.exact(proof.header, setOf("alg", "typ", "jwk"), FailureReason.WRONG_HEADER)
            Jose.exact(proof.payload, setOf("ath", "htm", "htu", "iat", "jti"), FailureReason.WRONG_BODY)
            check(proof.header.memberText("typ") == "dpop+jwt" && proof.payload.memberText("htm") == "POST" &&
                proof.payload.memberText("htu") == endpoint && proof.payload.memberText("ath") == sha256B64(accessToken))
            val key = PublicJwk.from(proof.header["jwk"])
            check(key.thumbprint() == token.dpopJkt)
            Jose.verify(proof, key.publicKey())
            check(proof.payload.epoch("iat") in now.minusSeconds(60)..now.plusSeconds(5))
            proof.payload.memberText("jti").also { check(decodeBase64Url(it).size == 16) }
        }

    fun binding(wia: String, proofs: List<String>, token: MembershipToken, now: Instant): MembershipBinding =
        guarded(MembershipFailure.INVALID_PROOF) {
            check(sha256Hex(wia.toByteArray(Charsets.US_ASCII)) == token.wiaDigest && proofs.size == token.cardinality)
            val wallet = verifyAttestation(wia, "oauth-client-attestation+jwt", walletSigners.wia, now)
            val walletCnf = wallet.payload["cnf"] as ObjectNode
            Jose.exact(walletCnf, setOf("jwk"), FailureReason.WRONG_BODY)
            check(PublicJwk.from(walletCnf["jwk"]).thumbprint() == token.dpopJkt)
            val wiaStatus = walletStatus(wallet.payload["client_status"], CanonicalAttestationProfile.wiaStatusUriTemplate, now)
            val wiaExpiry = wallet.payload.epoch("exp")
            check(wiaExpiry > now && wiaExpiry <= now.plusSeconds(900))
            val statuses = mutableListOf(wiaStatus)
            val parsed = proofs.mapIndexed { index, compact ->
                val proof = Jose.decode(compact)
                Jose.exact(proof.header, setOf("alg", "typ", "jwk", "key_attestation"), FailureReason.WRONG_HEADER)
                Jose.exact(proof.payload, setOf("aud", "iat", "nonce"), FailureReason.WRONG_BODY)
                check(proof.header.memberText("typ") == "openid4vci-proof+jwt" &&
                    proof.payload.memberText("aud") == MEMBERSHIP_ISSUER &&
                    proof.payload.epoch("iat") in now.minusSeconds(60)..now.plusSeconds(5))
                val holder = PublicJwk.from(proof.header["jwk"])
                check(holder.thumbprint() != token.dpopJkt)
                Jose.verify(proof, holder.publicKey())
                val kaCompact = proof.header.memberText("key_attestation")
                check(sha256Hex(kaCompact.toByteArray(Charsets.US_ASCII)) == token.kaDigests[index])
                val ka = verifyAttestation(kaCompact, "key-attestation+jwt", walletSigners.ka, now)
                val keys = ka.payload["attested_keys"]
                check(keys.isArray && keys.size() == 1 && PublicJwk.from(keys[0]) == holder)
                val nonce = proof.payload.memberText("nonce")
                check(ka.payload.memberText("nonce") == nonce && decodeBase64Url(nonce).size == 32)
                val iat = ka.payload.epoch("iat")
                val exp = ka.payload.epoch("exp")
                check(iat in now.minusSeconds(60)..now.plusSeconds(5) && exp > maxOf(iat, now) && exp <= iat.plusSeconds(900))
                check(ka.payload.memberText("certification") == CanonicalAttestationProfile.kaCertificationUri &&
                    listOf("key_storage", "user_authentication").all { field ->
                        satisfiesKeyAssurance(ka.payload[field], minimumKeyAssurance)
                    })
                statuses += walletStatus(ka.payload["key_storage_status"], CanonicalAttestationProfile.kaStatusUriTemplate, now)
                Triple(nonce, holder, exp)
            }
            val nonces = parsed.map { it.first }.distinct()
            val keys = parsed.map { it.second }
            check(nonces.size == 1 && keys.distinct().size == keys.size)
            MembershipBinding(nonces.single(), keys, minOf(wiaExpiry, parsed.minOf { it.third },
                statuses.minOf { it.second }), statuses.map { it.first })
        }

    fun recheckStatuses(references: List<MembershipStatusReference>, now: Instant) {
        guarded(MembershipFailure.INVALID_PROOF) {
            references.forEach { walletStatus.requireValid(it.uri, it.index, now) }
        }
    }

    private fun walletStatus(status: JsonNode, template: String, now: Instant): Pair<MembershipStatusReference, Instant> {
        val expiry = status.epoch("exp")
        check(expiry > now)
        val reference = status["status"]["status_list"]
        val number = reference["idx"]
        check(number.isIntegralNumber && number.canConvertToInt() && number.asInt() in 0..16383)
        val uri = reference.memberText("uri")
        check(CanonicalAttestationProfile.statusUriMatches(template, runId, uri))
        walletStatus.requireValid(uri, number.asInt(), now)
        return MembershipStatusReference(uri, number.asInt()) to expiry
    }

    private fun verifyAttestation(compact: String, type: String, signers: List<ByteArray>, now: Instant): CompactJws {
        val jwt = Jose.decode(compact)
        Jose.exact(jwt.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        check(jwt.header.memberText("typ") == type)
        val certificates = jwt.header["x5c"]
        check(certificates.isArray && certificates.size() == 1 && certificates[0].isString)
        val encodedCertificate = certificates[0].asString()
        val encoded = Base64.getDecoder().decode(encodedCertificate)
        check(Base64.getEncoder().encodeToString(encoded) == encodedCertificate)
        val leaf = CertificateFactory.getInstance("X.509").generateCertificate(
            encoded.inputStream(),
        ) as X509Certificate
        check(encoded.contentEquals(leaf.encoded))
        leaf.checkValidity(Date.from(now))
        leaf.verify(walletAuthority)
        check(
            leaf.basicConstraints < 0 &&
                leaf.keyUsage?.firstOrNull() != false &&
                !leaf.hasUnsupportedCriticalExtension() &&
                leaf.subjectX500Principal != leaf.issuerX500Principal,
        )
        check(signers.any(leaf.publicKey.encoded::contentEquals))
        Jose.verify(jwt, leaf.publicKey)
        return jwt
    }

    private inline fun <T> guarded(reason: MembershipFailure, block: () -> T): T = try {
        block()
    } catch (_: Exception) {
        membershipRefusal(reason)
    }
}
