package bg.openwallet.rpreg

import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

interface ProjectionSigner {
    val keyVersionId: String
    fun publicKeySpki(): ByteArray
    fun signP1363(signingInput: ByteArray): ByteArray
}

/** Exact typed OPS-KEYS operation; this component never receives projection private material. */
class OpsKeysProjectionSigner(
    private val broker: TypedKeyBroker,
    private val svid: WorkloadSvid,
    private val profile: CanonicalRpProfile,
) : ProjectionSigner {
    private val projection by lazy {
        broker.sign(
            svid,
            profile.projectionKeyId,
            "RP_REGISTRY_PROJECTION_SIGNING",
            "rp-registry",
            "BGOW_RP_REGISTRY_PUBLIC_KEY_V1".toByteArray(StandardCharsets.US_ASCII),
        )
    }

    override val keyVersionId: String get() = projection.keyVersionId
    override fun publicKeySpki(): ByteArray = projection.publicKeySpki.copyOf()
    override fun signP1363(signingInput: ByteArray): ByteArray = broker.sign(
        svid,
        profile.projectionKeyId,
        "RP_REGISTRY_PROJECTION_SIGNING",
        "rp-registry",
        signingInput.copyOf(),
    ).also { signed ->
        check(signed.keyVersionId == projection.keyVersionId && signed.publicKeySpki.contentEquals(projection.publicKeySpki)) {
            "projection signer changed inside a run"
        }
    }.signature.let(::derEcdsaToLowP1363)
}

data class AuthorityKey(val keyId: String, val publicKey: PublicKey)

data class RegistryAuthorities(
    val maker: AuthorityKey,
    val checker: AuthorityKey,
    val lookup: AuthorityKey,
) {
    init {
        require(setOf(maker.keyId, checker.keyId, lookup.keyId).size == 3) { "authority key IDs must be distinct" }
        require(setOf(maker.publicKey.encoded.toList(), checker.publicKey.encoded.toList(), lookup.publicKey.encoded.toList()).size == 3) {
            "authority public keys must be distinct"
        }
    }
}

data class VerifiedProof(val payload: ObjectNode, val jti: String, val expiresAt: Instant)

/** A copied runtime view only; persistence/re-provisioning belongs to external typed key custody. */
class AuditDigestKey(bytes: ByteArray) {
    private val stored = bytes.copyOf()
    init { require(stored.size == 32) { "audit digest key must be exactly 32 octets" } }
    internal fun material(): ByteArray = stored.copyOf()
}

internal class AuditDigester(key: AuditDigestKey, private val namespace: ProjectionNamespace) {
    private val material = key.material()

    fun requestId(value: String): String = digest("REQUEST_ID", value.toByteArray(StandardCharsets.UTF_8))
    fun idempotencyKey(value: String): String = digest("IDEMPOTENCY_KEY", value.toByteArray(StandardCharsets.UTF_8))
    fun requestBody(value: ByteArray): String = digest("REQUEST_BODY", value.copyOf())
    fun approval(role: String, value: String): String =
        digest("${role}_APPROVAL", value.toByteArray(StandardCharsets.US_ASCII))

    fun authenticate(record: LifecycleChangeRecord): String {
        val row = JSON.createObjectNode()
            .put("request_id_digest", record.requestIdDigest)
            .put("idempotency_key_digest", record.idempotencyKeyDigest)
            .put("request_body_digest", record.requestBodyDigest)
            .put("use_case_id", record.useCaseId)
            .put("prior_status", record.priorStatus.name)
            .put("target_status", record.targetStatus.name)
            .put("effective_at", record.effectiveAt.toString())
            .put("maker_key_id", record.makerKeyId)
            .put("maker_approval_digest", record.makerApprovalDigest)
            .put("checker_key_id", record.checkerKeyId)
            .put("checker_approval_digest", record.checkerApprovalDigest)
            .put("projection_sequence", record.projectionSequence)
            .put("compact_jws_sha256", record.compactJwsSha256)
        return digest("AUTHENTICATED_AUDIT_ROW_BOUND_TO_SIGNED_PROJECTION", Jcs.encode(row))
    }

    private fun digest(domain: String, value: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(material.copyOf(), "HmacSHA256"))
        val prefix = listOf(
            "BGOW_RPREG_PROTECTED_AUDIT_V1", domain, namespace.artifactId, namespace.profileId, namespace.runId,
        ).joinToString("\u0000", postfix = "\u0000").toByteArray(StandardCharsets.UTF_8)
        mac.update(prefix)
        return mac.doFinal(value.copyOf()).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}

internal const val PROOF_MAX_LIFETIME_SECONDS = 300L

internal class ProofVerifier(private val authorities: RegistryAuthorities, private val clock: Clock) {
    fun lifecycleAuthenticated(
        compact: String,
        role: String,
        expectedBodyDigest: String,
        expectedRequestId: String,
        expectedIdempotency: String,
    ): VerifiedProof {
        val authority = when (role) {
            "MAKER" -> authorities.maker
            "CHECKER" -> authorities.checker
            else -> throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        val proof = verifyAuthenticated(
            compact, authority, "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
        )
        val expectedFields = setOf("role", "body_sha256", "request_id", "idempotency_key", "iat", "exp", "jti")
        if (proof.payload.propertyNames().toSet() != expectedFields || proof.payload["role"].asString() != role ||
            proof.payload["body_sha256"].asString() != expectedBodyDigest ||
            proof.payload["request_id"].asString() != expectedRequestId ||
            proof.payload["idempotency_key"].asString() != expectedIdempotency
        ) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        return proof
    }

    fun requireCurrent(proof: VerifiedProof) {
        val iat = proof.payload["iat"].asLong()
        val now = clock.instant().epochSecond
        if (iat > now || now >= proof.expiresAt.epochSecond) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
    }

    fun lookup(compact: String, expectedBodyDigest: String): VerifiedProof {
        val proof = verify(
            compact, authorities.lookup, "application/vnd.bg-open-wallet.rp-contact-lookup-authorization.v1+jws", clock.instant(),
        )
        val expectedFields = setOf("body_sha256", "iat", "exp", "jti")
        if (proof.payload.propertyNames().toSet() != expectedFields || proof.payload["body_sha256"].asString() != expectedBodyDigest) {
            throw RegistryRefusal(RefusalCode.LOOKUP_NOT_AUTHORIZED)
        }
        return proof
    }

    private fun verify(compact: String, authority: AuthorityKey, expectedTyp: String, verificationTime: Instant): VerifiedProof {
        val proof = verifyAuthenticated(compact, authority, expectedTyp)
        val now = verificationTime.epochSecond
        val iat = proof.payload["iat"].asLong()
        if (iat > now || now >= proof.expiresAt.epochSecond) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        return proof
    }

    private fun verifyAuthenticated(compact: String, authority: AuthorityKey, expectedTyp: String): VerifiedProof {
        val segments = compact.split('.')
        if (segments.size != 3) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val headerBytes = decodeB64(segments[0])
        val payloadBytes = decodeB64(segments[1])
        val signatureBytes = decodeB64(segments[2])
        val header = parseExactObject(headerBytes, setOf("alg", "kid", "typ"))
        val payload = try { JSON.readTree(payloadBytes) as? ObjectNode } catch (failure: Exception) { null }
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        if (!headerBytes.contentEquals(Jcs.encode(header)) || !payloadBytes.contentEquals(Jcs.encode(payload))) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        if (header["alg"].asString() != "ES256" || header["kid"].asString() != authority.keyId ||
            header["typ"].asString() != expectedTyp || signatureBytes.size != 64 || highS(signatureBytes)
        ) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(authority.publicKey)
        verifier.update("${segments[0]}.${segments[1]}".toByteArray(StandardCharsets.US_ASCII))
        if (!verifier.verify(signatureBytes.copyOf())) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val iat = payload["iat"]?.takeIf { it.isIntegralNumber }?.asLong()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val exp = payload["exp"]?.takeIf { it.isIntegralNumber }?.asLong()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val jti = payload["jti"]?.takeIf { it.isString }?.asString()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        if (exp <= iat || exp - iat > PROOF_MAX_LIFETIME_SECONDS || jti.length !in 16..128) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        return VerifiedProof(payload, jti, Instant.ofEpochSecond(exp))
    }
}

internal class ProjectionCodec(private val profile: CanonicalRpProfile, private val signer: ProjectionSigner) {
    private val publicKey: PublicKey
    private val expectedKid: String

    init {
        val spki = signer.publicKeySpki().copyOf()
        publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        expectedKid = when (profile.keyVersionFormula) {
            "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER" ->
                "${profile.projectionKeyId}.${B64.encodeToString(sha256(spki))}"
            else -> error("unsupported canonical key-version formula")
        }
        require(signer.keyVersionId == expectedKid) { "projection signer version is not canon-bound to its SPKI" }
        require(profile.jwsAlgorithm == "ES256" && profile.signatureEncoding == "IEEE_P1363_FIXED_64_BYTE_R_CONCAT_S" &&
            profile.highSRule == "REJECT") { "unsupported canonical projection signature profile" }
    }

    fun sign(payload: ObjectNode): ExactBytes {
        val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", expectedKid).put("typ", profile.projectionTyp)
        val headerBytes = Jcs.encode(header)
        val payloadBytes = Jcs.encode(payload)
        val left = B64.encodeToString(headerBytes)
        val right = B64.encodeToString(payloadBytes)
        val input = "$left.$right".toByteArray(StandardCharsets.US_ASCII)
        val signature = signer.signP1363(input.copyOf())
        if (signature.size != 64 || highS(signature)) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return ExactBytes("$left.$right.${B64.encodeToString(signature)}".toByteArray(StandardCharsets.US_ASCII))
    }

    fun verify(compactBytes: ByteArray): ObjectNode {
        val compact = compactBytes.copyOf().toString(StandardCharsets.US_ASCII)
        val segments = compact.split('.')
        if (segments.size != 3) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val headerBytes = decodeB64(segments[0])
        val payloadBytes = decodeB64(segments[1])
        val signatureBytes = decodeB64(segments[2])
        val header = parseExactObject(headerBytes, profile.jwsHeaderFields.toSet())
        val payload = parseExactObject(payloadBytes, profile.projectionPayloadFields.toSet())
        if (!headerBytes.contentEquals(Jcs.encode(header)) || !payloadBytes.contentEquals(Jcs.encode(payload)) ||
            header["alg"].asString() != profile.jwsAlgorithm || header["kid"].asString() != expectedKid ||
            header["typ"].asString() != profile.projectionTyp || signatureBytes.size != 64 || highS(signatureBytes)
        ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(publicKey)
        verifier.update("${segments[0]}.${segments[1]}".toByteArray(StandardCharsets.US_ASCII))
        if (!verifier.verify(signatureBytes.copyOf())) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return payload
    }
}

internal fun derEcdsaToLowP1363(der: ByteArray): ByteArray {
    val sequence = try { ASN1Sequence.getInstance(der.copyOf()) } catch (failure: Exception) {
        throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
    }
    if (sequence.size() != 2) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
    var s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
    if (r.signum() <= 0 || r >= P256_ORDER || s.signum() <= 0 || s >= P256_ORDER) {
        throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    }
    if (s > P256_HALF_ORDER) s = P256_ORDER.subtract(s)
    return fixed32(r) + fixed32(s)
}

private fun fixed32(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    }
}

internal fun highS(signature: ByteArray): Boolean = signature.size != 64 ||
    BigInteger(1, signature.copyOfRange(32, 64)) > P256_HALF_ORDER

internal fun instant(node: ObjectNode, name: String): Instant = try {
    Instant.parse(node[name].asString())
} catch (failure: Exception) {
    throw RegistryRefusal(RefusalCode.WRONG_BODY, failure)
}
