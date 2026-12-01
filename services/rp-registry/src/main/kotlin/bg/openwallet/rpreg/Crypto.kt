package bg.openwallet.rpreg

import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.DateTimeException
import java.time.Duration
import java.time.Instant
import java.util.Base64

private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

private fun JsonNode?.textOrNull(): String? = this?.takeIf { it.isString }?.asString()

private fun JsonNode?.longOrNull(): Long? =
    this?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()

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

data class RegistrarPrincipal(val issuer: String, val subject: String) {
    init {
        val uri = java.net.URI(issuer)
        require(uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.query == null && uri.fragment == null)
        require(subject.isNotBlank() && subject.length <= 256)
    }
}

data class AuthorityKey(val keyId: String, val publicKey: PublicKey, val principal: RegistrarPrincipal? = null)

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

/**
 * External closure seam for the canonical CTR-036 -> CTR-037 -> CTR-038 path.
 * An implementation may transport the event, but it cannot decide whether its
 * own response is trusted: [CanonicalAuditRoute] verifies the returned DSSE
 * with the independently configured audit-dsse-signer public key.
 */
interface CanonicalAuditCounterpart {
    fun requireAvailable()
    fun close(event: ByteArray, previousEventDigest: String): ExactBytes
}

class CanonicalAuditRoute(
    private val namespace: ProjectionNamespace,
    private val counterpart: CanonicalAuditCounterpart,
    private val auditKeyVersionId: String,
    private val auditPublicKey: PublicKey,
) {
    init {
        require(auditKeyVersionId.startsWith("audit-dsse-signer.")) { "canonical audit signer key version is required" }
        val expected = "audit-dsse-signer.${B64.encodeToString(sha256(auditPublicKey.encoded))}"
        require(auditKeyVersionId == expected) { "audit signer version is not bound to its SPKI" }
        counterpart.requireAvailable()
    }

    fun requestId(value: String): String = digest("REQUEST_ID", value.toByteArray(StandardCharsets.UTF_8))
    fun idempotencyKey(value: String): String = digest("IDEMPOTENCY_KEY", value.toByteArray(StandardCharsets.UTF_8))
    fun requestBody(value: ByteArray): String = digest("REQUEST_BODY", value.copyOf())
    fun approval(role: String, value: String): String = digest("${role}_APPROVAL", value.toByteArray(StandardCharsets.US_ASCII))

    fun close(record: LifecycleChangeRecord, previousEventDigest: String): LifecycleChangeRecord {
        try {
            val event = auditEvent(record)
            val envelope = counterpart.close(Jcs.encode(event), previousEventDigest)
            val evidenceDigest = verifyEnvelope(envelope, event, previousEventDigest)
            return record.copy(
                recordAuthenticationDigest = sha256Hex(envelope.bytes()),
                auditEvidenceDigest = evidenceDigest,
                auditClosureEnvelope = ExactBytes(envelope.bytes()),
            )
        } catch (failure: RegistryRefusal) {
            if (failure.code == RefusalCode.RECOVERY_CHAIN_INVALID) throw failure
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
    }

    fun verify(record: LifecycleChangeRecord, previousEventDigest: String) {
        try {
            val evidenceDigest = verifyEnvelope(record.auditClosureEnvelope, auditEvent(record), previousEventDigest)
            if (record.recordAuthenticationDigest != sha256Hex(record.auditClosureEnvelope.bytes()) ||
                record.auditEvidenceDigest != evidenceDigest
            ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        } catch (failure: RegistryRefusal) {
            if (failure.code == RefusalCode.RECOVERY_CHAIN_INVALID) throw failure
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
    }

    private fun auditEvent(record: LifecycleChangeRecord): ObjectNode = JSON.createObjectNode()
        .put("domain", "BGOW_RPREG_SECURITY_AUDIT_EVENT_V1")
        .put("profile_id", namespace.profileId)
        .put("run_id", namespace.runId)
        .put("source_component", "SVC-RPREG")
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

    private fun verifyEnvelope(envelope: ExactBytes, event: ObjectNode, previousEventDigest: String): String {
        val root = parseExactObject(envelope.bytes(), setOf("payload", "payloadType", "signatures"))
        if (root["payloadType"]?.asString() != AUDIT_DSSE_PAYLOAD_TYPE) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val payloadBytes = decodeStandardBase64(root["payload"]?.asString())
        val payload = parseExactObject(payloadBytes, AUDIT_BATCH_FIELDS)
        val createdAt = runCatching { Instant.parse(payload["created_at"].asString()) }.getOrNull()
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val effectiveAt = Instant.parse(event["effective_at"].asString())
        val retentionUntil = runCatching { Instant.parse(payload["retention_until"].asString()) }.getOrNull()
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (!payloadBytes.contentEquals(Jcs.encode(payload)) || payload["schema_version"].asLong() != 1L ||
            payload["profile_id"].asString() != namespace.profileId || payload["run_id"].asString() != namespace.runId ||
            !payload["evidence_id"].asString().matches(Regex("^[A-Za-z0-9_-]{16,128}$")) ||
            createdAt < effectiveAt || createdAt > effectiveAt.plus(Duration.ofMinutes(5)) ||
            payload["producer"].asString() != "OPS-OBS" || payload["evidence_type"].asString() != "OPERATIONAL_AUDIT" ||
            payload["subject_media_type"].asString() != AUDIT_EVENT_MEDIA_TYPE ||
            payload["subject_digest_input"].asString() != "EXACT_RAW_SUBJECT_OCTETS" ||
            payload["subject_digest"].asString() != sha256Hex(Jcs.encode(event)) ||
            payload["outcome"].asString() != "RECORDED" ||
            !payload["source_commit"].asString().matches(Regex("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")) ||
            payload["supersedes_digest"].asString() != previousEventDigest ||
            retentionUntil != createdAt.plus(Duration.ofDays(180)) ||
            payload["privacy_classification"].asString() != "D2_PROTECTED_SECURITY_AUDIT"
        ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val signatures = root["signatures"] as? tools.jackson.databind.node.ArrayNode
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (signatures.size() != 1) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val row = signatures[0] as? ObjectNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (row.propertyNames().toSet() != setOf("keyid", "sig") || row["keyid"].asString() != auditKeyVersionId) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val signature = decodeStandardBase64(row["sig"].asString())
        if (signature.size != 64 || highS(signature)) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(auditPublicKey)
        verifier.update(dssePae(AUDIT_DSSE_PAYLOAD_TYPE, payloadBytes))
        if (!verifier.verify(signature)) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return sha256Hex(payloadBytes)
    }

    private fun digest(domain: String, value: ByteArray): String {
        val prefix = listOf(
            "BGOW_RPREG_AUDIT_DIGEST_V2", domain, namespace.artifactId, namespace.profileId, namespace.runId,
        ).joinToString("\u0000", postfix = "\u0000").toByteArray(StandardCharsets.UTF_8)
        return sha256Hex(prefix + value.copyOf())
    }
}

internal const val AUDIT_DSSE_PAYLOAD_TYPE = "application/vnd.bg-open-wallet.operational-audit-batch.v1+jcs"
internal const val AUDIT_EVENT_MEDIA_TYPE = "application/vnd.bg-open-wallet.rp-registry-security-audit-event.v1+jcs"
private val AUDIT_BATCH_FIELDS = setOf(
    "schema_version", "profile_id", "evidence_id", "run_id", "created_at", "producer", "evidence_type",
    "subject_media_type", "subject_digest_input", "subject_digest", "outcome", "source_commit", "supersedes_digest",
    "retention_until", "privacy_classification",
)

internal fun dssePae(payloadType: String, payload: ByteArray): ByteArray {
    val type = payloadType.toByteArray(StandardCharsets.UTF_8)
    return "DSSEv1 ${type.size} ".toByteArray(StandardCharsets.US_ASCII) + type +
        " ${payload.size} ".toByteArray(StandardCharsets.US_ASCII) + payload.copyOf()
}

internal fun standardBase64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes.copyOf())

internal fun decodeStandardBase64(value: String?): ByteArray {
    val encoded = value ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    val decoded = try { Base64.getDecoder().decode(encoded) } catch (failure: IllegalArgumentException) {
        throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
    }
    if (Base64.getEncoder().encodeToString(decoded) != encoded) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    return decoded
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
        val principal = authority.principal
        val base = setOf("role", "body_sha256", "request_id", "idempotency_key", "iat", "exp", "jti")
        val expectedFields = if (principal == null) base else base + setOf("iss", "sub", "scope")
        if (principal != null && (proof.payload["iss"].textOrNull() != principal.issuer ||
                proof.payload["sub"].textOrNull() != principal.subject || proof.payload["scope"].textOrNull() != "RP_REGISTRAR")
        ) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        if (proof.payload.propertyNames().toSet() != expectedFields || proof.payload["role"].textOrNull() != role ||
            proof.payload["body_sha256"].textOrNull() != expectedBodyDigest ||
            proof.payload["request_id"].textOrNull() != expectedRequestId ||
            proof.payload["idempotency_key"].textOrNull() != expectedIdempotency
        ) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        return proof
    }

    fun requireCurrent(proof: VerifiedProof) {
        val iat = proof.payload["iat"].longOrNull() ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val now = clock.instant().epochSecond
        if (iat > now || now >= proof.expiresAt.epochSecond) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
    }

    fun lookup(compact: String, expectedBodyDigest: String): VerifiedProof {
        val proof = verify(
            compact, authorities.lookup, "application/vnd.bg-open-wallet.rp-contact-lookup-authorization.v1+jws", clock.instant(),
        )
        val expectedFields = setOf("body_sha256", "iat", "exp", "jti")
        if (proof.payload.propertyNames().toSet() != expectedFields || proof.payload["body_sha256"].textOrNull() != expectedBodyDigest) {
            throw RegistryRefusal(RefusalCode.LOOKUP_NOT_AUTHORIZED)
        }
        return proof
    }

    private fun verify(compact: String, authority: AuthorityKey, expectedTyp: String, verificationTime: Instant): VerifiedProof {
        val proof = verifyAuthenticated(compact, authority, expectedTyp)
        val now = verificationTime.epochSecond
        val iat = proof.payload["iat"].longOrNull() ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        if (iat > now || now >= proof.expiresAt.epochSecond) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        return proof
    }

    private fun verifyAuthenticated(compact: String, authority: AuthorityKey, expectedTyp: String): VerifiedProof {
        if (compact.length !in 1..8192) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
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
        if (header["alg"].textOrNull() != "ES256" || header["kid"].textOrNull() != authority.keyId ||
            header["typ"].textOrNull() != expectedTyp || !hasValidP256LowSRange(signatureBytes)
        ) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val verified = try {
            val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
            verifier.initVerify(authority.publicKey)
            verifier.update("${segments[0]}.${segments[1]}".toByteArray(StandardCharsets.US_ASCII))
            verifier.verify(signatureBytes.copyOf())
        } catch (_: GeneralSecurityException) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        if (!verified) throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val iat = payload["iat"].longOrNull()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val exp = payload["exp"].longOrNull()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val jti = payload["jti"].textOrNull()
            ?: throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        val iatInstant = try { Instant.ofEpochSecond(iat) } catch (_: DateTimeException) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        val expInstant = try { Instant.ofEpochSecond(exp) } catch (_: DateTimeException) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        if (!expInstant.isAfter(iatInstant) ||
            expInstant.epochSecond - iatInstant.epochSecond > PROOF_MAX_LIFETIME_SECONDS ||
            jti.length !in 16..128
        ) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        return VerifiedProof(payload, jti, expInstant)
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
            header["alg"].textOrNull() != profile.jwsAlgorithm || header["kid"].textOrNull() != expectedKid ||
            header["typ"].textOrNull() != profile.projectionTyp || !hasValidP256LowSRange(signatureBytes)
        ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val verified = try {
            val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
            verifier.initVerify(publicKey)
            verifier.update("${segments[0]}.${segments[1]}".toByteArray(StandardCharsets.US_ASCII))
            verifier.verify(signatureBytes.copyOf())
        } catch (_: GeneralSecurityException) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        if (!verified) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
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

internal fun hasValidP256LowSRange(signature: ByteArray): Boolean {
    if (signature.size != 64) return false
    val r = BigInteger(1, signature.copyOfRange(0, 32))
    val s = BigInteger(1, signature.copyOfRange(32, 64))
    return r.signum() > 0 && r < P256_ORDER && s.signum() > 0 && s <= P256_HALF_ORDER
}

internal fun highS(signature: ByteArray): Boolean = !hasValidP256LowSRange(signature)

internal fun instant(node: ObjectNode, name: String): Instant = try {
    Instant.parse(node[name].asString())
} catch (failure: Exception) {
    throw RegistryRefusal(RefusalCode.WRONG_BODY, failure)
}
