package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

enum class DsseRejectionReason {
    NOT_CANONICAL_ENVELOPE,
    UNKNOWN_ENVELOPE_MEMBER,
    MISSING_ENVELOPE_MEMBER,
    WRONG_PAYLOAD_TYPE_FOR_ARTIFACT,
    WRONG_SIGNATURE_CARDINALITY,
    MALFORMED_BASE64,
    UNRESOLVED_KEY_ID,
    SIGNATURE_DOES_NOT_VERIFY,
}

class DsseRejection(val reason: DsseRejectionReason) :
    RuntimeException("DSSE envelope rejected: ${reason.name}")

/**
 * Standard DSSE v1 encoding and PAE over an RFC 8785 JCS payload.
 *
 * The signed bytes are the PAE of the exact canonical payload octets, so a
 * re-serialised or member-reordered envelope cannot verify against a signature
 * made over the canonical form.
 */
object Dsse {
    private const val PREAMBLE = "DSSEv1"
    private val ENVELOPE_MEMBERS = listOf("payload", "payloadType", "signatures")
    private val SIGNATURE_MEMBERS = listOf("keyid", "sig")

    fun preAuthenticationEncoding(payloadType: String, payload: ByteArray): ByteArray {
        val typeBytes = payloadType.toByteArray(Charsets.UTF_8)
        val header = "$PREAMBLE ${typeBytes.size} $payloadType ${payload.size} ".toByteArray(Charsets.UTF_8)
        return header + payload
    }

    fun envelope(payloadType: String, payload: ByteArray, keyId: String, signature: ByteArray): ByteArray {
        val signatureMembers = LinkedHashMap<String, JsonValue>()
        signatureMembers["keyid"] = JsonString(keyId)
        signatureMembers["sig"] = JsonString(Base64.getEncoder().encodeToString(signature))
        val members = LinkedHashMap<String, JsonValue>()
        members["payload"] = JsonString(Base64.getEncoder().encodeToString(payload))
        members["payloadType"] = JsonString(payloadType)
        members["signatures"] = JsonArray(mutableListOf(JsonObject(signatureMembers)))
        return CanonicalJson.bytes(JsonObject(members))
    }

    /**
     * Recovers and verifies one envelope against the exact artifact class and
     * public key. Every failure is a named refusal; nothing is returned unless
     * the ES256 signature verifies over the PAE of the recovered payload.
     */
    fun verify(batchClass: EvidenceBatchClass, envelopeBytes: ByteArray, publicKeySpki: ByteArray): DsseVerification =
        verify(batchClass, envelopeBytes) { publicKeySpki }

    internal fun verify(
        batchClass: EvidenceBatchClass, envelopeBytes: ByteArray, resolveKey: (String) -> ByteArray?,
    ): DsseVerification {
        val parsed = try {
            StrictJson.parse(envelopeBytes)
        } catch (_: Exception) {
            throw DsseRejection(DsseRejectionReason.NOT_CANONICAL_ENVELOPE)
        }
        val root = parsed as? JsonObject ?: throw DsseRejection(DsseRejectionReason.NOT_CANONICAL_ENVELOPE)
        if (!CanonicalJson.bytes(root).contentEquals(envelopeBytes)) {
            throw DsseRejection(DsseRejectionReason.NOT_CANONICAL_ENVELOPE)
        }
        ENVELOPE_MEMBERS.forEach { member ->
            if (member !in root.members) throw DsseRejection(DsseRejectionReason.MISSING_ENVELOPE_MEMBER)
        }
        root.members.keys.forEach { member ->
            if (member !in ENVELOPE_MEMBERS) throw DsseRejection(DsseRejectionReason.UNKNOWN_ENVELOPE_MEMBER)
        }
        val payloadType = string(root, "payloadType")
        if (payloadType != batchClass.payloadType) {
            throw DsseRejection(DsseRejectionReason.WRONG_PAYLOAD_TYPE_FOR_ARTIFACT)
        }
        val signatures = (root.members.getValue("signatures") as? JsonArray)
            ?: throw DsseRejection(DsseRejectionReason.NOT_CANONICAL_ENVELOPE)
        val signatureRow = signatures.values.singleOrNull() as? JsonObject
            ?: throw DsseRejection(DsseRejectionReason.WRONG_SIGNATURE_CARDINALITY)
        SIGNATURE_MEMBERS.forEach { member ->
            if (member !in signatureRow.members) throw DsseRejection(DsseRejectionReason.MISSING_ENVELOPE_MEMBER)
        }
        signatureRow.members.keys.forEach { member ->
            if (member !in SIGNATURE_MEMBERS) throw DsseRejection(DsseRejectionReason.UNKNOWN_ENVELOPE_MEMBER)
        }
        val keyId = string(signatureRow, "keyid")
        val publicKeySpki = resolveKey(keyId)?.clone()
            ?: throw DsseRejection(DsseRejectionReason.UNRESOLVED_KEY_ID)
        val expectedKeyId = batchClass.keyId + "." + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(publicKeySpki))
        if (keyId != expectedKeyId) {
            throw DsseRejection(DsseRejectionReason.UNRESOLVED_KEY_ID)
        }
        val payload = decode(string(root, "payload"))
        val signature = decode(string(signatureRow, "sig"))
        val verifier = Signature.getInstance("SHA256withECDSA")
        val publicKey = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKeySpki))
        } catch (_: Exception) {
            throw DsseRejection(DsseRejectionReason.SIGNATURE_DOES_NOT_VERIFY)
        }
        verifier.initVerify(publicKey)
        verifier.update(preAuthenticationEncoding(payloadType, payload))
        val verified = try {
            verifier.verify(signature)
        } catch (_: Exception) {
            false
        }
        if (!verified) throw DsseRejection(DsseRejectionReason.SIGNATURE_DOES_NOT_VERIFY)
        return DsseVerification(payloadType, keyId, payload)
    }

    private fun string(root: JsonObject, member: String): String =
        (root.members[member] as? JsonString)?.value
            ?: throw DsseRejection(DsseRejectionReason.NOT_CANONICAL_ENVELOPE)

    private fun decode(value: String): ByteArray = try {
        Base64.getDecoder().decode(value).also {
            require(Base64.getEncoder().encodeToString(it) == value)
        }
    } catch (_: IllegalArgumentException) {
        throw DsseRejection(DsseRejectionReason.MALFORMED_BASE64)
    }
}

class DsseVerification internal constructor(
    val payloadType: String,
    val keyId: String,
    payload: ByteArray,
) {
    private val storedPayload = payload.clone()
    val payload: ByteArray get() = storedPayload.clone()
}
