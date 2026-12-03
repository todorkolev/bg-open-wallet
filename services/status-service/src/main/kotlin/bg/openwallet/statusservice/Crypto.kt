package bg.openwallet.statusservice

import bg.openwallet.infra.keys.FinalJwsDigestTemplate
import bg.openwallet.infra.keys.MAX_FINAL_STATUS_LISTS
import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.TemporalRunOperations
import bg.openwallet.infra.keys.WorkloadSvid
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.security.cert.CertificateFactory
import java.util.Base64

private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

interface ProjectionSigner {
    val logicalKeyId: String
    val keyVersionId: String
    fun publicKeySpki(): ByteArray
    fun leafCertificateDer(): ByteArray
    fun signP1363(signingInput: ByteArray): ByteArray
    val maximumFinalSignatures: Int get() = Int.MAX_VALUE
    fun signFinalP1363(signingInput: ByteArray): ByteArray = signP1363(signingInput)
    fun signFinalSetP1363(inputs: List<ByteArray>, snapshot: FinalJwsDigestTemplate? = null): List<ByteArray> {
        val signatures = inputs.map(::signFinalP1363)
        if (snapshot == null) return signatures
        val digests = inputs.zip(signatures).map { (input, sig) -> sha256Hex(assembleCompactJws(input, sig).bytes()) }
        return signatures + listOf(signFinalP1363(snapshot.signingInput(digests)))
    }
    fun recordPublishedPidSnapshot(compactJws: String) {}
}

/** Exact typed CTR-036 operation: status private keys never enter this service. */
class OpsKeysProjectionSigner(
    private val broker: OpaqueKeyOperations,
    private val svid: WorkloadSvid,
    override val logicalKeyId: String,
    private val purpose: String,
    private val domain: String,
    leafCertificateDer: ByteArray,
) : ProjectionSigner {
    private val leaf = leafCertificateDer.copyOf()
    private val spki = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(leaf)).publicKey.encoded
    override val keyVersionId: String = "$logicalKeyId.${B64.encodeToString(sha256(spki))}"
    override fun publicKeySpki(): ByteArray = spki.copyOf()
    override fun leafCertificateDer(): ByteArray = leaf.copyOf()

    override fun signP1363(signingInput: ByteArray): ByteArray =
        verifyBrokerSignature(broker.sign(svid, logicalKeyId, purpose, domain, signingInput.copyOf()))

    override val maximumFinalSignatures: Int get() = MAX_FINAL_STATUS_LISTS + if (domain == "pid-status") 1 else 0

    override fun signFinalP1363(signingInput: ByteArray): ByteArray {
        val temporal = broker as? TemporalRunOperations ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return verifyBrokerSignature(temporal.finalSign(svid, logicalKeyId, keyVersionId, purpose, domain, signingInput.copyOf()))
    }

    override fun signFinalSetP1363(inputs: List<ByteArray>, snapshot: FinalJwsDigestTemplate?): List<ByteArray> {
        val temporal = broker as? TemporalRunOperations ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val signatures = if (snapshot == null) {
            temporal.finalSignSet(svid, logicalKeyId, keyVersionId, purpose, domain, inputs)
        } else temporal.finalSignPidSet(svid, logicalKeyId, keyVersionId, purpose, domain, inputs, snapshot)
        return signatures.map(::verifyBrokerSignature)
    }

    override fun recordPublishedPidSnapshot(compactJws: String) {
        if (domain != "pid-status" || logicalKeyId != "pid-status-signer") return
        val temporal = broker as? TemporalRunOperations ?: return
        if (!temporal.recordPublishedPidSnapshot(svid, compactJws)) {
            throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        }
    }

    private fun verifyBrokerSignature(signed: bg.openwallet.infra.keys.OpaqueSignature): ByteArray {
        if (signed.keyVersionId != keyVersionId || !signed.publicKeySpki.contentEquals(spki)) {
            throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        }
        return derEcdsaToLowP1363(signed.signature)
    }
}

interface TrustProjectionAuthority {
    fun requireCurrent(logicalKeyId: String, keyVersionId: String)
}

internal class CompactJwsCodec(private val signer: ProjectionSigner) {
    private val publicKey: PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signer.publicKeySpki()))
    private val expectedKid = "${signer.logicalKeyId}.${B64.encodeToString(sha256(signer.publicKeySpki()))}"

    init { require(signer.keyVersionId == expectedKid) { "signer version is not SPKI-bound" } }

    fun sign(payload: ObjectNode, typ: String, statusHeader: Boolean, final: Boolean = false): ExactBytes {
        val input = signingInput(payload, typ, statusHeader)
        val signature = if (final) signer.signFinalP1363(input.copyOf()) else signer.signP1363(input.copyOf())
        return assembleCompactJws(input, signature)
    }

    fun protectedHeader(typ: String, statusHeader: Boolean): ByteArray {
        val header = JSON.createObjectNode().put("alg", "ES256").put("kid", expectedKid).put("typ", typ)
        if (statusHeader) header.set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(signer.leafCertificateDer())))
        return Jcs.encode(header)
    }

    fun signingInput(payload: ObjectNode, typ: String, statusHeader: Boolean): ByteArray {
        val left = B64.encodeToString(protectedHeader(typ, statusHeader))
        val right = B64.encodeToString(Jcs.encode(payload))
        return ascii("$left.$right")
    }

    fun verify(compact: ByteArray, typ: String, payloadFields: Set<String>, statusHeader: Boolean): ObjectNode {
        val segments = compact.toString(StandardCharsets.US_ASCII).split('.')
        if (segments.size != 3) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        val headerFields = if (statusHeader) setOf("alg", "kid", "typ", "x5c") else setOf("alg", "kid", "typ")
        val headerBytes = decodeB64(segments[0])
        val payloadBytes = decodeB64(segments[1])
        val signature = decodeB64(segments[2])
        val header = exactObject(headerBytes, headerFields)
        val payload = exactObject(payloadBytes, payloadFields)
        if (!headerBytes.contentEquals(Jcs.encode(header)) || !payloadBytes.contentEquals(Jcs.encode(payload)) ||
            header["alg"].asString() != "ES256" || header["kid"].asString() != expectedKid || header["typ"].asString() != typ ||
            signature.size != 64 || highS(signature)
        ) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        if (statusHeader) {
            val x5c = header["x5c"]
            if (!x5c.isArray || x5c.size() != 1 || x5c[0].asString() != Base64.getEncoder().encodeToString(signer.leafCertificateDer())) {
                throw StatusRefusal(RefusalCode.INVALID_WIRE)
            }
        }
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(publicKey)
        verifier.update(ascii("${segments[0]}.${segments[1]}"))
        if (!verifier.verify(signature)) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        return payload
    }
}

internal fun assembleCompactJws(input: ByteArray, signature: ByteArray): ExactBytes {
    if (signature.size != 64 || highS(signature)) throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    return ExactBytes(input + ascii(".${B64.encodeToString(signature)}"))
}

internal fun derEcdsaToLowP1363(der: ByteArray): ByteArray {
    val sequence = try { ASN1Sequence.getInstance(der.copyOf()) } catch (failure: Exception) {
        throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
    }
    if (sequence.size() != 2) throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
    var s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
    if (r.signum() <= 0 || r >= P256_ORDER || s.signum() <= 0 || s >= P256_ORDER) throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    if (s > P256_HALF_ORDER) s = P256_ORDER.subtract(s)
    return fixed32(r) + fixed32(s)
}

private fun fixed32(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    }
}

internal fun highS(signature: ByteArray): Boolean = signature.size != 64 ||
    BigInteger(1, signature.copyOfRange(32, 64)) > P256_HALF_ORDER
