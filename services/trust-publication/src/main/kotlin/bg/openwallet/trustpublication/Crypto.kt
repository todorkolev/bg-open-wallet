package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.OpaqueSignature
import bg.openwallet.infra.keys.PreparedSignerPublic
import bg.openwallet.infra.keys.TemporalRunOperations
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

private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

interface ProjectionSigner {
    val logicalKeyId: String
    val keyVersionId: String
    fun publicKeySpki(): ByteArray
    fun signP1363(signingInput: ByteArray): ByteArray
    fun signFinalP1363(signingInput: ByteArray): ByteArray = signP1363(signingInput)
    /** Logical identity of the underlying broker client, used to deduplicate time-anchor fan-out. */
    val brokerIdentity: Any get() = this
    /** Delivers a newly committed trusted-time anchor compact JWS to the backing broker. */
    fun onCommittedTimeAnchor(compactJws: String) {}
    /** Delivers one or more contiguous committed trusted-time anchors to the backing broker. */
    fun onCommittedTimeChain(compactAnchors: List<String>) {
        compactAnchors.forEach(::onCommittedTimeAnchor)
    }
}

/** Exact CTR-036 opaque broker operation; no trust or time private material enters this service. */
class OpsKeysProjectionSigner(
    private val broker: OpaqueKeyOperations,
    private val svidProvider: () -> WorkloadSvid,
    override val logicalKeyId: String,
    private val purpose: String,
    private val domain: String,
    override val keyVersionId: String,
    publicKeySpki: ByteArray,
) : ProjectionSigner {
    constructor(
        broker: OpaqueKeyOperations,
        svid: WorkloadSvid,
        logicalKeyId: String,
        purpose: String,
        domain: String,
        keyVersionId: String,
        publicKeySpki: ByteArray,
    ) : this(broker, { svid }, logicalKeyId, purpose, domain, keyVersionId, publicKeySpki)

    constructor(
        broker: OpaqueKeyOperations,
        svid: WorkloadSvid,
        logicalKeyId: String,
        purpose: String,
        domain: String,
        public: PreparedSignerPublic,
    ) : this(broker, { svid }, logicalKeyId, purpose, domain, public.keyVersionId, public.spki)

    private val spki = publicKeySpki.copyOf()

    override val brokerIdentity: Any get() = broker

    override fun publicKeySpki(): ByteArray = spki.copyOf()

    override fun signP1363(signingInput: ByteArray): ByteArray =
        signature(broker.sign(svidProvider(), logicalKeyId, purpose, domain, signingInput.copyOf()))

    override fun signFinalP1363(signingInput: ByteArray): ByteArray {
        val temporal = broker as? TemporalRunOperations ?: throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return signature(temporal.finalSign(svidProvider(), logicalKeyId, keyVersionId, purpose, domain, signingInput.copyOf()))
    }

    override fun onCommittedTimeAnchor(compactJws: String) {
        val temporal = broker as? TemporalRunOperations ?: return
        if (!temporal.acceptTimeAnchor(svidProvider(), compactJws)) {
            throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        }
    }

    override fun onCommittedTimeChain(compactAnchors: List<String>) {
        if (compactAnchors.isEmpty()) return
        val temporal = broker as? TemporalRunOperations ?: return
        val svid = svidProvider()
        val accepted = if (compactAnchors.size == 1) {
            temporal.acceptTimeAnchor(svid, compactAnchors.single())
        } else {
            temporal.acceptTimeChain(svid, compactAnchors)
        }
        if (!accepted) throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    }

    private fun signature(signed: OpaqueSignature): ByteArray {
        if (signed.keyVersionId != keyVersionId || !signed.publicKeySpki.contentEquals(spki)) {
            throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        }
        return derEcdsaToLowP1363(signed.signature)
    }

}

internal class ProjectionCodec(
    private val profile: CanonicalTrustProfile,
    private val contract: ArtifactContract,
    signers: Collection<ProjectionSigner>,
) {
    private val signerByVersion = signers.associateBy(ProjectionSigner::keyVersionId)

    init {
        require(signerByVersion.size == signers.size && signers.all { it.logicalKeyId == contract.logicalKeyId })
        require(profile.jwsAlgorithm == "ES256" && profile.signatureEncoding == "IEEE_P1363_FIXED_64_BYTE_R_CONCAT_S" &&
            profile.highSRule == "REJECT")
        signers.forEach(::requireCanonicalVersion)
    }

    fun signingInput(payload: ObjectNode, signer: ProjectionSigner): ByteArray {
        require(signerByVersion[signer.keyVersionId] === signer)
        val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", signer.keyVersionId).put("typ", contract.typ)
        val headerBytes = Jcs.encode(header)
        val payloadBytes = Jcs.encode(payload)
        val left = B64.encodeToString(headerBytes)
        val right = B64.encodeToString(payloadBytes)
        return ascii("$left.$right")
    }

    fun sign(payload: ObjectNode, signer: ProjectionSigner): ExactBytes =
        sign(signingInput(payload, signer), signer.keyVersionId)

    fun sign(input: ByteArray, kid: String, finalize: Boolean = false): ExactBytes {
        val signer = signerByVersion[kid] ?: throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val signature = if (finalize) signer.signFinalP1363(input.copyOf()) else signer.signP1363(input.copyOf())
        if (signature.size != 64 || highS(signature)) throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return ExactBytes(input + ascii(".${B64.encodeToString(signature)}"))
    }

    fun parseSigningInput(input: ByteArray): Pair<ObjectNode, String> {
        val parts = input.toString(StandardCharsets.US_ASCII).split('.', limit = 3)
        if (parts.size != 2) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val header = JSON.readTree(decodeB64(parts[0])) as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val payload = JSON.readTree(decodeB64(parts[1])) as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val kid = header.text("kid")
        val signer = signerByVersion[kid] ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (!signingInput(payload, signer).contentEquals(input)) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return payload to kid
    }

    fun verify(compactBytes: ByteArray): Pair<ObjectNode, String> = verifyCompact(
        compactBytes, profile.jwsHeaderFields.toSet(), contract.payloadFields.toSet(), profile.jwsAlgorithm,
        contract.typ, signerByVersion.mapValues { publicKey(it.value.publicKeySpki()) }, RefusalCode.RECOVERY_CHAIN_INVALID,
    )

    private fun requireCanonicalVersion(signer: ProjectionSigner) {
        val expected = "${signer.logicalKeyId}.${B64.encodeToString(sha256(signer.publicKeySpki()))}"
        require(profile.keyVersionFormula == "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER")
        require(signer.keyVersionId == expected) { "signer version is not bound to its SPKI" }
    }
}

internal fun verifyCompact(
    compactBytes: ByteArray,
    headerFields: Set<String>,
    payloadFields: Set<String>,
    algorithm: String,
    typ: String,
    keysByVersion: Map<String, PublicKey>,
    refusal: RefusalCode,
): Pair<ObjectNode, String> {
    try {
        val compact = compactBytes.copyOf().toString(StandardCharsets.US_ASCII)
        val segments = compact.split('.')
        if (segments.size != 3) throw TrustRefusal(refusal)
        val headerBytes = decodeB64(segments[0])
        val payloadBytes = decodeB64(segments[1])
        val signatureBytes = decodeB64(segments[2])
        val header = parseExactObject(headerBytes, headerFields)
        val payload = parseExactObject(payloadBytes, payloadFields)
        val kid = header["kid"].asString()
        if (!headerBytes.contentEquals(Jcs.encode(header)) || !payloadBytes.contentEquals(Jcs.encode(payload)) ||
            header["alg"].asString() != algorithm || header["typ"].asString() != typ || signatureBytes.size != 64 || highS(signatureBytes)
        ) throw TrustRefusal(refusal)
        val key = keysByVersion[kid] ?: throw TrustRefusal(refusal)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(key)
        verifier.update(ascii("${segments[0]}.${segments[1]}"))
        if (!verifier.verify(signatureBytes.copyOf())) throw TrustRefusal(refusal)
        return payload to kid
    } catch (failure: TrustRefusal) {
        if (failure.code == refusal) throw failure
        throw TrustRefusal(refusal, failure)
    } catch (failure: Exception) {
        throw TrustRefusal(refusal, failure)
    }
}

internal fun publicKey(spki: ByteArray): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki.copyOf()))

internal fun derEcdsaToLowP1363(der: ByteArray): ByteArray {
    val sequence = try { ASN1Sequence.getInstance(der.copyOf()) } catch (failure: Exception) {
        throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
    }
    if (sequence.size() != 2) throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
    var s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
    if (r.signum() <= 0 || r >= P256_ORDER || s.signum() <= 0 || s >= P256_ORDER) throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    if (s > P256_HALF_ORDER) s = P256_ORDER.subtract(s)
    return fixed32(r) + fixed32(s)
}

private fun fixed32(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
    }
}

internal fun highS(signature: ByteArray): Boolean = signature.size != 64 ||
    BigInteger(1, signature.copyOfRange(32, 64)) > P256_HALF_ORDER
