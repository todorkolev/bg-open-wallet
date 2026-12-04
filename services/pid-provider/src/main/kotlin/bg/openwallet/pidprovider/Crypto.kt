package bg.openwallet.pidprovider

import tools.jackson.core.JacksonException
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.DateTimeException
import java.time.Instant
import java.util.Base64

internal val JSON: ObjectMapper = ObjectMapper(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
internal val B64: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val B64D: Base64.Decoder = Base64.getUrlDecoder()

internal fun JsonNode?.requireText(reason: FailureReason): String =
    this?.takeIf { it.isString }?.asString() ?: throw ProtocolFailure(reason)

internal fun JsonNode?.requireBoolean(reason: FailureReason): Boolean =
    this?.takeIf { it.isBoolean }?.asBoolean() ?: throw ProtocolFailure(reason)

internal fun JsonNode?.requireLong(reason: FailureReason): Long =
    this?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong() ?: throw ProtocolFailure(reason)

internal fun JsonNode?.requireEpochInstant(reason: FailureReason): Instant {
    val epochSeconds = requireLong(reason)
    return try {
        Instant.ofEpochSecond(epochSeconds)
    } catch (_: DateTimeException) {
        throw ProtocolFailure(reason)
    }
}

internal fun decodeBase64UrlNoPadding(value: String): ByteArray {
    require(value.isNotEmpty() && value.none { it == '=' } && value.all {
        it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
    } && value.length % 4 != 1) { "non-canonical base64url" }
    val decoded = B64D.decode(value)
    require(B64.encodeToString(decoded) == value) { "non-canonical base64url" }
    return decoded
}

/** Exactly [octets] bytes in unpadded canonical base64url (the only encoding that round-trips byte-for-byte). */
internal fun isCanonicalB64Octets(value: String, octets: Int): Boolean = try {
    decodeBase64UrlNoPadding(value).size == octets
} catch (_: IllegalArgumentException) {
    false
}

internal const val PROOF_JTI_OCTETS = 16

/**
 * The one `jti` rule shared by every DPoP proof and WIA client-attestation PoP: a JSON string carrying exactly
 * [PROOF_JTI_OCTETS] octets of canonical unpadded base64url. Anything else is `WRONG_BODY`.
 */
internal fun JsonNode?.requireProofJti(): String = requireText(FailureReason.WRONG_BODY).also {
    if (!isCanonicalB64Octets(it, PROOF_JTI_OCTETS)) throw ProtocolFailure(FailureReason.WRONG_BODY)
}

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun sha256B64(value: String): String = B64.encodeToString(sha256(value.toByteArray(StandardCharsets.US_ASCII)))
internal fun canonicalDigest(algorithm: String, bytes: ByteArray): ByteArray =
    MessageDigest.getInstance(algorithm).digest(bytes.copyOf())
internal fun canonicalDigestB64(algorithm: String, value: String): String =
    B64.encodeToString(canonicalDigest(algorithm, value.toByteArray(StandardCharsets.US_ASCII)))
internal fun deriveKeyVersionId(logicalKeyId: String, publicKey: PublicKey): String {
    require(logicalKeyId.isNotEmpty() && logicalKeyId.all { it.code in 0x00..0x7f }) { "logical key ID must be ASCII" }
    return when (CanonicalPidProfile.keyVersionIdFormula) {
        "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER" ->
            "$logicalKeyId.${B64.encodeToString(sha256(publicKey.encoded.copyOf()))}"
        else -> error("unsupported canonical key-version ID formula: ${CanonicalPidProfile.keyVersionIdFormula}")
    }
}

private data class NistEcCurve(
    val jwkName: String,
    val coordinateBytes: Int,
    val spec: ECParameterSpec,
)

private fun ecParameterSpec(stdName: String): ECParameterSpec {
    val parameters = AlgorithmParameters.getInstance("EC")
    parameters.init(ECGenParameterSpec(stdName))
    return parameters.getParameterSpec(ECParameterSpec::class.java)
}

private val NIST_CURVES: Map<String, NistEcCurve> = mapOf(
    "P-256" to NistEcCurve("P-256", 32, ecParameterSpec("secp256r1")),
    "P-384" to NistEcCurve("P-384", 48, ecParameterSpec("secp384r1")),
    "P-521" to NistEcCurve("P-521", 66, ecParameterSpec("secp521r1")),
)

private fun sameEcParameterSpec(left: ECParameterSpec, right: ECParameterSpec): Boolean =
    left.curve == right.curve &&
        left.generator == right.generator &&
        left.order == right.order &&
        left.cofactor == right.cofactor

private fun isValidOnCurvePoint(point: ECPoint, spec: ECParameterSpec): Boolean {
    if (point == ECPoint.POINT_INFINITY) return false
    val field = spec.curve.field as? ECFieldFp ?: return false
    val p = field.p
    val x = point.affineX
    val y = point.affineY
    if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) return false
    val lhs = y.multiply(y).mod(p)
    val rhs = x.multiply(x).mod(p).multiply(x).add(spec.curve.a.multiply(x)).add(spec.curve.b).mod(p)
    return lhs == rhs
}

data class PublicJwk(val crv: String, val kty: String, val x: String, val y: String) {
    init {
        require(kty == "EC") { "EC key type required" }
        val curve = NIST_CURVES[crv] ?: throw IllegalArgumentException("unsupported EC curve")
        require(
            decodeBase64UrlNoPadding(x).size == curve.coordinateBytes &&
                decodeBase64UrlNoPadding(y).size == curve.coordinateBytes,
        ) { "EC coordinate length does not match curve" }
    }

    fun canonicalNode(): ObjectNode = JSON.createObjectNode().put("crv", crv).put("kty", kty).put("x", x).put("y", y)
    fun thumbprint(): String = B64.encodeToString(sha256(Jcs.encode(canonicalNode())))
    fun publicKey(): PublicKey {
        val curve = NIST_CURVES[crv] ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
        val xBytes = try {
            decodeBase64UrlNoPadding(x)
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val yBytes = try {
            decodeBase64UrlNoPadding(y)
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (xBytes.size != curve.coordinateBytes || yBytes.size != curve.coordinateBytes) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val point = ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes))
        if (!isValidOnCurvePoint(point, curve.spec)) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        return try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, curve.spec))
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
    }

    companion object {
        fun fromKey(value: PublicKey): PublicJwk {
            val key = value as? ECPublicKey ?: throw IllegalArgumentException("EC public key required")
            val curve = NIST_CURVES.values.firstOrNull { sameEcParameterSpec(key.params, it.spec) }
                ?: throw IllegalArgumentException("unsupported EC curve")
            require(isValidOnCurvePoint(key.w, curve.spec)) { "EC public key point is not on curve" }
            val coordinateBytes = curve.coordinateBytes
            fun fixed(coordinate: BigInteger): ByteArray {
                val raw = coordinate.toByteArray()
                return when {
                    raw.size == coordinateBytes -> raw
                    raw.size == coordinateBytes + 1 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
                    raw.size < coordinateBytes -> ByteArray(coordinateBytes - raw.size) + raw
                    else -> throw IllegalArgumentException("EC coordinate does not match its curve")
                }
            }
            return PublicJwk(curve.jwkName, "EC", B64.encodeToString(fixed(key.w.affineX)), B64.encodeToString(fixed(key.w.affineY)))
        }
        fun from(node: JsonNode): PublicJwk {
            require(node.isObject && node.size() == 4)
            require(node.propertyNames().toSet() == setOf("crv", "kty", "x", "y"))
            require(node["crv"].isString && node["kty"].isString && node["x"].isString && node["y"].isString)
            return PublicJwk(node["crv"].asString(), node["kty"].asString(), node["x"].asString(), node["y"].asString())
        }
    }
}

internal class CompactJws(
    val compact: String,
    val header: ObjectNode,
    val payload: ObjectNode,
    signingInput: ByteArray,
    signature: ByteArray,
    payloadBytes: ByteArray,
) {
    private val signingInputValue = signingInput.copyOf()
    private val signatureValue = signature.copyOf()
    private val payloadBytesValue = payloadBytes.copyOf()
    fun signingInput(): ByteArray = signingInputValue.copyOf()
    fun signature(): ByteArray = signatureValue.copyOf()
    fun payloadBytes(): ByteArray = payloadBytesValue.copyOf()
}
data class ReplayReservation(
    val keyThumbprint: String,
    val jti: String,
    val validUntil: Instant,
    val retainUntil: Instant,
)

internal object Jose {
    private data class EcAlgorithm(val signatureName: String, val signatureSize: Int, val curve: NistEcCurve)
    private val algorithms = mapOf(
        "ES256" to EcAlgorithm("SHA256withECDSAinP1363Format", 64, NIST_CURVES.getValue("P-256")),
        "ES384" to EcAlgorithm("SHA384withECDSAinP1363Format", 96, NIST_CURVES.getValue("P-384")),
        "ES512" to EcAlgorithm("SHA512withECDSAinP1363Format", 132, NIST_CURVES.getValue("P-521")),
    )

    fun signEvidence(bytes: ByteArray, keyPair: KeyPair): ByteArray {
        val algorithm = algorithms.getValue("ES256")
        val signer = Signature.getInstance(algorithm.signatureName)
        signer.initSign(keyPair.private)
        signer.update(bytes)
        return toLowS(signer.sign(), algorithm)
    }

    fun sign(header: ObjectNode, payload: ObjectNode, keyPair: KeyPair, namedLogicalKeyId: String? = null): String {
        verifyPresentedSigningMaterial(header, keyPair, namedLogicalKeyId)
        val encodedHeader = B64.encodeToString(Jcs.encode(header))
        val encodedPayload = B64.encodeToString(Jcs.encode(payload))
        val input = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
        val algorithm = algorithms[header["alg"]?.takeIf { it.isString }?.asString()]
            ?: throw IllegalArgumentException("unsupported signing algorithm")
        val signer = Signature.getInstance(algorithm.signatureName)
        signer.initSign(keyPair.private)
        signer.update(input.copyOf())
        return "$encodedHeader.$encodedPayload.${B64.encodeToString(toLowS(signer.sign(), algorithm))}"
    }

    fun decode(compact: String): CompactJws {
        return decode(compact, false)
    }

    fun decodeProjectWire(compact: String): CompactJws {
        return decode(compact, true)
    }

    private fun decode(compact: String, requireExactJcs: Boolean): CompactJws {
        val parts = compact.split('.')
        if (parts.size != 3 || parts.any { it.isEmpty() }) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val headerBytes = decodeSegment(parts[0])
        val payloadBytes = decodeSegment(parts[1])
        val header = parseObject(headerBytes)
        val payload = parseObject(payloadBytes)
        val signature = try { decodeBase64UrlNoPadding(parts[2]) } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (requireExactJcs) {
            Jcs.requireExact(headerBytes, header)
            Jcs.requireExact(payloadBytes, payload)
        }
        return CompactJws(compact, header, payload, "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII),
            signature, payloadBytes)
    }

    fun verify(jws: CompactJws, publicKey: PublicKey, reason: FailureReason = FailureReason.WRONG_KEY) {
        val algorithm = algorithms[jws.header["alg"].requireText(reason)] ?: throw ProtocolFailure(reason)
        val ecKey = publicKey as? ECPublicKey ?: throw ProtocolFailure(reason)
        if (!sameEcParameterSpec(ecKey.params, algorithm.curve.spec) ||
            !isValidOnCurvePoint(ecKey.w, algorithm.curve.spec)
        ) {
            throw ProtocolFailure(reason)
        }
        val signature = jws.signature()
        if (!hasValidLowSRange(signature, algorithm)) throw ProtocolFailure(reason)
        val verified = try {
            val verifier = Signature.getInstance(algorithm.signatureName)
            verifier.initVerify(ecKey)
            verifier.update(jws.signingInput())
            verifier.verify(signature)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(reason)
        }
        if (!verified) throw ProtocolFailure(reason)
    }

    fun exact(node: ObjectNode, names: Set<String>, reason: FailureReason) {
        if (node.propertyNames().toSet() != names) throw ProtocolFailure(reason)
    }

    fun verifyDpop(
        compact: String,
        method: String,
        endpoint: String,
        now: Instant,
        expectedJkt: String?,
        accessToken: String?,
        replaySeen: (ReplayReservation) -> Boolean,
    ): ReplayReservation = verifyDpop(compact, method, endpoint, now, expectedJkt, accessToken, replaySeen, false, null)

    fun verifyDpop(
        compact: String,
        method: String,
        endpoint: String,
        now: Instant,
        expectedJkt: String?,
        accessToken: String?,
        replaySeen: (ReplayReservation) -> Boolean,
        allowServerNonce: Boolean,
        validateServerNonce: ((String?) -> Unit)?,
    ): ReplayReservation {
        val jws = decode(compact)
        exact(jws.header, setOf("alg", "jwk", "typ"), FailureReason.WRONG_HEADER)
        if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.dpopAlgorithm ||
            jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.dpopType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val jwk = try { PublicJwk.from(jws.header["jwk"]) } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (jwk.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
        verify(jws, jwk.publicKey())
        val baseExpected = if (accessToken == null) setOf("htm", "htu", "iat", "jti") else setOf("ath", "htm", "htu", "iat", "jti")
        val payloadKeys = jws.payload.propertyNames().toSet()
        val hasNonce = "nonce" in payloadKeys
        if (payloadKeys != baseExpected && !(allowServerNonce && payloadKeys == baseExpected + "nonce")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (jws.payload["htm"].requireText(FailureReason.WRONG_ENDPOINT) != method ||
            jws.payload["htu"].requireText(FailureReason.WRONG_ENDPOINT) != endpoint) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        val issuedAt = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (issuedAt.isBefore(now.minusSeconds(60)) || issuedAt.isAfter(now.plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        if (accessToken != null && jws.payload["ath"].requireText(FailureReason.WRONG_ATH) != sha256B64(accessToken)) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        val jti = jws.payload["jti"].requireProofJti()
        val thumbprint = jwk.thumbprint()
        if (expectedJkt != null && thumbprint != expectedJkt) throw ProtocolFailure(FailureReason.WRONG_JKT)
        val presentedNonce = if (hasNonce) jws.payload["nonce"].requireText(FailureReason.WRONG_BODY) else null
        if (allowServerNonce) {
            validateServerNonce?.invoke(presentedNonce)
        }
        val reservation = ReplayReservation(thumbprint, jti, issuedAt.plusSeconds(60), issuedAt.plusSeconds(65))
        if (replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return reservation
    }

    private fun decodeSegment(value: String): ByteArray = try {
        decodeBase64UrlNoPadding(value)
    } catch (_: IllegalArgumentException) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun parseObject(bytes: ByteArray): ObjectNode = try {
        val node = JSON.readTree(bytes.copyOf())
        if (!node.isObject) throw ProtocolFailure(FailureReason.WRONG_BODY)
        node as ObjectNode
    } catch (failure: ProtocolFailure) {
        throw failure
    } catch (_: JacksonException) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun verifyPresentedSigningMaterial(header: ObjectNode, keyPair: KeyPair, namedLogicalKeyId: String?) {
        requireBoundSigningKey(keyPair, keyPair.public, FailureReason.WRONG_KEY)
        header["jwk"]?.let { presented ->
            val publicKey = try { PublicJwk.from(presented).publicKey() } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            requireBoundSigningKey(keyPair, publicKey, FailureReason.WRONG_KEY)
        }
        header["x5c"]?.let { chain ->
            if (!chain.isArray || chain.size() == 0) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val certificateFactory = java.security.cert.CertificateFactory.getInstance("X.509")
            val leaf = try {
                val der = java.util.Base64.getDecoder().decode(chain[0].requireText(FailureReason.WRONG_KEY))
                certificateFactory.generateCertificate(der.inputStream()) as java.security.cert.X509Certificate
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            } catch (_: java.security.cert.CertificateException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            requireBoundSigningKey(keyPair, leaf.publicKey, FailureReason.WRONG_KEY)
        }
        header["kid"]?.let { kidNode ->
            val presented = kidNode.requireText(FailureReason.WRONG_KEY)
            val expected = namedLogicalKeyId?.let { deriveKeyVersionId(it, keyPair.public) }
                ?: PublicJwk.fromKey(keyPair.public).thumbprint()
            if (presented != expected) throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (namedLogicalKeyId != null && header["kid"]?.takeIf { it.isString }?.asString() != deriveKeyVersionId(namedLogicalKeyId, keyPair.public)) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
    }

    private fun hasValidLowSRange(signature: ByteArray, algorithm: EcAlgorithm): Boolean {
        if (signature.size != algorithm.signatureSize) return false
        val half = signature.size / 2
        val order = algorithm.curve.spec.order
        val r = BigInteger(1, signature.copyOfRange(0, half))
        val s = BigInteger(1, signature.copyOfRange(half, signature.size))
        return r.signum() > 0 && r < order && s.signum() > 0 && s <= order.shiftRight(1)
    }

    private fun isHighS(signature: ByteArray, algorithm: EcAlgorithm): Boolean {
        val s = BigInteger(1, signature.copyOfRange(signature.size / 2, signature.size))
        return s > algorithm.curve.spec.order.shiftRight(1)
    }

    private fun toLowS(signature: ByteArray, algorithm: EcAlgorithm): ByteArray {
        require(signature.size == algorithm.signatureSize) { "unexpected P1363 signature size" }
        if (!isHighS(signature, algorithm)) return signature.copyOf()
        val half = signature.size / 2
        val lowS = algorithm.curve.spec.order.subtract(BigInteger(1, signature.copyOfRange(half, signature.size)))
        val encoded = lowS.toByteArray()
        val fixed = when {
            encoded.size == half -> encoded
            encoded.size == half + 1 && encoded[0] == 0.toByte() -> encoded.copyOfRange(1, encoded.size)
            encoded.size < half -> ByteArray(half - encoded.size) + encoded
            else -> throw IllegalStateException("low-S value exceeds its P1363 field")
        }
        return signature.copyOfRange(0, half) + fixed
    }
}

internal fun requireBoundSigningKey(keyPair: KeyPair, presented: PublicKey, reason: FailureReason) {
    if (!keyPair.public.encoded.contentEquals(presented.encoded)) throw ProtocolFailure(reason)
    val probe = "BGOW_SIGNING_KEY_BINDING_V1".toByteArray(StandardCharsets.US_ASCII)
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    signer.initSign(keyPair.private)
    signer.update(probe)
    val signature = signer.sign()
    val verified = try {
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(presented)
        verifier.update(probe)
        verifier.verify(signature)
    } catch (_: GeneralSecurityException) {
        throw ProtocolFailure(reason)
    }
    if (!verified) throw ProtocolFailure(reason)
}

// The signed grant's existing JTI binds it to the exact DPoP access token,
// preserving the published claim set and the server-generated random reference.
internal fun poaGrantTokenBinding(accessToken: String, reference: String): String =
    B64.encodeToString(sha256("BGOW_POA_GRANT_TOKEN_BINDING_V1\n$reference\n$accessToken".toByteArray(Charsets.US_ASCII))
        .copyOf(16))
