package bg.openwallet.attestationprovider

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.core.JacksonException
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.JsonNodeType
import tools.jackson.databind.node.ObjectNode
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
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

internal fun JsonNode?.requireInt(reason: FailureReason): Int =
    this?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt() ?: throw ProtocolFailure(reason)

internal fun JsonNode?.requireEpochInstant(reason: FailureReason): Instant {
    val epochSeconds = requireLong(reason)
    return try {
        Instant.ofEpochSecond(epochSeconds)
    } catch (_: DateTimeException) {
        throw ProtocolFailure(reason)
    }
}

internal val P256_SPEC: ECParameterSpec = AlgorithmParameters.getInstance("EC")
    .apply { init(ECGenParameterSpec("secp256r1")) }
    .getParameterSpec(ECParameterSpec::class.java)

internal fun sameEcParameterSpec(left: ECParameterSpec, right: ECParameterSpec): Boolean =
    left.curve == right.curve &&
        left.generator == right.generator &&
        left.order == right.order &&
        left.cofactor == right.cofactor

internal fun isValidOnCurvePoint(point: ECPoint, spec: ECParameterSpec): Boolean {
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

internal fun requireP256PublicKey(key: PublicKey, reason: FailureReason = FailureReason.WRONG_KEY): ECPublicKey {
    val ec = key as? ECPublicKey ?: throw ProtocolFailure(reason)
    if (!sameEcParameterSpec(ec.params, P256_SPEC) || !isValidOnCurvePoint(ec.w, P256_SPEC)) {
        throw ProtocolFailure(reason)
    }
    return ec
}

internal fun hasValidP256LowSRange(signature: ByteArray): Boolean {
    if (signature.size != 64) return false
    val order = P256_SPEC.order
    val r = BigInteger(1, signature.copyOfRange(0, 32))
    val s = BigInteger(1, signature.copyOfRange(32, 64))
    return r.signum() > 0 && r < order && s.signum() > 0 && s <= order.shiftRight(1)
}

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun sha256B64(value: String): String = B64.encodeToString(sha256(value.toByteArray(StandardCharsets.US_ASCII)))

internal fun decodeBase64Url(value: String): ByteArray {
    if (value.isEmpty() || '=' in value || value.length % 4 == 1 || value.any { it !in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" }) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    val decoded = try { B64D.decode(value) } catch (_: IllegalArgumentException) { throw ProtocolFailure(FailureReason.WRONG_BODY) }
    if (B64.encodeToString(decoded) != value) throw ProtocolFailure(FailureReason.WRONG_BODY)
    return decoded
}

internal object Jcs {
    fun encode(node: JsonNode): ByteArray = encodeRaw(JSON.writeValueAsBytes(node))
    fun encodeRaw(bytes: ByteArray): ByteArray {
        val input = bytes.copyOf()
        validate(parse(input))
        return try { JsonCanonicalizer(input).encodedUTF8.copyOf() } catch (_: IOException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }
    fun requireExact(bytes: ByteArray, node: JsonNode) {
        if (!bytes.contentEquals(encode(node))) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    private fun parse(bytes: ByteArray): JsonNode = try { JSON.readTree(bytes) } catch (_: JacksonException) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    private fun validate(node: JsonNode) {
        when {
            node.isObject -> node.properties().forEach { (name, value) -> scalar(name); validate(value) }
            node.isArray -> node.forEach(::validate)
            node.nodeType == JsonNodeType.STRING -> scalar(node.asString())
        }
    }
    private fun scalar(value: String) {
        var index = 0
        while (index < value.length) {
            val c = value[index]
            when {
                c.isHighSurrogate() -> {
                    if (index + 1 >= value.length || !value[index + 1].isLowSurrogate()) throw ProtocolFailure(FailureReason.WRONG_BODY)
                    index += 2
                }
                c.isLowSurrogate() -> throw ProtocolFailure(FailureReason.WRONG_BODY)
                else -> index++
            }
        }
    }
}

data class PublicJwk(val crv: String, val kty: String, val x: String, val y: String) {
    init { require(crv == "P-256" && kty == "EC" && decodeBase64Url(x).size == 32 && decodeBase64Url(y).size == 32) }
    fun node(): ObjectNode = JSON.createObjectNode().put("crv", crv).put("kty", kty).put("x", x).put("y", y)
    fun thumbprint(): String = B64.encodeToString(sha256(Jcs.encode(node())))
    fun publicKey(reason: FailureReason = FailureReason.WRONG_KEY): PublicKey {
        val xBytes = try { decodeBase64Url(x) } catch (_: ProtocolFailure) { throw ProtocolFailure(reason) }
        val yBytes = try { decodeBase64Url(y) } catch (_: ProtocolFailure) { throw ProtocolFailure(reason) }
        if (xBytes.size != 32 || yBytes.size != 32) throw ProtocolFailure(reason)
        val point = ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes))
        if (!isValidOnCurvePoint(point, P256_SPEC)) throw ProtocolFailure(reason)
        return try {
            val generated = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, P256_SPEC))
            requireP256PublicKey(generated, reason)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(reason)
        }
    }
    companion object {
        fun from(node: JsonNode): PublicJwk {
            if (!node.isObject || node.propertyNames().toSet() != setOf("crv", "kty", "x", "y")) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            val crv = node["crv"].requireText(FailureReason.WRONG_KEY)
            val kty = node["kty"].requireText(FailureReason.WRONG_KEY)
            val x = node["x"].requireText(FailureReason.WRONG_KEY)
            val y = node["y"].requireText(FailureReason.WRONG_KEY)
            val jwk = try {
                PublicJwk(crv, kty, x, y)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            } catch (_: ProtocolFailure) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            jwk.publicKey(FailureReason.WRONG_KEY)
            return jwk
        }
        fun fromKey(key: PublicKey): PublicJwk {
            val ec = requireP256PublicKey(key, FailureReason.WRONG_KEY)
            fun fixed(value: BigInteger): ByteArray = value.toByteArray().let { raw -> when {
                raw.size == 32 -> raw
                raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
                raw.size < 32 -> ByteArray(32 - raw.size) + raw
                else -> throw ProtocolFailure(FailureReason.WRONG_KEY)
            } }
            return PublicJwk("P-256", "EC", B64.encodeToString(fixed(ec.w.affineX)), B64.encodeToString(fixed(ec.w.affineY)))
        }
    }
}

internal data class CompactJws(
    val compact: String, val header: ObjectNode, val payload: ObjectNode,
    val signingInput: ByteArray, val signature: ByteArray,
)

internal object Jose {
    private val order = P256_SPEC.order
    fun decode(compact: String, projectWire: Boolean = false): CompactJws {
        val parts = compact.split('.')
        if (parts.size != 3 || parts.any(String::isEmpty)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val headerBytes = decodeBase64Url(parts[0]); val payloadBytes = decodeBase64Url(parts[1])
        val header = objectNode(headerBytes); val payload = objectNode(payloadBytes)
        if (projectWire) { Jcs.requireExact(headerBytes, header); Jcs.requireExact(payloadBytes, payload) }
        return CompactJws(compact, header, payload, "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII), decodeBase64Url(parts[2]))
    }
    fun exact(node: ObjectNode, names: Set<String>, reason: FailureReason) {
        if (node.propertyNames().toSet() != names) throw ProtocolFailure(reason)
    }
    fun verify(jws: CompactJws, key: PublicKey, reason: FailureReason = FailureReason.WRONG_KEY) {
        if (jws.header["alg"].requireText(reason) != "ES256") throw ProtocolFailure(reason)
        val ecKey = requireP256PublicKey(key, reason)
        val signature = jws.signature.copyOf()
        if (!hasValidP256LowSRange(signature)) throw ProtocolFailure(reason)
        val verified = try {
            val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
            verifier.initVerify(ecKey)
            verifier.update(jws.signingInput.copyOf())
            verifier.verify(signature)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(reason)
        }
        if (!verified) throw ProtocolFailure(reason)
    }
    fun sign(header: ObjectNode, payload: ObjectNode, keyPair: KeyPair): String {
        val encodedHeader = B64.encodeToString(Jcs.encode(header)); val encodedPayload = B64.encodeToString(Jcs.encode(payload))
        val input = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(keyPair.private); signer.update(input.copyOf())
        val raw = signer.sign(); val s = BigInteger(1, raw.copyOfRange(32, 64))
        val signature = if (s <= order.shiftRight(1)) raw else raw.copyOfRange(0, 32) + fixed(order.subtract(s))
        return "$encodedHeader.$encodedPayload.${B64.encodeToString(signature)}"
    }
    private fun fixed(value: BigInteger): ByteArray = value.toByteArray().let { raw -> when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("signature scalar overflow")
    } }
    private fun objectNode(bytes: ByteArray): ObjectNode = try { JSON.readTree(bytes.copyOf()) as? ObjectNode }
        catch (_: JacksonException) { null } ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
}

internal fun deriveKeyVersionId(logicalKeyId: String, publicKey: PublicKey): String = when (CanonicalAttestationProfile.keyVersionIdFormula) {
    "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER" -> "$logicalKeyId.${B64.encodeToString(sha256(publicKey.encoded))}"
    else -> error("unsupported canonical key-version formula")
}

internal object BgowPad {
    private val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)
    private const val PREFIX = 12
    fun encode(inner: ByteArray, size: Int, random: SecureRandom): ExactBytes {
        if (inner.size > size - PREFIX) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val result = ByteArray(size); magic.copyInto(result); ByteBuffer.wrap(result, 8, 4).putInt(inner.size); inner.copyInto(result, PREFIX)
        if (PREFIX + inner.size < size) ByteArray(size - PREFIX - inner.size).also(random::nextBytes).copyInto(result, PREFIX + inner.size)
        return ExactBytes(result)
    }
    fun decode(value: ExactBytes, size: Int): ByteArray {
        val bytes = value.bytes()
        if (bytes.size != size || !bytes.copyOfRange(0, 8).contentEquals(magic)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val length = ByteBuffer.wrap(bytes, 8, 4).int
        if (length < 0 || length > size - PREFIX) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return bytes.copyOfRange(PREFIX, PREFIX + length)
    }
}

internal fun randomB64(bytes: Int, random: SecureRandom): String = B64.encodeToString(ByteArray(bytes).also(random::nextBytes))

// The signed grant's JTI binds it to the exact DPoP access token without adding claims.
internal fun poaGrantTokenBinding(accessToken: String, reference: String): String =
    B64.encodeToString(sha256("BGOW_POA_GRANT_TOKEN_BINDING_V1\n$reference\n$accessToken".toByteArray(Charsets.US_ASCII))
        .copyOf(16))
