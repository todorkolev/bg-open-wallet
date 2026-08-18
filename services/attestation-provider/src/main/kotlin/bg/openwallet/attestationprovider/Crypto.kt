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
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64

internal val JSON: ObjectMapper = ObjectMapper(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
internal val B64: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val B64D: Base64.Decoder = Base64.getUrlDecoder()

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
    fun publicKey(reason: FailureReason = FailureReason.WRONG_KEY): PublicKey = try {
        val affineX = BigInteger(1, decodeBase64Url(x)); val affineY = BigInteger(1, decodeBase64Url(y))
        if (affineX >= p256Prime || affineY >= p256Prime ||
            affineY.modPow(BigInteger.TWO, p256Prime) != affineX.modPow(BigInteger.valueOf(3), p256Prime)
                .subtract(affineX.multiply(BigInteger.valueOf(3))).add(p256B).mod(p256Prime)) {
            throw ProtocolFailure(reason)
        }
        val parameters = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
        val spec = parameters.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
            ECPoint(affineX, affineY), spec))
    } catch (_: Exception) { throw ProtocolFailure(reason) }
    companion object {
        private val p256Prime = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
        private val p256B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
        fun from(node: JsonNode): PublicJwk {
            if (!node.isObject || node.propertyNames().toSet() != setOf("crv", "kty", "x", "y")) throw ProtocolFailure(FailureReason.WRONG_KEY)
            return try { PublicJwk(node["crv"].asString(), node["kty"].asString(), node["x"].asString(), node["y"].asString()) }
            catch (_: IllegalArgumentException) { throw ProtocolFailure(FailureReason.WRONG_KEY) }
        }
        fun fromKey(key: PublicKey): PublicJwk {
            val ec = key as ECPublicKey
            fun fixed(value: BigInteger): ByteArray = value.toByteArray().let { raw -> when {
                raw.size == 32 -> raw
                raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
                raw.size < 32 -> ByteArray(32 - raw.size) + raw
                else -> error("invalid P-256 coordinate")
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
    private val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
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
        val signature = jws.signature.copyOf()
        if (jws.header["alg"]?.asString() != "ES256" || signature.size != 64 || BigInteger(1, signature.copyOfRange(32, 64)) > order.shiftRight(1)) {
            throw ProtocolFailure(reason)
        }
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(key); verifier.update(jws.signingInput.copyOf())
        if (!verifier.verify(signature)) throw ProtocolFailure(reason)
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
