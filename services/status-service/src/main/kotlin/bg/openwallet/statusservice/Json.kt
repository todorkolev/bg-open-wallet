package bg.openwallet.statusservice

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

internal val JSON = ObjectMapper()
internal val B64: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val B64D: Base64.Decoder = Base64.getUrlDecoder()

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun ascii(value: String): ByteArray = value.toByteArray(StandardCharsets.US_ASCII)

internal object Jcs {
    fun encode(node: JsonNode): ByteArray = encodeRaw(JSON.writeValueAsBytes(node))
    fun encodeRaw(bytes: ByteArray): ByteArray = JsonCanonicalizer(bytes.copyOf()).encodedUTF8.copyOf()
}

private fun Char.isBase64UrlAlphabet(): Boolean = this in 'A'..'Z' || this in 'a'..'z' || this in '0'..'9' || this == '-' || this == '_'

internal fun decodeB64(value: String): ByteArray {
    if (value.isEmpty() || value.length % 4 == 1 || !value.all { it.isBase64UrlAlphabet() }) {
        throw StatusRefusal(RefusalCode.INVALID_WIRE)
    }
    val decoded = try { B64D.decode(value) } catch (failure: IllegalArgumentException) {
        throw StatusRefusal(RefusalCode.INVALID_WIRE, failure)
    }
    if (B64.encodeToString(decoded) != value) throw StatusRefusal(RefusalCode.INVALID_WIRE)
    return decoded.copyOf()
}

/**
 * Exactly [octets] bytes in unpadded canonical base64url — the same rule SVC-PID applies to every DPoP and
 * client-attestation PoP `jti` (16 octets).
 */
internal fun isCanonicalB64Octets(value: String, octets: Int): Boolean = try {
    decodeB64(value).size == octets
} catch (_: StatusRefusal) {
    false
}

internal fun exactObject(raw: ByteArray, fields: Set<String>): ObjectNode {
    val node = try { JSON.readTree(raw.copyOf()) as? ObjectNode } catch (failure: Exception) {
        throw StatusRefusal(RefusalCode.INVALID_WIRE, failure)
    } ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
    if (node.propertyNames().toSet() != fields) throw StatusRefusal(RefusalCode.INVALID_WIRE)
    return node
}
