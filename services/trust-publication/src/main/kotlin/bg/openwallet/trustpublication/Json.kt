package bg.openwallet.trustpublication

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.core.JacksonException
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

internal val JSON: ObjectMapper = ObjectMapper()
internal val B64: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val B64D: Base64.Decoder = Base64.getUrlDecoder()

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun ascii(value: String): ByteArray = value.toByteArray(StandardCharsets.US_ASCII)

internal object Jcs {
    fun encode(node: JsonNode): ByteArray = encodeRaw(JSON.writeValueAsBytes(node))

    fun encodeRaw(bytes: ByteArray): ByteArray = try {
        val input = bytes.copyOf()
        val parsed = JSON.readTree(input)
        requireNoSurrogates(parsed)
        JsonCanonicalizer(input).encodedUTF8.copyOf()
    } catch (failure: IOException) {
        throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
    } catch (failure: JacksonException) {
        throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
    }

    private fun requireNoSurrogates(node: JsonNode) {
        when {
            node.isObject -> node.properties().forEach { (name, value) -> scalar(name); requireNoSurrogates(value) }
            node.isArray -> node.forEach(::requireNoSurrogates)
            node.isString -> scalar(node.asString())
        }
    }

    private fun scalar(value: String) {
        var index = 0
        while (index < value.length) {
            val current = value[index]
            when {
                current.isHighSurrogate() -> {
                    if (index + 1 >= value.length || !value[index + 1].isLowSurrogate()) {
                        throw TrustRefusal(RefusalCode.WRONG_BODY)
                    }
                    index += 2
                }
                current.isLowSurrogate() -> throw TrustRefusal(RefusalCode.WRONG_BODY)
                else -> index += 1
            }
        }
    }
}

internal fun parseExactObject(raw: ByteArray, allowed: Set<String>, required: Set<String> = allowed): ObjectNode {
    val node = try { JSON.readTree(raw.copyOf()) } catch (failure: Exception) {
        throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
    }
    if (!node.isObject) throw TrustRefusal(RefusalCode.WRONG_BODY)
    val objectNode = node as ObjectNode
    val names = objectNode.propertyNames().toSet()
    if (!names.containsAll(required) || names.any { it !in allowed }) throw TrustRefusal(RefusalCode.WRONG_BODY)
    return objectNode
}

internal fun decodeB64(value: String): ByteArray {
    if (value.isEmpty() || '=' in value || value.length % 4 == 1 || value.any { !it.isLetterOrDigit() && it != '-' && it != '_' }) {
        throw TrustRefusal(RefusalCode.WRONG_BODY)
    }
    val decoded = try { B64D.decode(value) } catch (failure: IllegalArgumentException) {
        throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
    }
    if (B64.encodeToString(decoded) != value) throw TrustRefusal(RefusalCode.WRONG_BODY)
    return decoded.copyOf()
}
