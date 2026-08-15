package bg.openwallet.pidprovider

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.core.JacksonException
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.JsonNodeType
import java.io.IOException

/** Exact RFC 8785 JCS UTF-8 bytes wherever the active canon explicitly requires them. */
internal object Jcs {
    fun encode(node: JsonNode): ByteArray = encodeRaw(JSON.writeValueAsBytes(node))

    fun encodeRaw(json: ByteArray): ByteArray {
        val input = json.copyOf()
        validateUnicode(parse(input))
        return try {
            JsonCanonicalizer(input).encodedUTF8.copyOf()
        } catch (_: IOException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    fun requireExact(raw: ByteArray, node: JsonNode) {
        val input = raw.copyOf()
        if (!input.contentEquals(encode(node))) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun parse(input: ByteArray): JsonNode = try {
        JSON.readTree(input)
    } catch (_: JacksonException) {
        throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun validateUnicode(node: JsonNode) {
        when {
            node.isObject -> node.properties().forEach { (name, value) ->
                requireScalarUnicode(name)
                validateUnicode(value)
            }
            node.isArray -> node.forEach(::validateUnicode)
            node.nodeType == JsonNodeType.STRING -> requireScalarUnicode(node.asString())
        }
    }

    private fun requireScalarUnicode(value: String) {
        var index = 0
        while (index < value.length) {
            val current = value[index]
            when {
                current.isHighSurrogate() -> {
                    if (index + 1 >= value.length || !value[index + 1].isLowSurrogate()) {
                        throw ProtocolFailure(FailureReason.WRONG_BODY)
                    }
                    index += 2
                }
                current.isLowSurrogate() -> throw ProtocolFailure(FailureReason.WRONG_BODY)
                else -> index += 1
            }
        }
    }
}
