package bg.openwallet.infra.keys

import java.lang.StringBuilder

sealed interface JsonValue
data class JsonObject(val members: LinkedHashMap<String, JsonValue>) : JsonValue
data class JsonArray(val values: MutableList<JsonValue>) : JsonValue
data class JsonString(val value: String) : JsonValue
data class JsonInteger(val value: Long) : JsonValue
data class JsonBoolean(val value: Boolean) : JsonValue
data object JsonNull : JsonValue

class StrictJson private constructor(private val source: String) {
    private var offset = 0
    private var depth = 0

    // Bounded nesting: recursive descent on hostile input must not overflow the stack.
    private inline fun <T> nested(block: () -> T): T {
        if (++depth > MAX_DEPTH) fail("nesting too deep")
        try { return block() } finally { depth-- }
    }

    private fun fail(message: String): Nothing = throw IllegalArgumentException("JSON byte $offset: $message")

    private fun whitespace() {
        while (offset < source.length && source[offset] in " \t\r\n") offset++
    }

    private fun take(expected: Char) {
        if (offset >= source.length || source[offset] != expected) fail("expected '$expected'")
        offset++
    }

    private fun value(): JsonValue {
        whitespace()
        if (offset >= source.length) fail("expected value")
        return when (source[offset]) {
            '{' -> nested { objectValue() }
            '[' -> nested { arrayValue() }
            '"' -> JsonString(stringValue())
            't' -> { literal("true"); JsonBoolean(true) }
            'f' -> { literal("false"); JsonBoolean(false) }
            'n' -> { literal("null"); JsonNull }
            '-', in '0'..'9' -> numberValue()
            else -> fail("unexpected value")
        }
    }

    private fun literal(value: String) {
        if (!source.startsWith(value, offset)) fail("expected $value")
        offset += value.length
    }

    private fun objectValue(): JsonObject {
        take('{')
        whitespace()
        val members = LinkedHashMap<String, JsonValue>()
        if (offset < source.length && source[offset] == '}') {
            offset++
            return JsonObject(members)
        }
        while (true) {
            whitespace()
            if (offset >= source.length || source[offset] != '"') fail("object key must be a string")
            val key = stringValue()
            if (members.containsKey(key)) fail("duplicate object key")
            whitespace()
            take(':')
            members[key] = value()
            whitespace()
            when {
                offset < source.length && source[offset] == ',' -> offset++
                offset < source.length && source[offset] == '}' -> {
                    offset++
                    return JsonObject(members)
                }
                else -> fail("expected ',' or '}'")
            }
        }
    }

    private fun arrayValue(): JsonArray {
        take('[')
        whitespace()
        val values = mutableListOf<JsonValue>()
        if (offset < source.length && source[offset] == ']') {
            offset++
            return JsonArray(values)
        }
        while (true) {
            values += value()
            whitespace()
            when {
                offset < source.length && source[offset] == ',' -> offset++
                offset < source.length && source[offset] == ']' -> {
                    offset++
                    return JsonArray(values)
                }
                else -> fail("expected ',' or ']'")
            }
        }
    }

    private fun stringValue(): String {
        take('"')
        val result = StringBuilder()
        while (offset < source.length) {
            val character = source[offset++]
            when (character) {
                '"' -> return result.toString()
                '\\' -> {
                    if (offset >= source.length) fail("truncated escape")
                    when (val escaped = source[offset++]) {
                        '"', '\\', '/' -> result.append(escaped)
                        'b' -> result.append('\b')
                        'f' -> result.append('\u000c')
                        'n' -> result.append('\n')
                        'r' -> result.append('\r')
                        't' -> result.append('\t')
                        'u' -> {
                            if (offset + 4 > source.length) fail("truncated unicode escape")
                            val code = source.substring(offset, offset + 4).toIntOrNull(16)
                                ?: fail("invalid unicode escape")
                            result.append(code.toChar())
                            offset += 4
                        }
                        else -> fail("invalid escape")
                    }
                }
                in '\u0000'..'\u001f' -> fail("unescaped control character")
                else -> result.append(character)
            }
        }
        fail("unterminated string")
    }

    private fun numberValue(): JsonInteger {
        val start = offset
        if (source[offset] == '-') offset++
        if (offset >= source.length) fail("truncated number")
        if (source[offset] == '0') {
            offset++
            if (offset < source.length && source[offset].isDigit()) fail("leading zero")
        } else {
            if (source[offset] !in '1'..'9') fail("invalid number")
            while (offset < source.length && source[offset].isDigit()) offset++
        }
        if (offset < source.length && source[offset] in ".eE") fail("floating point is prohibited")
        return JsonInteger(source.substring(start, offset).toLongOrNull() ?: fail("integer outside signed 64-bit range"))
    }

    companion object {
        fun parse(bytes: ByteArray): JsonValue {
            require(bytes.isNotEmpty()) { "JSON is empty" }
            require(!(bytes.size >= 3 && bytes[0] == 0xef.toByte() && bytes[1] == 0xbb.toByte() && bytes[2] == 0xbf.toByte())) {
                "UTF-8 BOM is prohibited"
            }
            val decoder = Charsets.UTF_8.newDecoder()
            decoder.onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            decoder.onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            val text = decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString()
            val parser = StrictJson(text)
            val value = parser.value()
            parser.whitespace()
            if (parser.offset != text.length) parser.fail("trailing octets")
            return value
        }
    }
}

object CanonicalJson {
    fun bytes(value: JsonValue): ByteArray = buildString { appendValue(value) }.toByteArray(Charsets.UTF_8)

    private fun StringBuilder.appendValue(value: JsonValue) {
        when (value) {
            is JsonObject -> {
                append('{')
                value.members.entries.sortedBy { it.key }.forEachIndexed { index, entry ->
                    if (index != 0) append(',')
                    appendString(entry.key)
                    append(':')
                    appendValue(entry.value)
                }
                append('}')
            }
            is JsonArray -> {
                append('[')
                value.values.forEachIndexed { index, item ->
                    if (index != 0) append(',')
                    appendValue(item)
                }
                append(']')
            }
            is JsonString -> appendString(value.value)
            is JsonInteger -> append(value.value)
            is JsonBoolean -> append(if (value.value) "true" else "false")
            JsonNull -> append("null")
        }
    }

    private fun StringBuilder.appendString(value: String) {
        append('"')
        value.forEach { character ->
            when (character) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000c' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                in '\u0000'..'\u001f' -> append("\\u%04x".format(character.code))
                else -> append(character)
            }
        }
        append('"')
    }
}

internal fun JsonValue.objectValue(): JsonObject = this as? JsonObject ?: error("expected JSON object")
internal fun JsonValue.arrayValue(): JsonArray = this as? JsonArray ?: error("expected JSON array")
internal fun JsonValue.stringValue(): String = (this as? JsonString)?.value ?: error("expected JSON string")
internal fun JsonValue.integerValue(): Long = (this as? JsonInteger)?.value ?: error("expected JSON integer")
internal fun JsonObject.text(name: String): String = members.getValue(name).stringValue()

private const val MAX_DEPTH = 64
