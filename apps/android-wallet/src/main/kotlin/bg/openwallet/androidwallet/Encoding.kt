package bg.openwallet.androidwallet

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

internal object Encoding {
    fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Url(value: String, label: String): ByteArray {
        require(value.isNotEmpty()) { "$label must not be empty" }
        require('=' !in value && value.all { it.isLetterOrDigit() || it == '-' || it == '_' }) {
            "$label is not unpadded base64url"
        }
        val decoded = try {
            Base64.getUrlDecoder().decode(value)
        } catch (exception: IllegalArgumentException) {
            throw IllegalArgumentException("$label is not base64url", exception)
        }
        require(base64Url(decoded) == value) { "$label is not canonical base64url" }
        return decoded
    }

    fun strictUtf8(bytes: ByteArray, label: String): String {
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (exception: Exception) {
            throw IllegalArgumentException("$label is not valid UTF-8", exception)
        }
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun lowercaseHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun readBounded(input: InputStream, maximum: Int, label: String): ByteArray {
        val output = ByteArrayOutputStream(minOf(maximum, 8192))
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(output.size() + count <= maximum) { "$label exceeds $maximum bytes" }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    fun requireVisibleAscii(value: String, minimum: Int, maximum: Int, label: String) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size in minimum..maximum && bytes.all { (it.toInt() and 0xff) in 0x21..0x7e }) {
            "$label must be visible ASCII and $minimum..$maximum octets"
        }
    }

    fun requireUtcSeconds(value: String) {
        require(Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$").matches(value)) {
            "created_at must be RFC 3339 UTC seconds Z"
        }
        require(Instant.parse(value).toString() == value) { "created_at is not canonical" }
    }

    /** The same instant as epoch seconds, after the canonical shape check. */
    fun utcSecondsToEpoch(value: String): Long {
        requireUtcSeconds(value)
        return Instant.parse(value).epochSecond
    }
}

internal sealed interface JsonValue
internal data class JsonObject(val values: LinkedHashMap<String, JsonValue>) : JsonValue
internal data class JsonArray(val values: List<JsonValue>) : JsonValue
internal data class JsonString(val value: String) : JsonValue
internal data class JsonNumber(val value: Long) : JsonValue

internal object CanonicalJson {
    fun encode(value: JsonValue): ByteArray = render(value).toByteArray(StandardCharsets.UTF_8)

    fun parseCanonical(bytes: ByteArray, label: String): JsonValue {
        require(bytes.isNotEmpty() && !(bytes.size >= 3 && bytes[0] == 0xef.toByte() && bytes[1] == 0xbb.toByte() && bytes[2] == 0xbf.toByte())) {
            "$label must be non-empty UTF-8 without BOM"
        }
        val text = Encoding.strictUtf8(bytes, label)
        val parsed = Parser(text).parse()
        require(encode(parsed).contentEquals(bytes)) { "$label is not RFC 8785 canonical JSON" }
        return parsed
    }

    fun obj(vararg entries: Pair<String, JsonValue>): JsonObject {
        require(entries.map { it.first }.toSet().size == entries.size) { "duplicate object key" }
        return JsonObject(linkedMapOf(*entries))
    }

    private fun render(value: JsonValue): String = when (value) {
        is JsonString -> quote(value.value)
        is JsonNumber -> value.value.toString()
        is JsonArray -> value.values.joinToString(prefix = "[", postfix = "]", separator = ",") { render(it) }
        is JsonObject -> value.values.entries.sortedBy { it.key }
            .joinToString(prefix = "{", postfix = "}", separator = ",") { quote(it.key) + ":" + render(it.value) }
    }

    private fun quote(value: String): String = buildString {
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
                else -> if (character.code < 0x20) append("\\u%04x".format(character.code)) else append(character)
            }
        }
        append('"')
    }

    private class Parser(private val text: String) {
        private var position = 0

        fun parse(): JsonValue {
            val result = value()
            require(position == text.length) { "trailing JSON content" }
            return result
        }

        private fun value(): JsonValue {
            require(position < text.length) { "unexpected end of JSON" }
            return when (text[position]) {
                '{' -> objectValue()
                '[' -> arrayValue()
                '"' -> JsonString(stringValue())
                '-', in '0'..'9' -> numberValue()
                else -> throw IllegalArgumentException("unsupported JSON value")
            }
        }

        private fun objectValue(): JsonObject {
            expect('{')
            val result = linkedMapOf<String, JsonValue>()
            if (take('}')) return JsonObject(result)
            while (true) {
                val key = stringValue()
                require(result[key] == null) { "duplicate JSON key" }
                expect(':')
                result[key] = value()
                if (take('}')) return JsonObject(result)
                expect(',')
            }
        }

        private fun arrayValue(): JsonArray {
            expect('[')
            val result = mutableListOf<JsonValue>()
            if (take(']')) return JsonArray(result)
            while (true) {
                result += value()
                if (take(']')) return JsonArray(result)
                expect(',')
            }
        }

        private fun stringValue(): String {
            expect('"')
            return buildString {
                while (true) {
                    require(position < text.length) { "unterminated JSON string" }
                    val current = text[position++]
                    when (current) {
                        '"' -> return@buildString
                        '\\' -> {
                            require(position < text.length) { "unterminated JSON escape" }
                            when (val escaped = text[position++]) {
                                '"', '\\', '/' -> append(escaped)
                                'b' -> append('\b')
                                'f' -> append('\u000c')
                                'n' -> append('\n')
                                'r' -> append('\r')
                                't' -> append('\t')
                                'u' -> {
                                    require(position + 4 <= text.length) { "short unicode escape" }
                                    append(text.substring(position, position + 4).toInt(16).toChar())
                                    position += 4
                                }
                                else -> throw IllegalArgumentException("invalid JSON escape")
                            }
                        }
                        else -> {
                            require(current.code >= 0x20) { "control character in JSON string" }
                            append(current)
                        }
                    }
                }
            }
        }

        private fun numberValue(): JsonNumber {
            val start = position
            if (take('-')) require(position < text.length) { "incomplete JSON number" }
            if (take('0')) {
                require(position == text.length || text[position] !in '0'..'9') { "leading zero" }
            } else {
                require(position < text.length && text[position] in '1'..'9') { "invalid JSON number" }
                while (position < text.length && text[position] in '0'..'9') position++
            }
            require(position == text.length || text[position] !in setOf('.', 'e', 'E')) { "non-integer JSON number" }
            return JsonNumber(text.substring(start, position).toLong())
        }

        private fun expect(expected: Char) {
            require(position < text.length && text[position] == expected) { "expected '$expected'" }
            position++
        }

        private fun take(expected: Char): Boolean {
            if (position < text.length && text[position] == expected) {
                position++
                return true
            }
            return false
        }
    }
}
