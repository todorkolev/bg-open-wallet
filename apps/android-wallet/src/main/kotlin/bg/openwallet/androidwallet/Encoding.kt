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

    /** Platform decoding for callers that accept padding, empty input, and noncanonical trailing bits. */
    fun decodeBase64Url(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

    fun decodeBase64Url(value: String, label: String): ByteArray {
        require(value.isNotEmpty()) { "$label must not be empty" }
        require('=' !in value && value.all { it.isLetterOrDigit() || it == '-' || it == '_' }) {
            "$label is not unpadded base64url"
        }
        val decoded = try {
            decodeBase64Url(value)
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

    fun compareUnsigned(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val result = (left[index].toInt() and 0xff).compareTo(right[index].toInt() and 0xff)
            if (result != 0) return result
        }
        return left.size.compareTo(right.size)
    }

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

    fun requirePrintableUtf8(value: String, minimumOctets: Int, maximumOctets: Int, label: String) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size in minimumOctets..maximumOctets && value.isNotBlank()) {
            "$label must be non-blank UTF-8 and $minimumOctets..$maximumOctets octets"
        }
        require(java.text.Normalizer.isNormalized(value, java.text.Normalizer.Form.NFC)) {
            "$label must be NFC-normalized UTF-8"
        }
        var index = 0
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            val type = Character.getType(codePoint).toByte()
            require(
                !Character.isISOControl(codePoint) &&
                    type != Character.CONTROL &&
                    type != Character.FORMAT &&
                    type != Character.SURROGATE &&
                    type != Character.PRIVATE_USE &&
                    type != Character.UNASSIGNED &&
                    type != Character.LINE_SEPARATOR &&
                    type != Character.PARAGRAPH_SEPARATOR,
            ) {
                "$label must not contain control or non-printable characters"
            }
            index += Character.charCount(codePoint)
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
// A response-only number that cannot satisfy a field requiring a Long.
internal data class JsonResponseNumber(val spelling: String) : JsonValue
internal data class JsonBoolean(val value: Boolean) : JsonValue
internal data object JsonNull : JsonValue

// Borrowed ASCII compact credentials may be zeroed without materializing a String.
internal class JsonCredential(val bytes: ByteArray) : JsonValue

internal object CanonicalJson {
    fun encode(value: JsonValue): ByteArray = render(value).toByteArray(StandardCharsets.UTF_8)

    fun parseCanonical(bytes: ByteArray, label: String): JsonValue {
        require(bytes.isNotEmpty() && !(bytes.size >= 3 && bytes[0] == 0xef.toByte() && bytes[1] == 0xbb.toByte() && bytes[2] == 0xbf.toByte())) {
            "$label must be non-empty UTF-8 without BOM"
        }
        val parsed = parse(bytes, label)
        require(encode(parsed).contentEquals(bytes)) { "$label is not RFC 8785 canonical JSON" }
        return parsed
    }

    fun parse(bytes: ByteArray, label: String): JsonValue = Parser(Encoding.strictUtf8(bytes, label)).parse()

    fun parseResponse(bytes: ByteArray, label: String): JsonValue =
        Parser(Encoding.strictUtf8(bytes, label), responseNumbers = true).parse()

    fun <T> withParsedCredentials(bytes: ByteArray, action: (JsonValue) -> T): T {
        val chars = CharArray(bytes.size)
        val secrets = mutableListOf<ByteArray>()
        try {
            val decoder = StandardCharsets.UTF_8.newDecoder()
            val text = java.nio.CharBuffer.wrap(chars)
            val result = decoder.decode(java.nio.ByteBuffer.wrap(bytes), text, true)
            require(!result.isError && !result.isOverflow) { "invalid credential JSON encoding" }
            text.flip()
            return action(Parser(text, secrets).parse())
        } finally {
            chars.fill('\u0000')
            secrets.forEach { it.fill(0) }
        }
    }

    fun obj(vararg entries: Pair<String, JsonValue>): JsonObject {
        require(entries.map { it.first }.toSet().size == entries.size) { "duplicate object key" }
        return JsonObject(linkedMapOf(*entries))
    }

    private fun render(value: JsonValue): String = when (value) {
        is JsonString -> quote(value.value)
        is JsonNumber -> value.value.toString()
        is JsonResponseNumber -> error("Response number cannot be encoded as canonical wallet JSON")
        is JsonBoolean -> value.value.toString()
        JsonNull -> "null"
        is JsonCredential -> error("Use the credential serializer")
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

    private class Parser(
        private val text: CharSequence,
        private val secrets: MutableList<ByteArray>? = null,
        private val responseNumbers: Boolean = false,
    ) {
        private var position = 0

        fun parse(): JsonValue {
            val result = value(0)
            whitespace()
            require(position == text.length) { "trailing JSON content" }
            return result
        }

        private fun value(depth: Int): JsonValue {
            require(depth <= 32) { "JSON nesting limit exceeded" }
            whitespace()
            require(position < text.length) { "unexpected end of JSON" }
            return when (text[position]) {
                '{' -> objectValue(depth)
                '[' -> arrayValue(depth)
                '"' -> JsonString(stringValue())
                't' -> literal("true", JsonBoolean(true))
                'f' -> literal("false", JsonBoolean(false))
                'n' -> literal("null", JsonNull)
                '-', in '0'..'9' -> numberValue()
                else -> throw IllegalArgumentException("unsupported JSON value")
            }
        }

        private fun objectValue(depth: Int): JsonObject {
            expect('{')
            val result = linkedMapOf<String, JsonValue>()
            if (delimiter('}')) return JsonObject(result)
            while (true) {
                val key = stringValue()
                require(result[key] == null) { "duplicate JSON key" }
                expect(':')
                whitespace()
                result[key] = if (key == "credential" && secrets != null && position < text.length && text[position] == '"') {
                    compactCredential(secrets)
                } else value(depth + 1)
                if (delimiter('}')) return JsonObject(result)
                expect(',')
            }
        }

        private fun arrayValue(depth: Int): JsonArray {
            expect('[')
            val result = mutableListOf<JsonValue>()
            if (delimiter(']')) return JsonArray(result)
            while (true) {
                result += value(depth + 1)
                if (delimiter(']')) return JsonArray(result)
                expect(',')
            }
        }

        private fun compactCredential(secrets: MutableList<ByteArray>): JsonCredential {
            val scratch = ByteArray(minOf(64 * 1024, text.length - position))
            var length = 0
            var compact = true
            try {
                readString { character ->
                    if (length < scratch.size && character.isCompactCredentialCharacter()) {
                        scratch[length++] = character.code.toByte()
                    } else compact = false
                }
                val bytes = if (compact) scratch.copyOf(length) else ByteArray(0)
                secrets += bytes
                return JsonCredential(bytes)
            } finally {
                scratch.fill(0)
            }
        }

        private fun stringValue(): String = buildString { readString { append(it) } }

        private fun readString(append: (Char) -> Unit) {
            expect('"')
            while (true) {
                require(position < text.length) { "unterminated JSON string" }
                val current = text[position++]
                when (current) {
                    '"' -> return
                    '\\' -> {
                        require(position < text.length) { "unterminated JSON escape" }
                        when (val escaped = text[position++]) {
                            '"', '\\', '/' -> append(escaped)
                            'b' -> append('\b')
                            'f' -> append('\u000c')
                            'n' -> append('\n')
                            'r' -> append('\r')
                            't' -> append('\t')
                            'u' -> append(unicodeEscape())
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

        private fun unicodeEscape(): Char {
            require(position + 4 <= text.length) { "short unicode escape" }
            var code = 0
            repeat(4) {
                val digit = when (val character = text[position++]) {
                    in '0'..'9' -> character - '0'
                    in 'A'..'F' -> character - 'A' + 10
                    in 'a'..'f' -> character - 'a' + 10
                    else -> throw IllegalArgumentException("invalid Unicode escape")
                }
                code = (code shl 4) or digit
            }
            return code.toChar()
        }

        private fun numberValue(): JsonValue {
            val start = position
            if (take('-')) require(position < text.length) { "incomplete JSON number" }
            if (take('0')) {
                require(position == text.length || text[position] !in '0'..'9') { "leading zero" }
            } else {
                require(position < text.length && text[position] in '1'..'9') { "invalid JSON number" }
                while (position < text.length && text[position] in '0'..'9') position++
            }
            if (responseNumbers) {
                if (take('.')) digits()
                if (take('e') || take('E')) {
                    if (!take('+')) take('-')
                    digits()
                }
                val spelling = text.substring(start, position)
                return spelling.toLongOrNull()?.let(::JsonNumber) ?: JsonResponseNumber(spelling)
            }
            return JsonNumber(text.substring(start, position).toLong())
        }

        private fun digits() {
            val start = position
            while (position < text.length && text[position] in '0'..'9') position++
            require(position > start) { "incomplete JSON number" }
        }

        private fun literal(token: String, value: JsonValue): JsonValue {
            require(text.startsWith(token, position)) { "invalid JSON literal" }
            position += token.length
            return value
        }

        private fun whitespace() {
            while (position < text.length && text[position] in " \t\r\n") position++
        }

        private fun delimiter(expected: Char): Boolean {
            whitespace()
            return take(expected)
        }

        private fun expect(expected: Char) {
            whitespace()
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

internal fun Char.isCompactCredentialCharacter() = this in 'A'..'Z' || this in 'a'..'z' ||
    this in '0'..'9' || this == '-' || this == '_' || this == '.'
