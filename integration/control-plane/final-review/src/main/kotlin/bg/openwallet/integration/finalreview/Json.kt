package bg.openwallet.integration.finalreview

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * The JSON value model this tooling accepts.
 *
 * There is no floating-point member. RFC 8785 number serialisation for
 * non-integers is the single hardest part of JCS to reproduce, and no field of
 * any final-review artefact is a non-integer, so the whole class is removed
 * from the model rather than implemented and guarded.
 */
sealed interface JsonValue

/**
 * A JSON object whose members are a snapshot.
 *
 * The constructor parameter is deliberately not a `val`: the members it is
 * handed are copied and frozen, so a caller that keeps its own
 * `LinkedHashMap` cannot change an object this module already parsed,
 * validated, canonicalised or projected. This is a plain class rather than a
 * `data class` because a `data class` cannot transform its own property.
 */
class JsonObject(sourceMembers: Map<String, JsonValue>) : JsonValue {
    val members: Map<String, JsonValue> = frozenMap(sourceMembers)

    override fun equals(other: Any?): Boolean =
        this === other || (other is JsonObject && members == other.members)

    override fun hashCode(): Int = members.hashCode()

    override fun toString(): String = "JsonObject(members=$members)"
}

/** A JSON array whose values are a snapshot, for the same reason as [JsonObject]. */
class JsonArray(sourceValues: List<JsonValue>) : JsonValue {
    val values: List<JsonValue> = frozenList(sourceValues)

    override fun equals(other: Any?): Boolean =
        this === other || (other is JsonArray && values == other.values)

    override fun hashCode(): Int = values.hashCode()

    override fun toString(): String = "JsonArray(values=$values)"
}

data class JsonString(val value: String) : JsonValue

data class JsonInteger(val value: Long) : JsonValue

data class JsonBoolean(val value: Boolean) : JsonValue

data object JsonNull : JsonValue

/**
 * A strict JSON reader.
 *
 * It refuses a UTF-8 BOM, malformed UTF-8, trailing octets, duplicate object
 * members, unescaped control characters, unknown escapes, lone surrogates and
 * every non-integer number. Each refusal is an [IllegalArgumentException] that
 * the callers below translate into a named [FinalReviewRejection].
 */
class StrictJson private constructor(private val source: String) {
    private var offset: Int = 0

    private fun fail(message: String): Nothing =
        throw IllegalArgumentException("JSON offset $offset: $message")

    private fun whitespace() {
        while (offset < source.length && source[offset] in " \t\r\n") offset++
    }

    private fun take(expected: Char) {
        if (offset >= source.length || source[offset] != expected) fail("expected '$expected'")
        offset++
    }

    private fun value(): JsonValue {
        whitespace()
        if (offset >= source.length) fail("expected a value")
        return when (source[offset]) {
            '{' -> objectValue()
            '[' -> arrayValue()
            '"' -> JsonString(stringValue())
            't' -> { literal("true"); JsonBoolean(true) }
            'f' -> { literal("false"); JsonBoolean(false) }
            'n' -> { literal("null"); JsonNull }
            '-', in '0'..'9' -> numberValue()
            else -> fail("unexpected value")
        }
    }

    private fun literal(expected: String) {
        if (!source.startsWith(expected, offset)) fail("expected $expected")
        offset += expected.length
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
            if (offset >= source.length || source[offset] != '"') fail("object member name must be a string")
            val name = stringValue()
            if (members.containsKey(name)) fail("duplicate object member")
            whitespace()
            take(':')
            members[name] = value()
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
            when (val character = source[offset++]) {
                '"' -> {
                    requireWellFormed(result)
                    return result.toString()
                }
                '\\' -> {
                    if (offset >= source.length) fail("truncated escape")
                    when (val escaped = source[offset++]) {
                        '"', '\\', '/' -> result.append(escaped)
                        'b' -> result.append('\b')
                        'f' -> result.append('\u000C')
                        'n' -> result.append('\n')
                        'r' -> result.append('\r')
                        't' -> result.append('\t')
                        'u' -> {
                            if (offset + 4 > source.length) fail("truncated unicode escape")
                            val digits = source.substring(offset, offset + 4)
                            if (!digits.all { it in "0123456789abcdefABCDEF" }) fail("invalid unicode escape")
                            result.append(digits.toInt(16).toChar())
                            offset += 4
                        }
                        else -> fail("invalid escape")
                    }
                }
                in '\u0000'..'\u001F' -> fail("unescaped control character")
                else -> result.append(character)
            }
        }
        fail("unterminated string")
    }

    /** Lone surrogates have no UTF-8 encoding, so a string containing one is refused. */
    private fun requireWellFormed(text: StringBuilder) {
        var index = 0
        while (index < text.length) {
            val character = text[index]
            if (character.isHighSurrogate()) {
                if (index + 1 >= text.length || !text[index + 1].isLowSurrogate()) fail("unpaired high surrogate")
                index += 2
            } else {
                if (character.isLowSurrogate()) fail("unpaired low surrogate")
                index += 1
            }
        }
    }

    private fun numberValue(): JsonInteger {
        val start = offset
        if (source[offset] == '-') offset++
        if (offset >= source.length) fail("truncated number")
        if (source[offset] == '0') {
            offset++
            if (offset < source.length && source[offset] in '0'..'9') fail("leading zero")
        } else {
            if (source[offset] !in '1'..'9') fail("invalid number")
            while (offset < source.length && source[offset] in '0'..'9') offset++
        }
        if (offset < source.length && source[offset] in ".eE") fail("non-integer number is not representable")
        val text = source.substring(start, offset)
        return JsonInteger(text.toLongOrNull() ?: fail("integer outside the signed 64-bit range"))
    }

    companion object {
        fun parse(bytes: ByteArray): JsonValue {
            // The emptiness rule, the BOM rule and the decode below are three
            // separate reads of the caller's octets, so all three read one
            // snapshot rather than an array the caller still holds.
            val octets = snapshotOf(bytes)
            require(octets.isNotEmpty()) { "JSON is empty" }
            require(
                !(
                    octets.size >= 3 && octets[0] == 0xef.toByte() &&
                        octets[1] == 0xbb.toByte() && octets[2] == 0xbf.toByte()
                    ),
            ) { "a UTF-8 BOM is prohibited" }
            val decoder = Charsets.UTF_8.newDecoder()
            decoder.onMalformedInput(CodingErrorAction.REPORT)
            decoder.onUnmappableCharacter(CodingErrorAction.REPORT)
            val text = decoder.decode(ByteBuffer.wrap(octets)).toString()
            val parser = StrictJson(text)
            val value = parser.value()
            parser.whitespace()
            if (parser.offset != text.length) parser.fail("trailing octets")
            return value
        }
    }
}

/** RFC 8785 JSON Canonicalization Scheme over the integer-only value model above. */
object Jcs {
    fun bytes(value: JsonValue): ByteArray = buildString { appendValue(value) }.toByteArray(Charsets.UTF_8)

    private fun StringBuilder.appendValue(value: JsonValue) {
        when (value) {
            is JsonObject -> {
                append('{')
                // RFC 8785 section 3.2.3: member names sort by their UTF-16 code
                // units, which is exactly Kotlin's natural String ordering.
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
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                in '\u0000'..'\u001F' -> {
                    append("\\u00")
                    append("0123456789abcdef"[(character.code shr 4) and 0xf])
                    append("0123456789abcdef"[character.code and 0xf])
                }
                else -> append(character)
            }
        }
        append('"')
    }
}

internal fun JsonValue.asObject(): JsonObject? = this as? JsonObject

internal fun JsonObject.string(member: String): String? = (members[member] as? JsonString)?.value

internal fun JsonObject.array(member: String): JsonArray? = members[member] as? JsonArray
