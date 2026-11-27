package bg.openwallet.apps.operatorportal

import java.math.BigDecimal
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets.UTF_8

internal typealias JsonObject = Map<String, Any?>

internal fun jsonObject(value: Any?): JsonObject {
    // Network objects can only originate from the parser, which creates string keys.
    @Suppress("UNCHECKED_CAST")
    return value as? Map<String, Any?> ?: throw IllegalArgumentException("Expected a JSON object")
}

internal fun strictUtf8(bytes: ByteArray): String = UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()

internal fun parseJson(bytes: ByteArray): JsonObject = jsonObject(OperatorJsonParser(strictUtf8(bytes)).parse())

internal fun jsonInteger(value: Any?): Long? = when (value) {
    is BigDecimal -> value.toLongExactOrNull()
    is Long -> value
    is Int -> value.toLong()
    else -> null
}?.takeIf { it in -MAX_SAFE_INTEGER..MAX_SAFE_INTEGER }

private fun BigDecimal.toLongExactOrNull(): Long? = try {
    longValueExact()
} catch (_: ArithmeticException) {
    null
}

internal fun encodeJson(value: Any?): String = buildString { appendJson(value) }

private fun StringBuilder.appendJson(value: Any?) {
    when (value) {
        null -> append("null")
        is Boolean, is Int, is Long -> append(value)
        is String -> {
            append('"')
            for (character in value) when (character) {
                '"', '\\' -> append('\\').append(character)
                in '\u0000'..'\u001f' -> append("\\u").append(character.code.toString(16).padStart(4, '0'))
                else -> append(character)
            }
            append('"')
        }
        is Map<*, *> -> {
            append('{')
            value.entries.forEachIndexed { index, (key, item) ->
                if (index > 0) append(',')
                appendJson(key as String)
                append(':')
                appendJson(item)
            }
            append('}')
        }
        is Iterable<*> -> {
            append('[')
            value.forEachIndexed { index, item ->
                if (index > 0) append(',')
                appendJson(item)
            }
            append(']')
        }
        else -> error("Unsupported JSON value")
    }
}

// The locked JCS library exposes canonicalization, but no public parse tree.
private class OperatorJsonParser(private val data: String) {
    private var index = 0
    private val number = Regex("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")

    fun parse(): Any? = value(0).also {
        whitespace()
        require(index == data.length)
    }

    private fun value(depth: Int): Any? {
        require(depth <= 32)
        whitespace()
        return when (peek()) {
            '{' -> objectValue(depth)
            '[' -> array(depth)
            '"' -> string()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> {
                val start = index
                while (peek() in "0123456789eE+-." && index - start < 64) index++
                val input = data.substring(start, index)
                require(number.matches(input))
                input.toBigDecimal().also { require(it.scale() in -1024..1024) }
            }
        }
    }

    private fun objectValue(depth: Int): JsonObject {
        expect('{')
        val obj = linkedMapOf<String, Any?>()
        whitespace()
        if (take('}')) return obj
        do {
            whitespace()
            val key = string()
            require(key !in obj)
            whitespace()
            expect(':')
            obj[key] = value(depth + 1)
            whitespace()
        } while (take(','))
        expect('}')
        return obj
    }

    private fun array(depth: Int): List<Any?> {
        expect('[')
        val array = mutableListOf<Any?>()
        whitespace()
        if (take(']')) return array
        do {
            array.add(value(depth + 1))
            whitespace()
        } while (take(','))
        expect(']')
        return array
    }

    private fun string(): String = buildString {
        expect('"')
        while (!take('"')) {
            require(index < data.length)
            val character = data[index++]
            require(character >= ' ')
            append(if (character == '\\') escape() else character)
        }
        var position = 0
        while (position < length) {
            val character = this[position++]
            if (character.isHighSurrogate()) {
                require(position < length && this[position++].isLowSurrogate())
            } else {
                require(!character.isLowSurrogate())
            }
        }
    }

    private fun escape(): Char {
        require(index < data.length)
        return when (val code = data[index++]) {
            '"', '/', '\\' -> code
            'b' -> '\b'
            'f' -> '\u000c'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> {
                require(index + 4 <= data.length)
                val digits = data.substring(index, index + 4)
                require(digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })
                index += 4
                digits.toInt(16).toChar()
            }
            else -> throw IllegalArgumentException("Invalid JSON escape")
        }
    }

    private fun literal(text: String, result: Any?): Any? {
        require(data.startsWith(text, index))
        index += text.length
        return result
    }

    private fun peek(): Char = data.getOrNull(index) ?: '\u0000'
    private fun whitespace() { while (peek() in " \t\n\r") index++ }
    private fun take(character: Char): Boolean = (peek() == character).also { if (it) index++ }
    private fun expect(character: Char) { require(take(character)) }
}
