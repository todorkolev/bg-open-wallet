package bg.openwallet.integration.androidqualification

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

internal object StrictJson {
    fun parse(bytes: ByteArray): Any? {
        require(bytes.isNotEmpty()) { "JSON_EMPTY" }
        require(bytes.take(3) != listOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte())) { "JSON_BOM" }
        val parser = Parser(bytes.toString(StandardCharsets.UTF_8))
        val value = parser.value()
        parser.whitespace()
        require(parser.done()) { "JSON_TRAILING_OCTETS" }
        return value
    }

    fun parseObject(bytes: ByteArray): Map<String, Any?> = objectValue(parse(bytes), "JSON_ROOT_NOT_OBJECT")

    fun canonicalBytes(value: Any?): ByteArray = canonical(value).toByteArray(StandardCharsets.UTF_8)

    fun canonical(value: Any?): String = when (value) {
        null -> "null"
        is Boolean -> value.toString()
        is Byte, is Short, is Int, is Long -> value.toString()
        is String -> quote(value)
        is List<*> -> value.joinToString(prefix = "[", postfix = "]", separator = ",") { canonical(it) }
        is Map<*, *> -> {
            val entries = value.entries.map {
                require(it.key is String) { "JSON_OBJECT_KEY_NOT_STRING" }
                (it.key as String) to it.value
            }.sortedBy { it.first }
            require(entries.map { it.first }.distinct().size == entries.size) { "JSON_DUPLICATE_MEMBER" }
            entries.joinToString(prefix = "{", postfix = "}", separator = ",") {
                quote(it.first) + ":" + canonical(it.second)
            }
        }
        else -> error("JSON_UNSUPPORTED_VALUE:${value::class.simpleName}")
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

    private class Parser(private val input: String) {
        private var index = 0

        fun done(): Boolean = index == input.length

        fun whitespace() {
            while (index < input.length && input[index] in setOf(' ', '\t', '\r', '\n')) index++
        }

        fun value(): Any? {
            whitespace()
            require(index < input.length) { "JSON_UNEXPECTED_END" }
            return when (input[index]) {
                '{' -> objectValue()
                '[' -> arrayValue()
                '"' -> stringValue()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                '-', in '0'..'9' -> integerValue()
                else -> error("JSON_UNEXPECTED_TOKEN:${input[index]}:$index")
            }
        }

        private fun objectValue(): Map<String, Any?> {
            index++
            whitespace()
            val result = linkedMapOf<String, Any?>()
            if (consume('}')) return result
            while (true) {
                whitespace()
                require(index < input.length && input[index] == '"') { "JSON_OBJECT_KEY_REQUIRED:$index" }
                val key = stringValue()
                require(key !in result) { "JSON_DUPLICATE_MEMBER:$key" }
                whitespace()
                require(consume(':')) { "JSON_COLON_REQUIRED:$index" }
                result[key] = value()
                whitespace()
                if (consume('}')) return result
                require(consume(',')) { "JSON_OBJECT_SEPARATOR_REQUIRED:$index" }
            }
        }

        private fun arrayValue(): List<Any?> {
            index++
            whitespace()
            val result = mutableListOf<Any?>()
            if (consume(']')) return result
            while (true) {
                result += value()
                whitespace()
                if (consume(']')) return result
                require(consume(',')) { "JSON_ARRAY_SEPARATOR_REQUIRED:$index" }
            }
        }

        private fun stringValue(): String {
            require(consume('"')) { "JSON_STRING_REQUIRED:$index" }
            val result = StringBuilder()
            while (index < input.length) {
                val character = input[index++]
                when {
                    character == '"' -> return result.toString()
                    character == '\\' -> {
                        require(index < input.length) { "JSON_ESCAPE_TRUNCATED" }
                        when (val escaped = input[index++]) {
                            '"', '\\', '/' -> result.append(escaped)
                            'b' -> result.append('\b')
                            'f' -> result.append('\u000c')
                            'n' -> result.append('\n')
                            'r' -> result.append('\r')
                            't' -> result.append('\t')
                            'u' -> {
                                require(index + 4 <= input.length) { "JSON_UNICODE_ESCAPE_TRUNCATED" }
                                val code = input.substring(index, index + 4).toIntOrNull(16)
                                    ?: error("JSON_UNICODE_ESCAPE_INVALID")
                                result.append(code.toChar())
                                index += 4
                            }
                            else -> error("JSON_ESCAPE_INVALID:$escaped")
                        }
                    }
                    character.code < 0x20 -> error("JSON_CONTROL_IN_STRING")
                    else -> result.append(character)
                }
            }
            error("JSON_STRING_UNTERMINATED")
        }

        private fun integerValue(): Long {
            val start = index
            if (input[index] == '-') index++
            require(index < input.length) { "JSON_NUMBER_TRUNCATED" }
            if (input[index] == '0') {
                index++
                require(index == input.length || input[index] !in '0'..'9') { "JSON_NUMBER_LEADING_ZERO" }
            } else {
                require(input[index] in '1'..'9') { "JSON_NUMBER_INVALID:$index" }
                while (index < input.length && input[index] in '0'..'9') index++
            }
            require(index == input.length || input[index] !in setOf('.', 'e', 'E')) { "JSON_FLOAT_PROHIBITED" }
            return input.substring(start, index).toLongOrNull() ?: error("JSON_INTEGER_OUT_OF_RANGE")
        }

        private fun <T> literal(text: String, value: T): T {
            require(input.startsWith(text, index)) { "JSON_LITERAL_INVALID:$index" }
            index += text.length
            return value
        }

        private fun consume(expected: Char): Boolean {
            if (index >= input.length || input[index] != expected) return false
            index++
            return true
        }
    }
}

internal fun objectValue(value: Any?, reason: String): Map<String, Any?> {
    require(value is Map<*, *>) { reason }
    require(value.keys.all { it is String }) { reason }
    @Suppress("UNCHECKED_CAST")
    return value as Map<String, Any?>
}

internal fun arrayValue(value: Any?, reason: String): List<Any?> {
    require(value is List<*>) { reason }
    return value
}

internal fun stringValue(value: Any?, reason: String): String {
    require(value is String) { reason }
    return value
}

internal fun longValue(value: Any?, reason: String): Long {
    require(value is Long) { reason }
    return value
}

internal fun sha256(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
