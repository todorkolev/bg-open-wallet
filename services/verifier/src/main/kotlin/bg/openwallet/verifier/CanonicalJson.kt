package bg.openwallet.verifier

import java.nio.charset.StandardCharsets

internal object CanonicalJson {
    fun bytes(value: Any?): ByteArray = buildString { appendValue(value) }.toByteArray(StandardCharsets.UTF_8)

    private fun StringBuilder.appendValue(value: Any?) {
        when (value) {
            null -> append("null")
            is String -> appendString(value)
            is Boolean -> append(if (value) "true" else "false")
            is Int, is Long -> append(value.toString())
            is List<*> -> value.joinTo(this, separator = ",", prefix = "[", postfix = "]") { item ->
                buildString { appendValue(item) }
            }
            is Set<*> -> value.toList().joinTo(this, separator = ",", prefix = "[", postfix = "]") { item ->
                buildString { appendValue(item) }
            }
            is Map<*, *> -> {
                val entries = value.entries.map { entry ->
                    val key = entry.key as? String ?: error("JSON object key must be a string")
                    key to entry.value
                }.sortedBy { it.first }
                entries.joinTo(this, separator = ",", prefix = "{", postfix = "}") { (key, item) ->
                    buildString {
                        appendString(key)
                        append(':')
                        appendValue(item)
                    }
                }
            }
            else -> error("unsupported JSON value ${value::class.java.name}")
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
                else -> if (character.code < 0x20) append("\\u%04x".format(character.code)) else append(character)
            }
        }
        append('"')
    }
}

internal object StrictJson {
    fun value(bytes: ByteArray): Any? {
        val parser = Parser(StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString())
        return parser.value().also { parser.requireEnd() }
    }

    fun objectValue(bytes: ByteArray): Map<String, Any?> {
        val value = value(bytes) as? Map<*, *> ?: error("JSON value must be an object")
        @Suppress("UNCHECKED_CAST")
        return value as Map<String, Any?>
    }

    private class Parser(private val source: String) {
        private var index = 0
        private var depth = 0

        fun value(): Any? {
            require(depth < 32) { "JSON nesting limit exceeded" }
            depth += 1
            return try { readValue() } finally { depth -= 1 }
        }

        private fun readValue(): Any? {
            skipWhitespace()
            return when (source.getOrNull(index)) {
                '{' -> objectValue()
                '[' -> arrayValue()
                '"' -> stringValue()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                '-', in '0'..'9' -> numberValue()
                else -> error("invalid JSON value")
            }
        }

        fun requireEnd() {
            skipWhitespace()
            require(index == source.length) { "trailing JSON input" }
        }

        private fun objectValue(): Map<String, Any?> {
            require(source[index++] == '{')
            skipWhitespace()
            val result = linkedMapOf<String, Any?>()
            if (source.getOrNull(index) == '}') {
                index += 1
                return result
            }
            while (true) {
                skipWhitespace()
                require(source.getOrNull(index) == '"') { "JSON object key must be a string" }
                val key = stringValue()
                require(key !in result) { "duplicate JSON object key" }
                skipWhitespace()
                require(source.getOrNull(index) == ':') { "missing JSON name separator" }
                index += 1
                result[key] = value()
                skipWhitespace()
                when (source.getOrNull(index)) {
                    ',' -> index += 1
                    '}' -> {
                        index += 1
                        return result
                    }
                    else -> error("invalid JSON object separator")
                }
            }
        }

        private fun arrayValue(): List<Any?> {
            require(source[index++] == '[')
            skipWhitespace()
            val result = mutableListOf<Any?>()
            if (source.getOrNull(index) == ']') {
                index += 1
                return result
            }
            while (true) {
                result += value()
                skipWhitespace()
                when (source.getOrNull(index)) {
                    ',' -> index += 1
                    ']' -> {
                        index += 1
                        return result
                    }
                    else -> error("invalid JSON array separator")
                }
            }
        }

        private fun stringValue(): String {
            require(source[index++] == '"')
            return buildString {
                while (true) {
                    val character = source.getOrNull(index++) ?: error("unterminated JSON string")
                    when (character) {
                        '"' -> return@buildString
                        '\\' -> append(escapedCharacter())
                        else -> {
                            require(character.code >= 0x20) { "unescaped JSON control character" }
                            append(character)
                        }
                    }
                }
            }
        }

        private fun escapedCharacter(): Char = when (val escaped = source.getOrNull(index++)) {
            '"', '\\', '/' -> escaped
            'b' -> '\b'
            'f' -> '\u000c'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> {
                val end = index + 4
                require(end <= source.length) { "truncated JSON unicode escape" }
                val hex = source.substring(index, end)
                require(hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    "invalid JSON unicode escape"
                }
                hex.toInt(16).toChar().also { index = end }
            }
            else -> error("invalid JSON escape")
        }

        private fun numberValue(): Number {
            val start = index
            if (source.getOrNull(index) == '-') index += 1
            require(source.getOrNull(index)?.isDigit() == true) { "invalid JSON number" }
            if (source[index] == '0') {
                index += 1
            } else {
                while (source.getOrNull(index)?.isDigit() == true) index += 1
            }
            if (source.getOrNull(index) == '.') {
                index += 1
                require(source.getOrNull(index)?.isDigit() == true) { "invalid JSON fraction" }
                while (source.getOrNull(index)?.isDigit() == true) index += 1
            }
            if (source.getOrNull(index) in setOf('e', 'E')) {
                index += 1
                if (source.getOrNull(index) in setOf('+', '-')) index += 1
                require(source.getOrNull(index)?.isDigit() == true) { "invalid JSON exponent" }
                while (source.getOrNull(index)?.isDigit() == true) index += 1
            }
            val token = source.substring(start, index)
            return token.toLongOrNull() ?: token.toDouble()
        }

        private fun <T> literal(token: String, value: T): T {
            require(source.startsWith(token, index)) { "invalid JSON literal" }
            index += token.length
            return value
        }

        private fun skipWhitespace() {
            while (source.getOrNull(index) in setOf(' ', '\t', '\r', '\n')) index += 1
        }
    }
}
