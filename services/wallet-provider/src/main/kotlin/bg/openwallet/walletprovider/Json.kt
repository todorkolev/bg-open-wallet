package bg.openwallet.walletprovider

import java.lang.StringBuilder

sealed interface JsonValue {
    data class Object(val fields: Map<String, JsonValue>) : JsonValue
    data class Array(val values: List<JsonValue>) : JsonValue
    data class StringValue(val value: String) : JsonValue
    data class NumberValue(val value: String) : JsonValue
    data class BooleanValue(val value: Boolean) : JsonValue
    data object NullValue : JsonValue
}

object Json {
    fun parse(text: String): JsonValue {
        val parser = Parser(text)
        val value = parser.value()
        parser.finish()
        return value
    }

    fun quote(value: String): String {
        val out = StringBuilder("\"")
        value.forEach { character ->
            when (character) {
                '\"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000c' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (character.code < 0x20) {
                    out.append("\\u").append(character.code.toString(16).padStart(4, '0'))
                } else {
                    out.append(character)
                }
            }
        }
        return out.append('\"').toString()
    }

    fun objectOf(vararg fields: Pair<String, String>): String = fields
        .sortedBy { it.first }
        .joinToString(separator = ",", prefix = "{", postfix = "}") { (key, encoded) -> "${quote(key)}:$encoded" }

    fun canonical(value: JsonValue): String = when (value) {
        is JsonValue.Object -> value.fields.entries.sortedBy { it.key }
            .joinToString(separator = ",", prefix = "{", postfix = "}") { (name, member) -> "${quote(name)}:${canonical(member)}" }
        is JsonValue.Array -> value.values.joinToString(separator = ",", prefix = "[", postfix = "]", transform = ::canonical)
        is JsonValue.StringValue -> quote(value.value)
        is JsonValue.NumberValue -> value.value
        is JsonValue.BooleanValue -> value.value.toString()
        JsonValue.NullValue -> "null"
    }

    private class Parser(private val source: String) {
        private var index = 0

        fun finish() {
            whitespace()
            require(index == source.length) { "trailing JSON data" }
        }

        fun value(depth: Int = 0): JsonValue {
            require(depth < 64) { "JSON nesting limit exceeded" }
            whitespace()
            require(index < source.length) { "missing JSON value" }
            return when (source[index]) {
                '{' -> objectValue(depth + 1)
                '[' -> arrayValue(depth + 1)
                '\"' -> JsonValue.StringValue(string())
                't' -> keyword("true", JsonValue.BooleanValue(true))
                'f' -> keyword("false", JsonValue.BooleanValue(false))
                'n' -> keyword("null", JsonValue.NullValue)
                else -> number()
            }
        }

        private fun objectValue(depth: Int): JsonValue.Object {
            index++
            whitespace()
            val result = linkedMapOf<String, JsonValue>()
            if (take('}')) return JsonValue.Object(result)
            while (true) {
                whitespace()
                require(index < source.length && source[index] == '\"') { "object key must be a string" }
                val key = string()
                require(result[key] == null) { "duplicate JSON member: $key" }
                whitespace()
                require(take(':')) { "missing colon" }
                result[key] = value(depth)
                whitespace()
                if (take('}')) break
                require(take(',')) { "missing object comma" }
            }
            return JsonValue.Object(result)
        }

        private fun arrayValue(depth: Int): JsonValue.Array {
            index++
            whitespace()
            val result = mutableListOf<JsonValue>()
            if (take(']')) return JsonValue.Array(result)
            while (true) {
                result += value(depth)
                whitespace()
                if (take(']')) break
                require(take(',')) { "missing array comma" }
            }
            return JsonValue.Array(result)
        }

        private fun string(): String {
            require(take('\"'))
            val result = StringBuilder()
            while (index < source.length) {
                val character = source[index++]
                if (character == '\"') return result.toString()
                if (character != '\\') {
                    require(character.code >= 0x20) { "control character in JSON string" }
                    result.append(character)
                    continue
                }
                require(index < source.length) { "truncated JSON escape" }
                when (val escape = source[index++]) {
                    '\"', '\\', '/' -> result.append(escape)
                    'b' -> result.append('\b')
                    'f' -> result.append('\u000c')
                    'n' -> result.append('\n')
                    'r' -> result.append('\r')
                    't' -> result.append('\t')
                    'u' -> {
                        require(index + 4 <= source.length) { "truncated unicode escape" }
                        val hex = source.substring(index, index + 4)
                        require(hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                            "invalid unicode escape"
                        }
                        result.append(hex.toInt(16).toChar())
                        index += 4
                    }
                    else -> error("invalid JSON escape: $escape")
                }
            }
            error("unterminated JSON string")
        }

        private fun number(): JsonValue.NumberValue {
            val start = index
            if (take('-')) Unit
            require(index < source.length && source[index].isDigit()) { "invalid JSON number" }
            if (source[index] == '0') index++ else while (index < source.length && source[index].isDigit()) index++
            if (take('.')) {
                require(index < source.length && source[index].isDigit())
                while (index < source.length && source[index].isDigit()) index++
            }
            if (index < source.length && source[index] in "eE") {
                index++
                if (index < source.length && source[index] in "+-") index++
                require(index < source.length && source[index].isDigit())
                while (index < source.length && source[index].isDigit()) index++
            }
            return JsonValue.NumberValue(source.substring(start, index))
        }

        private fun <T : JsonValue> keyword(word: String, value: T): T {
            require(source.startsWith(word, index)) { "invalid JSON token" }
            index += word.length
            return value
        }

        private fun take(character: Char): Boolean = if (index < source.length && source[index] == character) {
            index++
            true
        } else {
            false
        }

        private fun whitespace() {
            while (index < source.length && source[index] in " \n\r\t") index++
        }
    }
}

fun JsonValue.Object.string(name: String): String =
    (fields[name] as? JsonValue.StringValue)?.value ?: error("missing string: $name")

fun JsonValue.Object.stringList(name: String): List<String> =
    ((fields[name] as? JsonValue.Array)?.values ?: error("missing array: $name")).map {
        (it as? JsonValue.StringValue)?.value ?: error("non-string array member: $name")
    }
