package bg.openwallet.adapters.paymentsca

import tools.jackson.core.json.JsonFactory
import tools.jackson.core.StreamReadFeature
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.net.URI
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.util.HexFormat

enum class Ts12TransactionType(val wireId: String, val schemaFile: String, val schemaSha256: String) {
    PAYMENT("payment", "payment", "fbc788b6d39941ae969e49208ce91129dd1558ccd780175ce4a68958aa97df24"),
    LOGIN_RISK("login_risk_transaction", "login_risk_transaction", "b1ac923b1df7707fb58b35737b27bee80834c01f581a4335a805dfc33bf3ba20"),
    ACCOUNT_ACCESS("account_access", "account_access", "b11cb79168eb9bdf64b365b2b27f815d5455833567f9b4ab3ccabc1889e94cad"),
    E_MANDATE("emandate", "emandate", "7e27182efc4a479d7051884aade820dc6a4f1957728ef87f9e101b1d925a5034");

    val id: String get() = "urn:eudi:sca:$wireId:1"
    val fileName: String get() = "ts12-urn-eudi-sca-$schemaFile-1-data-model.json"
}

internal val scaJson = ObjectMapper(JsonFactory.builder()
    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
internal fun hexDigest(bytes: ByteArray): String = HexFormat.of().formatHex(sha256(bytes))

/** Exact schema bytes from the admitted local release catalogue. References stay inside this set. */
class Ts12Catalogue(schemas: Map<Ts12TransactionType, ByteArray>) {
    private val installed = schemas.mapValues { (type, bytes) ->
        require(bytes.size in 1..65_536)
        val snapshot = bytes.copyOf()
        require(hexDigest(snapshot) == type.schemaSha256) { "TS12 schema digest mismatch" }
        scaJson.readTree(snapshot)
    }

    init { require(installed.keys == Ts12TransactionType.entries.toSet()) }

    internal fun validates(type: Ts12TransactionType, payload: JsonNode): Boolean =
        matches(installed.getValue(type), payload)

    private fun matches(schema: JsonNode, value: JsonNode): Boolean {
        val reference = schema["\$ref"]
        if (reference != null) {
            val target = Ts12TransactionType.entries.single { it.fileName == reference.asString() }
            return matches(installed.getValue(target), value)
        }
        val enumeration = schema["enum"]
        if (enumeration != null && enumeration.none { it == value }) return false
        return when (schema["type"].asString()) {
            "object" -> value.isObject && matchesObject(schema, value)
            "string" -> value.isString && matchesString(schema, value.asString())
            "number" -> value.isNumber
            "integer" -> value.isIntegralNumber || (value.isNumber && value.decimalValue().stripTrailingZeros().scale() <= 0)
            "boolean" -> value.isBoolean
            else -> error("unsupported pinned TS12 schema type")
        }
    }

    private fun matchesObject(schema: JsonNode, value: JsonNode): Boolean {
        val properties = schema["properties"]
        return (schema["required"]?.toList() ?: emptyList()).all { value.has(it.asString()) } &&
            value.properties().all { (key, child) ->
                val rule = properties?.get(key)
                if (rule == null) schema["additionalProperties"]?.asBoolean() != false else matches(rule, child)
            }
    }

    private fun matchesString(schema: JsonNode, value: String): Boolean {
        val length = value.codePointCount(0, value.length)
        return length >= (schema["minLength"]?.asInt() ?: 0) &&
            length <= (schema["maxLength"]?.asInt() ?: Int.MAX_VALUE) &&
            (schema["pattern"]?.let { compileJsonSchemaPattern(it.asString()).containsMatchIn(value) } ?: true) &&
            when (schema["format"]?.asString()) {
                "date-time" -> runCatching { OffsetDateTime.parse(value) }.isSuccess
                "uri" -> runCatching { URI(value).isAbsolute }.getOrDefault(false)
                null -> true
                else -> error("unsupported pinned TS12 string format")
            }
    }
}

private fun compileJsonSchemaPattern(pattern: String): Regex {
    val out = StringBuilder(pattern.length + 4)
    var escaped = false
    var inCharClass = false
    for (ch in pattern) {
        if (escaped) {
            out.append(ch)
            escaped = false
            continue
        }
        when (ch) {
            '\\' -> {
                out.append(ch)
                escaped = true
            }
            '[' -> {
                inCharClass = true
                out.append(ch)
            }
            ']' -> {
                inCharClass = false
                out.append(ch)
            }
            '^' -> if (inCharClass) out.append(ch) else out.append("\\A")
            '$' -> if (inCharClass) out.append(ch) else out.append("\\z")
            else -> out.append(ch)
        }
    }
    return Regex(out.toString())
}
