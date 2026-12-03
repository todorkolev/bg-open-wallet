package bg.openwallet.androidwallet

/** Canonical JSON shared by the vault and HTTP transport. */
object WalletWireJson {
    fun json(value: Any): ByteArray = CanonicalJson.encode(encode(value))
    fun decode(bytes: ByteArray): Any = decode(CanonicalJson.parseCanonical(bytes, "wallet wire object"))

    fun decodeResponseObject(bytes: ByteArray): Map<String, Any?> =
        (CanonicalJson.parseResponse(bytes, "wallet response") as JsonObject).values
            .mapValues { (_, value) -> decodeResponseValue(value) }

    fun decodeResponseArray(bytes: ByteArray): List<Any?> =
        (CanonicalJson.parseResponse(bytes, "wallet response") as JsonArray).values
            .map(::decodeResponseValue)

    fun decodePasskeyResponse(bytes: ByteArray): Pair<String, Map<String, String>> {
        val credential = CanonicalJson.parse(bytes, "passkey response") as JsonObject
        require((credential.values["type"] as? JsonString)?.value == "public-key")
        val id = (credential.values["rawId"] as JsonString).value
        val response = credential.values["response"] as JsonObject
        val fields = response.values.mapNotNull { (name, value) ->
            (value as? JsonString)?.let { name to it.value }
        }.toMap()
        return id to fields
    }

    fun admittedMembership(definition: ByteArray): Map<String, Any>? {
        val root = CanonicalJson.parseCanonical(definition, "admitted catalogue definition") as JsonObject
        return when (val membership = root.values.getValue("membership")) {
            JsonNull -> null
            is JsonObject -> membership.values.mapValues { decode(it.value) }
            else -> error("Expected admitted membership policy")
        }
    }

    private fun encode(value: Any): JsonValue = when (value) {
        is String -> JsonString(value)
        is Boolean -> JsonBoolean(value)
        is Number -> JsonNumber(value.toLong())
        is List<*> -> JsonArray(value.map { encode(requireNotNull(it)) })
        is Map<*, *> -> JsonObject(LinkedHashMap(value.entries.associate { (key, entry) ->
            (key as String) to encode(requireNotNull(entry))
        }))
        else -> error("Unsupported wallet JSON value")
    }

    private fun decodeResponseValue(value: JsonValue): Any? = when (value) {
        JsonNull -> null
        is JsonResponseNumber -> value
        is JsonArray -> value.values.map(::decodeResponseValue)
        is JsonObject -> value.values.mapValues { decodeResponseValue(it.value) }
        else -> decode(value)
    }

    private fun decode(value: JsonValue): Any = when (value) {
        is JsonString -> value.value
        is JsonBoolean -> value.value
        is JsonNumber -> value.value
        is JsonArray -> value.values.map(::decode)
        is JsonObject -> value.values.mapValues { decode(it.value) }
        else -> error("Unsupported wallet JSON value")
    }
}
