package bg.openwallet.infra.keys

data class SchemaViolation(val instancePath: String, val schemaPath: String)

/**
 * Bounded Draft 2020-12 evaluator for every keyword used by the two indexed
 * owner-lock schemas.  Unknown assertion keywords fail closed; annotation and
 * x-bgow metadata are deliberately ignored.
 */
class JsonSchema(private val root: JsonObject) {
    fun validate(instance: JsonValue, disabled: Set<String> = emptySet()): List<SchemaViolation> {
        val violations = mutableListOf<SchemaViolation>()
        evaluate(root, instance, "#", "$", disabled, violations)
        return violations
    }

    private fun evaluate(
        schema: JsonObject,
        instance: JsonValue,
        schemaPath: String,
        instancePath: String,
        disabled: Set<String>,
        violations: MutableList<SchemaViolation>,
    ) {
        val known = setOf(
            "\$id", "\$schema", "title", "type", "const", "pattern", "properties", "required",
            "additionalProperties", "items", "minItems", "maxItems", "uniqueItems", "oneOf",
        )
        for (keyword in schema.members.keys) {
            if (keyword !in known && !keyword.startsWith("x-bgow-")) {
                violations += SchemaViolation(instancePath, "$schemaPath/${escape(keyword)}")
            }
        }

        schema.members["type"]?.let { expected ->
            val token = "$schemaPath/type"
            if (token !in disabled && !matchesType(instance, expected.stringValue())) {
                violations += SchemaViolation(instancePath, token)
                return
            }
        }

        schema.members["const"]?.let { expected ->
            val token = "$schemaPath/const"
            if (token !in disabled && !constantMatches(expected, instance, token, disabled)) {
                violations += SchemaViolation(instancePath, token)
            }
        }

        schema.members["pattern"]?.let { expression ->
            val token = "$schemaPath/pattern"
            val actual = (instance as? JsonString)?.value
            if (token !in disabled && (actual == null || !Regex(expression.stringValue()).matches(actual))) {
                violations += SchemaViolation(instancePath, token)
            }
        }

        if (instance is JsonObject) {
            val properties = schema.members["properties"] as? JsonObject
            if (properties != null) {
                for ((name, childSchemaValue) in properties.members) {
                    instance.members[name]?.let { child ->
                        evaluate(
                            childSchemaValue.objectValue(),
                            child,
                            "$schemaPath/properties/${escape(name)}",
                            "$instancePath.${name}",
                            disabled,
                            violations,
                        )
                    }
                }
                val additionalToken = "$schemaPath/additionalProperties"
                val additional = schema.members["additionalProperties"]
                if (additional is JsonBoolean && !additional.value && additionalToken !in disabled) {
                    for (name in instance.members.keys - properties.members.keys) {
                        violations += SchemaViolation("$instancePath.${name}", additionalToken)
                    }
                }
            }
            val required = schema.members["required"] as? JsonArray
            required?.values?.forEachIndexed { index, value ->
                val token = "$schemaPath/required/$index"
                if (token !in disabled && value.stringValue() !in instance.members) {
                    violations += SchemaViolation(instancePath, token)
                }
            }
        }

        if (instance is JsonArray) {
            val minimum = (schema.members["minItems"] as? JsonInteger)?.value
            val maximum = (schema.members["maxItems"] as? JsonInteger)?.value
            if (minimum != null && "$schemaPath/minItems" !in disabled && instance.values.size < minimum) {
                violations += SchemaViolation(instancePath, "$schemaPath/minItems")
            }
            if (maximum != null && "$schemaPath/maxItems" !in disabled && instance.values.size > maximum) {
                violations += SchemaViolation(instancePath, "$schemaPath/maxItems")
            }
            val unique = (schema.members["uniqueItems"] as? JsonBoolean)?.value == true
            if (unique && "$schemaPath/uniqueItems" !in disabled) {
                val canonical = instance.values.map { CanonicalJson.bytes(it).contentHashCode() to CanonicalJson.bytes(it).toList() }
                if (canonical.toSet().size != canonical.size) {
                    violations += SchemaViolation(instancePath, "$schemaPath/uniqueItems")
                }
            }
            (schema.members["items"] as? JsonObject)?.let { itemSchema ->
                instance.values.forEachIndexed { index, item ->
                    evaluate(itemSchema, item, "$schemaPath/items", "$instancePath[$index]", disabled, violations)
                }
            }
        }

        (schema.members["oneOf"] as? JsonArray)?.let { options ->
            val token = "$schemaPath/oneOf"
            if (token !in disabled) {
                val accepted = options.values.count { option ->
                    val local = mutableListOf<SchemaViolation>()
                    evaluate(option.objectValue(), instance, "$schemaPath/oneOf", instancePath, disabled, local)
                    local.isEmpty()
                }
                if (accepted != 1) violations += SchemaViolation(instancePath, token)
            }
        }
    }

    private fun constantMatches(expected: JsonValue, actual: JsonValue, token: String, disabled: Set<String>): Boolean {
        if (expected is JsonArray && actual is JsonArray && expected.values.size == actual.values.size) {
            return expected.values.indices.all { index ->
                "$token/$index" in disabled || expected.values[index] == actual.values[index]
            }
        }
        return expected == actual
    }

    private fun matchesType(value: JsonValue, type: String): Boolean = when (type) {
        "object" -> value is JsonObject
        "array" -> value is JsonArray
        "string" -> value is JsonString
        "integer" -> value is JsonInteger
        "boolean" -> value is JsonBoolean
        "null" -> value === JsonNull
        else -> false
    }

    private fun escape(value: String): String = value.replace("~", "~0").replace("/", "~1")

    companion object {
        fun parse(bytes: ByteArray): JsonSchema = JsonSchema(StrictJson.parse(bytes).objectValue())
    }
}
