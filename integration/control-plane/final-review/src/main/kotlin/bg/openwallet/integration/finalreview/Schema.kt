package bg.openwallet.integration.finalreview

/** One failed assertion, addressed by JSON Pointer into both instance and schema. */
data class SchemaViolation(val instancePath: String, val schemaPath: String)

/**
 * A bounded Draft 2020-12 evaluator for exactly the assertion vocabulary the
 * four committed final-review schemas use.
 *
 * Every keyword that is neither in [KNOWN_KEYWORDS] nor an `x-bgow-` annotation
 * is reported as a violation rather than ignored, so a schema that later grows
 * an assertion this evaluator cannot honour fails closed instead of silently
 * passing everything.
 */
class JsonSchema private constructor(private val root: JsonObject) {
    fun validate(instance: JsonValue): List<SchemaViolation> {
        val violations = mutableListOf<SchemaViolation>()
        evaluate(root, instance, "#", "$", violations)
        return frozenList(violations)
    }

    private fun evaluate(
        schema: JsonObject,
        instance: JsonValue,
        schemaPath: String,
        instancePath: String,
        violations: MutableList<SchemaViolation>,
    ) {
        schema.members.keys.forEach { keyword ->
            if (keyword !in KNOWN_KEYWORDS && !keyword.startsWith("x-bgow-")) {
                violations += SchemaViolation(instancePath, "$schemaPath/${escape(keyword)}")
            }
        }

        (schema.members["type"] as? JsonString)?.let { expected ->
            if (!matchesType(instance, expected.value)) {
                violations += SchemaViolation(instancePath, "$schemaPath/type")
                return
            }
        }

        schema.members["const"]?.let { expected ->
            if (expected != instance) violations += SchemaViolation(instancePath, "$schemaPath/const")
        }

        (schema.members["enum"] as? JsonArray)?.let { options ->
            if (options.values.none { it == instance }) {
                violations += SchemaViolation(instancePath, "$schemaPath/enum")
            }
        }

        if (instance is JsonString) {
            (schema.members["pattern"] as? JsonString)?.let { expression ->
                if (!Regex(expression.value).containsMatchIn(instance.value)) {
                    violations += SchemaViolation(instancePath, "$schemaPath/pattern")
                }
            }
            val points = instance.value.codePointCount(0, instance.value.length)
            (schema.members["minLength"] as? JsonInteger)?.let { minimum ->
                if (points < minimum.value) violations += SchemaViolation(instancePath, "$schemaPath/minLength")
            }
            (schema.members["maxLength"] as? JsonInteger)?.let { maximum ->
                if (points > maximum.value) violations += SchemaViolation(instancePath, "$schemaPath/maxLength")
            }
        }

        if (instance is JsonObject) {
            val properties = schema.members["properties"] as? JsonObject
            properties?.members?.forEach { (name, childSchema) ->
                val child = instance.members[name]
                val childObject = childSchema.asObject()
                if (child != null && childObject != null) {
                    evaluate(
                        childObject,
                        child,
                        "$schemaPath/properties/${escape(name)}",
                        "$instancePath.$name",
                        violations,
                    )
                }
            }
            val additional = schema.members["additionalProperties"]
            if (additional is JsonBoolean && !additional.value) {
                val declared = properties?.members?.keys ?: emptySet()
                (instance.members.keys - declared).forEach { name ->
                    violations += SchemaViolation("$instancePath.$name", "$schemaPath/additionalProperties")
                }
            }
            (schema.members["required"] as? JsonArray)?.values?.forEachIndexed { index, required ->
                val name = (required as? JsonString)?.value
                if (name == null || name !in instance.members) {
                    violations += SchemaViolation(instancePath, "$schemaPath/required/$index")
                }
            }
        }

        if (instance is JsonArray) {
            (schema.members["minItems"] as? JsonInteger)?.let { minimum ->
                if (instance.values.size < minimum.value) {
                    violations += SchemaViolation(instancePath, "$schemaPath/minItems")
                }
            }
            (schema.members["maxItems"] as? JsonInteger)?.let { maximum ->
                if (instance.values.size > maximum.value) {
                    violations += SchemaViolation(instancePath, "$schemaPath/maxItems")
                }
            }
            if ((schema.members["uniqueItems"] as? JsonBoolean)?.value == true) {
                val canonical = instance.values.map { Jcs.bytes(it).toString(Charsets.UTF_8) }
                if (canonical.toSet().size != canonical.size) {
                    violations += SchemaViolation(instancePath, "$schemaPath/uniqueItems")
                }
            }
            (schema.members["items"] as? JsonObject)?.let { itemSchema ->
                instance.values.forEachIndexed { index, item ->
                    evaluate(itemSchema, item, "$schemaPath/items", "$instancePath[$index]", violations)
                }
            }
        }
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

    /** The `x-bgow-maximum-bytes` annotation, when the schema declares one. */
    val maximumBytes: Long? = (root.members["x-bgow-maximum-bytes"] as? JsonInteger)?.value

    /** The schema's `$id`, used to prove a verifier was handed the schema it names. */
    val id: String = root.string("\$id") ?: ""

    companion object {
        private val KNOWN_KEYWORDS: Set<String> = frozenSet(
            listOf(
                "\$id", "\$schema", "type", "const", "enum", "pattern", "minLength", "maxLength",
                "properties", "required", "additionalProperties", "items", "minItems", "maxItems",
                "uniqueItems",
            ),
        )

        fun parse(bytes: ByteArray): JsonSchema {
            val root = StrictJson.parse(bytes).asObject()
                ?: throw IllegalArgumentException("schema root is not a JSON object")
            return JsonSchema(root)
        }
    }
}
