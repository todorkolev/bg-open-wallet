package bg.openwallet.walletprovider

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists

internal data class LedgerCounts(val observed: Int, val deferred: Int)

internal object ConditionVerification {
    private const val TASK_ID = "BGOW-001.10"

    private enum class Source {
        ACTIVATION, WIA_HEADER, WIA_PAYLOAD, WIA_TTL, KA_HEADER, KA_PAYLOAD, KA_TTL,
        PID_KEY_COUNT, POA_KEY_COUNT, WUS_PROFILE,
    }

    private data class Observation(
        val id: String,
        val source: Source,
        val artifactPath: String,
        val canonPath: String,
    )

    private val observations = listOf(
        Observation("WEBAUTHN_RP_ID", Source.ACTIVATION, "payload.webauthn_rp_id", "holder_account.webauthn.rp_id"),
        Observation("WEBAUTHN_ORIGIN", Source.ACTIVATION, "payload.webauthn_origin", "holder_account.webauthn.allowed_origins[0]"),
        Observation("WIA_SIGNING_ALGORITHM", Source.WIA_HEADER, "alg", "wua.wallet_provider_signing_algorithm"),
        Observation("WIA_TYPE_HEADER", Source.WIA_HEADER, "typ", "wua.wia_wire.type_header"),
        Observation("WIA_WALLET_NAME", Source.WIA_PAYLOAD, "wallet_name", "wua.wia_wire.wallet_name"),
        Observation("WIA_WALLET_LINK", Source.WIA_PAYLOAD, "wallet_link", "wua.wia_wire.wallet_link"),
        Observation(
            "WIA_WALLET_CERTIFICATION_URI", Source.WIA_PAYLOAD, "wallet_solution_certification_information",
            "wua.wallet_solution_certification_information.uri",
        ),
        Observation("WIA_CNF_KEY_TYPE", Source.WIA_PAYLOAD, "cnf.jwk.kty", "wua.wia_wire.cnf_jwk_kty"),
        Observation("WIA_CNF_CURVE", Source.WIA_PAYLOAD, "cnf.jwk.crv", "wua.wia_wire.cnf_jwk_crv"),
        Observation("WIA_TTL_MINUTES", Source.WIA_TTL, "", "wua.wia_ttl_minutes"),
        Observation("KA_SIGNING_ALGORITHM", Source.KA_HEADER, "alg", "wua.wallet_provider_signing_algorithm"),
        Observation("KA_HYPHENATED_TYPE_HEADER", Source.KA_HEADER, "typ", "wua.ka_wire.type_header"),
        Observation("KA_CERTIFICATION_URI", Source.KA_PAYLOAD, "certification", "wua.key_attestation_certification.uri"),
        Observation("KA_KEY_STORAGE_VALUE", Source.KA_PAYLOAD, "key_storage[0]", "wua.synthetic_wire_assurance_values.key_storage[0]"),
        Observation(
            "KA_USER_AUTHENTICATION_VALUE", Source.KA_PAYLOAD, "user_authentication[0]",
            "wua.synthetic_wire_assurance_values.user_authentication[0]",
        ),
        Observation("KA_TTL_MINUTES", Source.KA_TTL, "", "wua.ka_ttl_minutes"),
        Observation(
            "PID_KA_SINGLE_TARGET_KEY_COUNT", Source.PID_KEY_COUNT, "",
            "protocols.openid4vci.pid_issuance.credentials_per_request",
        ),
        Observation(
            "POA_KA_ORDERED_TARGET_KEY_COUNT", Source.POA_KEY_COUNT, "",
            "protocols.openid4vci.proof_of_age_issuance.ka_attested_public_key_count",
        ),
        Observation(
            "WUS_EXECUTION_DISPOSITION", Source.WUS_PROFILE, "execution_disposition",
            "contract_binding.g1_contract_artifacts.CTR-025.execution_disposition",
        ),
    )

    fun run(componentRoot: Path): LedgerCounts {
        val repositoryRoot = canonicalRoot(componentRoot)
        val ledger = Files.readAllLines(componentRoot.resolve("condition-ledger.tsv"), StandardCharsets.UTF_8)
            .drop(1).filter(String::isNotBlank).map { it.split('\t') }
        check(ledger.size == 61) { "pinned obligation count changed" }
        check(ledger.all { it.size == 2 && it[1] in setOf("OBSERVED", "DEFERRED") })
        check(ledger.map { it[0] }.toSet().size == ledger.size)
        val observedIds = ledger.filter { it[1] == "OBSERVED" }.map { it[0] }.toSet()
        check(observedIds == observations.map { it.id }.toSet()) { "observed mapping is incomplete" }
        val deferredIds = ledger.filter { it[1] == "DEFERRED" }.map { it[0] }.toSet()
        verifyDeferrals(componentRoot.resolve("deferrals.tsv"), repositoryRoot, deferredIds)

        val verifier = CanonicalVerifier(repositoryRoot)
        check(verifier.verify())
        observations.forEach { observation ->
            val mutated = mutate(verifier.artifactValue(observation))
            check(!verifier.verify(mutations = mapOf(observation.id to mutated)))
            check(verifier.verify(disabled = setOf(observation.id), mutations = mapOf(observation.id to mutated)))
            check(!verifier.verify(mutations = mapOf(observation.id to mutated)))
        }
        check(verifier.verify())
        return LedgerCounts(observedIds.size, deferredIds.size)
    }

    private fun verifyDeferrals(path: Path, root: Path, expectedIds: Set<String>) {
        val rows = Files.readAllLines(path, StandardCharsets.UTF_8).drop(1).filter(String::isNotBlank).map { it.split('\t') }
        check(rows.map { it[0] }.toSet() == expectedIds)
        rows.forEach { row ->
            check(row.size == 3)
            val owner = row[1]
            // Exactly the two permitted checks: a task file exists, and its owner is not this task.
            check(Files.list(root.resolve("backlog/tasks")).use { paths ->
                paths.anyMatch { it.fileName.toString().startsWith(owner.lowercase() + " - ") }
            })
            check(owner != TASK_ID)
        }
    }

    private fun canonicalRoot(componentRoot: Path): Path {
        val mounted = Path.of("/workspace")
        val root = if (mounted.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml").exists()) {
            mounted.toRealPath()
        } else {
            componentRoot.toRealPath().parent.parent
        }
        check(root.isAbsolute)
        check(!root.startsWith(componentRoot.toRealPath())) { "candidate-owned canon root refused" }
        for (relative in listOf(
            "baseline/test-profiles/onboarding-synthetic-v1.yaml",
            "packages/contracts/wallet-provider/v1/contract-fixtures.json",
            "packages/contracts/wallet-unit-service/v1/contract-profile.json",
        )) {
            val resolved = root.resolve(relative).toRealPath()
            check(resolved.startsWith(root) && !Files.isSymbolicLink(root.resolve(relative)))
        }
        return root
    }

    private fun mutate(value: JsonValue): JsonValue = when (value) {
        is JsonValue.StringValue -> JsonValue.StringValue(value.value + "-mutated")
        is JsonValue.NumberValue -> JsonValue.NumberValue((value.value.toLong() + 1).toString())
        is JsonValue.BooleanValue -> JsonValue.BooleanValue(!value.value)
        is JsonValue.Array -> JsonValue.Array(value.values + JsonValue.NullValue)
        is JsonValue.Object -> JsonValue.Object(value.fields + ("mutation" to JsonValue.NullValue))
        JsonValue.NullValue -> JsonValue.StringValue("mutated")
    }

    private class CanonicalVerifier(private val root: Path) {
        private val profile = yamlValues(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
        private val fixtureBundle = Json.parse(
            Files.readString(root.resolve("packages/contracts/wallet-provider/v1/contract-fixtures.json")),
        ) as JsonValue.Object
        private val wusProfile = Json.parse(
            Files.readString(root.resolve("packages/contracts/wallet-unit-service/v1/contract-profile.json")),
        ) as JsonValue.Object

        fun verify(
            disabled: Set<String> = emptySet(),
            mutations: Map<String, JsonValue> = emptyMap(),
        ): Boolean = observations.all { observation ->
            observation.id in disabled || (mutations[observation.id] ?: artifactValue(observation)) == canonValue(observation)
        }

        fun artifactValue(observation: Observation): JsonValue {
            val source = when (observation.source) {
                Source.ACTIVATION -> fixture("CTR001.ACTIVATION_ISSUES_NO_WIA")
                Source.WIA_HEADER -> jwt(fixture("CTR001.WIA_EXACT_TYP"), "wia_compact_jwt", true)
                Source.WIA_PAYLOAD -> jwt(fixture("CTR001.WIA_EXACT_TYP"), "wia_compact_jwt", false)
                Source.KA_HEADER -> jwt(fixture("CTR001.KA_EXACT_HYPHENATED_TYP"), "ka_compact_jwt", true)
                Source.KA_PAYLOAD -> jwt(fixture("CTR001.KA_EXACT_HYPHENATED_TYP"), "ka_compact_jwt", false)
                Source.WIA_TTL -> ttl(jwt(fixture("CTR001.WIA_FIFTEEN_MINUTES"), "wia_compact_jwt", false))
                Source.KA_TTL -> ttl(jwt(fixture("CTR001.KA_EXACT_HYPHENATED_TYP"), "ka_compact_jwt", false))
                Source.PID_KEY_COUNT -> keyCount(fixture("CTR001.PID_KA_ONE_KEY"))
                Source.POA_KEY_COUNT -> keyCount(fixture("CTR001.POA_KA_THIRTY_KEYS"))
                Source.WUS_PROFILE -> wusProfile
            }
            return if (observation.artifactPath.isEmpty()) source else jsonPath(source, observation.artifactPath)
        }

        private fun canonValue(observation: Observation): JsonValue =
            profile[observation.canonPath] ?: error("missing canonical YAML path: ${observation.canonPath}")

        private fun fixture(rule: String): JsonValue.Object {
            val cases = fixtureBundle.fields["cases"] as JsonValue.Array
            val row = cases.values.map { it as JsonValue.Object }.single {
                (it.fields["semantic_rule_id"] as? JsonValue.StringValue)?.value == rule &&
                    (it.fields["category"] as? JsonValue.StringValue)?.value == "SEMANTIC_POSITIVE"
            }
            return Json.parse(row.string("fixture_jcs")) as JsonValue.Object
        }

        private fun jwt(wire: JsonValue.Object, member: String, header: Boolean): JsonValue.Object {
            val compact = (jsonPath(wire, "payload.$member") as JsonValue.StringValue).value
            val part = compact.split('.')[if (header) 0 else 1]
            return Json.parse(Encoding.decodeBase64Url(part).toString(StandardCharsets.UTF_8)) as JsonValue.Object
        }

        private fun ttl(payload: JsonValue.Object): JsonValue.NumberValue {
            val issued = (payload.fields["iat"] as? JsonValue.NumberValue)?.value?.toLong()
                ?: ((payload.fields["exp"] as JsonValue.NumberValue).value.toLong() - 900)
            val expires = (payload.fields["exp"] as JsonValue.NumberValue).value.toLong()
            return JsonValue.NumberValue(((expires - issued) / 60).toString())
        }

        private fun keyCount(wire: JsonValue.Object): JsonValue.NumberValue {
            val compact = (jsonPath(wire, "payload.ka_compact_jwt") as JsonValue.StringValue).value
            val payload = Json.parse(Encoding.decodeBase64Url(compact.split('.')[1]).toString(StandardCharsets.UTF_8))
            val keys = jsonPath(payload, "attested_keys") as JsonValue.Array
            return JsonValue.NumberValue(keys.values.size.toString())
        }
    }
}

private fun jsonPath(root: JsonValue, path: String): JsonValue {
    var current = root
    path.split('.').forEach { segment ->
        val match = Regex("^([^\\[]+)(?:\\[([0-9]+)])?$").matchEntire(segment) ?: error("invalid JSON path")
        current = (current as JsonValue.Object).fields[match.groupValues[1]] ?: error("missing JSON path")
        if (match.groupValues[2].isNotEmpty()) current = (current as JsonValue.Array).values[match.groupValues[2].toInt()]
    }
    return current
}

private fun yamlValues(path: Path): Map<String, JsonValue> {
    val result = linkedMapOf<String, JsonValue>()
    val stack = mutableListOf<Pair<Int, String>>()
    val listIndex = mutableMapOf<String, Int>()
    Files.readAllLines(path, StandardCharsets.UTF_8).forEach { raw ->
        val uncommented = raw.substringBefore(" #").trimEnd()
        if (uncommented.isBlank() || uncommented.trimStart().startsWith('#')) return@forEach
        val indent = uncommented.indexOfFirst { !it.isWhitespace() }.coerceAtLeast(0)
        val text = uncommented.trimStart()
        while (stack.isNotEmpty() && stack.last().first >= indent) stack.removeLast()
        val parent = stack.joinToString(".") { it.second }
        if (text.startsWith("- ")) {
            val index = listIndex.getOrDefault(parent, 0)
            result["$parent[$index]"] = yamlScalar(text.removePrefix("- "))
            listIndex[parent] = index + 1
        } else {
            val separator = text.indexOf(':')
            if (separator <= 0) return@forEach
            val key = text.substring(0, separator)
            val value = text.substring(separator + 1).trim()
            val full = if (parent.isEmpty()) key else "$parent.$key"
            if (value.isEmpty()) stack += indent to key else result[full] = yamlScalar(value)
        }
    }
    // The list of contract rows has stable schema keys but not stable ordinal as an observation path.
    val contract = Files.readAllLines(path).let { lines ->
        val start = lines.indexOfFirst { it.trim() == "g1_contract_artifacts:" }
        lines.drop(start + 1).chunked(3).firstOrNull { chunk -> chunk.any { it.contains("contract_id: CTR-025") } }
    }
    if (contract != null) {
        val disposition = contract.firstOrNull { it.contains("execution_disposition:") }?.substringAfter(':')?.trim()
        if (disposition != null) {
            result["contract_binding.g1_contract_artifacts.CTR-025.execution_disposition"] = yamlScalar(disposition)
        }
    }
    return result
}

private fun yamlScalar(raw: String): JsonValue {
    val value = raw.removeSurrounding("\"").removeSurrounding("'")
    return when {
        value == "true" -> JsonValue.BooleanValue(true)
        value == "false" -> JsonValue.BooleanValue(false)
        value.matches(Regex("^-?[0-9]+$")) -> JsonValue.NumberValue(value)
        else -> JsonValue.StringValue(value)
    }
}
