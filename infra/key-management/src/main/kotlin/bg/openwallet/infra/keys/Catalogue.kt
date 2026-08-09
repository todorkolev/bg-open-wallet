package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path

enum class KeyClass(val wireName: String) {
    SYNTHETIC_CA_P256("synthetic_ca_p256"),
    ONLINE_SIGNER_P256("online_signer_p256"),
    ONLINE_C2SP_COSIGNER_ED25519("online_c2sp_cosigner_ed25519"),
    ENVELOPE_AEAD_AES256("envelope_aead_aes256"),
    HMAC_SHA256("hmac_sha256"),
    EPHEMERAL_P256("ephemeral_p256"),
    PER_RECORD_AEAD_AES256("per_record_aead_aes256"),
    NATIVE_IOS_DISTRIBUTION("native_ios_distribution");

    companion object {
        fun fromWire(value: String): KeyClass = entries.singleOrNull { it.wireName == value }
            ?: throw IllegalArgumentException("unknown key class")
    }
}

data class StaticKeyDefinition(
    val keyId: String,
    val purpose: String,
    val keyClass: KeyClass,
    val serviceOwner: String,
    val domain: String,
)

data class PatternKeyDefinition(
    val keyIdPattern: String,
    val purpose: String,
    val keyClass: KeyClass,
    val serviceOwner: String,
    val domains: Set<String>,
    val policy: Map<String, JsonValue>,
) {
    fun matches(logicalKeyId: String): Boolean {
        val open = keyIdPattern.indexOf('{')
        if (open < 0) return logicalKeyId == keyIdPattern
        val close = keyIdPattern.indexOf('}', open + 1)
        if (close < 0 || keyIdPattern.indexOf('{', open + 1) >= 0) return false
        val prefix = keyIdPattern.substring(0, open)
        val suffix = keyIdPattern.substring(close + 1)
        if (!logicalKeyId.startsWith(prefix) || !logicalKeyId.endsWith(suffix)) return false
        val token = logicalKeyId.substring(prefix.length, logicalKeyId.length - suffix.length)
        return token.length in 1..128 && token.all { it.isLetterOrDigit() || it == '_' || it == '-' }
    }
}

data class ArtefactBinding(val artefactId: String, val keyId: String, val operation: String)

class KeyCatalogue private constructor(
    val staticKeys: List<StaticKeyDefinition>,
    val patternKeys: List<PatternKeyDefinition>,
    val supplyChainBinding: ArtefactBinding,
    val negativeOracles: List<String>,
) {
    private val staticById = staticKeys.associateBy { it.keyId }

    fun static(keyId: String): StaticKeyDefinition? = staticById[keyId]

    fun pattern(logicalKeyId: String): PatternKeyDefinition? {
        val matches = patternKeys.filter { it.matches(logicalKeyId) }
        return if (matches.size == 1) matches.single() else null
    }

    init {
        require(staticKeys.size == 45 && staticById.size == 45) { "static catalogue cardinality or uniqueness" }
        require(patternKeys.size == 29 && patternKeys.map { it.keyIdPattern }.toSet().size == 29) {
            "pattern catalogue cardinality or uniqueness"
        }
        require(staticKeys.all { it.domain.isNotBlank() && it.serviceOwner.isNotBlank() && it.purpose.isNotBlank() })
        require(patternKeys.all { it.domains.isNotEmpty() && it.serviceOwner.isNotBlank() && it.purpose.isNotBlank() })
        val supply = staticById["supply-chain-tool-signer"]
        require(supply?.domain == "supply-chain-tooling") { "supply-chain signer domain" }
        require(supplyChainBinding == ArtefactBinding("RELEASE_SUPPLY_CHAIN_TOOL_IMAGE", "supply-chain-tool-signer", "SIGN")) {
            "supply-chain artifact binding"
        }
        require(negativeOracles.size == 33 && negativeOracles.toSet().size == 33) { "negative oracle registry" }
    }

    companion object {
        fun load(path: Path): KeyCatalogue {
            val root = StrictJson.parse(Files.readAllBytes(path)).objectValue()
            val staticKeys = root.members.getValue("key_catalog").arrayValue().values.map { value ->
                val row = value.objectValue()
                StaticKeyDefinition(
                    row.string("key_id"),
                    row.string("purpose"),
                    KeyClass.fromWire(row.string("key_class")),
                    row.string("service_owner"),
                    row.string("domain"),
                )
            }
            val patterns = root.members.getValue("symmetric_and_ephemeral_catalog").arrayValue().values.map { value ->
                val row = value.objectValue()
                val domains = when {
                    "domain" in row.members -> setOf(row.string("domain"))
                    "domains" in row.members -> row.members.getValue("domains").arrayValue().values.map { it.stringValue() }.toSet()
                    else -> emptySet()
                }
                PatternKeyDefinition(
                    row.string("key_id_pattern"),
                    row.string("purpose"),
                    KeyClass.fromWire(row.string("key_class")),
                    row.string("service_owner"),
                    domains,
                    row.members.filterKeys { it !in setOf("key_id_pattern", "purpose", "key_class", "service_owner", "domain", "domains") },
                )
            }
            val bindingRow = root.members.getValue("supply_chain_binding").objectValue()
            val binding = ArtefactBinding(
                bindingRow.string("artefact_id"),
                bindingRow.string("key_id"),
                bindingRow.string("operation"),
            )
            val negatives = root.members.getValue("negative_oracles").arrayValue().values.map { it.stringValue() }
            return KeyCatalogue(staticKeys, patterns, binding, negatives)
        }

        private fun JsonObject.string(name: String): String = members.getValue(name).stringValue()
    }
}
