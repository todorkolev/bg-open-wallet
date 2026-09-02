package bg.openwallet.integration.presentationproximity

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

enum class CompositionRejectionReason {
    NOT_CANONICAL,
    WRONG_PROFILE,
    COMPONENT_SET_DRIFT,
    COMPONENT_BINDING_INVALID,
    DISABLED_BOUNDARY_DRIFT,
    FALLBACK_ADMITTED,
    TRANSPORT_BOUNDARY_DRIFT,
    RESULT_BINDING_INVALID,
}

class CompositionRejected(val reason: CompositionRejectionReason) : RuntimeException(reason.name)

data class ComponentBinding(val componentId: String, val composeProfile: String, val profileSha256: String)

class ProximityPresentationComposition private constructor(
    val components: List<ComponentBinding>,
    val disabledBoundaries: Set<String>,
    val networkSockets: Int,
    private val expectedResults: String,
    private val expectedResultsSha256: String,
) {
    fun verifyRepositoryBindings(repositoryRoot: Path) {
        val root = repositoryRoot.toAbsolutePath().normalize()
        components.forEach { binding ->
            val compose = root.resolve(binding.composeProfile).normalize()
            if (!compose.startsWith(root) || !Files.isRegularFile(compose) || sha256(Files.readAllBytes(compose)) != binding.profileSha256) {
                reject(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
            val manifest = compose.parent.resolve("COMPONENT.yaml")
            if (!Files.isRegularFile(manifest) || componentId(manifest) != binding.componentId) {
                reject(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
        }
        val results = root.resolve(expectedResults).normalize()
        if (!results.startsWith(root) || !Files.isRegularFile(results) ||
            sha256(Files.readAllBytes(results)) != expectedResultsSha256
        ) reject(CompositionRejectionReason.RESULT_BINDING_INVALID)
    }

    companion object {
        private const val PROFILE = "synthetic-proximity-presentation-e2e-v1"
        private val EXPECTED_COMPONENTS = listOf(
            ComponentBinding("SVC-WP", "services/wallet-provider/compose.yaml", "83d7f256fd86704adcedecc40ff6184f5319d0e99f6e394264957df6845f66e1"),
            ComponentBinding("SVC-PID", "services/pid-provider/compose.yaml", "20c40427ce742d21c0ef60576917b880f428a62b2197fa71ed08642555c337dc"),
            ComponentBinding("SVC-STATUS", "services/status-service/compose.yaml", "de99f085486966637d657ba5c3f622ba8651943a5405a5698e0fd8a2015ee002"),
            ComponentBinding("SVC-TRUST", "services/trust-publication/compose.yaml", "cee8a1961b085b8d879fa0578d1b6d4ba27622504fee478597d3e97e80f8aee9"),
            ComponentBinding("SVC-VERIFIER", "services/verifier/compose.yaml", "de74741f7a3435b40f6fde93df60e8c46bb37e6299f8da715bfaa2a2dcdae590"),
            ComponentBinding("APP-AND", "apps/android-wallet/compose.yaml", "dd54a8cac5e6607b157cc2498cbf60aa9886a5623fefca346e29a362cd5c22df"),
            ComponentBinding("ADP-RP-ACCESS-CA", "adapters/rp-access-ca/compose.yaml", "a3ffbf01b35705e6760ac7ec7f49e7c23edebdee1ee16f57398777b4c3a126dd"),
        )
        private val EXPECTED_DISABLED = setOf(
            "WALLET_TO_WALLET", "REMOTE_MDOC_DOWNGRADE", "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL",
            "NFC", "WIFI_AWARE", "BLE_L2CAP",
        )
        private const val RESULTS = "integration/presentation/proximity/proximity-presentation-expected-results-v1.jcs.json"
        private const val RESULTS_SHA256 = "6774fe277bf9c6990f66905a131cccdd21281b7700cabf6dd545d96f698d5bc3"

        fun load(path: Path): ProximityPresentationComposition {
            val bytes = Files.readAllBytes(path)
            val root = runCatching { JSON.readTree(bytes) }.getOrNull() ?: reject(CompositionRejectionReason.NOT_CANONICAL)
            val canonical = runCatching { JsonCanonicalizer(bytes).encodedUTF8 }.getOrNull()
            if (canonical == null || !canonical.contentEquals(bytes)) reject(CompositionRejectionReason.NOT_CANONICAL)
            if (root.text("profile_id") != PROFILE || root.long("schema_version") != 1L) {
                reject(CompositionRejectionReason.WRONG_PROFILE)
            }
            val components = root.array("component_bindings").map { row ->
                ComponentBinding(row.text("component_id"), row.text("compose_profile"), row.text("profile_sha256"))
            }
            if (components != EXPECTED_COMPONENTS) reject(CompositionRejectionReason.COMPONENT_SET_DRIFT)
            val disabled = root.array("disabled_boundaries").map { it.takeIf(JsonNode::isString)?.asString() ?: invalid() }
            if (disabled.size != disabled.toSet().size || disabled.toSet() != EXPECTED_DISABLED) {
                reject(CompositionRejectionReason.DISABLED_BOUNDARY_DRIFT)
            }
            if (root.array("admitted_fallbacks").isNotEmpty()) reject(CompositionRejectionReason.FALLBACK_ADMITTED)
            val issuer = root["reader_auth_issuer"]?.takeIf(JsonNode::isObject) ?: invalid()
            if (issuer.text("component_binding") != "ADP-RP-ACCESS-CA" ||
                issuer.text("wallet_accepted_chain") != "APP_AND_READER_AUTH_TEST_ISSUER" ||
                issuer.text("reason") != "FIXED_WALLET_REQUIRES_CN_RP_ACCESS_CA_V1"
            ) reject(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            val transport = root["transport_boundary"]?.takeIf(JsonNode::isObject) ?: invalid()
            val sockets = transport.long("network_sockets").toInt()
            if (sockets != 0 || transport.text("packet_oracle") != "PROC_SELF_FD_SOCKET_INODES" ||
                transport.text("presentation_execution") != "LOCAL_QR_BLE_GATT"
            ) reject(CompositionRejectionReason.TRANSPORT_BOUNDARY_DRIFT)
            val results = root["integration_results"]?.takeIf(JsonNode::isObject) ?: invalid()
            if (results.text("expected_results") != RESULTS || results.text("expected_results_sha256") != RESULTS_SHA256) {
                reject(CompositionRejectionReason.RESULT_BINDING_INVALID)
            }
            return ProximityPresentationComposition(components, disabled.toSet(), sockets, RESULTS, RESULTS_SHA256)
        }

        private val JSON = ObjectMapper()
        private fun componentId(path: Path): String = runCatching { JSON.readTree(Files.readAllBytes(path))["component_id"].asString() }
            .getOrElse { reject(CompositionRejectionReason.COMPONENT_BINDING_INVALID) }
        private fun JsonNode.text(name: String): String = this[name]?.takeIf(JsonNode::isString)?.asString() ?: invalid()
        private fun JsonNode.long(name: String): Long = this[name]?.takeIf(JsonNode::isIntegralNumber)?.asLong() ?: invalid()
        private fun JsonNode.array(name: String): List<JsonNode> = this[name]?.takeIf(JsonNode::isArray)?.toList() ?: invalid()
        private fun invalid(): Nothing = reject(CompositionRejectionReason.NOT_CANONICAL)
        private fun reject(reason: CompositionRejectionReason): Nothing = throw CompositionRejected(reason)
        private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
