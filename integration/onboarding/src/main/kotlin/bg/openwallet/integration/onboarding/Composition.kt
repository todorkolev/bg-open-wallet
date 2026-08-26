package bg.openwallet.integration.onboarding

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
    DOCKER_SOCKET_ADMITTED,
    LOA_HIGH_ADMITTED,
    SYNTHETIC_OUTCOME_MISSING,
    TRANSPORT_BOUNDARY_DRIFT,
    RESULT_BINDING_INVALID,
}

class CompositionRejection(val reason: CompositionRejectionReason) :
    RuntimeException("onboarding composition rejected: ${reason.name}")

data class ComponentBinding(val componentId: String, val composeProfile: String, val profileSha256: String)
data class ManifestBinding(val componentId: String, val componentManifest: String, val manifestSha256: String)
data class ResultBinding(val expectedResults: String, val expectedResultsSha256: String)

class OnboardingComposition private constructor(
    val componentBindings: List<ComponentBinding>,
    val manifestBindings: List<ManifestBinding>,
    val disabledBoundaries: Set<String>,
    val admittedFallbacks: Set<String>,
    val loaHighClaims: Set<String>,
    val syntheticOutcome: String,
    val transportImplementation: String,
    val transportMutualTls: String,
    val networkSockets: Int,
    val resultBinding: ResultBinding,
) {
    fun verifyRepositoryBindings(repositoryRoot: Path) {
        val normalizedRoot = repositoryRoot.toAbsolutePath().normalize()
        componentBindings.forEach { binding ->
            val compose = resolveRegular(normalizedRoot, binding.composeProfile)
            if (sha256(Files.readAllBytes(compose)) != binding.profileSha256) rejectBinding()
            val manifest = compose.parent.resolve("COMPONENT.yaml")
            if (!Files.isRegularFile(manifest) || componentId(manifest) != binding.componentId) rejectBinding()
        }
        manifestBindings.forEach { binding ->
            val manifest = resolveRegular(normalizedRoot, binding.componentManifest)
            if (sha256(Files.readAllBytes(manifest)) != binding.manifestSha256 ||
                componentId(manifest) != binding.componentId
            ) rejectBinding()
        }
        val results = resolveRegular(normalizedRoot, resultBinding.expectedResults)
        if (sha256(Files.readAllBytes(results)) != resultBinding.expectedResultsSha256) {
            throw CompositionRejection(CompositionRejectionReason.RESULT_BINDING_INVALID)
        }
    }

    private fun resolveRegular(root: Path, relative: String): Path {
        val resolved = root.resolve(relative).normalize()
        if (!resolved.startsWith(root) || !Files.isRegularFile(resolved)) rejectBinding()
        return resolved
    }

    private fun componentId(path: Path): String = try {
        JSON.readTree(Files.readAllBytes(path))["component_id"].asString()
    } catch (_: Exception) {
        rejectBinding()
    }

    private fun rejectBinding(): Nothing = throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)

    companion object {
        private val JSON = ObjectMapper()
        private const val PROFILE = "onboarding-synthetic-v1"
        private const val OUTCOME = "SYNTHETIC_ONLY"
        private const val TRANSPORT = "PINNED_NGINX_OPENSSL3_PKCS11_PROVIDER_SYNTHETIC_EDGE_PROFILE"
        private const val MTLS = "SPIFFE_X509_SVID_MTLS"
        private val EXPECTED_RESULTS = ResultBinding(
            "integration/onboarding/onboarding-expected-results-v1.jcs.json",
            "7b0b9bc1d254d09170cd11791a14622b3f1891a12024ea1ab922cca27add4237",
        )
        private val EXPECTED_COMPONENTS = listOf(
            ComponentBinding("SVC-WP", "services/wallet-provider/compose.yaml", "83d7f256fd86704adcedecc40ff6184f5319d0e99f6e394264957df6845f66e1"),
            ComponentBinding("SVC-PID", "services/pid-provider/compose.yaml", "20c40427ce742d21c0ef60576917b880f428a62b2197fa71ed08642555c337dc"),
            ComponentBinding("SVC-ATTEST", "services/attestation-provider/compose.yaml", "8c4e1c1e1914605607c01e006ce4e97a3aaf91acff8e29cfe75c3e46cc91698e"),
            ComponentBinding("SVC-STATUS", "services/status-service/compose.yaml", "de99f085486966637d657ba5c3f622ba8651943a5405a5698e0fd8a2015ee002"),
        )
        private val EXPECTED_MANIFESTS = listOf(
            ManifestBinding("SVC-CATALOG", "services/catalogue/COMPONENT.yaml", "83dfcb473edbb8d0c8096e6a9568db9eaafbb1b7bcb259f1b52c9853a50752c5")
        )
        private val EXPECTED_DISABLED = setOf(
            "ADP-MATCH",
            "REAL_AUTHENTIC_SOURCE_PROVIDER",
            "REAL_IDENTITY_PROOFING_PROVIDER",
            "SVC-CATALOG",
            "WUS",
        )

        fun load(path: Path): OnboardingComposition {
            val bytes = Files.readAllBytes(path)
            val root = try { JSON.readTree(bytes) } catch (_: Exception) { null }
                ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
            val canonical = try { JsonCanonicalizer(bytes).encodedUTF8 } catch (_: Exception) { null }
            if (canonical == null || !canonical.contentEquals(bytes)) {
                throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
            }
            if (root.exactText("profile_id") != PROFILE || root.exactLong("schema_version") != 1L) {
                throw CompositionRejection(CompositionRejectionReason.WRONG_PROFILE)
            }
            val components = root.exactArray("component_bindings").map { row ->
                ComponentBinding(row.exactText("component_id"), row.exactText("compose_profile"), row.exactText("profile_sha256"))
            }
            val manifests = root.exactArray("manifest_bindings").map { row ->
                ManifestBinding(row.exactText("component_id"), row.exactText("component_manifest"), row.exactText("manifest_sha256"))
            }
            if (components != EXPECTED_COMPONENTS || manifests != EXPECTED_MANIFESTS) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_SET_DRIFT)
            }
            val disabled = root.exactStrings("disabled_boundaries")
            if (disabled != EXPECTED_DISABLED) throw CompositionRejection(CompositionRejectionReason.DISABLED_BOUNDARY_DRIFT)
            val fallbacks = root.exactStrings("admitted_fallbacks")
            if (fallbacks.isNotEmpty()) throw CompositionRejection(CompositionRejectionReason.FALLBACK_ADMITTED)
            if (root.exactBoolean("workload_docker_socket")) {
                throw CompositionRejection(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED)
            }
            val loaHigh = root.exactStrings("loa_high_claims")
            if (loaHigh.isNotEmpty()) throw CompositionRejection(CompositionRejectionReason.LOA_HIGH_ADMITTED)
            val outcome = root.exactText("synthetic_outcome")
            if (outcome != OUTCOME) throw CompositionRejection(CompositionRejectionReason.SYNTHETIC_OUTCOME_MISSING)
            val transport = root.exactObject("transport_boundary")
            val transportImplementation = transport.exactText("implementation")
            val mutualTls = transport.exactText("mutual_tls")
            val sockets = transport.exactLong("network_sockets").toInt()
            if (transportImplementation != TRANSPORT || mutualTls != MTLS || sockets != 0) {
                throw CompositionRejection(CompositionRejectionReason.TRANSPORT_BOUNDARY_DRIFT)
            }
            val results = root.exactObject("integration_results").let {
                ResultBinding(it.exactText("expected_results"), it.exactText("expected_results_sha256"))
            }
            if (results != EXPECTED_RESULTS) throw CompositionRejection(CompositionRejectionReason.RESULT_BINDING_INVALID)
            return OnboardingComposition(
                components, manifests, disabled, fallbacks, loaHigh, outcome,
                transportImplementation, mutualTls, sockets, results,
            )
        }

        private fun JsonNode.exactText(name: String): String = get(name)?.takeIf(JsonNode::isString)?.asString()
            ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        private fun JsonNode.exactLong(name: String): Long = get(name)?.takeIf(JsonNode::isIntegralNumber)?.longValue()
            ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        private fun JsonNode.exactBoolean(name: String): Boolean = get(name)?.takeIf(JsonNode::isBoolean)?.booleanValue()
            ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        private fun JsonNode.exactArray(name: String): List<JsonNode> = get(name)?.takeIf(JsonNode::isArray)?.toList()
            ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        private fun JsonNode.exactObject(name: String): JsonNode = get(name)?.takeIf(JsonNode::isObject)
            ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        private fun JsonNode.exactStrings(name: String): Set<String> = exactArray(name).map { row ->
            row.takeIf(JsonNode::isString)?.asString()
                ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        }.also { values ->
            if (values.size != values.toSet().size) throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
        }.toSet()
        private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
    }
}
