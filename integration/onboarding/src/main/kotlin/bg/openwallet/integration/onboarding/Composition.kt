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
    SELECTED_PROFILE_UNKNOWN,
    EFFECTIVE_REGISTRY_DRIFT,
    MANIFEST_ACTIVATION_DRIFT,
}

/**
 * Build-and-deployment component-manifest selection. This is the topology the
 * repository ships, and it is deliberately independent of the scenario profile:
 * admitting a component into the selected topology never makes a scenario seam
 * callable, and a scenario keeps its own disabled-boundary inventory.
 */
enum class CompositionSelection(val profileId: String, val executionOverlay: String) {
    SYNTHETIC_E2E_V1("onboarding-synthetic-v1", "SYNTHETIC_E2E_V1"),
    SYNTHETIC_FULL_V1("synthetic-full-v1", "SYNTHETIC_FULL_V1");

    companion object {
        fun fromWire(value: String): CompositionSelection = entries.singleOrNull { it.profileId == value }
            ?: throw CompositionRejection(CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN)
    }
}

class CompositionRejection(val reason: CompositionRejectionReason) :
    RuntimeException("onboarding composition rejected: ${reason.name}")

data class ComponentBinding(val componentId: String, val composeProfile: String, val profileSha256: String)
data class ManifestBinding(
    val componentId: String,
    val componentManifest: String,
    val manifestSha256: String,
    val expectedActivation: String,
)
data class ResultBinding(val expectedResults: String, val expectedResultsSha256: String)

/** One row of the effective component registry, derived from canonical inputs. */
internal data class RegistryRow(val path: String, val activation: String)

/**
 * Independent derivation of the effective component registry from the canonical
 * parent registry and the FULL delta. The activation of a component is decided
 * here, never by the component manifest's own `execution_overlays`.
 */
internal object EffectiveRegistry {
    private const val PARENT = "baseline/test-profiles/onboarding-synthetic-v1.yaml"
    private const val FULL_DELTA = "baseline/test-profiles/synthetic-full-v1.yaml"

    fun derive(repositoryRoot: Path, selection: CompositionSelection): Map<String, RegistryRow> {
        val parent = rows(lines(repositoryRoot, PARENT), "component_manifest_registry:")
        if (parent.size != 38 || parent.values.count { it.activation == "ACTIVE" } != 29) drift()
        if (selection == CompositionSelection.SYNTHETIC_E2E_V1) return parent
        val delta = lines(repositoryRoot, FULL_DELTA)
        val merged = parent.toMutableMap()
        rows(delta, "activation_overrides:").forEach { (componentId, row) ->
            val inherited = merged[componentId] ?: drift()
            if (inherited.path != row.path || inherited.activation == row.activation) drift()
            merged[componentId] = row
        }
        rows(delta, "added_components:").forEach { (componentId, row) ->
            if (merged.put(componentId, row) != null) drift()
        }
        val declaredActive = scalars(delta, "ACTIVE:")
        val declaredInactive = scalars(delta, "INACTIVE:")
        val derivedActive = merged.filterValues { it.activation == "ACTIVE" }.keys.sorted()
        val derivedInactive = merged.filterValues { it.activation == "INACTIVE" }.keys.sorted()
        if (derivedActive != declaredActive || derivedInactive != declaredInactive) drift()
        if (merged.size != cardinality(delta, "total") ||
            derivedActive.size != cardinality(delta, "active") ||
            derivedInactive.size != cardinality(delta, "inactive")
        ) {
            drift()
        }
        return merged
    }

    private fun lines(repositoryRoot: Path, relative: String): List<String> {
        val path = repositoryRoot.resolve(relative).normalize()
        if (!path.startsWith(repositoryRoot) || !Files.isRegularFile(path)) drift()
        return Files.readAllLines(path)
    }

    private fun section(source: List<String>, key: String): List<String> {
        val start = source.indexOfFirst { it.trim() == key }
        if (start < 0) drift()
        val indent = source[start].indexOfFirst { !it.isWhitespace() }
        return source.drop(start + 1).takeWhile { line ->
            line.isBlank() || line.indexOfFirst { !it.isWhitespace() } > indent
        }
    }

    private fun rows(source: List<String>, key: String): MutableMap<String, RegistryRow> {
        val body = section(source, key)
        val result = linkedMapOf<String, RegistryRow>()
        var componentId: String? = null
        var path: String? = null
        body.forEach { line ->
            val text = line.trim()
            when {
                text.startsWith("- component_id:") -> {
                    if (componentId != null) drift()
                    componentId = text.substringAfter(':').trim()
                    path = null
                }
                text.startsWith("path:") -> path = text.substringAfter(':').trim()
                text.startsWith("activation:") -> {
                    val id = componentId ?: drift()
                    val declaredPath = path ?: drift()
                    val activation = text.substringAfter(':').trim()
                    if (activation != "ACTIVE" && activation != "INACTIVE") drift()
                    if (result.put(id, RegistryRow(declaredPath, activation)) != null) drift()
                    componentId = null
                    path = null
                }
            }
        }
        if (componentId != null || result.isEmpty()) drift()
        return result
    }

    private fun scalars(source: List<String>, key: String): List<String> =
        section(source, key).filter { it.isNotBlank() }.map { line ->
            val text = line.trim()
            if (!text.startsWith("- ")) drift()
            text.removePrefix("- ")
        }

    private fun cardinality(source: List<String>, key: String): Int =
        section(source, "effective_cardinality:").first { it.trim().startsWith("$key:") }
            .substringAfter(':').trim().toIntOrNull() ?: drift()

    private fun drift(): Nothing = throw CompositionRejection(CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT)
}

class OnboardingComposition private constructor(
    val selection: CompositionSelection,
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
        val registry = EffectiveRegistry.derive(normalizedRoot, selection)
        manifestBindings.forEach { binding ->
            val manifest = resolveRegular(normalizedRoot, binding.componentManifest)
            if (sha256(Files.readAllBytes(manifest)) != binding.manifestSha256 ||
                componentId(manifest) != binding.componentId
            ) rejectBinding()
            // Verified bytes are necessary but never sufficient: the activation
            // authority is the independently derived effective registry, not the
            // digest and not the manifest's self-declared execution_overlays.
            val row = registry[binding.componentId]
            if (row == null || row.path != binding.componentManifest || row.activation != binding.expectedActivation) {
                throw CompositionRejection(CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT)
            }
            if (!activationShapeMatches(manifest, row.activation)) {
                throw CompositionRejection(CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT)
            }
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

    private fun activationShapeMatches(manifest: Path, activation: String): Boolean = try {
        val root = JSON.readTree(Files.readAllBytes(manifest))
        val overlayNode = root["execution_overlays"]
        val overlays = (0 until overlayNode.size()).map { index -> overlayNode[index].asString() }
        val locks = root["implementation_locks"].size()
        root["profile_id"].asString() == selection.profileId && when (activation) {
            "ACTIVE" -> overlays == listOf(selection.executionOverlay) && locks > 0
            else -> overlays.isEmpty() && locks == 0
        }
    } catch (_: Exception) {
        false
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
        // One selected manifest binding per admitted selection. The parent
        // E2E-selected activation stays exact, so an E2E-selected set still
        // validates. The manifest digest is deliberately not compared here: it
        // is verified against the repository bytes below and pinned
        // independently in the scenario test, which keeps the activation oracle
        // reachable instead of unfalsifiable behind a code-literal digest.
        private const val UNPINNED_DIGEST = ""
        private val EXPECTED_MANIFESTS = mapOf(
            CompositionSelection.SYNTHETIC_E2E_V1 to listOf(
                ManifestBinding(
                    "SVC-CATALOG",
                    "services/catalogue/COMPONENT.yaml",
                    UNPINNED_DIGEST,
                    "INACTIVE",
                ),
            ),
            CompositionSelection.SYNTHETIC_FULL_V1 to listOf(
                ManifestBinding(
                    "SVC-CATALOG",
                    "services/catalogue/COMPONENT.yaml",
                    UNPINNED_DIGEST,
                    "ACTIVE",
                ),
            ),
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
            val selection = CompositionSelection.fromWire(root.exactText("selected_profile_id"))
            val manifests = root.exactArray("manifest_bindings").map { row ->
                ManifestBinding(
                    row.exactText("component_id"),
                    row.exactText("component_manifest"),
                    row.exactText("manifest_sha256"),
                    row.exactText("expected_activation"),
                )
            }
            if (components != EXPECTED_COMPONENTS ||
                manifests.map { binding -> binding.copy(manifestSha256 = UNPINNED_DIGEST) } !=
                EXPECTED_MANIFESTS.getValue(selection) ||
                manifests.any { binding -> !binding.manifestSha256.matches(Regex("^[0-9a-f]{64}$")) }
            ) {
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
                selection, components, manifests, disabled, fallbacks, loaHigh, outcome,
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
