package bg.openwallet.services.catalogue

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.time.Instant

const val AGE_AT_LEAST_18_PROFILE = "bg.openwallet.zkp.age-over-18.mdoc"
const val AGE_AT_LEAST_18_VERSION = 1

enum class ProofAssuranceState { EXPERIMENTAL, REVIEWED, APPROVED, DEPRECATED, BLOCKED }
enum class ProofReleaseMode { ZKP_DISABLED, ZKP_PREFERRED, ZKP_REQUIRED }
enum class ProofPlatform { ANDROID, JVM }

data class ProofDeploymentContext(val platform: ProofPlatform, val buildSha256: String, val sdk: Int, val abi: String)

class ProofProfileDocuments(definition: ByteArray, state: ByteArray, deployment: ByteArray) {
    private val definitionBytes = definition.copyOf()
    private val stateBytes = state.copyOf()
    private val deploymentBytes = deployment.copyOf()
    fun definition() = definitionBytes.copyOf()
    fun state() = stateBytes.copyOf()
    fun deployment() = deploymentBytes.copyOf()

    fun indexBinding(): ObjectNode = catalogueJson.createObjectNode()
        .put("definition_sha256", catalogueSha256(definitionBytes))
        .put("state_sha256", catalogueSha256(stateBytes))
        .put("deployment_sha256", catalogueSha256(deploymentBytes))
}

/** Builds unsigned exact JCS artifacts for inclusion in the existing release-bound index. */
object ProofProfileRegistry {
    private const val SYSTEM_VERSION = "longfellow-zk-v0.9/circuits-v7"
    private const val PARAMETER_SET = "v7-rate7-cols132"
    private const val TRANSCRIPT_DOMAIN = "BGOW_AGE_AT_LEAST_18_OPENID4VP_V1"

    fun definition(
        circuitSha256: String,
        verifierSha256: String,
        schemaSha256: String,
        issuerTrustSha256: String,
    ): ByteArray {
        require(listOf(circuitSha256, verifierSha256, schemaSha256, issuerTrustSha256).all(hexDigest::matches))
        val definition = identity("ProfileDefinition").put("name", "AgeAtLeast18V1")
        definition.putObject("statement").put("semantic_id", "age-at-least-18")
            .put("kind", "ISSUER_DERIVED").put("operator", "equals").put("parameter", true)
        definition.putObject("credential").put("format", "mso_mdoc").put("type", "eu.europa.ec.av.1")
            .put("namespace", "eu.europa.ec.av.1").put("claim", "age_over_18")
            .put("schema_sha256", schemaSha256).put("issuer_trust_sha256", issuerTrustSha256)
        val inputs = definition.putObject("inputs").put("encoding", "RFC8949-deterministic-CBOR-arrays")
        inputs.putArray("public_order").add("profile_ref").add("request_transcript").add("issuer_key").add("trusted_time")
        inputs.putArray("private_order").add("credential").add("issuer_signature").add("holder_binding_evidence")
        definition.putObject("cryptography").put("specification", "draft-google-cfrg-libzk-02")
            .put("proof_system", "longfellow-libzk-v1").put("proof_system_version", SYSTEM_VERSION)
            .put("parameter_set", PARAMETER_SET).put("rate", 7).put("columns", 132)
            .put("estimated_security_bits", 109).put("digest_algorithm", "SHA-256")
            .put("circuit_sha256", circuitSha256).put("verifier_sha256", verifierSha256)
            .put("setup_provenance", "transparent-no-SRS").put("wire_encoding", "longfellow-libzk-v0.9-native-octets")
        val transcript = definition.putObject("transcript").put("domain_separation_tag", TRANSCRIPT_DOMAIN)
            .put("construction", "SHA-256 of deterministic CBOR array")
        transcript.putArray("input_order").add("domain_separation_tag").add("authenticated_request_sha256")
            .add("nonce").add("domain_or_origin").add("audience").add("session_transcript")
        definition.putObject("limitations").put("holder_binding", "EXPERIMENTAL_NOT_APPROVED")
            .put("status", "NOT_EVALUATED_SYNTHETIC_ONLY").put("overall", "NON_PRODUCTION")
            .putArray("linkable_public_metadata").add("issuer_key").add("issuer_cohort")
        return jcs(definition)
    }

    fun state(
        definitionSha256: String,
        lifecycle: ProofAssuranceState,
        effectiveFrom: Instant,
        effectiveUntil: Instant,
        previousStateSha256: String?,
        cryptographyReview: String,
        privacyReview: String,
        conformanceSha256: String,
    ): ByteArray {
        require(effectiveFrom < effectiveUntil && hexDigest.matches(definitionSha256) &&
            hexDigest.matches(conformanceSha256) && (previousStateSha256 == null || hexDigest.matches(previousStateSha256)))
        require(cryptographyReview.isNotBlank() && privacyReview.isNotBlank())
        val state = identity("ProfileState").put("definition_sha256", definitionSha256)
            .put("lifecycle", lifecycle.name).put("effective_from", effectiveFrom.toString())
            .put("effective_until", effectiveUntil.toString()).put("cryptography_review", cryptographyReview)
            .put("privacy_review", privacyReview).put("conformance_sha256", conformanceSha256)
        if (previousStateSha256 == null) state.putNull("previous_state_sha256") else state.put("previous_state_sha256", previousStateSha256)
        return jcs(state)
    }

    fun deployment(
        definitionSha256: String,
        stateSha256: String,
        mode: ProofReleaseMode,
        contexts: List<ProofDeploymentContext>,
        buildProvenanceSha256: String,
    ): ByteArray {
        require(listOf(definitionSha256, stateSha256, buildProvenanceSha256).all(hexDigest::matches))
        require(contexts.size <= 32 && contexts.distinct().size == contexts.size)
        require(contexts.all { hexDigest.matches(it.buildSha256) && it.sdk > 0 && opaqueId.matches(it.abi) &&
            (it.platform != ProofPlatform.ANDROID || it.sdk >= 29) })
        if (mode != ProofReleaseMode.ZKP_DISABLED) require(contexts.map { it.platform }.toSet() == ProofPlatform.entries.toSet())
        val deployment = identity("ProfileDeploymentPolicy").put("definition_sha256", definitionSha256)
            .put("state_sha256", stateSha256).put("execution_overlay", FULL_OVERLAY)
            .put("mode", mode.name).put("build_provenance_sha256", buildProvenanceSha256)
        val allowlist = deployment.putArray("allowed_builds")
        contexts.sortedWith(compareBy({ it.platform.name }, { it.buildSha256 }, { it.sdk }, { it.abi })).forEach {
            allowlist.addObject().put("platform", it.platform.name).put("build_sha256", it.buildSha256)
                .put("sdk", it.sdk).put("abi", it.abi)
        }
        deployment.putObject("limits").put("max_request_bytes", 65536).put("max_proof_bytes", 1048576)
            .put("prover_peak_bytes", 536870912).put("prover_time_ms", 30000)
            .put("verifier_peak_bytes", 268435456).put("verifier_time_ms", 10000)
        return jcs(deployment)
    }

    internal fun verify(
        binding: ObjectNode,
        documents: ProofProfileDocuments,
    ): VerifiedAgeProofProfile {
        binding.fields("definition_sha256", "state_sha256", "deployment_sha256")
        val definitionBytes = documents.definition()
        val stateBytes = documents.state()
        val deploymentBytes = documents.deployment()
        val definitionDigest = binding.string("definition_sha256")
        val stateDigest = binding.string("state_sha256")
        requireCatalogueDigest(definitionBytes, definitionDigest)
        requireCatalogueDigest(stateBytes, stateDigest)
        requireCatalogueDigest(deploymentBytes, binding.string("deployment_sha256"))

        val definition = exactCatalogueObject(definitionBytes)
        val crypto = definition.path("cryptography")
        val credential = definition.path("credential")
        val circuit = crypto.string("circuit_sha256")
        val verifier = crypto.string("verifier_sha256")
        val state = exactCatalogueObject(stateBytes)
        val deployment = exactCatalogueObject(deploymentBytes)
        if (state.string("definition_sha256") != definitionDigest ||
            deployment.string("definition_sha256") != definitionDigest ||
            deployment.string("state_sha256") != stateDigest) refuse(CatalogueReason.CONFLICT)
        val previous = state["previous_state_sha256"]?.takeUnless { it.isNull }?.let {
            state.string("previous_state_sha256")
        }
        val lifecycle = enumValue<ProofAssuranceState>(state.string("lifecycle"))
        val from = state.instant("effective_from")
        val until = state.instant("effective_until")
        val mode = enumValue<ProofReleaseMode>(deployment.string("mode"))
        val contexts = deployment.path("allowed_builds").let { rows ->
            if (!rows.isArray || rows.size() > 32) refuse(CatalogueReason.INVALID_DOCUMENT)
            (0 until rows.size()).map { context(rows[it]) }
        }
        try {
            if (!definition(circuit, verifier, credential.string("schema_sha256"), credential.string("issuer_trust_sha256"))
                    .contentEquals(definitionBytes)) refuse(CatalogueReason.UNKNOWN)
            if (!state(definitionDigest, lifecycle, from, until, previous, state.string("cryptography_review"),
                    state.string("privacy_review"), state.string("conformance_sha256")).contentEquals(stateBytes) ||
                !deployment(definitionDigest, stateDigest, mode, contexts, deployment.string("build_provenance_sha256"))
                    .contentEquals(deploymentBytes)) refuse(CatalogueReason.INVALID_DOCUMENT)
        } catch (_: IllegalArgumentException) {
            refuse(CatalogueReason.INVALID_DOCUMENT)
        }
        return VerifiedAgeProofProfile(definitionDigest, stateDigest, previous, lifecycle, from, until, mode, circuit,
            verifier, SYSTEM_VERSION, PARAMETER_SET, contexts.toSet())
    }

    private fun context(row: JsonNode): ProofDeploymentContext {
        val sdk = row.path("sdk")
        if (!sdk.isIntegralNumber || !sdk.canConvertToInt()) refuse(CatalogueReason.INVALID_DOCUMENT)
        return ProofDeploymentContext(enumValue<ProofPlatform>(row.string("platform")), row.string("build_sha256"),
            sdk.asInt(), row.string("abi"))
    }

    private inline fun <reified T : Enum<T>> enumValue(name: String): T =
        enumValues<T>().firstOrNull { it.name == name } ?: refuse(CatalogueReason.UNKNOWN)

    private fun identity(kind: String): ObjectNode = catalogueJson.createObjectNode()
        .put("kind", kind).put("profile_id", AGE_AT_LEAST_18_PROFILE).put("version", AGE_AT_LEAST_18_VERSION)

    private fun jcs(node: ObjectNode): ByteArray = JsonCanonicalizer(catalogueJson.writeValueAsBytes(node)).encodedUTF8
}

data class AgeProofSelection(
    val profileId: String,
    val version: Int,
    val circuitSha256: String,
    val verifierSha256: String,
    val proofSystemVersion: String,
    val parameterSet: String,
    val context: ProofDeploymentContext,
)

class VerifiedAgeProofProfile internal constructor(
    val definitionSha256: String,
    val stateSha256: String,
    internal val previousStateSha256: String?,
    val lifecycle: ProofAssuranceState,
    val effectiveFrom: Instant,
    val effectiveUntil: Instant,
    val mode: ProofReleaseMode,
    val circuitSha256: String,
    val verifierSha256: String,
    val proofSystemVersion: String,
    val parameterSet: String,
    private val contexts: Set<ProofDeploymentContext>,
) {
    internal fun requireUse(now: Instant, selected: AgeProofSelection): VerifiedAgeProofProfile {
        if (lifecycle == ProofAssuranceState.BLOCKED || lifecycle == ProofAssuranceState.DEPRECATED ||
            mode == ProofReleaseMode.ZKP_DISABLED) refuse(CatalogueReason.PROFILE_BLOCKED)
        if (now < effectiveFrom) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
        if (now >= effectiveUntil) refuse(CatalogueReason.EXPIRED)
        if (selected.profileId != AGE_AT_LEAST_18_PROFILE || selected.version != AGE_AT_LEAST_18_VERSION ||
            selected.circuitSha256 != circuitSha256 || selected.verifierSha256 != verifierSha256 ||
            selected.proofSystemVersion != proofSystemVersion || selected.parameterSet != parameterSet ||
            selected.context !in contexts) refuse(CatalogueReason.UNKNOWN)
        return this
    }
}
