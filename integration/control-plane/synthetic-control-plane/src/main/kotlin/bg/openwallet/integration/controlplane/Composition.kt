package bg.openwallet.integration.controlplane

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import java.nio.file.Files
import java.nio.file.Path

enum class CompositionRejectionReason {
    NOT_CANONICAL,
    WRONG_PROFILE,
    COMPONENT_SET_DRIFT,
    COMPONENT_BINDING_INVALID,
    STARTUP_CHAIN_DRIFT,
    PKCS11_ALLOWLIST_DRIFT,
    ABSENCE_ALLOWLIST_DRIFT,
    DOCKER_SOCKET_ADMITTED,
}

class CompositionRejection(val reason: CompositionRejectionReason) :
    RuntimeException("control-plane composition rejected: ${reason.name}")

data class ComponentBinding(
    val componentId: String,
    val composeProfile: String,
    val profileSha256: String,
    val readyProbe: String,
)
data class StartupStep(val id: String, val componentId: String, val requires: List<String>, val actions: List<String>)
data class DirectPkcs11Boundary(
    val boundaryId: String,
    val principal: String,
    val tokenScope: String,
    val operations: List<String>,
)

class ControlPlaneComposition private constructor(
    val componentBindings: List<ComponentBinding>,
    val startupChain: List<StartupStep>,
    val directPkcs11Allowlist: List<DirectPkcs11Boundary>,
    val restoreAllowlist: Set<String>,
    val teardownAllowlist: Set<String>,
    val internalEgressAllowlist: Set<String>,
    val externalProcessors: Set<String>,
    val productionClaims: Set<String>,
    val admittedFallbacks: Set<String>,
) {
    fun verifyRepositoryBindings(repositoryRoot: Path) {
        componentBindings.forEach { binding ->
            val profile = repositoryRoot.resolve(binding.composeProfile).normalize()
            if (!profile.startsWith(repositoryRoot) || !Files.isRegularFile(profile)) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
            if (Digests.sha256(Files.readAllBytes(profile)) != binding.profileSha256) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
            val manifest = when {
                binding.composeProfile.startsWith("infra/") ->
                    repositoryRoot.resolve(binding.composeProfile.substringBeforeLast('/') + "/COMPONENT.yaml")
                binding.composeProfile.startsWith("services/") ->
                    repositoryRoot.resolve(binding.composeProfile.substringBeforeLast('/') + "/COMPONENT.yaml")
                else -> throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
            if (!Files.isRegularFile(manifest)) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
            val component = StrictJson.parse(Files.readAllBytes(manifest)) as? JsonObject
                ?: throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            if (component.text("component_id") != binding.componentId) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_BINDING_INVALID)
            }
        }
    }

    companion object {
        private const val PROFILE = "onboarding-synthetic-v1"

        private val EXPECTED_COMPONENTS = listOf(
            ComponentBinding("OPS-PLATFORM", "infra/platform/compose.yaml", "39cbe75ced5331b7c4c73e116b0d12eef3e3954d1de60a1dbc919e665e92ed5c", "ops-platform"),
            ComponentBinding("OPS-IAM", "infra/iam/compose.yaml", "6402f63ae19b59660d17713eb18437a247b999fe228a7202bbfcdc847b7d4bf0", "ops-iam"),
            ComponentBinding("OPS-KEYS", "infra/key-management/compose.yaml", "6ee74f276e7fbb34bbb5809d5e6a6797dd605062130426aec30b822e06909dfb", "ops-keys"),
            ComponentBinding("OPS-OBS", "infra/observability/compose.yaml", "81443733e56c11905e22c9b8848f957940ef6e6e80d7e4042557147517bdc2bd", "ops-obs"),
            ComponentBinding("OPS-EVIDENCE", "infra/evidence/compose.yaml", "2bad721071207b5266b98c088fe3613698cb2f66fd445836aa8a1e1d8ad62864", "ops-evidence"),
            ComponentBinding("SVC-TLOG", "services/transparency-service/compose.yaml", "54442e330c720ed7b11b4fda11fb246fb42772ffd0d2eee65c7ec72bd6a8c46e", "svc-tlog"),
            ComponentBinding("SVC-WIT", "services/witness-service/compose.yaml", "e15f62fd232e77d8ffaa6f71ddf1e53901c16ec596eabd8a94cfec9a131e567c", "svc-wit"),
        )

        private val EXPECTED_STARTUP = listOf(
            StartupStep(
                "MANAGER_SEAL_TOKEN_INITIALIZATION",
                "OPS-PLATFORM",
                emptyList(),
                listOf(
                    "GENERATE_RUN_SCOPED_256_BIT_OS_CSPRNG_PIN",
                    "INITIALIZE_EMPTY_OPENBAO_SEAL_TOKEN_ONLY",
                    "MOUNT_READ_ONLY_0600_TMPFS_SEAL_SECRET_TO_OPENBAO_ONLY",
                ),
            ),
            StartupStep(
                "OPENBAO_READY",
                "OPS-IAM",
                listOf("MANAGER_SEAL_TOKEN_INITIALIZATION"),
                listOf("AUTO_UNSEAL_AND_WRAPPING_ONLY"),
            ),
            StartupStep(
                "OPS_KEYS_BOOTSTRAP_MODE",
                "OPS-KEYS",
                listOf("OPENBAO_READY"),
                listOf("ENABLE_ONE_USE_SPIRE_BOOTSTRAP_ENDPOINT"),
            ),
            StartupStep(
                "SPIRE_UPSTREAM_CA_ONE_USE_CREDENTIAL",
                "OPS-IAM",
                listOf("OPS_KEYS_BOOTSTRAP_MODE"),
                listOf(
                    "BIND_CREDENTIAL_TO_RUN_PROFILE_AND_SPIRE_AUDIENCE",
                    "AUTHORIZE_SPIRE_UPSTREAM_CA_CA_OPERATIONS_ONLY",
                ),
            ),
            StartupStep(
                "SPIRE_AND_FIRST_BROKER_SVID",
                "OPS-IAM",
                listOf("SPIRE_UPSTREAM_CA_ONE_USE_CREDENTIAL"),
                listOf("START_SPIRE_WITH_TYPED_BROKER", "ISSUE_FIRST_OPS_KEYS_BROKER_SVID"),
            ),
            StartupStep(
                "DESTROY_BOOTSTRAP_AND_DISABLE_ENDPOINT",
                "OPS-KEYS",
                listOf("SPIRE_AND_FIRST_BROKER_SVID"),
                listOf(
                    "ATOMICALLY_DESTROY_ONE_USE_BOOTSTRAP_CREDENTIAL",
                    "ATOMICALLY_DISABLE_BOOTSTRAP_ENDPOINT",
                    "REFUSE_BOOTSTRAP_REPLAY",
                ),
            ),
            StartupStep(
                "NORMAL_SPIFFE_BOOTSTRAPS",
                "OPS-PLATFORM",
                listOf("DESTROY_BOOTSTRAP_AND_DISABLE_ENDPOINT"),
                listOf(
                    "REALM_BOOTSTRAP_OVER_NORMAL_SPIFFE",
                    "TRANSPORT_BOOTSTRAP_OVER_NORMAL_SPIFFE",
                    "RUN_BOOTSTRAP_OVER_NORMAL_SPIFFE",
                    "ALL_REMAINING_TYPED_OPERATIONS_OVER_NORMAL_SPIFFE",
                ),
            ),
            StartupStep(
                "KEYCLOAK_READY",
                "OPS-IAM",
                listOf("NORMAL_SPIFFE_BOOTSTRAPS"),
                listOf("START_KEYCLOAK"),
            ),
            StartupStep(
                "NGINX_OPENSSL3_EDGE_READY",
                "OPS-PLATFORM",
                listOf("KEYCLOAK_READY"),
                listOf(
                    "START_PINNED_NGINX_OPENSSL3_EDGE",
                    "TLS13_EXACT_TWO_AES_GCM_SUITES",
                    "FRESH_CERTIFICATE_VERIFY_WITHOUT_RESUMPTION",
                ),
            ),
            StartupStep(
                "ALL_COMPONENTS_READY",
                "OPS-PLATFORM",
                listOf("NGINX_OPENSSL3_EDGE_READY"),
                listOf(
                    "READY_OPS_PLATFORM",
                    "READY_OPS_IAM",
                    "READY_OPS_KEYS",
                    "READY_OPS_OBS",
                    "READY_OPS_EVIDENCE",
                    "READY_SVC_TLOG",
                    "READY_SVC_WIT",
                ),
            ),
        )

        private val EXPECTED_PKCS11 = listOf(
            DirectPkcs11Boundary(
                "OPS_KEYS_TYPED_BROKER",
                "spiffe://bg-open-wallet.test/ops-keys",
                "EXACT_NON_SEAL_DOMAIN_TOKEN",
                listOf("CA_SIGN", "DECRYPT", "DERIVE", "ENCRYPT", "MAC", "SIGN"),
            ),
            DirectPkcs11Boundary(
                "OPENBAO_SEAL_BOUNDARY",
                "openbao-pkcs11-plugin",
                "OPENBAO_SEAL_TOKEN_ONLY",
                listOf("AUTO_UNSEAL", "WRAP_NON_SEAL_TOKEN_PINS"),
            ),
            DirectPkcs11Boundary(
                "TLS_EDGE_CERTIFICATE_VERIFY",
                "nginx-openssl3-edge",
                "TRANSPORT_TLS_EDGE_SINGLE_KEY_TOKEN_ONLY",
                listOf("READ_TRANSPORT_TLS_EDGE_SIGNER", "TLS13_CERTIFICATE_VERIFY_SIGN"),
            ),
        )

        private val EXPECTED_RESTORE = setOf(
            "DELETION_JOURNAL",
            "PUBLIC_RELEASE_HISTORY",
            "SECURITY_AUDIT_EVIDENCE",
            "SYNTHETIC_RESEED_INPUTS",
        )
        private val EXPECTED_TEARDOWN = setOf(
            "DELETION_JOURNAL",
            "PUBLIC_RELEASE_HISTORY",
            "SECURITY_AUDIT_EVIDENCE",
        )
        private val EXPECTED_INTERNAL_EGRESS = setOf(
            "CTR-013:SVC-TLOG",
            "CTR-014:SVC-WIT",
            "CTR-035:OPS-IAM",
            "CTR-036:OPS-KEYS",
            "CTR-037:OPS-OBS",
            "CTR-038:OPS-EVIDENCE",
            "CTR-042:LOCAL_SYNTHETIC_STORES",
        )

        fun load(path: Path): ControlPlaneComposition {
            val bytes = Files.readAllBytes(path)
            val root = try {
                StrictJson.parse(bytes) as? JsonObject
            } catch (_: Exception) {
                null
            } ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
            if (!CanonicalJson.bytes(root).contentEquals(bytes)) {
                throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
            }
            if (root.text("profile_id") != PROFILE || root.integer("schema_version") != 1L) {
                throw CompositionRejection(CompositionRejectionReason.WRONG_PROFILE)
            }
            val components = root.objects("component_bindings").map { row ->
                ComponentBinding(
                    row.text("component_id"),
                    row.text("compose_profile"),
                    row.text("profile_sha256"),
                    row.text("ready_probe"),
                )
            }
            if (components != EXPECTED_COMPONENTS) {
                throw CompositionRejection(CompositionRejectionReason.COMPONENT_SET_DRIFT)
            }
            val startup = root.objects("startup_chain").map { row ->
                StartupStep(row.text("id"), row.text("component_id"), row.strings("requires"), row.strings("actions"))
            }
            if (startup != EXPECTED_STARTUP) {
                throw CompositionRejection(CompositionRejectionReason.STARTUP_CHAIN_DRIFT)
            }
            val pkcs11 = root.objects("direct_pkcs11_allowlist").map { row ->
                DirectPkcs11Boundary(
                    row.text("boundary_id"),
                    row.text("principal"),
                    row.text("token_scope"),
                    row.strings("operations"),
                )
            }
            if (pkcs11 != EXPECTED_PKCS11) {
                throw CompositionRejection(CompositionRejectionReason.PKCS11_ALLOWLIST_DRIFT)
            }
            val restore = root.strings("restore_allowlist").toSet()
            val teardown = root.strings("teardown_allowlist").toSet()
            val egress = root.strings("internal_egress_allowlist").toSet()
            val processors = root.strings("external_processors").toSet()
            val claims = root.strings("production_claims").toSet()
            val fallbacks = root.strings("admitted_fallbacks").toSet()
            if (
                restore != EXPECTED_RESTORE || teardown != EXPECTED_TEARDOWN ||
                egress != EXPECTED_INTERNAL_EGRESS || processors.isNotEmpty() || claims.isNotEmpty() ||
                fallbacks.isNotEmpty() || root.boolean("g2_fixture_admission") ||
                root.strings("private_key_file_formats").isNotEmpty() || root.boolean("direct_spire_ca_pkcs11")
            ) {
                throw CompositionRejection(CompositionRejectionReason.ABSENCE_ALLOWLIST_DRIFT)
            }
            if (root.boolean("workload_docker_socket")) {
                throw CompositionRejection(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED)
            }
            return ControlPlaneComposition(components, startup, pkcs11, restore, teardown, egress, processors, claims, fallbacks)
        }

        private fun JsonObject.text(name: String): String =
            (members[name] as? JsonString)?.value
                ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)

        private fun JsonObject.integer(name: String): Long =
            (members[name] as? JsonInteger)?.value
                ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)

        private fun JsonObject.boolean(name: String): Boolean =
            (members[name] as? JsonBoolean)?.value
                ?: throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)

        private fun JsonObject.strings(name: String): List<String> =
            ((members[name] as? JsonArray)?.values ?: malformed()).map { value ->
                (value as? JsonString)?.value ?: malformed()
            }

        private fun JsonObject.objects(name: String): List<JsonObject> =
            ((members[name] as? JsonArray)?.values ?: malformed()).map { value ->
                value as? JsonObject ?: malformed()
            }

        private fun malformed(): Nothing = throw CompositionRejection(CompositionRejectionReason.NOT_CANONICAL)
    }
}
