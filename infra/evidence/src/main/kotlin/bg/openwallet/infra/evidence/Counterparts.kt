package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.StrictJson
import java.nio.file.Files
import java.nio.file.Path

/**
 * A counterpart artefact that OPS-EVIDENCE requires from another component
 * before it will admit that component's batch class.
 *
 * The declaration is a repository-owned, machine-checked statement of the exact
 * artefact required. It never grants admission on its own: `satisfied` is the
 * producer's observation, and the typed OPS-KEYS broker still refuses a signing
 * request from the wrong workload identity, so a flipped flag cannot buy
 * admission.
 */
class CounterpartDeclaration internal constructor(
    val artifactId: String,
    val blockingDeferralIds: List<String>,
    val contractId: String,
    val keyDomain: String,
    val keyId: String,
    val owningTasks: List<String>,
    val payloadType: String,
    val producerComponentId: String,
    val producerDeferralLedger: String,
    val producerWorkloadIdentity: String,
    val profileId: String,
    val requiredByComponentId: String,
    val satisfied: Boolean,
    val schemaVersion: Long,
)

class CounterpartDeclarationError(message: String) : RuntimeException(message)

/** Loads and indexes the declared counterpart artefacts by artifact id. */
class CounterpartRegistry private constructor(
    private val declarations: Map<String, CounterpartDeclaration>,
    val declarationDigest: String,
) {
    fun declaration(batchClass: EvidenceBatchClass): CounterpartDeclaration? =
        declarations[batchClass.artifactId]

    companion object {
        private val EXACT_MEMBERS = listOf(
            "artifact_id",
            "blocking_deferral_ids",
            "contract_id",
            "key_domain",
            "key_id",
            "owning_tasks",
            "payload_type",
            "producer_component_id",
            "producer_deferral_ledger",
            "producer_workload_identity",
            "profile_id",
            "required_by_component_id",
            "satisfied",
            "schema_version",
        )

        /** An absent or malformed declaration file leaves the registry empty, which fails closed. */
        fun load(declarationPath: Path): CounterpartRegistry {
            if (!Files.isRegularFile(declarationPath)) {
                return CounterpartRegistry(emptyMap(), "")
            }
            val bytes = Files.readAllBytes(declarationPath)
            val parsed = try {
                StrictJson.parse(bytes)
            } catch (failure: Exception) {
                throw CounterpartDeclarationError("counterpart declaration is not strict JSON: ${failure.message}")
            }
            val root = parsed as? JsonObject
                ?: throw CounterpartDeclarationError("counterpart declaration must be a JSON object")
            if (!CanonicalJson.bytes(root).contentEquals(bytes)) {
                throw CounterpartDeclarationError("counterpart declaration is not exact RFC 8785 JCS octets")
            }
            if (root.members.keys.toList().sorted() != EXACT_MEMBERS) {
                throw CounterpartDeclarationError("counterpart declaration member set drift")
            }
            val declaration = CounterpartDeclaration(
                artifactId = string(root, "artifact_id"),
                blockingDeferralIds = strings(root, "blocking_deferral_ids"),
                contractId = string(root, "contract_id"),
                keyDomain = string(root, "key_domain"),
                keyId = string(root, "key_id"),
                owningTasks = strings(root, "owning_tasks"),
                payloadType = string(root, "payload_type"),
                producerComponentId = string(root, "producer_component_id"),
                producerDeferralLedger = string(root, "producer_deferral_ledger"),
                producerWorkloadIdentity = string(root, "producer_workload_identity"),
                profileId = string(root, "profile_id"),
                requiredByComponentId = string(root, "required_by_component_id"),
                satisfied = (root.members.getValue("satisfied") as? JsonBoolean)?.value
                    ?: throw CounterpartDeclarationError("satisfied must be a boolean"),
                schemaVersion = (root.members.getValue("schema_version") as? JsonInteger)?.value
                    ?: throw CounterpartDeclarationError("schema_version must be an integer"),
            )
            return CounterpartRegistry(
                mapOf(declaration.artifactId to declaration),
                Digests.sha256(bytes),
            )
        }

        private fun string(root: JsonObject, member: String): String =
            (root.members[member] as? JsonString)?.value
                ?: throw CounterpartDeclarationError("$member must be a string")

        private fun strings(root: JsonObject, member: String): List<String> =
            ((root.members[member] as? JsonArray)
                ?: throw CounterpartDeclarationError("$member must be an array"))
                .values.map { value ->
                    (value as? JsonString)?.value
                        ?: throw CounterpartDeclarationError("$member entries must be strings")
                }
    }
}
