package bg.openwallet.infra.iam

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

internal object Canon {
    private val sealedRoot = Path.of("/workspace")
    val root: Path = if (Files.isRegularFile(sealedRoot.resolve("settings.gradle.kts"))) {
        sealedRoot
    } else {
        Path.of("../..").toAbsolutePath().normalize()
    }
    val module: Path = root.resolve("infra/iam")

    const val contractId = "CTR-035"
    const val profileId = "onboarding-synthetic-v1"
    const val overlay = "SYNTHETIC_E2E_V1"

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun verifyContractSources(repositoryRoot: Path = root) {
        val model = Files.readString(repositoryRoot.resolve("packages/contracts/iam/v1/contract-model.json"))
        val state = Files.readString(repositoryRoot.resolve("packages/contracts/iam/v1/state.schema.json"))
        require("\"contract_id\":\"$contractId\"" in model) { "CTR035_CONTRACT_ID" }
        require("\"profile_id\":\"$profileId\"" in model) { "CTR035_PROFILE_ID" }
        require("\"execution_overlay\":\"$overlay\"" in model) { "CTR035_EXECUTION_OVERLAY" }
        val messages = listOf(
            "human_identity" to "pam_lease_digest",
            "workload_identity" to "workload_selector_digest",
            "authorization_decision" to "resource_scope",
            "four_eyes_approval" to "checker_id",
            "break_glass" to "review_due_at",
        )
        messages.forEach { (message, requiredField) ->
            require("\"name\":\"$message\"" in model && "\"name\":\"$requiredField\"" in model) {
                "CTR035_MESSAGE_OR_FIELD:$message:$requiredField"
            }
        }
        val states = listOf(
            "AUTHENTICATED", "STEP_UP_REQUIRED", "APPROVAL_PENDING", "AUTHORIZED",
            "DENIED", "BREAK_GLASS_ACTIVE", "BREAK_GLASS_EXPIRED", "REVIEWED",
        )
        states.forEach { required ->
            require("\"$required\"" in model && "\"const\": \"$required\"" in state) {
                "CTR035_STATE:$required"
            }
        }
        val digest = Regex("\"canonical_contract_row_sha256\":\"([0-9a-f]{64})\"")
            .find(model)?.groupValues?.get(1) ?: error("CTR035_CANONICAL_DIGEST")
        require("\"const\": \"$digest\"" in state) { "CTR035_MODEL_SCHEMA_BINDING" }
    }
}
