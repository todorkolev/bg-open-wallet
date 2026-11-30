package bg.openwallet.synthetic.wallet.gateway

import bg.openwallet.androidwallet.ActivationReceipt
import bg.openwallet.androidwallet.BilingualText
import bg.openwallet.androidwallet.ConsequenceWarning
import bg.openwallet.androidwallet.DisclosureValue
import bg.openwallet.androidwallet.HistoryDeletionOutcome
import bg.openwallet.androidwallet.HistoryExportMetadata
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.OpenId4VpRejection
import bg.openwallet.androidwallet.PidClientSnapshot
import bg.openwallet.androidwallet.PidFormat
import bg.openwallet.androidwallet.PoaEpochSnapshot
import bg.openwallet.androidwallet.PoaGenerationSnapshot
import bg.openwallet.androidwallet.PurposeBoundHandoffReceipt
import bg.openwallet.androidwallet.RightsRequestReceipt
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.androidwallet.WalletUnitActivationState
import java.time.Instant

/** UI port. Remote providers can suspend for transport without changing screen or consent state. */
internal interface WalletFlowGateway {
    val full: FullFlowGateway
    fun close() = Unit
    suspend fun snapshot(): WalletSnapshot
    suspend fun beginActivation(): ActivationProgress
    suspend fun confirmRecovery(): ActivationProgress
    suspend fun finishActivation(failBootstrap: Boolean = false): ActivationProgress
    suspend fun rejectActivationReplay(): ActivationProgress
    suspend fun cancelActivation(): ActivationProgress
    suspend fun beginPid(scenario: PidScenario): PidProgress
    suspend fun advancePid(): PidProgress
    suspend fun cancelPid()
    suspend fun issueDrivingLicence(): WalletCredential
    suspend fun issueHealthCard(): WalletCredential
    suspend fun issueProofOfAge(): ProofOfAgeResult
    suspend fun removeCredential(kind: CredentialKind, id: String? = null)
    suspend fun requestDisclosure(scenario: RequestScenario): DisclosureRequest
    suspend fun allowDisclosure(requestId: String, claims: Set<String>): DisclosureResult
    suspend fun denyDisclosure(requestId: String)
    suspend fun reviewSigning(): SigningReview
    suspend fun sign(reviewId: String): SyntheticSigningReceipt
    suspend fun cancelSigning()
    suspend fun deleteHistory(id: String, warning: ConsequenceWarning): HistoryDeletionOutcome
    suspend fun reauthenticateExport(scope: Set<String>): String
    suspend fun exportHistory(authorization: String, passphrase: ByteArray): ExportResult
    suspend fun quarantineHistory(): QuarantineEvidence
    suspend fun handoff(kind: HandoffKind): HandoffResult
}

internal enum class ActivationStep { DEVICE, RECOVERY, COMPLETE }
internal enum class ActivationIssue { BOOTSTRAP_FAILED, REPLAY_REJECTED, UNIT_REVOKED }
internal data class ActivationProgress(
    val state: WalletUnitActivationState,
    val step: ActivationStep = ActivationStep.DEVICE,
    val receipt: ActivationReceipt? = null,
    val issue: ActivationIssue? = null,
    val unitHandle: String? = null,
    val accountHandle: String? = null,
    val deviceChallenge: String? = null,
    val webAuthnChallenge: String? = null,
    val expiresAt: Instant? = null,
    val sessionHandle: String? = null,
    val sessionExpiresAt: Instant? = null,
    val activationSubmitted: Boolean = false,
)

internal enum class CredentialKind { PID, MDL, EHIC, AGE, MEMBERSHIP }
internal data class WalletCredential(
    val kind: CredentialKind,
    val issuer: String,
    val validFrom: Long,
    val validUntil: Long,
    val claims: Map<String, DisclosureValue>,
    val pidFormatClaims: Map<PidFormat, Map<String, DisclosureValue>> = emptyMap(),
    val receiptDigest: String? = null,
    val generation: PoaGenerationSnapshot? = null,
    val batchCount: Int? = null,
    val remainingCount: Int? = null,
    val id: String = kind.name,
)

internal data class WalletSnapshot(
    val activation: ActivationProgress,
    val credentials: List<WalletCredential>,
    val history: List<LocalHistoryRecord>,
    val quarantine: QuarantineEvidence?,
    val units: List<WalletUnitSummary> = emptyList(),
    val migrationPreferences: MigrationPreferences = MigrationPreferences(),
    val migrationReceipt: String? = null,
    val hasPaymentPin: Boolean = false,
)

internal enum class PidScenario { STANDARD, INVALID_NONCE, DENIED_AUTHORIZATION, EXPIRED_WIA_KA }
internal enum class PidIssue { AUTHENTICATED_INVALID_NONCE, DENIED_AUTHORIZATION, EXPIRED_WIA_KA }
internal data class PidProgress(val core: PidClientSnapshot?, val issue: PidIssue? = null)
internal data class ProofOfAgeResult(val epoch: PoaEpochSnapshot, val credential: WalletCredential)

internal enum class RequestScenario {
    STANDARD, MDL, EHIC, OUTSIDE_REGISTRATION, EXCESSIVE_RETENTION, DOWNGRADE, UNTRUSTED, BROWSER, INTERMEDIARY_MISMATCH,
}
internal class DisclosureExpired : IllegalStateException()

internal enum class DisclosureIssue {
    OUTSIDE_REGISTRATION, RETENTION_MISMATCH, CORE_REFUSAL, EXPIRED, DENIED, PID_REQUIRED, MDL_REQUIRED, EHIC_REQUIRED,
    INTERMEDIARY_UNVERIFIED,
}
internal sealed interface DisclosureRequest {
    data class Consent(
        val id: String,
        val relyingParty: String,
        val purpose: String,
        val controller: String,
        val recipients: List<String>,
        val retentionSeconds: Long,
        val lawfulBasis: String,
        val claims: Map<String, DisclosureValue>,
        val browser: BrowserHandoff? = null,
    ) : DisclosureRequest

    data class Refusal(val issue: DisclosureIssue, val core: OpenId4VpRejection? = null) : DisclosureRequest
}

internal data class BrowserHandoff(
    val origin: String,
    val intermediary: bg.openwallet.androidwallet.HistoryIntermediary,
    val intermediaryPurpose: String,
    val relyingPartyClaims: Set<String>,
    val intermediaryClaims: Set<String>,
)

internal class DisclosureSelection(private val required: Set<String>) {
    fun allows(selected: Set<String>): Boolean = required.isNotEmpty() && selected == required
}

internal data class DisclosureResult(val fields: Set<String>, val compactJwe: ByteArray)
internal data class SigningReview(
    val id: String, val digest: String, val fileSize: Int, val profile: String, val fileName: String, val format: String,
    val previewText: BilingualText,
)
internal class SigningRejected(val result: TypedValidationResult) : IllegalArgumentException()
internal data class ExportResult(val metadata: HistoryExportMetadata, val ciphertext: ByteArray)
internal data class QuarantineEvidence(val ciphertextDigest: String, val byteCount: Int)
internal enum class HandoffKind { SELF_CARE, SUPPORT, CONTROLLER, BLOCKED_REQUEST }
internal data class HandoffResult(
    val reference: String,
    val transport: PurposeBoundHandoffReceipt,
    val controller: RightsRequestReceipt?,
)
