package bg.openwallet.wallet

import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import bg.openwallet.androidwallet.MigrationChoice
import bg.openwallet.androidwallet.MigrationImportResult
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.net.ConnectionMode
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ParsedMdocDeviceRequest
import bg.openwallet.wallet.zkp.PredicateProofDetails

internal sealed interface WalletJourney {
    data object Idle : WalletJourney
    data class Consent(val request: DisclosureRequest.Consent, val selected: Set<String> = emptySet()) : WalletJourney
    data class Refused(val request: DisclosureRequest.Refusal, val reported: Boolean = false) : WalletJourney
    data class Shared(val result: DisclosureResult) : WalletJourney
    data class Signing(val review: SigningReview) : WalletJourney
    data class Signed(val receipt: SyntheticSigningReceipt) : WalletJourney
    data class SigningFailed(val result: TypedValidationResult) : WalletJourney
}

internal class WalletNavigation {
    var screen by mutableStateOf(WalletScreen.HOME)
    var origin by mutableStateOf(WalletScreen.HOME)
    var detail by mutableStateOf(CredentialKind.PID.name)
    var fullDestination by mutableStateOf(FullDestination.ISSUERS)
    var fullReturn by mutableStateOf(WalletScreen.FULL_HUB)
    var activationReturn by mutableStateOf<WalletScreen?>(null)
    var migrationFromDevice by mutableStateOf(false)
    var shareFromFull by mutableStateOf(false)
    var recordId by mutableStateOf<String?>(null)
    var pid by mutableStateOf<PidProgress?>(null)
    var mdl by mutableStateOf<WalletCredential?>(null)
    var ehic by mutableStateOf<WalletCredential?>(null)
    var age by mutableStateOf<ProofOfAgeResult?>(null)
    var handoffKind by mutableStateOf(HandoffKind.SELF_CARE)
}

internal sealed interface MigrationStep {
    data object Selecting : MigrationStep
    data class Confirming(val choices: Map<String, MigrationChoice>) : MigrationStep
    data class Authorized(val token: String) : MigrationStep
    data class Exported(
        val packet: MigrationPacket,
        val saved: Boolean = false,
        val result: MigrationImportResult? = null,
    ) : MigrationStep
    data class Importing(val uri: Uri, val result: MigrationImportResult? = null) : MigrationStep
}

internal class MigrationJourney {
    var documents by mutableStateOf<List<MigrationDocument>?>(null)
    var choices by mutableStateOf<Map<String, MigrationChoice>>(emptyMap())
    var step by mutableStateOf<MigrationStep>(MigrationStep.Selecting)
        private set
    var deviceLockRequired by mutableStateOf(false)

    fun transition(next: MigrationStep) {
        val previous = (step as? MigrationStep.Exported)?.packet
        if (previous != null && previous !== (next as? MigrationStep.Exported)?.packet) previous.compact.fill(0)
        step = next
    }

    fun reset() {
        transition(MigrationStep.Selecting)
        choices = emptyMap()
        documents = null
        deviceLockRequired = false
    }
}

internal class PeerFlowState {
    var uri by mutableStateOf<String?>(null)
    var engagement by mutableStateOf<WalletOwnedMdocEngagement?>(null)
    var pendingIncomingRequest by mutableStateOf<ParsedMdocDeviceRequest?>(null)
    var refusal by mutableStateOf<bg.openwallet.androidwallet.MdocRefusalReason?>(null)
    var scannedEngagement by mutableStateOf<ParsedEngagementUri?>(null)
    var verifier by mutableStateOf(false)
    var result by mutableStateOf<Boolean?>(null)
    /** Engagement channel: QR by default; NFC static handover (HCE) is armed only when chosen. */
    var engagementMode by mutableStateOf(bg.openwallet.wallet.proximity.EngagementMode.QR)

    fun reset() {
        engagementMode = bg.openwallet.wallet.proximity.EngagementMode.QR
        uri = null
        engagement = null
        pendingIncomingRequest = null
        refusal = null
        scannedEngagement = null
        verifier = false
        result = null
    }
}

internal class PredicateFlowState {
    var request by mutableStateOf<PredicateRequest?>(null)
    var checked by mutableStateOf(false)
    var result by mutableStateOf<PredicateProofDetails?>(null)
    var finished by mutableStateOf(false)

    fun reset() {
        request = null
        checked = false
        result = null
        finished = false
    }
}

internal class PaymentFlowState {
    var type by mutableStateOf(PaymentType.PAYMENT)
    var review by mutableStateOf<PaymentReview?>(null)
    var unsignedConfirmed by mutableStateOf(false)
    var awaitingDeviceAuth by mutableStateOf(false)
    var deviceLockRequired by mutableStateOf(false)
    var deviceConfirmCancelled by mutableStateOf(false)
    var authorization by mutableStateOf<PaymentAuthorization?>(null)
    var accepted by mutableStateOf(false)

    fun reset() {
        type = PaymentType.PAYMENT
        review = null
        unsignedConfirmed = false
        awaitingDeviceAuth = false
        deviceLockRequired = false
        deviceConfirmCancelled = false
        authorization = null
        accepted = false
    }
}

internal class SecondUnitFlowState {
    var challenge by mutableStateOf<String?>(null)
    var enrolled by mutableStateOf(false)

    fun reset() {
        challenge = null
        enrolled = false
    }
}

internal class IssuerPickerState {
    var catalogue by mutableStateOf(emptyList<FullIssuer>())
    var picked by mutableStateOf<FullIssuer?>(null)
    var progress by mutableStateOf<MembershipProgress?>(null)
    var loadedMode by mutableStateOf<ConnectionMode?>(null)

    fun reset() {
        catalogue = emptyList()
        picked = null
        progress = null
        loadedMode = null
    }
}

internal class HistoryExportState {
    var scope by mutableStateOf(emptySet<String>())
    var auth by mutableStateOf<String?>(null)
    var result by mutableStateOf<ExportResult?>(null)
        private set
    var saveStatus by mutableStateOf<Boolean?>(null)

    fun updateResult(next: ExportResult?) {
        val previous = result
        if (previous != null && previous !== next) previous.ciphertext.fill(0)
        result = next
    }

    fun reset() {
        scope = emptySet()
        auth = null
        updateResult(null)
        saveStatus = null
    }
}

internal class RightsFlowState {
    var initial by mutableStateOf<HandoffKind?>(null)
        private set
    var kind by mutableStateOf(HandoffKind.SELF_CARE)
    var result by mutableStateOf<HandoffResult?>(null)

    fun start(target: HandoffKind) {
        if (initial != target) {
            initial = target
            kind = target
            result = null
        }
    }

    fun reset() {
        initial = null
        result = null
    }
}
