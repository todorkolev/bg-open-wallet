package bg.openwallet.synthetic.wallet

import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import bg.openwallet.androidwallet.MigrationChoice
import bg.openwallet.androidwallet.MigrationImportResult
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.synthetic.wallet.gateway.*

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
