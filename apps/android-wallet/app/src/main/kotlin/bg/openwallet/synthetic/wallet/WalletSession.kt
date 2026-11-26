package bg.openwallet.synthetic.wallet

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import bg.openwallet.androidwallet.AccessibleElement
import bg.openwallet.androidwallet.CertificationAssertion
import bg.openwallet.androidwallet.CriticalFlow
import bg.openwallet.androidwallet.LocalHistoryStore
import bg.openwallet.androidwallet.MinimumRetentionPolicy
import bg.openwallet.androidwallet.ShellSurface
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletShell
import bg.openwallet.androidwallet.WalletUnitActivationClient
import bg.openwallet.androidwallet.WalletUnitActivationState
import java.util.Locale

internal class WalletSession : ViewModel() {
    private val diagnostics = WalletDiagnostics(
        Build.VERSION.SDK_INT,
        if (Build.HARDWARE == "ranchu") WalletDiagnostics.DeviceClass.EMULATOR
        else WalletDiagnostics.DeviceClass.ANDROID_DEVICE,
    )
    private var activationClient = WalletUnitActivationClient()

    var awaitingActivationEvidence by mutableStateOf(false)
        private set
    var activationState by mutableStateOf(activationClient.state)
        private set

    val minimumRetention: MinimumRetentionPolicy = MinimumRetentionPolicy.Unknown
    val history = LocalHistoryStore(minimumRetention)

    fun startActivation() {
        if (activationState == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL ||
            activationState == WalletUnitActivationState.FAILED_NON_OPERATIONAL
        ) {
            activationClient = WalletUnitActivationClient()
            activationState = activationClient.state
        }
        if (activationState != WalletUnitActivationState.INSTALLED || awaitingActivationEvidence) return

        // The entry screen cannot produce an authenticated request or a receipt.
        awaitingActivationEvidence = true
        diagnostics.admit(WalletDiagnostics.HealthCode.ACTIVATION_AWAITING_EVIDENCE)
    }

    fun cancelActivation() {
        if (activationState == WalletUnitActivationState.OPERATIONAL) return
        activationClient.cancel()
        activationState = activationClient.state
        awaitingActivationEvidence = false
        diagnostics.admit(WalletDiagnostics.HealthCode.ACTIVATION_CANCELLED)
    }
}

internal class ShellProjection(locale: WalletLocale) {
    val flows: Map<CriticalFlow, List<AccessibleElement>> = CriticalFlow.entries.associateWith { flow ->
        WalletShell.render(locale, flow, CertificationAssertion.SYNTHETIC_NOT_CERTIFIED)
    }
    private val common = flows.getValue(CriticalFlow.UNIT_ACTIVATION)

    val title: AccessibleElement = common.single { it.surface == ShellSurface.TITLE }
    val banner: AccessibleElement = common.single { it.surface == ShellSurface.SYNTHETIC_BANNER }

    fun action(flow: CriticalFlow): AccessibleElement =
        flows.getValue(flow).single { it.surface == ShellSurface.FLOW_ACTION }
}

internal val CriticalFlow.testTag: String
    get() = "flow_${name.lowercase(Locale.ROOT)}"
