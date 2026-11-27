package bg.openwallet.synthetic.wallet

import android.app.Application
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.demo.*
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class WalletSession(application: Application) : AndroidViewModel(application) {
    private val gateway: WalletFlowGateway by lazy {
        SyntheticDemoGateway(EncryptedDemoStorage.android(application))
    }

    var wallet by mutableStateOf<WalletSnapshot?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<Int?>(null)
        private set

    init { open() }

    fun open() = run(failure = R.string.vault_failed) { }

    fun <T> run(
        @StringRes failure: Int = R.string.operation_failed,
        onFailure: ((Exception) -> Boolean)? = null,
        onDone: (T) -> Unit = {},
        operation: suspend WalletFlowGateway.() -> T,
    ) {
        if (busy) return
        busy = true
        error = null
        viewModelScope.launch {
            try {
                val (result, snapshot) = withContext(Dispatchers.IO) {
                    gateway.operation() to gateway.snapshot()
                }
                wallet = snapshot
                onDone(result)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (exception: Exception) {
                if (onFailure?.invoke(exception) != true) error = failure
                if (wallet != null) {
                    try {
                        wallet = withContext(Dispatchers.IO) { gateway.snapshot() }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        error = R.string.vault_failed
                    }
                }
            } finally {
                busy = false
            }
        }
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
