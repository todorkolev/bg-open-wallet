package bg.openwallet.synthetic.wallet

import android.app.Application
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.net.*
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class WalletSession(application: Application) : AndroidViewModel(application) {
    val signingPrompt = PlatformSigningPrompt(application)
    val navigation = WalletNavigation()
    val migration = MigrationJourney()
    val fullActions = FullActions(this)
    var journey by mutableStateOf<WalletJourney>(WalletJourney.Idle)
        private set

    fun transition(next: WalletJourney) {
        val previous = (journey as? WalletJourney.Shared)?.result
        if (previous != null && previous !== (next as? WalletJourney.Shared)?.result) previous.compactJwe.fill(0)
        journey = next
    }

    override fun onCleared() {
        closeLiveGateway()
        transition(WalletJourney.Idle)
        migration.reset()
        super.onCleared()
    }

    private val factory = WalletGatewayFactory(application, signingPrompt)
    val physicalKeyLane = factory.physicalKeyLane

    private val livePreferences = LivePreferences(application.getSharedPreferences("connection", 0))
    private var liveGateway: WalletFlowGateway? = null

    private fun closeLiveGateway() {
        liveGateway?.close()
        liveGateway = null
    }

    var connectionMode by mutableStateOf(if (SYNTHETIC_UI) livePreferences.mode() else ConnectionMode.LIVE)
        private set
    var liveSettings by mutableStateOf(livePreferences.settings())
        private set

    private fun gateway(): WalletFlowGateway {
        if (connectionMode == ConnectionMode.DEMO) return factory.gateway(connectionMode, liveSettings, livePreferences)
        return liveGateway ?: factory.gateway(connectionMode, liveSettings, livePreferences).also { liveGateway = it }
    }

    fun selectConnection(mode: ConnectionMode) {
        if (!SYNTHETIC_UI || busy || connectionMode == mode) return
        val previous = connectionMode
        execute(onDone = {
            connectionMode = mode
            livePreferences.saveMode(mode)
            closeLiveGateway()
            wallet = null
            transition(WalletJourney.Idle)
            migration.reset()
        }, after = ::open) {
            if (previous == ConnectionMode.DEMO && wallet != null) {
                withContext(Dispatchers.IO) {
                    gateway().apply {
                        full.clearFullSession()
                        cancelPid()
                        cancelSigning()
                    }
                }
            }
        }
    }

    fun saveConnection(settings: LiveSettings, onDone: () -> Unit) {
        execute(onDone = {
            liveSettings = settings
            closeLiveGateway()
            wallet = null
            onDone()
        }, after = ::open) {
            withContext(Dispatchers.IO) {
                try {
                    factory.validate(liveSettings = settings)
                } catch (_: Exception) {
                    throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
                }
                livePreferences.saveSettings(settings)
            }
        }
    }

    var wallet by mutableStateOf<WalletSnapshot?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<Int?>(null)
        private set

    fun clearError() {
        error = null
    }

    init { open() }

    fun open() = execute(failure = R.string.vault_failed, onDone = { wallet = it }) {
        withContext(Dispatchers.IO) { gateway().snapshot() }
    }

    fun <T> run(
        @StringRes failure: Int = R.string.operation_failed,
        onFailure: ((Exception) -> Boolean)? = null,
        onDone: (T) -> Unit = {},
        after: (() -> Unit)? = null,
        operation: suspend WalletFlowGateway.() -> T,
    ) {
        execute(failure, onFailure, onDone, after, refreshOnFailure = true) {
            val active = withContext(Dispatchers.IO) { gateway() }
            val result = withContext(Dispatchers.IO) { active.operation() }
            try {
                wallet = withContext(Dispatchers.IO) { active.snapshot() }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                // A successful gateway action may have created a pending request or consumed a token.
                error = R.string.vault_failed
            }
            result
        }
    }

    private fun <T> execute(
        @StringRes failure: Int = R.string.operation_failed,
        onFailure: ((Exception) -> Boolean)? = null,
        onDone: (T) -> Unit,
        after: (() -> Unit)? = null,
        refreshOnFailure: Boolean = false,
        operation: suspend () -> T,
    ) {
        if (busy) return
        busy = true
        error = null
        viewModelScope.launch {
            var succeeded = false
            try {
                onDone(operation())
                succeeded = true
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (exception: Exception) {
                if (onFailure?.invoke(exception) != true) {
                    error = when (exception) {
                        is LiveRefusal -> exception.issue.label()
                        is CatalogueAdmissionFailure -> exception.reason.label()
                        else -> failure
                    }
                }
                if (refreshOnFailure && wallet != null) {
                    try {
                        wallet = withContext(Dispatchers.IO) { gateway().snapshot() }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        error = R.string.vault_failed
                    }
                }
            } finally {
                busy = false
            }
            if (succeeded) after?.invoke()
        }
    }

}

internal class ShellProjection(locale: WalletLocale) {
    val flows: Map<CriticalFlow, List<AccessibleElement>> = CriticalFlow.entries.associateWith { flow ->
        WalletShell.render(locale, flow, CertificationAssertion.ABSENT)
    }
    private val common = flows.getValue(CriticalFlow.UNIT_ACTIVATION)

    val title: AccessibleElement = common.single { it.surface == ShellSurface.TITLE }

    fun action(flow: CriticalFlow): AccessibleElement =
        flows.getValue(flow).single { it.surface == ShellSurface.FLOW_ACTION }
}

internal val CriticalFlow.testTag: String
    get() = "flow_${name.lowercase(Locale.ROOT)}"
