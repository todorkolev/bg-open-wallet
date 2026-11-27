package bg.openwallet.synthetic.wallet

import android.app.Application
import android.os.Build
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.demo.*
import bg.openwallet.synthetic.wallet.net.*
import dalvik.system.BaseDexClassLoader
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class WalletSession(application: Application) : AndroidViewModel(application) {
    val physicalKeyLane = BuildConfig.PHYSICAL_KEY_LANE
    val signingPrompt = PlatformSigningPrompt(application)

    private val demoGateway: WalletFlowGateway by lazy {
        val library = (application.classLoader as? BaseDexClassLoader)?.findLibrary("zkp")
        val libraryDirectory = library?.substringBeforeLast('/')?.substringAfterLast('/')
        val proofAbi = when (libraryDirectory) {
            "arm64", "arm64-v8a" -> "arm64-v8a"
            "x86_64" -> "x86_64"
            else -> "unavailable"
        }
        SyntheticDemoGateway(
            EncryptedWalletStorage.android(application),
            androidSdk = Build.VERSION.SDK_INT, abi = proofAbi,
            keyLane = if (physicalKeyLane) KeyLane.PHYSICAL_ANDROID else KeyLane.SYNTHETIC_TEST,
            physicalSigning = if (physicalKeyLane) AndroidKeystorePhysicalBridge(application, signingPrompt) else null,
        )
    }

    private val livePreferences = LivePreferences(application.getSharedPreferences("connection", 0))
    private var liveGateway: LiveSyntheticHttpGateway? = null
    var connectionMode by mutableStateOf(livePreferences.mode())
        private set
    var liveSettings by mutableStateOf(livePreferences.settings())
        private set

    private fun gateway(): WalletFlowGateway = when (connectionMode) {
        ConnectionMode.DEMO -> demoGateway
        ConnectionMode.LIVE -> liveGateway ?: LiveSyntheticHttpGateway(
            liveSettings, BuildConfig.DEBUG, livePreferences.checkpoints(liveSettings),
        ).also { liveGateway = it }
    }

    fun selectConnection(mode: ConnectionMode) {
        if (busy || connectionMode == mode) return
        val previous = connectionMode
        run(onDone = {
            connectionMode = mode
            livePreferences.saveMode(mode)
            liveGateway = null
            wallet = null
        }, after = ::open) {
            // Clear pending consent before leaving. Never dispatch it through the new connection.
            if (previous == ConnectionMode.DEMO) {
                full.clearFullSession()
                cancelPid()
                cancelSigning()
            }
        }
    }

    fun saveConnection(settings: LiveSettings, onDone: () -> Unit) {
        run(onDone = {
            livePreferences.saveSettings(settings)
            liveSettings = settings
            liveGateway = null
            onDone()
        }) {
            try {
                settings.endpoints(BuildConfig.DEBUG)
                settings.releasePin()?.let { CatalogueAdmission(settings.runId, it, java.time.Clock.systemUTC(), MemoryCatalogueCheckpoint()) }
                settings.socketFactory()
            } catch (_: Exception) {
                throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
            }
        }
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
        after: (() -> Unit)? = null,
        operation: suspend WalletFlowGateway.() -> T,
    ) {
        if (busy) return
        busy = true
        error = null
        viewModelScope.launch {
            var succeeded = false
            try {
                val (result, snapshot) = withContext(Dispatchers.IO) {
                    val active = gateway()
                    active.operation() to active.snapshot()
                }
                wallet = snapshot
                onDone(result)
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
                if (wallet != null) {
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
