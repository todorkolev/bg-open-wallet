package bg.openwallet.synthetic.verifier

import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.synthetic.verifier.proximity.CheckOutcome
import bg.openwallet.synthetic.verifier.proximity.CompletedCheck
import bg.openwallet.synthetic.verifier.proximity.ExchangeStage
import bg.openwallet.synthetic.verifier.proximity.ProximityFixture
import bg.openwallet.synthetic.verifier.proximity.RefusalCode
import bg.openwallet.synthetic.verifier.proximity.SyntheticProximityVerifier
import java.security.GeneralSecurityException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal sealed interface VerifierScreen {
    data class Home(val fixture: ProximityFixture) : VerifierScreen
    data class Exchange(
        val fixture: ProximityFixture,
        val stage: ExchangeStage = ExchangeStage.WAITING,
        val working: Boolean = false,
    ) : VerifierScreen
    data class Result(val check: CompletedCheck) : VerifierScreen
}

internal class VerifierSession : ViewModel() {
    private val verifier by lazy { SyntheticProximityVerifier.prepareDemo() }
    private val diagnostics = VerifierDiagnostics(Build.VERSION.SDK_INT)
    private val current = MutableStateFlow<VerifierScreen>(VerifierScreen.Home(ProximityFixture.ADULT))
    val screen = current.asStateFlow()
    private var resultExpiry: Job? = null

    fun select(fixture: ProximityFixture) {
        if (current.value is VerifierScreen.Home) current.value = VerifierScreen.Home(fixture)
    }

    fun start() {
        val home = current.value as? VerifierScreen.Home ?: return
        current.value = VerifierScreen.Exchange(home.fixture)
    }

    fun exchange() {
        val exchange = current.value as? VerifierScreen.Exchange ?: return
        if (exchange.working) return
        current.value = exchange.copy(working = true)
        viewModelScope.launch {
            val check = withContext(Dispatchers.IO) {
                try {
                    verifier.check(exchange.fixture) { stage ->
                        current.update { state -> (state as VerifierScreen.Exchange).copy(stage = stage) }
                    }
                } catch (_: GeneralSecurityException) {
                    failedExchange()
                } catch (_: IllegalStateException) {
                    failedExchange()
                } catch (_: java.security.ProviderException) {
                    failedExchange()
                }
            }
            diagnostics.admit(when (check.outcome) {
                is CheckOutcome.Verified -> VerifierDiagnostics.HealthCode.EXCHANGE_COMPLETED
                is CheckOutcome.Refused -> VerifierDiagnostics.HealthCode.EXCHANGE_REFUSED
            })
            current.value = VerifierScreen.Result(check)
            resultExpiry = viewModelScope.launch {
                delay(15 * 60 * 1000L)
                reset()
            }
        }
    }

    fun reset() {
        val exchange = current.value as? VerifierScreen.Exchange
        if (exchange?.working == true) return
        resultExpiry?.cancel()
        resultExpiry = null
        current.value = VerifierScreen.Home(exchange?.fixture ?: ProximityFixture.ADULT)
    }

    private fun failedExchange() = CompletedCheck(
        CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
        (current.value as VerifierScreen.Exchange).stage,
        sessionBytesErased = false,
    )
}
