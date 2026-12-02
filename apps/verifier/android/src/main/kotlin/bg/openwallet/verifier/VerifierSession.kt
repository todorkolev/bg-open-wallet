package bg.openwallet.verifier

import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.CompletedCheck
import bg.openwallet.verifier.proximity.ExchangeStage
import bg.openwallet.verifier.proximity.Iso18013DeviceResponseVerifier
import bg.openwallet.verifier.proximity.ProximityFixture
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.SyntheticProximityVerifier
import java.security.GeneralSecurityException
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.time.Instant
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

internal class VerifierSession internal constructor(
    private val scheduleExpiryOverride: (() -> Unit)?,
) : ViewModel() {
    constructor() : this(null)
    private var cachedVerifier: SyntheticProximityVerifier? = null
    private var cachedVerifierCreatedAtMs: Long = 0L
    private val diagnostics = VerifierDiagnostics(Build.VERSION.SDK_INT)
    private val current = MutableStateFlow<VerifierScreen>(VerifierScreen.Home(ProximityFixture.ADULT))
    val screen = current.asStateFlow()
    private var resultExpiry: Job? = null
    private var resultDeadlineRealtimeMs: Long = 0L

    private fun activeVerifier(): SyntheticProximityVerifier {
        val now = System.currentTimeMillis()
        val existing = cachedVerifier
        if (existing != null && now >= cachedVerifierCreatedAtMs && now - cachedVerifierCreatedAtMs < 12L * 60 * 60 * 1000) return existing
        return SyntheticProximityVerifier.prepareDemo().also {
            cachedVerifier = it
            cachedVerifierCreatedAtMs = now
        }
    }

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
                executeExchange(exchange.fixture, ::activeVerifier) { stage ->
                    current.update { state -> (state as? VerifierScreen.Exchange)?.copy(stage = stage) ?: state }
                }
            }
            diagnostics.admit(when (check.outcome) {
                is CheckOutcome.Verified -> VerifierDiagnostics.HealthCode.EXCHANGE_COMPLETED
                is CheckOutcome.Refused -> VerifierDiagnostics.HealthCode.EXCHANGE_REFUSED
            })
            current.value = VerifierScreen.Result(check)
            resultDeadlineRealtimeMs = android.os.SystemClock.elapsedRealtime() + 15 * 60 * 1000L
            scheduleResultExpiry()
        }
    }

    internal fun executeExchange(
        fixture: ProximityFixture,
        prepare: () -> SyntheticProximityVerifier,
        onStage: (ExchangeStage) -> Unit,
    ): CompletedCheck {
        var sessionStarted = false
        var lastStage = (current.value as? VerifierScreen.Exchange)?.stage ?: ExchangeStage.WAITING
        return try {
            val verifier = prepare()
            sessionStarted = true
            verifier.check(fixture) { stage ->
                lastStage = stage
                onStage(stage)
            }
        } catch (_: GeneralSecurityException) {
            failedExchange(lastStage, sessionStarted)
        } catch (_: IllegalArgumentException) {
            failedExchange(lastStage, sessionStarted)
        } catch (_: IllegalStateException) {
            failedExchange(lastStage, sessionStarted)
        } catch (_: java.io.IOException) {
            failedExchange(lastStage, sessionStarted)
        } catch (_: java.security.ProviderException) {
            failedExchange(lastStage, sessionStarted)
        }
    }

    private fun scheduleResultExpiry() {
        scheduleExpiryOverride?.let {
            it()
            return
        }
        resultExpiry?.cancel()
        resultExpiry = viewModelScope.launch {
            while (true) {
                val remaining = resultDeadlineRealtimeMs - android.os.SystemClock.elapsedRealtime()
                if (remaining <= 0L) break
                delay(remaining)
            }
            reset()
        }
    }

    fun expireResultIfDue() {
        if (current.value !is VerifierScreen.Result) return
        if (android.os.SystemClock.elapsedRealtime() >= resultDeadlineRealtimeMs) reset()
        else scheduleResultExpiry()
    }

    private fun defaultTrustedIacaRoots(): List<X509Certificate> =
        runCatching { Iso18013DeviceResponseVerifier.bundledAdmittedIacaRoots() }.getOrDefault(emptyList())

    internal fun verifyProximityResponse(
        responsePayload: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate> = defaultTrustedIacaRoots(),
        verificationTime: Instant = Instant.now(),
        eReaderPrivateKey: PrivateKey? = null,
    ): CompletedCheck {
        val responseCopy = responsePayload.copyOf()
        val transcriptCopy = sessionTranscript.copyOf()
        return try {
            val verified = Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = responseCopy,
                sessionTranscript = transcriptCopy,
                trustedIacaRoots = trustedIacaRoots,
                verificationTime = verificationTime,
                eReaderPrivateKey = eReaderPrivateKey,
            )
            CompletedCheck(
                outcome = CheckOutcome.Verified(ageOver18 = verified.ageOver18),
                stage = ExchangeStage.SESSION_ESTABLISHED,
                sessionBytesErased = true,
            )
        } catch (_: GeneralSecurityException) {
            CompletedCheck(
                outcome = CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                stage = ExchangeStage.SESSION_ESTABLISHED,
                sessionBytesErased = true,
            )
        } catch (_: IllegalArgumentException) {
            CompletedCheck(
                outcome = CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                stage = ExchangeStage.SESSION_ESTABLISHED,
                sessionBytesErased = true,
            )
        } catch (_: IllegalStateException) {
            CompletedCheck(
                outcome = CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                stage = ExchangeStage.SESSION_ESTABLISHED,
                sessionBytesErased = true,
            )
        } catch (_: java.security.ProviderException) {
            CompletedCheck(
                outcome = CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                stage = ExchangeStage.SESSION_ESTABLISHED,
                sessionBytesErased = true,
            )
        } finally {
            responseCopy.fill(0)
            transcriptCopy.fill(0)
        }
    }

    fun onProximityResponse(
        responsePayload: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate> = defaultTrustedIacaRoots(),
        verificationTime: Instant = Instant.now(),
        eReaderPrivateKey: PrivateKey? = null,
    ) {
        val check = verifyProximityResponse(
            responsePayload = responsePayload,
            sessionTranscript = sessionTranscript,
            trustedIacaRoots = trustedIacaRoots,
            verificationTime = verificationTime,
            eReaderPrivateKey = eReaderPrivateKey,
        )
        diagnostics.admit(when (check.outcome) {
            is CheckOutcome.Verified -> VerifierDiagnostics.HealthCode.EXCHANGE_COMPLETED
            is CheckOutcome.Refused -> VerifierDiagnostics.HealthCode.EXCHANGE_REFUSED
        })
        current.value = VerifierScreen.Result(check)
        resultDeadlineRealtimeMs = android.os.SystemClock.elapsedRealtime() + 15 * 60 * 1000L
        scheduleResultExpiry()
    }

    fun reset() {
        val exchange = current.value as? VerifierScreen.Exchange
        if (exchange?.working == true) return
        resultExpiry?.cancel()
        resultExpiry = null
        resultDeadlineRealtimeMs = 0L
        current.value = VerifierScreen.Home(exchange?.fixture ?: ProximityFixture.ADULT)
    }

    private fun failedExchange(stage: ExchangeStage, sessionStarted: Boolean) = CompletedCheck(
        CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
        stage,
        // Only report an erasure failure when a proximity session actually started and may have held live session bytes.
        sessionBytesErased = !sessionStarted,
    )
}
