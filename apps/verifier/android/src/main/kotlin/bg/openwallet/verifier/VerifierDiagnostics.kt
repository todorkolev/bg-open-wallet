package bg.openwallet.verifier

import bg.openwallet.androidwallet.LocalDiagnosticRecord
import bg.openwallet.androidwallet.PayloadFreeTelemetryPolicy
import java.util.UUID

/** Closed events, validated in both build variants. There is no diagnostic sink. */
internal class VerifierDiagnostics(
    private val platformMajor: Int,
    private val profileId: String = DEFAULT_PROFILE_ID,
    private val admitRecord: (LocalDiagnosticRecord) -> Unit = PayloadFreeTelemetryPolicy::admit,
) {
    companion object {
        const val DEFAULT_PROFILE_ID: String = "bgow-verifier-v1"
    }

    enum class HealthCode { EXCHANGE_COMPLETED, EXCHANGE_REFUSED }

    fun admit(code: HealthCode) {
        admitRecord(LocalDiagnosticRecord(
            appId = BuildConfig.APPLICATION_ID,
            buildId = BuildConfig.VERSION_NAME,
            profileId = profileId,
            platformMajor = platformMajor.toString(),
            deviceClass = "ANDROID",
            typedHealthOrExitCode = code.name,
            runScopedRotatingReference = UUID.randomUUID().toString(),
            rawMessage = null,
            payload = null,
            ageHours = 0,
            uploaded = false,
        ))
    }
}
