package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.LocalDiagnosticRecord
import bg.openwallet.androidwallet.PayloadFreeTelemetryPolicy
import java.util.UUID

internal const val APP_PROFILE = "synthetic-full-v1"

/** Only closed, payload-free events are accepted. The shell has no diagnostic sink. */
internal class WalletDiagnostics(private val platformMajor: Int, private val deviceClass: DeviceClass) {
    private val sessionReference = UUID.randomUUID().toString()

    enum class DeviceClass { EMULATOR, ANDROID_DEVICE }
    enum class HealthCode { ACTIVATION_AWAITING_EVIDENCE, ACTIVATION_CANCELLED }

    fun admit(code: HealthCode) {
        PayloadFreeTelemetryPolicy.admit(
            LocalDiagnosticRecord(
                appId = BuildConfig.APPLICATION_ID,
                buildId = BuildConfig.VERSION_NAME,
                profileId = APP_PROFILE,
                platformMajor = platformMajor.toString(),
                deviceClass = deviceClass.name,
                typedHealthOrExitCode = code.name,
                runScopedRotatingReference = sessionReference,
                rawMessage = null,
                payload = null,
                ageHours = 0,
                uploaded = false,
            ),
        )
    }
}
