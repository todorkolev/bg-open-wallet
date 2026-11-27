package bg.openwallet.synthetic.wallet

import android.app.Application
import android.os.Build
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.synthetic.wallet.demo.DemoIssuer
import bg.openwallet.synthetic.wallet.demo.DEMO_PIN
import bg.openwallet.synthetic.wallet.demo.EncryptedDemoStorage
import bg.openwallet.synthetic.wallet.demo.PID_ISSUER
import bg.openwallet.synthetic.wallet.demo.RP_PURPOSE
import bg.openwallet.synthetic.wallet.demo.RP_CONTROLLER
import bg.openwallet.synthetic.wallet.demo.AGE_ISSUER
import bg.openwallet.synthetic.wallet.demo.SyntheticDemoGateway
import bg.openwallet.synthetic.wallet.demo.makeDemoPeer
import bg.openwallet.synthetic.wallet.gateway.FullFlowGateway
import bg.openwallet.synthetic.wallet.gateway.PeerTrust
import bg.openwallet.synthetic.wallet.gateway.WalletCredential
import bg.openwallet.synthetic.wallet.gateway.WalletFlowGateway
import bg.openwallet.synthetic.wallet.net.*
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver

internal const val SYNTHETIC_UI = true
internal const val BUILD_QUALIFICATION = "SYNTHETIC TEST / NOT CERTIFIED"
internal const val APP_PROFILE = "synthetic-full-v1"
internal val paymentPinHint: String? get() = DEMO_PIN

internal class WalletGatewayFactory(application: Application, prompt: PlatformSigningPrompt) {
    val physicalKeyLane = BuildConfig.PHYSICAL_KEY_LANE
    private val transport = SyntheticTransport(BuildConfig.DEBUG)
    private val demoGateway by lazy {
        SyntheticDemoGateway(
            EncryptedDemoStorage.android(application),
            androidSdk = Build.VERSION.SDK_INT,
            abi = LongfellowAndroidProver.installedAbi(application),
            keyLane = if (physicalKeyLane) KeyLane.PHYSICAL_ANDROID else KeyLane.SYNTHETIC_TEST,
            physicalSigning = if (physicalKeyLane) AndroidKeystorePhysicalBridge(application, prompt) else null,
        )
    }

    fun gateway(mode: ConnectionMode, settings: LiveSettings, preferences: LivePreferences): WalletFlowGateway =
        when (mode) {
            ConnectionMode.DEMO -> demoGateway
            ConnectionMode.LIVE -> LiveSyntheticHttpGateway(settings, transport, preferences.checkpoints(settings))
        }

    fun validate(liveSettings: LiveSettings) {
        liveSettings.endpoints(transport)
        liveSettings.releasePin()
        // A missing pin can be saved, but it cannot open an HTTPS connection.
        liveSettings.pinnedSocketFactory()
    }
}

internal fun WalletCredential.localizedIssuerLabel(): Int? = when (issuer) {
    PID_ISSUER -> R.string.pid_issuer_display
    AGE_ISSUER -> R.string.age_issuer_display
    else -> DemoIssuer.entries.firstOrNull { it.descriptor.id == id }?.descriptor?.label
}

internal suspend fun FullFlowGateway.simulatePeer(trust: PeerTrust): Boolean =
    verifyPeer(makeDemoPeer(trust))

internal fun disclosurePurposeLabel(value: String): Int? = R.string.consent_purpose_value.takeIf { value == RP_PURPOSE }

internal fun disclosureControllerLabel(value: String): Int? = R.string.consent_controller_value.takeIf { value == RP_CONTROLLER }
