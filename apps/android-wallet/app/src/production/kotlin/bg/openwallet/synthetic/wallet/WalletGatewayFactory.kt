package bg.openwallet.synthetic.wallet

import android.app.Application
import bg.openwallet.synthetic.wallet.gateway.FullFlowGateway
import bg.openwallet.synthetic.wallet.gateway.PeerTrust
import bg.openwallet.synthetic.wallet.gateway.WalletCredential
import bg.openwallet.synthetic.wallet.gateway.WalletFlowGateway
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.LivePreferences
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import bg.openwallet.synthetic.wallet.storage.EncryptedCatalogueCheckpoints
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver

internal const val SYNTHETIC_UI = false
internal const val BUILD_QUALIFICATION = "NOT CERTIFIED"
internal const val APP_PROFILE = "production"
internal val paymentPinHint: String? get() = null

internal class WalletGatewayFactory(application: Application, prompt: PlatformSigningPrompt) {
    val physicalKeyLane = true
    private val signingKeys = AndroidKeystorePhysicalBridge(application, prompt)
    private val ageProver = LongfellowAndroidProver(LongfellowAndroidProver.installedAbi(application))
    private val checkpoints by lazy {
        EncryptedCatalogueCheckpoints(
            EncryptedWalletStorage.android(application, "wallet", "bgow.wallet.storage.v1"),
        )
    }

    @Suppress("UNUSED_PARAMETER")
    fun gateway(mode: ConnectionMode, settings: LiveSettings, preferences: LivePreferences): WalletFlowGateway {
        require(mode == ConnectionMode.LIVE)
        return LiveSyntheticHttpGateway(
            settings, ProductionTransport, checkpoints.scope(settings.runId, settings.releasePin()?.encoded),
            signingKeys = signingKeys, ageProver = ageProver,
        )
    }

    fun validate(liveSettings: LiveSettings) {
        liveSettings.endpoints(ProductionTransport)
        liveSettings.releasePin()
        ProductionTransport.socketFactory(liveSettings)
    }
}

internal fun WalletCredential.localizedIssuerLabel(): Int? = null

@Suppress("UNUSED_PARAMETER")
internal suspend fun FullFlowGateway.simulatePeer(trust: PeerTrust): Boolean = error("Peer input required")

@Suppress("UNUSED_PARAMETER")
internal fun disclosurePurposeLabel(value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun disclosureControllerLabel(value: String): Int? = null
