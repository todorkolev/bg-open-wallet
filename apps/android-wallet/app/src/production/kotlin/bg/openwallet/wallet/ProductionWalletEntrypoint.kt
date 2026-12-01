package bg.openwallet.wallet

import android.app.Application
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.PhysicalAndroidKeyBridge
import bg.openwallet.wallet.gateway.WalletFlowGateway
import bg.openwallet.wallet.net.LiveActivationStateStore
import bg.openwallet.wallet.net.LiveDeferredMembership
import bg.openwallet.wallet.net.LiveSettings
import bg.openwallet.wallet.net.LiveWalletHttpGateway
import bg.openwallet.wallet.zkp.AgePredicateProver

/** Production-package entrypoint exposing the live wallet HTTP gateway cleanly under `bg.openwallet.wallet`. */
class ProductionWalletEntrypoint internal constructor(
    application: Application,
    prompt: PlatformSigningPrompt,
) {
    constructor(application: Application) : this(application, PlatformSigningPrompt(application))

    private val factory = WalletGatewayFactory(application, prompt)

    val applicationPackage: String = "bg.openwallet.wallet"
    val usesHardwareKeyLane: Boolean get() = factory.physicalKeyLane

    internal fun createLiveGateway(settings: LiveSettings): WalletFlowGateway = factory.liveGateway(settings)

    internal fun createLiveHttpGateway(settings: LiveSettings): LiveWalletHttpGateway = factory.liveGateway(settings)

    internal fun createLiveHttpGateway(
        settings: LiveSettings,
        checkpointStore: CatalogueCheckpointStore?,
        physicalWalletKeys: AndroidHardwareKeyStore?,
        signingKeys: PhysicalAndroidKeyBridge? = null,
        ageProver: AgePredicateProver? = null,
        deferredMembership: LiveDeferredMembership? = null,
        activationStore: LiveActivationStateStore? = null,
    ): LiveWalletHttpGateway = factory.liveGateway(
        settings = settings,
        checkpointStore = checkpointStore,
        physicalWalletKeys = physicalWalletKeys,
        signingKeys = signingKeys,
        ageProver = ageProver,
        deferredMembership = deferredMembership,
        activationStore = activationStore,
    )

    internal fun validateSettings(settings: LiveSettings) = factory.validate(settings)
}
