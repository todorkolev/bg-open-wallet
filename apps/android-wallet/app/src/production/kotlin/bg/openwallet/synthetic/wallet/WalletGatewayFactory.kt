package bg.openwallet.synthetic.wallet

import android.app.Application
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.PhysicalAndroidKeyBridge
import bg.openwallet.synthetic.wallet.gateway.FullFlowGateway
import bg.openwallet.synthetic.wallet.gateway.FullIssuer
import bg.openwallet.synthetic.wallet.gateway.HandoffKind
import bg.openwallet.synthetic.wallet.gateway.MigrationDocument
import bg.openwallet.synthetic.wallet.gateway.PeerTrust
import bg.openwallet.synthetic.wallet.gateway.WalletCredential
import bg.openwallet.synthetic.wallet.gateway.WalletFlowGateway
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.EncryptedLiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.InMemoryLiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.LiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.LiveDeferredMembership
import bg.openwallet.synthetic.wallet.net.LivePreferences
import bg.openwallet.synthetic.wallet.net.LiveRecoveryRegistrar
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import bg.openwallet.synthetic.wallet.storage.EncryptedCatalogueCheckpoints
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import bg.openwallet.synthetic.wallet.zkp.AgePredicateProver
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver
import java.security.MessageDigest
import java.util.Base64

internal const val SYNTHETIC_UI = false
internal const val BUILD_QUALIFICATION = "NOT CERTIFIED"

internal class WalletGatewayFactory(
    private val application: Application,
    prompt: PlatformSigningPrompt,
) {
    private val recovery = PlatformRecoveryRegistrar(prompt)
    private val deferredMembership by lazy {
        LiveDeferredMembership(EncryptedWalletStorage.android(application, "live-membership", "bgow.wallet.membership.v1"))
    }

    val physicalKeyLane = true
    private val walletKeys by lazy { AndroidHardwareKeyStore(application, prompt) }
    private val signingKeys by lazy { AndroidKeystorePhysicalBridge(application, prompt) }
    private val ageProver by lazy { LongfellowAndroidProver(LongfellowAndroidProver.installedAbi(application)) }
    private val checkpoints by lazy {
        EncryptedCatalogueCheckpoints(
            EncryptedWalletStorage.android(application, "wallet", "bgow.wallet.storage.v1"),
        )
    }

    @Suppress("UNUSED_PARAMETER")
    fun gateway(mode: ConnectionMode, settings: LiveSettings, preferences: LivePreferences): WalletFlowGateway {
        require(mode == ConnectionMode.LIVE)
        return liveGateway(settings)
    }

    internal fun liveGateway(
        settings: LiveSettings,
        checkpointStore: CatalogueCheckpointStore = checkpoints.scope(settings.runId, settings.releasePin()?.encoded),
        physicalWalletKeys: AndroidHardwareKeyStore = keyScope(settings)?.let(walletKeys::scoped) ?: walletKeys,
        signingKeys: PhysicalAndroidKeyBridge? = this.signingKeys,
        ageProver: AgePredicateProver? = this.ageProver,
        deferredMembership: LiveDeferredMembership? = this.deferredMembership,
        activationStore: LiveActivationStateStore = activationStore(settings),
    ) = LiveSyntheticHttpGateway(
        settings, ProductionTransport, checkpointStore,
        physicalWalletKeys = physicalWalletKeys, signingKeys = signingKeys, ageProver = ageProver, deferredMembership = deferredMembership,
        recoveryRegistrar = recovery,
        fullSelfCareRegistrar = LiveRecoveryRegistrar(recovery::enrollFullSelfCare),
        fullSelfCareOverlay = BuildConfig.LIVE_FULL_SELF_CARE,
        activationStore = activationStore,
    )

    private fun keyScope(settings: LiveSettings): String? {
        if (settings.bases.values.all(String::isBlank)) return null
        val provider = settings.endpoints(ProductionTransport).getValue(LiveService.WALLET_PROVIDER)
        return "${provider.toASCIIString()}\n${settings.runId}"
    }

    private fun activationStore(settings: LiveSettings): LiveActivationStateStore {
        val scope = keyScope(settings) ?: return InMemoryLiveActivationStateStore()
        val id = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(scope.toByteArray(Charsets.UTF_8)))
        return EncryptedLiveActivationStateStore(
            EncryptedWalletStorage.android(application, "live-activation-$id", "bgow.wallet.activation.v1"), scope,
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

@Suppress("UNUSED_PARAMETER")
internal fun FullIssuer.fixtureLabel(): Int? = null


@Suppress("UNUSED_PARAMETER")
internal fun disclosureRequesterLabel(value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun rightsAuthorityLabel(value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun migrationIssuerLabel(document: MigrationDocument): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun disclosureLawfulBasisLabel(value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun signingFileNameLabel(value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun paymentFixtureLabel(key: String, value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun fixtureCredentialTypeLabel(type: String?): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun claimValueLabel(id: String, value: String): Int? = null

@Suppress("UNUSED_PARAMETER")
internal fun defaultRightsAuthorityHost(kind: HandoffKind): String = ""
