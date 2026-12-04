package bg.openwallet.wallet

import android.app.Application
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.PhysicalAndroidKeyBridge
import bg.openwallet.wallet.gateway.FullFlowGateway
import bg.openwallet.wallet.gateway.FullIssuer
import bg.openwallet.wallet.gateway.HandoffKind
import bg.openwallet.wallet.gateway.MigrationDocument
import bg.openwallet.wallet.gateway.PeerTrust
import bg.openwallet.wallet.gateway.WalletCredential
import bg.openwallet.wallet.gateway.WalletFlowGateway
import bg.openwallet.wallet.net.ConnectionMode
import bg.openwallet.wallet.net.EncryptedLiveActivationStateStore
import bg.openwallet.wallet.net.InMemoryLiveActivationStateStore
import bg.openwallet.wallet.net.LiveActivationStateStore
import bg.openwallet.wallet.net.LiveCredentialWiring
import bg.openwallet.wallet.net.LiveDeferredMembership
import bg.openwallet.wallet.net.LiveIssue
import bg.openwallet.wallet.net.LivePreferences
import bg.openwallet.wallet.net.LiveRecoveryRegistrar
import bg.openwallet.wallet.net.LiveRefusal
import bg.openwallet.wallet.net.LiveService
import bg.openwallet.wallet.net.LiveSettings
import bg.openwallet.wallet.net.LiveWalletHttpGateway
import bg.openwallet.wallet.net.ProductionTransport
import bg.openwallet.wallet.net.WalletTrustedTime
import bg.openwallet.wallet.storage.EncryptedCatalogueCheckpoints
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import bg.openwallet.wallet.zkp.AgePredicateProver
import bg.openwallet.wallet.zkp.LongfellowAndroidProver
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

internal const val SYNTHETIC_UI = false
internal const val BUILD_QUALIFICATION = "NOT CERTIFIED"

internal class WalletGatewayFactory(
    private val application: Application,
    private val prompt: PlatformSigningPrompt,
    private val trustedTimeClientProvider: () -> WalletTrustedTime? = {
        WalletTrustedTime.fromRelease(BuildConfig.TRUSTED_TIME_PINS, android.os.SystemClock::elapsedRealtime)
    },
    private val trustedTimeNowProvider: (() -> Instant?)? = null,
) {
    private val recovery = PlatformRecoveryRegistrar(prompt)
    private val deferredMembership by lazy {
        LiveDeferredMembership(EncryptedWalletStorage.android(application, "live-membership", "bgow.wallet.membership.v1"))
    }

    val physicalKeyLane = true
    val credentialHooks = bg.openwallet.wallet.net.LiveCredentialHooks()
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

    internal fun liveGateway(settings: LiveSettings): LiveWalletHttpGateway {
        val releasePin = configuration { settings.releasePin()?.encoded }
        val scope = configuration { keyScope(settings) }
        return liveGateway(
            settings = settings,
            checkpointStore = checkpoints.scope(settings.runId, releasePin),
            physicalWalletKeys = scope?.let(walletKeys::scoped) ?: walletKeys,
            signingKeys = this.signingKeys,
            ageProver = this.ageProver,
            deferredMembership = this.deferredMembership,
            activationStore = activationStoreForScope(scope),
        )
    }

    internal fun liveGateway(
        settings: LiveSettings,
        checkpointStore: CatalogueCheckpointStore? = null,
        physicalWalletKeys: AndroidHardwareKeyStore? = null,
        signingKeys: PhysicalAndroidKeyBridge? = this.signingKeys,
        ageProver: AgePredicateProver? = this.ageProver,
        deferredMembership: LiveDeferredMembership? = this.deferredMembership,
        activationStore: LiveActivationStateStore? = null,
    ): LiveWalletHttpGateway {
        val releasePin = if (checkpointStore == null) configuration { settings.releasePin()?.encoded } else null
        val scope = if (physicalWalletKeys == null || activationStore == null) configuration { keyScope(settings) } else null
        val resolvedCheckpoints = checkpointStore ?: checkpoints.scope(settings.runId, releasePin)
        val resolvedWalletKeys = physicalWalletKeys ?: scope?.let(walletKeys::scoped) ?: walletKeys
        val resolvedActivationStore = activationStore ?: activationStoreForScope(scope)
        val credentialKeys = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys(application, prompt)
        val pidOAuth = bg.openwallet.wallet.net.PidOAuthJournal {
            EncryptedWalletStorage.android(application,
                "live-pid-oauth-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(settings.runId)}", "bgow.wallet.pid-oauth.v1")
        }
        val pidSigningHistory = bg.openwallet.wallet.net.PidSigningHistory.fromRelease(BuildConfig.PID_SIGNING_HISTORY)
        val trustedTimeClient = trustedTimeClientProvider()
        val trustOrigin = java.net.URI("https://trust." + BuildConfig.SERVICE_DOMAIN)
        val trustedTimeReader: () -> Instant? = trustedTimeNowProvider ?: { trustedTimeClient?.now() }
        val runPlannedTeardown = settings.plannedTeardown ?: pidSigningHistory?.plannedTeardown ?: trustedTimeClient?.plannedTeardown
        val authorization = LiveCredentialWiring.authorization(credentialKeys, settings, ProductionTransport, pidOAuth = pidOAuth)
        val membership = configuration {
            LiveCredentialWiring.fullMembership(
                application, credentialKeys, settings, ProductionTransport,
                authorization, credentialHooks.eaaIssuerRoots,
                plannedTeardown = runPlannedTeardown,
            )
        }
        return LiveWalletHttpGateway(
            settings, ProductionTransport, resolvedCheckpoints,
            physicalWalletKeys = resolvedWalletKeys, signingKeys = signingKeys, ageProver = ageProver, deferredMembership = deferredMembership,
            recoveryRegistrar = recovery,
            fullSelfCareRegistrar = LiveRecoveryRegistrar(recovery::enrollFullSelfCare),
            fullSelfCareOverlay = BuildConfig.LIVE_FULL_SELF_CARE,
            activationStore = resolvedActivationStore,
            credentialAuthorization = authorization,
            poaIssuerTrust = bg.openwallet.wallet.net.PoaIssuerTrust.fromRelease(
                BuildConfig.POA_ISSUER_ROOTS,
                BuildConfig.PID_SIGNING_HISTORY,
                BuildConfig.POA_DOCUMENT_CRL,
                trustOrigin,
                BuildConfig.POA_STATUS_SIGNER_SPKI,
                plannedTeardown = runPlannedTeardown,
                crlStore = bg.openwallet.wallet.net.EncryptedPoaCrlStore {
                    EncryptedWalletStorage.android(
                        application,
                        "live-poa-crl-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(settings.runId)}",
                        "bgow.wallet.poa-crl.v1",
                    )
                },
            ),
            poaCover = bg.openwallet.wallet.net.LivePoaCoverClient(java.net.URI("https://attest." + BuildConfig.SERVICE_DOMAIN), ProductionTransport, settings),
            membershipAuthorization = membership,
            credentialKeys = credentialKeys,
            pidActivationReceiptKey = LiveCredentialWiring.receiptKey(BuildConfig.PID_ACTIVATION_RECEIPT_SPKI),
            pidSdJwtRoots = LiveCredentialWiring.issuerRoots(BuildConfig.PID_SD_JWT_ISSUER_ROOTS),
            pidSigningHistory = pidSigningHistory,
            credentialVault = (scope ?: configuration { keyScope(settings) })?.let {
                credentialHooks.vault(credentialStorage(it), settings.bases[LiveService.PID].orEmpty())
            },
            trustedTime = trustedTimeReader,
            trustedTimeClient = trustedTimeClient,
            trustedTimeOrigin = trustOrigin,
        )
    }

    private fun credentialStorage(scope: String) = EncryptedWalletStorage.android(
        application, "live-credentials-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(scope)}", "bgow.wallet.credentials.v1",
    )

    private inline fun <T> configuration(block: () -> T): T = try {
        block()
    } catch (refusal: LiveRefusal) {
        throw refusal
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
    }

    private fun keyScope(settings: LiveSettings): String? {
        if (settings.bases.values.all(String::isBlank)) return null
        val provider = settings.endpoints(ProductionTransport).getValue(LiveService.WALLET_PROVIDER)
        return "${provider.toASCIIString()}\n${settings.runId}"
    }

    private fun activationStoreForScope(scope: String?): LiveActivationStateStore {
        if (scope == null) return InMemoryLiveActivationStateStore()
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
