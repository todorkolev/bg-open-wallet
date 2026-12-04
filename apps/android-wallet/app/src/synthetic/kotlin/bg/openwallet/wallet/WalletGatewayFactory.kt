package bg.openwallet.wallet

import android.app.Application
import android.os.Build
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.wallet.demo.DemoIssuer
import bg.openwallet.wallet.demo.DEMO_PAYEE_NAME
import bg.openwallet.wallet.demo.DEMO_PDF_FILENAME
import bg.openwallet.wallet.demo.EncryptedDemoStorage
import bg.openwallet.wallet.demo.PID_ISSUER
import bg.openwallet.wallet.demo.RP_PURPOSE
import bg.openwallet.wallet.demo.RP_AUTHORITY
import bg.openwallet.wallet.demo.RP_NAME
import bg.openwallet.wallet.demo.RP_LAWFUL_BASIS
import bg.openwallet.wallet.demo.BROWSER_INTERMEDIARY
import bg.openwallet.wallet.demo.EHIC_AUTHENTIC_SOURCE_CODE
import bg.openwallet.wallet.demo.EHIC_ISSUER
import bg.openwallet.wallet.demo.EHIC_RP_AUTHORITY
import bg.openwallet.wallet.demo.EHIC_RP_CONTROLLER
import bg.openwallet.wallet.demo.EHIC_RP_NAME
import bg.openwallet.wallet.demo.EHIC_RP_PURPOSE
import bg.openwallet.wallet.demo.INTERMEDIARY_PURPOSE
import bg.openwallet.wallet.demo.MDL_ISSUER
import bg.openwallet.wallet.demo.MDL_RP_AUTHORITY
import bg.openwallet.wallet.demo.MDL_RP_CONTROLLER
import bg.openwallet.wallet.demo.MDL_RP_NAME
import bg.openwallet.wallet.demo.MDL_RP_PURPOSE
import bg.openwallet.wallet.demo.MEMBERSHIP_TYPE
import bg.openwallet.wallet.demo.PAYMENT_PARTY
import bg.openwallet.wallet.demo.PEER_PARTY
import bg.openwallet.wallet.demo.PREDICATE_PARTY
import bg.openwallet.wallet.demo.REPORT_AUTHORITY
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.HandoffKind
import bg.openwallet.wallet.gateway.MigrationDocument
import bg.openwallet.wallet.demo.RP_CONTROLLER
import bg.openwallet.wallet.demo.AGE_ISSUER
import bg.openwallet.wallet.demo.SyntheticDemoGateway
import bg.openwallet.wallet.demo.makeDemoPeer
import bg.openwallet.wallet.gateway.FullFlowGateway
import bg.openwallet.wallet.gateway.FullIssuer
import bg.openwallet.wallet.gateway.PeerTrust
import bg.openwallet.wallet.gateway.WalletCredential
import bg.openwallet.wallet.gateway.WalletFlowGateway
import bg.openwallet.wallet.net.*
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import bg.openwallet.wallet.zkp.LongfellowAndroidProver
import java.time.Instant

internal const val SYNTHETIC_UI = true
internal const val BUILD_QUALIFICATION = "SYNTHETIC TEST / NOT CERTIFIED"

internal class WalletGatewayFactory(
    private val application: Application,
    private val prompt: PlatformSigningPrompt,
    private val trustedTimeClientProvider: () -> WalletTrustedTime? = {
        WalletTrustedTime.fromRelease(BuildConfig.TRUSTED_TIME_PINS, android.os.SystemClock::elapsedRealtime)
    },
    private val trustedTimeNowProvider: (() -> Instant?)? = null,
) {
    private val deferredMembership by lazy {
        LiveDeferredMembership(EncryptedWalletStorage.android(application, "live-membership", "bgow.wallet.membership.v1"))
    }

    val physicalKeyLane = false
    val credentialHooks = bg.openwallet.wallet.net.LiveCredentialHooks()
    private val transport = SyntheticTransport(BuildConfig.DEBUG)
    private val walletKeys by lazy { AndroidHardwareKeyStore(application, prompt) }
    private val demoGateway by lazy {
        SyntheticDemoGateway(
            EncryptedDemoStorage.android(application),
            androidSdk = Build.VERSION.SDK_INT,
            abi = LongfellowAndroidProver.installedAbi(application),
            keyLane = KeyLane.SYNTHETIC_TEST,
        )
    }

    fun gateway(mode: ConnectionMode, settings: LiveSettings, preferences: LivePreferences): WalletFlowGateway =
        when (mode) {
            ConnectionMode.DEMO -> demoGateway
            ConnectionMode.LIVE -> liveGateway(settings, preferences)
        }

    private fun liveGateway(settings: LiveSettings, preferences: LivePreferences): LiveWalletHttpGateway {
        val credentialKeys = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys(application, prompt)
        val pidOAuth = bg.openwallet.wallet.net.PidOAuthJournal {
            EncryptedWalletStorage.android(application,
                "live-pid-oauth-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(settings.runId)}", "bgow.wallet.pid-oauth.v1")
        }
        val pidSigningHistory = bg.openwallet.wallet.net.PidSigningHistory.fromRelease(BuildConfig.PID_SIGNING_HISTORY)
        val trustedTimeClient = trustedTimeClientProvider()
        val trustOrigin = java.net.URI("https://trust." + "bg-open-wallet.test")
        val trustedTimeReader: () -> Instant? = trustedTimeNowProvider ?: { trustedTimeClient?.now() }
        val runPlannedTeardown = settings.plannedTeardown ?: pidSigningHistory?.plannedTeardown ?: trustedTimeClient?.plannedTeardown
        val authorization = LiveCredentialWiring.authorization(credentialKeys, settings, transport, pidOAuth = pidOAuth)
        val membership = configuration {
            LiveCredentialWiring.fullMembership(
                application, credentialKeys, settings, transport,
                authorization, credentialHooks.eaaIssuerRoots,
                plannedTeardown = runPlannedTeardown,
            )
        }
        return LiveWalletHttpGateway(
            settings, transport, configuration { preferences.checkpoints(settings) },
            physicalWalletKeys = walletKeys,
            deferredMembership = deferredMembership,
            credentialAuthorization = authorization,
            poaIssuerTrust = bg.openwallet.wallet.net.PoaIssuerTrust.fromRelease(
                BuildConfig.POA_ISSUER_ROOTS,
                BuildConfig.PID_SIGNING_HISTORY,
                BuildConfig.POA_DOCUMENT_CRL,
                trustOrigin,
                BuildConfig.POA_STATUS_SIGNER_SPKI,
                plannedTeardown = runPlannedTeardown,
                crlStore = bg.openwallet.wallet.net.EncryptedPoaCrlStore {
                    bg.openwallet.wallet.storage.EncryptedWalletStorage.android(
                        application,
                        "live-poa-crl-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(settings.runId)}",
                        "bgow.wallet.poa-crl.v1",
                    )
                },
            ),
            poaCover = bg.openwallet.wallet.net.LivePoaCoverClient(java.net.URI("https://attest." + "bg-open-wallet.test"), transport, settings),
            membershipAuthorization = membership,
            credentialKeys = credentialKeys,
            pidActivationReceiptKey = LiveCredentialWiring.receiptKey(BuildConfig.PID_ACTIVATION_RECEIPT_SPKI),
            pidSdJwtRoots = LiveCredentialWiring.issuerRoots(BuildConfig.PID_SD_JWT_ISSUER_ROOTS),
            pidSigningHistory = pidSigningHistory,
            credentialVault = credentialHooks.vault(
                bg.openwallet.wallet.storage.EncryptedWalletStorage.android(
                    application,
                    "live-credentials-${bg.openwallet.wallet.net.LiveCredentialHooks.storageId(settings.runId + "\n" + settings.bases[bg.openwallet.wallet.net.LiveService.PID].orEmpty())}",
                    "bgow.wallet.credentials.v1",
                ),
                settings.bases[bg.openwallet.wallet.net.LiveService.PID].orEmpty(),
            ),
            trustedTime = trustedTimeReader,
            trustedTimeClient = trustedTimeClient,
            trustedTimeOrigin = trustOrigin,
        )
    }

    private inline fun <T> configuration(block: () -> T): T = try {
        block()
    } catch (refusal: LiveRefusal) {
        throw refusal
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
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
    MDL_ISSUER -> R.string.mdl_issuer_display
    EHIC_ISSUER -> R.string.ehic_issuer_display
    AGE_ISSUER -> R.string.age_issuer_display
    else -> DemoIssuer.entries.firstOrNull { it.descriptor.id == id }?.descriptor?.localizedLabel()
}

internal suspend fun FullFlowGateway.simulatePeer(trust: PeerTrust): Boolean =
    verifyPeer(makeDemoPeer(trust))

internal fun disclosurePurposeLabel(value: String): Int? = when (value) {
    RP_PURPOSE -> R.string.consent_purpose_value
    MDL_RP_PURPOSE -> R.string.consent_purpose_mdl
    EHIC_RP_PURPOSE -> R.string.consent_purpose_ehic
    INTERMEDIARY_PURPOSE -> R.string.full_intermediary_purpose
    else -> null
}

internal fun disclosureControllerLabel(value: String): Int? = when (value) {
    RP_CONTROLLER -> R.string.consent_controller_value
    MDL_RP_CONTROLLER -> R.string.consent_controller_mdl
    EHIC_RP_CONTROLLER -> R.string.consent_controller_ehic
    else -> null
}

internal fun FullIssuer.fixtureLabel(): Int? = when (this) {
    DemoIssuer.MEMBERSHIP_A.descriptor -> R.string.full_issuer_a
    DemoIssuer.MEMBERSHIP_B.descriptor -> R.string.full_issuer_b
    DemoIssuer.CROSS_BORDER.descriptor -> R.string.full_issuer_foreign
    else -> null
}


internal fun disclosureRequesterLabel(value: String): Int? = when (value) {
    RP_AUTHORITY, RP_NAME -> R.string.consent_requester_value
    MDL_RP_AUTHORITY, MDL_RP_NAME -> R.string.consent_requester_mdl
    EHIC_RP_AUTHORITY, EHIC_RP_NAME -> R.string.consent_requester_ehic
    BROWSER_INTERMEDIARY.name -> R.string.consent_intermediary_value
    PEER_PARTY.name -> R.string.history_party_peer
    PREDICATE_PARTY.name -> R.string.history_party_predicate
    PAYMENT_PARTY.name -> R.string.history_party_payment
    else -> null
}

internal fun claimValueLabel(id: String, value: String): Int? = when {
    id == "authentic_source" && value == EHIC_AUTHENTIC_SOURCE_CODE -> R.string.ehic_institution_display
    else -> null
}

internal fun rightsAuthorityLabel(value: String): Int? = when (value) {
    "https://rights.bg-open-wallet.test", "rights.bg-open-wallet.test", REPORT_AUTHORITY -> R.string.rights_authority_dpa
    "https://selfcare.bg-open-wallet.test", "selfcare.bg-open-wallet.test" -> R.string.rights_authority_selfcare
    "https://support.bg-open-wallet.test", "support.bg-open-wallet.test" -> R.string.rights_authority_support
    else -> null
}

internal fun migrationIssuerLabel(document: MigrationDocument): Int? =
    DemoIssuer.entries.firstOrNull { it.descriptor.id == document.id }?.descriptor?.localizedLabel()

internal fun disclosureLawfulBasisLabel(value: String): Int? =
    R.string.consent_lawful_not_applicable.takeIf { value == RP_LAWFUL_BASIS }

internal fun signingFileNameLabel(value: String): Int? = when (value) {
    DEMO_PDF_FILENAME, "synthetic-test.pdf" -> R.string.signing_sample_filename
    else -> null
}

internal fun paymentFixtureLabel(key: String, value: String): Int? = when (key to value) {
    "name" to DEMO_PAYEE_NAME -> R.string.payment_sample_payee
    "service" to "Synthetic Banking" -> R.string.payment_sample_banking
    "legal_name" to "Synthetic Account Services" -> R.string.payment_sample_account_service
    "brand_name" to "Account Demo" -> R.string.payment_sample_account_brand
    "description" to "Read synthetic account balances" -> R.string.payment_sample_account_description
    "purpose" to "Recurring civic services" -> R.string.payment_sample_mandate_purpose
    else -> null
}

internal fun fixtureCredentialTypeLabel(type: String?): Int? = when (type) {
    MEMBERSHIP_TYPE, CATALOGUE_MEMBERSHIP_TYPE -> CredentialKind.MEMBERSHIP.title()
    else -> null
}

internal fun defaultRightsAuthorityHost(kind: HandoffKind): String = when (kind) {
    HandoffKind.SELF_CARE -> "selfcare.bg-open-wallet.test"
    HandoffKind.SUPPORT -> "support.bg-open-wallet.test"
    HandoffKind.CONTROLLER, HandoffKind.BLOCKED_REQUEST -> "rights.bg-open-wallet.test"
}
