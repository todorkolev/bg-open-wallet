package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.walletprovider.DeviceEvidenceVerifier
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.JdbcLifecycleStore
import bg.openwallet.walletprovider.JdbcWalletRepository
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.LifecycleReceiptAuthenticator
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderInternalTlsServer
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WebAuthnVerifier
import bg.openwallet.walletprovider.hardwareDeviceEvidenceVerifierFromEnvironment
import bg.openwallet.walletprovider.internalTlsListenerConfigFromEnvironment
import bg.openwallet.walletprovider.walletProviderApi
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.security.SecureRandom
import java.nio.file.Files
import java.time.Instant
import java.util.Base64

internal fun wallet() {
    val url = "jdbc:postgresql://postgres:5432/wallet"
    val password = env("BGOW_WP_DATABASE_PASSWORD")
    val lifecycleStore = JdbcLifecycleStore(url, "wallet_runtime", password, clock)
    val repository = JdbcWalletRepository(url, "wallet_runtime", password, lifecycleStore = lifecycleStore, fullSelfCareEnabled = true)
    fun secret() = ByteArray(32).also(SecureRandom()::nextBytes)
    val lifecycle = WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(secret()))
    val plannedTeardown = Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    val signers = listOf(wiaSigner, kaSigner, cleanupSigner).associateWith(::keyPair)
    val rootDer = b64Std(Files.readAllBytes(material.resolve("demo-wallet-root.der")))
    fun binding(label: String) = SignerBinding(label,
        listOf(b64Std(Files.readAllBytes(material.resolve("$label.der")))), rootDer)
    val profile = CanonicalPidProfile
    val keys = object : KeyOperations {
        override fun signEs256(logicalKeyId: String, signingInput: ByteArray) = sign(signers.getValue(logicalKeyId), signingInput)
        override fun ready() = true
    }
    val callbackSecretRaw = System.getenv("BGOW_WP_ISSUER_CALLBACK_SECRET")?.takeIf(String::isNotBlank)
        ?: env("BGOW_DEMO_ISSUER_CALLBACK_SECRET")
    val config = WalletProviderConfig(
        profile.profileId, profile.clientId, run, plannedTeardown,
        plannedTeardown.plusSeconds(31 * 86_400L),
        profile.statusUri(profile.wiaStatusTemplate, run, "list-1"),
        profile.statusUri(profile.kaStatusTemplate, run, "list-1"),
        profile.keyCertificationUri, profile.walletCertificationUri,
        "1.0.0", profile.walletLink, binding(wiaSigner), binding(kaSigner), binding(cleanupSigner),
        mapOf(IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test", IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test"),
        Base64.getUrlDecoder().decode(callbackSecretRaw), "SYNTHETIC_FULL_V1",
        pidIssuerPeerIdentity = System.getenv("BGOW_WP_PID_ISSUER_SVID")?.trim()?.takeIf(String::isNotEmpty)
            ?: "spiffe://bg-open-wallet.test/pid-provider",
        poaIssuerPeerIdentity = System.getenv("BGOW_WP_POA_ISSUER_SVID")?.trim()?.takeIf(String::isNotEmpty)
            ?: "spiffe://bg-open-wallet.test/attestation-provider",
    )
    val layouts = WalletStatusLayouts(config)
    val service = WalletProviderService(repository, WebAuthnVerifier(clock), DeviceEvidenceVerifier(publicKey("demo-device-evidence")),
        keys, config, clock, lifecycle = lifecycle, statusCandidates = layouts,
        hardwareDeviceEvidenceVerifier = hardwareDeviceEvidenceVerifierFromEnvironment(System.getenv()))
    startWalletStatus(url, password, config, layouts)
    val internalTlsServer = internalTlsListenerConfigFromEnvironment(System.getenv())?.let {
        WalletProviderInternalTlsServer.start(service, it)
    }
    val edgeProxy = env("BGOW_SELFCARE_TRUSTED_PROXY_CIDRS")
    try {
        embeddedServer(CIO, port = 8080, host = "0.0.0.0") {
            walletProviderApi(service, lifecycle, trustedProxyCidrs = listOf(edgeProxy))
        }.start(wait = true)
    } finally {
        internalTlsServer?.close()
    }
}
