package bg.openwallet.demostack

import bg.openwallet.walletprovider.DeviceEvidenceVerifier
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.JdbcLifecycleStore
import bg.openwallet.walletprovider.JdbcWalletRepository
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.LifecycleReceiptAuthenticator
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WebAuthnVerifier
import bg.openwallet.walletprovider.walletProviderApi
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.security.SecureRandom

internal fun wallet() {
    val url = "jdbc:postgresql://postgres:5432/wallet"
    val password = env("BGOW_WP_DATABASE_PASSWORD")
    val lifecycleStore = JdbcLifecycleStore(url, "wallet_runtime", password, clock)
    val repository = JdbcWalletRepository(url, "wallet_runtime", password, lifecycleStore = lifecycleStore, fullSelfCareEnabled = true)
    fun secret() = ByteArray(32).also(SecureRandom()::nextBytes)
    val lifecycle = WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(secret()))
    val anchor = p256()
    val root = certificate("Demo wallet attestation CA", "Demo wallet attestation CA", anchor, anchor, 30, true)
    val signers = mapOf("wp-wia-signer" to p256(), "wp-ka-signer" to p256())
    fun binding(label: String, serial: Long) = SignerBinding(label,
        listOf(b64Std(certificate(label, "Demo wallet attestation CA", signers.getValue(label), anchor, serial, false).encoded)),
        b64Std(root.encoded))
    val wia = binding("wp-wia-signer", 31)
    val ka = binding("wp-ka-signer", 32)
    val keys = object : KeyOperations {
        override fun signEs256(logicalKeyId: String, signingInput: ByteArray) = sign(signers.getValue(logicalKeyId), signingInput)
        override fun ready() = true
    }
    val config = WalletProviderConfig(
        "onboarding-synthetic-v1", "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1", run, teardown, teardown,
        "https://status.bg-open-wallet.test/wia/v1/$run/active", "https://status.bg-open-wallet.test/ka/v1/$run/active",
        "https://certification.bg-open-wallet.test/key-storage/v1", "https://certification.bg-open-wallet.test/wallet-solution/v1",
        "1.0.0", "https://wallet.bg-open-wallet.test/info", wia, ka, wia,
        mapOf(IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test", IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test"), secret(), "SYNTHETIC_FULL_V1",
    )
    val service = WalletProviderService(repository, WebAuthnVerifier(clock), DeviceEvidenceVerifier(p256().public),
        keys, config, clock, lifecycle = lifecycle)
    val edgeProxy = env("BGOW_SELFCARE_TRUSTED_PROXY_CIDRS")
    embeddedServer(CIO, port = 8080, host = "0.0.0.0") {
        walletProviderApi(service, lifecycle, trustedProxyCidrs = listOf(edgeProxy))
    }.start(wait = true)
}
