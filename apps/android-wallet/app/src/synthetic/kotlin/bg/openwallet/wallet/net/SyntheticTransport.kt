package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.CatalogueMembershipTrust
import java.net.URI
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.SSLSocketFactory

internal class SyntheticTransport(private val allowDevLoopback: Boolean) : LiveTransportPolicy {
    override val userAgent = "BG-Open-Wallet-Synthetic"

    override fun admits(uri: URI, host: String): Boolean =
        uri.scheme == "https" && (host == "bg-open-wallet.test" || host.endsWith(".bg-open-wallet.test")) ||
            allowDevLoopback && admitsSyntheticLoopback(uri, host)

    override fun catalogueMembershipTrust(base: URI?) = syntheticMembershipTrust

    override fun admitsIssuerDevelopmentProxy(base: URI) =
        allowDevLoopback && admitsSyntheticLoopback(base, base.host)

    override fun socketFactory(settings: LiveSettings) =
        settings.pinnedSocketFactory() ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
}

internal fun LiveSettings.pinnedSocketFactory(): SSLSocketFactory? {
    if (tlsRoot.isBlank()) return null
    require(tlsRoot.length <= 8192)
    val der = decodePin(tlsRoot.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", ""))
    val root = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    require(root.encoded.contentEquals(der) && root.basicConstraints >= 0 && root.subjectX500Principal == root.issuerX500Principal)
    root.checkValidity()
    root.verify(root.publicKey)
    val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setCertificateEntry("pinned-root", root)
    }
    val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
    return SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
}


internal const val MEMBERSHIP_ORIGIN = "https://membership.issuer.bg-open-wallet.test"
internal const val CATALOGUE_MEMBERSHIP_PROFILE = "synthetic-generic-attestation-v1"
internal const val CATALOGUE_MEMBERSHIP_TYPE = "urn:bg-open-wallet:synthetic:demo-membership:1"
internal val syntheticMembershipTrust = CatalogueMembershipTrust { issuer, profile, credentialType ->
    issuer == MEMBERSHIP_ORIGIN && profile == CATALOGUE_MEMBERSHIP_PROFILE && credentialType == CATALOGUE_MEMBERSHIP_TYPE
}

internal val defaultPidStatusOrigin = java.net.URI("https://status.bg-open-wallet.test")

internal val defaultLiveBases = mapOf(
    LiveService.CATALOGUE to "https://catalogue.bg-open-wallet.test",
    LiveService.MEMBERSHIP to MEMBERSHIP_ORIGIN,
    LiveService.VERIFIER to "https://egov-login.rp.bg-open-wallet.test",
    LiveService.PID to "https://pid.bg-open-wallet.test",
    LiveService.WALLET_PROVIDER to "https://wallet-provider.bg-open-wallet.test",
)

internal const val defaultLiveRunId = ""
internal const val defaultLiveReleaseSpki = ""
