package bg.openwallet.wallet.net

import bg.openwallet.wallet.BuildConfig
import java.net.URI
import java.util.Locale
import javax.net.ssl.SSLSocketFactory

internal object ProductionTransport : LiveTransportPolicy {
    private val reservedTlds = setOf("test", "invalid", "example", "localhost", "local")
    private val reservedDomains = setOf("example.com", "example.net", "example.org")
    override val userAgent = "BG-Open-Wallet"

    override fun admits(uri: URI, host: String): Boolean {
        val dns = host.lowercase(Locale.ROOT).removeSuffix(".")
        val topLevel = dns.substringAfterLast('.')
        return uri.scheme == "https" && uri.rawUserInfo == null && uri.host.equals(host, ignoreCase = true) && '.' in dns &&
            topLevel !in reservedTlds && topLevel.any { it in 'a'..'z' } &&
            reservedDomains.none { dns == it || dns.endsWith(".$it") }
    }

    override fun socketFactory(settings: LiveSettings): SSLSocketFactory? {
        require(settings.tlsRoot.isBlank()) { "Production uses system trust anchors" }
        return null
    }
}

private const val domain = BuildConfig.SERVICE_DOMAIN
internal val defaultPidStatusOrigin = java.net.URI("https://status.$domain")

internal val defaultLiveBases = mapOf(
    LiveService.CATALOGUE to "https://catalogue.$domain",
    LiveService.MEMBERSHIP to "https://membership.issuer.$domain",
    LiveService.VERIFIER to "https://egov-login.rp.$domain",
    LiveService.PID to "https://pid.$domain",
    LiveService.WALLET_PROVIDER to "https://wallet-provider.$domain",
)
internal const val defaultLiveRunId = BuildConfig.LIVE_RUN_ID
internal const val defaultLiveReleaseSpki = BuildConfig.LIVE_RELEASE_SPKI
