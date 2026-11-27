package bg.openwallet.synthetic.wallet.net

import java.net.URI
import javax.net.ssl.SSLSocketFactory

internal object ProductionTransport : LiveTransportPolicy {
    override val userAgent = "BG-Open-Wallet"

    override fun admits(uri: URI, host: String): Boolean {
        val dns = host.removeSuffix(".")
        val topLevel = dns.substringAfterLast('.')
        return uri.scheme == "https" && '.' in dns && topLevel != "localhost" && topLevel.any { it in 'a'..'z' }
    }

    override fun socketFactory(settings: LiveSettings): SSLSocketFactory? {
        require(settings.tlsRoot.isBlank()) { "Production uses system trust anchors" }
        return null
    }
}

internal val defaultLiveBases = LiveService.entries.associateWith { "" }
