package bg.openwallet.synthetic.wallet.net

import bg.openwallet.synthetic.wallet.demo.publicKey
import java.io.ByteArrayInputStream
import java.net.URI
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

internal enum class ConnectionMode { DEMO, LIVE }

internal enum class LiveService(val hostname: String) {
    CATALOGUE("catalogue.bg-open-wallet.test"),
    MEMBERSHIP("membership.issuer.bg-open-wallet.test"),
    VERIFIER("egov-login.rp.bg-open-wallet.test"),
    PID("pid.bg-open-wallet.test"),
    WALLET_PROVIDER("wallet-provider.bg-open-wallet.test"),
}

internal data class LiveSettings(
    val bases: Map<LiveService, String> = LiveService.entries.associateWith { "https://${it.hostname}" },
    val runId: String = "",
    val releaseSpki: String = "",
    val tlsRoot: String = "",
) {
    fun endpoints(allowDevLoopback: Boolean) = LiveService.entries.associateWith { service ->
        val value = bases.getValue(service).trim()
        require(value.length <= 256)
        val uri = URI(value)
        val host = requireNotNull(uri.host).lowercase(Locale.ROOT)
        require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
        require(uri.port in 1..65_535 || uri.port == -1)
        val path = uri.rawPath.trimEnd('/')
        require(path.isEmpty() || path.matches(Regex("(/[a-zA-Z0-9_-]+){1,4}")))
        val syntheticTls = uri.scheme == "https" &&
            (host == "bg-open-wallet.test" || host.endsWith(".bg-open-wallet.test"))
        val debugLoopback = allowDevLoopback && uri.scheme == "http" && uri.port != -1 &&
            host in setOf("127.0.0.1", "10.0.2.2")
        require(syntheticTls || debugLoopback)
        URI(uri.scheme, null, host, uri.port, path, null, null)
    }

    fun releasePin(): ECPublicKey? {
        if (releaseSpki.isBlank() && runId.isBlank()) return null
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,96}")) && releaseSpki.length <= 512)
        val key = publicKey(decodePin(releaseSpki)) as ECPublicKey
        require(key.params.curve.field.fieldSize == 256)
        return key
    }

    fun socketFactory(): SSLSocketFactory? {
        if (tlsRoot.isBlank()) return null
        require(tlsRoot.length <= 8192)
        val der = decodePin(tlsRoot.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", ""))
        val root = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        require(root.encoded.contentEquals(der) && root.basicConstraints >= 0 && root.subjectX500Principal == root.issuerX500Principal)
        root.checkValidity()
        root.verify(root.publicKey)
        val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("synthetic-root", root)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
        return SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
    }

    private fun decodePin(value: String): ByteArray {
        val compact = value.filterNot(Char::isWhitespace)
        return if ('-' in compact || '_' in compact) Base64.getUrlDecoder().decode(compact)
        else Base64.getDecoder().decode(compact)
    }
}

internal enum class LiveIssue {
    INVALID_CONFIGURATION, TRUST_REQUIRED, UNREACHABLE, TLS_REJECTED, SERVICE_UNAVAILABLE,
    REQUEST_REFUSED, MALFORMED_RESPONSE, AUTHORIZATION_REQUIRED, FLOW_UNAVAILABLE,
}

internal class LiveRefusal(val issue: LiveIssue) : IllegalStateException(issue.name)
