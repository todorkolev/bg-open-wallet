package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.CatalogueMembershipTrust
import bg.openwallet.wallet.publicKey
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLSocketFactory

internal enum class ConnectionMode { DEMO, LIVE }

internal enum class LiveService { CATALOGUE, MEMBERSHIP, VERIFIER, PID, WALLET_PROVIDER }

internal data class LiveSettings(
    val bases: Map<LiveService, String> = defaultLiveBases,
    val runId: String = defaultLiveRunId,
    val releaseSpki: String = defaultLiveReleaseSpki,
    val tlsRoot: String = "",
    /** Trusted ISO/IEC 18013-5 reader (RP access) roots, Base64 DER, one per line. Empty fails closed. */
    val readerRoots: String = "",
) {
    fun endpoints(policy: LiveTransportPolicy) = LiveService.entries.associateWith { service ->
        val value = bases.getValue(service).trim()
        require(value.length <= 256)
        val uri = URI(value)
        val host = requireNotNull(uri.host).lowercase(Locale.ROOT)
        require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
        require(uri.port in 1..65_535 || uri.port == -1)
        val path = uri.rawPath.trimEnd('/')
        require(path.isEmpty() || path.matches(Regex("(/[a-zA-Z0-9_-]+){1,4}")))
        require(policy.admits(uri, host))
        URI(uri.scheme, null, host, uri.port, path, null, null)
    }

    fun releasePin(): ECPublicKey? {
        if (releaseSpki.isBlank() && runId.isBlank()) return null
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,96}")) && releaseSpki.length <= 512)
        val key = publicKey(decodePin(releaseSpki)) as ECPublicKey
        require(key.params.curve.field.fieldSize == 256)
        return key
    }

}

internal fun decodePin(value: String): ByteArray {
    val compact = value.filterNot(Char::isWhitespace)
    return if ('-' in compact || '_' in compact) Base64.getUrlDecoder().decode(compact)
    else Base64.getDecoder().decode(compact)
}

internal interface LiveTransportPolicy {
    val userAgent: String
    fun admits(uri: URI, host: String): Boolean
    fun catalogueMembershipTrust(base: URI?): CatalogueMembershipTrust =
        CatalogueMembershipTrust { issuer, _, _ -> base != null && issuer == base.toASCIIString() }

    fun admitsIssuerDevelopmentProxy(base: URI): Boolean = false
    fun socketFactory(settings: LiveSettings): SSLSocketFactory?
    fun openConnection(url: URL): HttpURLConnection = url.openConnection(Proxy.NO_PROXY) as HttpURLConnection
}

internal enum class LiveIssue {
    INVALID_CONFIGURATION, TRUST_REQUIRED, UNREACHABLE, TLS_REJECTED, SERVICE_UNAVAILABLE,
    REQUEST_REFUSED, MALFORMED_RESPONSE, AUTHORIZATION_REQUIRED, INSUFFICIENT_KEY_ASSURANCE,
    MISSING_MOBILE_NONCE_ENDPOINT, FLOW_UNAVAILABLE,
}

internal class LiveRefusal(val issue: LiveIssue) : IllegalStateException(issue.name)

internal fun URI.hasSameOrigin(other: URI): Boolean =
    scheme == other.scheme && host != null && host.equals(other.host, ignoreCase = true) &&
        effectivePort() == other.effectivePort()

internal fun URI.hasSameIssuer(other: URI): Boolean =
    hasSameOrigin(other) && rawUserInfo == null && rawQuery == null && rawFragment == null &&
        rawPath.trimEnd('/') == other.rawPath.trimEnd('/')

internal fun URI.withoutDefaultHttpsPort(): URI {
    if (!scheme.equals("https", ignoreCase = true) || port != 443) return this
    // Replace only the port so already escaped URI components stay byte-for-byte identical.
    val authorityStart = scheme.length + 3
    return URI(toString().replaceRange(
        authorityStart, authorityStart + rawAuthority.length, rawAuthority.substringBeforeLast(':'),
    ))
}

private fun URI.effectivePort(): Int = if (scheme == "https" && port == -1) 443 else port
