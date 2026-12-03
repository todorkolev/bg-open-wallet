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
        require(policy.admits(uri.withoutDefaultHttpsPort(), host))
        URI(uri.scheme, null, host, uri.port, path, null, null).withoutDefaultHttpsPort()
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
        CatalogueMembershipTrust { issuer, _, _ ->
            base != null && parseUri(issuer)?.hasSameIssuer(base) == true
        }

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
    scheme.equals(other.scheme, ignoreCase = true) && host != null && host.equals(other.host, ignoreCase = true) &&
        effectivePort() == other.effectivePort()

internal fun URI.hasSameIssuer(other: URI): Boolean =
    hasSameOrigin(other) &&
        rawUserInfo == null && rawQuery == null && rawFragment == null &&
        other.rawUserInfo == null && other.rawQuery == null && other.rawFragment == null &&
        rawPath.orEmpty() == other.rawPath.orEmpty()

/** RFC 9449 §4.2: HTTP URI without query and fragment parts, with default HTTPS port omitted. */
internal fun URI.dpopHtu(): String =
    withoutDefaultHttpsPort().toASCIIString().substringBefore('#').substringBefore('?')

internal fun URI.withoutDefaultHttpsPort(): URI {
    if (!scheme.equals("https", ignoreCase = true) || host == null) return this
    if (scheme == "https" && host == host.lowercase(Locale.ROOT) && port != 443) return this

    // Keep already escaped paths, queries and fragments byte-for-byte identical.
    val authorityEnd = scheme.length + 3 + rawAuthority.length
    val userInfo = rawUserInfo?.let { "$it@" }.orEmpty()
    val portSuffix = if (port == -1 || port == 443) "" else ":$port"
    return URI("https://$userInfo${host.lowercase(Locale.ROOT)}$portSuffix${toString().substring(authorityEnd)}")
}

/**
 * Builds an RFC 8414 §3.1 / OpenID4VCI §12.2.2 `.well-known` discovery URI by inserting
 * `/.well-known/[suffix]` immediately after the origin and before any non-empty issuer path.
 *
 * Per RFC 8414 §3.1, `oauth-authorization-server` strips trailing slashes from the path;
 * per OpenID4VCI §12.2.2, `openid-credential-issuer` retains a significant trailing slash on
 * non-root paths while dropping a bare root `"/"`.
 */
internal fun URI.wellKnownDiscoveryUri(suffix: String): URI {
    val cleanSuffix = suffix.trim('/')
    require(cleanSuffix.isNotEmpty() && scheme != null && host != null) { "Invalid well-known discovery base URI" }
    val raw = rawPath.orEmpty()
    val normalizedPath = when {
        raw.isEmpty() || raw == "/" -> ""
        cleanSuffix == "oauth-authorization-server" -> raw.trimEnd('/')
        else -> raw
    }
    val discoveryPath = if (normalizedPath.isEmpty()) {
        "/.well-known/$cleanSuffix"
    } else {
        val prefixedPath = if (normalizedPath.startsWith('/')) normalizedPath else "/$normalizedPath"
        "/.well-known/$cleanSuffix$prefixedPath"
    }
    val portSuffix = if (port == -1) "" else ":$port"
    return URI("$scheme://$host$portSuffix$discoveryPath").withoutDefaultHttpsPort()
}

internal fun parseUri(value: String): URI? = try {
    URI(value)
} catch (_: java.net.URISyntaxException) {
    null
}

private fun URI.effectivePort(): Int = if (scheme.equals("https", ignoreCase = true) && port == -1) 443 else port
