package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.CatalogueMembershipTrust
import bg.openwallet.wallet.BuildConfig
import bg.openwallet.wallet.publicKey
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.security.interfaces.ECPublicKey
import java.time.Instant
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
    val pidStatusOrigin: URI = defaultPidStatusOrigin,
    val pidReplacement: PidActivationLineage? = BuildConfig.PID_REPLACEMENT_PREDECESSOR.takeIf(String::isNotEmpty)?.let {
        PidActivationLineage(PidActivationLineage.Kind.LOST_UNIT_REPLACEMENT, it, BuildConfig.PID_REPLACEMENT_STATUS_COMMIT)
    },
    val membershipAuthorizationServer: String = BuildConfig.LIVE_MEMBERSHIP_AUTHORIZATION_SERVER,
    val plannedTeardown: Instant? = BuildConfig.RUN_PLANNED_TEARDOWN.takeIf(String::isNotBlank)?.let(Instant::parse),
) {
    fun endpoints(policy: LiveTransportPolicy) = LiveService.entries.associateWith { service ->
        val value = bases.getValue(service).trim()
        require(value.length <= 256)
        val uri = URI(value)
        val rawHost = requireNotNull(uri.host)
        val host = rawHost.lowercase(Locale.ROOT)
        require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
        require(uri.port in 1..65_535 || uri.port == -1)
        val rawPath = uri.rawPath.orEmpty()
        if (service == LiveService.PID) {
            require(rawPath.isEmpty() || rawPath == "/" || rawPath.matches(Regex("(/[a-zA-Z0-9_-]+){1,4}/?")))
            require(policy.admits(uri.withoutDefaultHttpsPort(), host))
            URI(uri.scheme, null, rawHost, uri.port, rawPath, null, null)
        } else if (service == LiveService.MEMBERSHIP) {
            require(rawPath.isEmpty() || rawPath == "/" || rawPath.matches(Regex("(/[a-zA-Z0-9_-]+){1,4}/?")))
            require(policy.admits(uri.withoutDefaultHttpsPort(), host))
            URI(uri.scheme, null, host, uri.port, rawPath, null, null).withoutDefaultHttpsPort()
        } else {
            val path = rawPath.trimEnd('/')
            require(path.isEmpty() || path.matches(Regex("(/[a-zA-Z0-9_-]+){1,4}")))
            require(policy.admits(uri.withoutDefaultHttpsPort(), host))
            URI(uri.scheme, null, host, uri.port, path, null, null).withoutDefaultHttpsPort()
        }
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
    MISSING_MOBILE_NONCE_ENDPOINT, FLOW_UNAVAILABLE, PREDICATE_NOT_SATISFIED,
}

internal class LiveRefusal(val issue: LiveIssue) : IllegalStateException(issue.name)

internal fun URI.hasSameOrigin(other: URI): Boolean =
    scheme.equals(other.scheme, ignoreCase = true) && host != null && host.equals(other.host, ignoreCase = true) &&
        effectivePort() == other.effectivePort()

/** OpenID4VCI §12.2.4 / RFC 8414 §3.3: simple string equality of valid HTTPS issuer identifiers without normalization. */
internal fun URI.hasSameIssuer(other: URI): Boolean =
    scheme == "https" && host != null &&
        rawUserInfo == null && rawQuery == null && rawFragment == null &&
        other.scheme == "https" && other.host != null &&
        other.rawUserInfo == null && other.rawQuery == null && other.rawFragment == null &&
        toString() == other.toString() && toASCIIString() == other.toASCIIString()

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
 * `/.well-known/[suffix]` immediately after the origin and before the issuer path.
 *
 * Per RFC 8414 §3.1, `oauth-authorization-server` strips trailing slashes from the path;
 * per OpenID4VCI §12.2.2, `openid-credential-issuer` inserts `/.well-known/openid-credential-issuer`
 * directly before the raw path verbatim (including bare root `"/"` and trailing slashes).
 */
internal fun URI.wellKnownDiscoveryUri(suffix: String): URI {
    val cleanSuffix = suffix.trim('/')
    require(cleanSuffix.isNotEmpty() && scheme != null && host != null) { "Invalid well-known discovery base URI" }
    val raw = rawPath.orEmpty()
    val discoveryPath = if (cleanSuffix == "oauth-authorization-server") {
        val trimmed = raw.trimEnd('/')
        if (trimmed.isEmpty()) {
            "/.well-known/$cleanSuffix"
        } else {
            val prefixed = if (trimmed.startsWith('/')) trimmed else "/$trimmed"
            "/.well-known/$cleanSuffix$prefixed"
        }
    } else {
        if (raw.isEmpty()) {
            "/.well-known/$cleanSuffix"
        } else {
            val prefixed = if (raw.startsWith('/')) raw else "/$raw"
            "/.well-known/$cleanSuffix$prefixed"
        }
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
