package bg.openwallet.attestationprovider

import java.net.URI
import java.net.URISyntaxException

internal fun hasValidUriAuthority(uri: URI): Boolean {
    val host = uri.host
    if (host.isNullOrBlank() || uri.rawUserInfo != null) return false
    if (uri.port != -1 && uri.port !in 1..65535) return false
    val expectedAuthority = if (uri.port == -1) host else "$host:${uri.port}"
    return uri.rawAuthority == expectedAuthority
}

internal fun configuredPidPublicOrigin(environment: Map<String, String>): String {
    val production = environment["BGOW_ENVIRONMENT"]?.trim()?.lowercase() in setOf("prod", "production")
    val origin = environment["BGOW_PID_PUBLIC_ORIGIN"]?.trim()
    require(origin != null || !production) { "BGOW_PID_PUBLIC_ORIGIN is required in production" }
    return normalizePublicOrigin(origin ?: CanonicalAttestationProfile.pidIssuer, production)
}

private fun normalizePublicOrigin(origin: String, production: Boolean): String {
    val uri = try {
        URI(origin)
    } catch (failure: URISyntaxException) {
        throw IllegalArgumentException("BGOW_PID_PUBLIC_ORIGIN must be an HTTPS origin", failure)
    }
    require(uri.scheme == "https" && hasValidUriAuthority(uri) &&
        uri.rawPath in setOf("", "/") && uri.rawQuery == null && uri.rawFragment == null) {
        "BGOW_PID_PUBLIC_ORIGIN must be an HTTPS origin"
    }
    val host = uri.host.lowercase()
    if (production) {
        val reserved = setOf("test", "example", "invalid", "localhost")
        val exampleDomains = setOf("example.com", "example.net", "example.org")
        val dnsName = host.trimEnd('.')
        require('.' in dnsName && dnsName.substringAfterLast('.') !in reserved &&
            exampleDomains.none { dnsName == it || dnsName.endsWith(".$it") } &&
            runCatching { java.net.InetAddress.ofLiteral(dnsName) }.isFailure) {
            "BGOW_PID_PUBLIC_ORIGIN must use a public hostname in production"
        }
    }
    return URI("https", null, host, if (uri.port == 443) -1 else uri.port, null, null, null).toASCIIString()
}
