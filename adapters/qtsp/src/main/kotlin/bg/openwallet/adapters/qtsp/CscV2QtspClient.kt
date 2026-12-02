package bg.openwallet.adapters.qtsp

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertPathBuilder
import java.security.cert.CertPathValidator
import java.security.cert.CertStore
import java.security.cert.CertificateFactory
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXCertPathBuilderResult
import java.security.cert.PKIXParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Null
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DigestInfo
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.tsp.TSPException
import org.bouncycastle.tsp.TSPValidationException
import org.bouncycastle.tsp.TimeStampToken

/**
 * Failure thrown by [CscV2QtspClient] on CSC API v2.0 protocol, cryptographic,
 * authorization (SAD), certificate, or transport refusal. Fail-closed; zero synthetic fallback.
 */
class CscV2Exception(
    val code: String,
    val httpStatus: Int? = null,
    val cscError: String? = null,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("$code: $message", cause)

/**
 * Bulgarian Qualified Trust Service Providers listed with granted `CA/QC` services in the live
 * Bulgarian trusted list (`https://crc.bg/files/_en/TSL_BG.xml`, scheme operator: Communications
 * Regulation Commission) that may expose a Cloud Signature Consortium (CSC) API v2.0 endpoint.
 *
 * - [providerOid] is the IANA Private Enterprise Number arc (`1.3.6.1.4.1.<PEN>`) under which the
 *   provider publishes its certificate policies, as observed in its TSL-published CA certificates
 *   (e.g. BORICA `1.3.6.1.4.1.15862.1.6.1`, InfoNotary `1.3.6.1.4.1.22144.3.1`, StampIT
 *   `1.3.6.1.4.1.11290.1.2.1`, eDocs `1.3.6.1.4.1.61227.1.1.1`).
 * - [organizationIdentifier] is the ETSI EN 319 412-1 `organizationIdentifier` (2.5.4.97,
 *   `NTRBG-<EIK>`) carried in the provider's CA certificate subjects, and [tslVatIdentifier] the
 *   `TSPTradeName` VAT identifier in `TSL_BG.xml`.
 */
enum class BgQtspProvider(
    val canonicalName: String,
    val countryCode: String,
    val providerOid: String,
    val organizationIdentifier: String,
    val tslVatIdentifier: String,
    val tslTradeName: String,
    val defaultCscBasePath: String = "/csc/v2",
) {
    EVROTRUST(
        canonicalName = "Evrotrust Technologies JSC",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.47272",
        organizationIdentifier = "NTRBG-203397356",
        tslVatIdentifier = "VATBG-203397356",
        tslTradeName = "Evrotrust",
    ),
    B_TRUST_BORICA(
        canonicalName = "BORICA AD",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.15862",
        organizationIdentifier = "NTRBG-201230426",
        tslVatIdentifier = "VATBG-201230426",
        tslTradeName = "B-Trust",
    ),
    INFONOTARY(
        canonicalName = "InfoNotary PLC",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.22144",
        organizationIdentifier = "NTRBG-131276827",
        tslVatIdentifier = "VATBG-131276827",
        tslTradeName = "InfoNotary PLC",
    ),
    STAMPIT(
        canonicalName = "Information Services JSC",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.11290",
        organizationIdentifier = "NTRBG-831641791",
        tslVatIdentifier = "VATBG-831641791",
        tslTradeName = "StampIT",
    ),
    EDOCS_BULGARIA(
        canonicalName = "eDocs Bulgaria EOOD",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.61227",
        organizationIdentifier = "NTRBG-202970828",
        tslVatIdentifier = "VATBG-202970828",
        tslTradeName = "eDocs",
    ),
}

/**
 * One trust service taken from an ALREADY signature-verified ETSI TS 119 612 trusted list (for
 * example the Bulgarian `TSL_BG.xml` reached through the EU LOTL). This module deliberately has no
 * dependency on the trust-publication service: the caller verifies the list and maps each service
 * into this neutral snapshot.
 */
data class VerifiedTslServiceSnapshot(
    val tspName: String,
    val tspTradeNames: List<String>,
    val serviceTypeIdentifier: String,
    val serviceStatus: String,
    val serviceDigitalIdentities: List<X509Certificate>,
    /**
     * L11: `ServiceInformationExtensions/AdditionalServiceInformation/URI` values of the service (e.g.
     * [BgTslQesAnchors.ASI_FOR_ESIGNATURES], `.../ForeSeals`, `.../ForWebSiteAuthentication`).
     */
    val additionalServiceInformationUris: List<String> = emptyList(),
)

/** Derives QES signing-CA trust anchors from verified trusted-list content. */
object BgTslQesAnchors {
    const val SERVICE_TYPE_CA_QC: String = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
    const val STATUS_GRANTED: String = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"

    /** ETSI TS 119 612 AdditionalServiceInformation: the CA/QC service issues qualified certificates for e-signatures. */
    const val ASI_FOR_ESIGNATURES: String = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures"

    /** ETSI TS 119 612 AdditionalServiceInformation: qualified certificates for e-seals (never a QES anchor). */
    const val ASI_FOR_ESEALS: String = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals"

    /**
     * Returns the distinct certificates of every currently `granted` `CA/QC` service whose
     * AdditionalServiceInformation declares [ASI_FOR_ESIGNATURES] (L11: e-seal-only or unqualified-purpose
     * services never anchor a QES signing chain), optionally
     * restricted to [provider] (matched by TSL VAT trade name identifier, trade name or the
     * certificate subject `organizationIdentifier`). The result is suitable for
     * [QtspClientConfig.signingCaTrustedRootCerts]. Fails closed (throws) when nothing qualifies.
     */
    fun signingCaTrustedRootCerts(
        services: List<VerifiedTslServiceSnapshot>,
        provider: BgQtspProvider? = null,
    ): List<X509Certificate> {
        val selected = services
            .filter { it.serviceTypeIdentifier == SERVICE_TYPE_CA_QC && it.serviceStatus == STATUS_GRANTED }
            .filter { service -> service.additionalServiceInformationUris.any { it.trim() == ASI_FOR_ESIGNATURES } }
            .filter { provider == null || matchesProvider(it, provider) }
            .flatMap { it.serviceDigitalIdentities }
            .filter { it.basicConstraints >= 0 }
            .distinctBy { it.encoded.toList() }
        if (selected.isEmpty()) {
            throw IllegalArgumentException(
                "verified trusted list has no granted CA/QC ForeSignatures service" + (provider?.let { " for ${it.canonicalName}" } ?: ""),
            )
        }
        return selected
    }

    private fun matchesProvider(service: VerifiedTslServiceSnapshot, provider: BgQtspProvider): Boolean {
        val names = service.tspTradeNames.map { it.trim() } + service.tspName.trim()
        if (provider.tslVatIdentifier in names || provider.tslTradeName in names || provider.canonicalName in names) {
            return true
        }
        return service.serviceDigitalIdentities.any { organizationIdentifierOf(it) == provider.organizationIdentifier }
    }

    internal fun organizationIdentifierOf(cert: X509Certificate): String? = runCatching {
        val name = org.bouncycastle.asn1.x500.X500Name.getInstance(cert.subjectX500Principal.encoded)
        name.getRDNs(ASN1ObjectIdentifier("2.5.4.97")).firstOrNull()?.first?.value?.toString()
    }.getOrNull()
}

/**
 * Fail-closed configuration for [CscV2QtspClient].
 *
 * Rejects non-HTTPS endpoints, blank tokens, header-injection characters,
 * loopback hosts unless [allowLoopbackTlsForTest] is explicitly enabled,
 * and non-positive timeouts.
 *
 * Trust is split into three isolated domains; a root in one domain never anchors another:
 * - [tlsTrustedRootCerts]: anchors the QTSP HTTPS server certificate (TLS server authentication).
 * - [signingCaTrustedRootCerts]: anchors the QES signing-certificate chain from `credentials/info`.
 * - [tsaTrustedRootCerts]: anchors the RFC 3161 TSA signer chain of `signatures/timestamp`.
 *
 * mTLS: prefer [mtlsKeyManagersOrNull]; the client then builds its own TLS 1.3 SSLContext from the
 * client key managers and trust managers derived ONLY from [tlsTrustedRootCerts], so TLS trust is
 * aligned by construction. A caller-built [mtlsSslContextOrNull] is still accepted, but because the
 * JDK cannot introspect its trust managers, every response's server certificate chain is
 * additionally PKIX-validated against [tlsTrustedRootCerts] and refused with
 * `TRANSPORT_TRUST_MISALIGNED` otherwise. A supplied context MUST be built over the same TLS roots;
 * otherwise a request (including the bearer token) may reach a server the context trusts before
 * the response is refused.
 *
 * Revocation: [revocationCrls] are checked for every non-anchor certificate of the QES signing and
 * TSA chains (a verified revocation entry always fails closed). With [requireRevocationEvidence],
 * every such certificate must be covered by a verified, fresh CRL. With [onlineRevocationChecking],
 * the JDK PKIX revocation checker runs in hard-fail mode (no SOFT_FAIL).
 */
data class QtspClientConfig(
    val provider: BgQtspProvider,
    val baseUrl: String,
    val oauthBearerToken: String,
    val mtlsSslContextOrNull: SSLContext? = null,
    val tlsTrustedRootCerts: List<X509Certificate> = emptyList(),
    val signingCaTrustedRootCerts: List<X509Certificate> = emptyList(),
    val tsaTrustedRootCerts: List<X509Certificate> = emptyList(),
    val timeout: Duration = Duration.ofSeconds(15),
    val allowLoopbackTlsForTest: Boolean = false,
    val mtlsKeyManagersOrNull: List<KeyManager>? = null,
    val revocationCrls: List<X509CRL> = emptyList(),
    val requireRevocationEvidence: Boolean = false,
    val onlineRevocationChecking: Boolean = false,
    /**
     * When true (default) the QES leaf returned by `credentials/info` must carry the ETSI EN 319
     * 412-5 `QcCompliance` (0.4.0.1862.1.1) AND `QcSSCD` (0.4.0.1862.1.4, key held in a QSCD)
     * statements. Only synthetic test fixtures may switch this off.
     */
    val requireQualifiedQesLeaf: Boolean = true,
    /** L12: how long a `credentials/info` chain verification may back `signHash` before it must be repeated. */
    val verifiedCredentialTtl: Duration = Duration.ofMinutes(15),
    /** L12: upper bound on cached verified credentials (oldest verification is evicted first). */
    val maxVerifiedCredentials: Int = 256,
) {
    val normalizedEndpointBase: String

    init {
        require(baseUrl.isNotBlank()) { "QTSP baseUrl must not be blank (unconfigured endpoint refused)" }
        val uri = try {
            URI(baseUrl.trim())
        } catch (ex: Exception) {
            throw IllegalArgumentException("Invalid QTSP baseUrl '$baseUrl'", ex)
        }
        require(uri.scheme?.equals("https", ignoreCase = true) == true) {
            "QTSP baseUrl must use HTTPS; got '${uri.scheme ?: "none"}'"
        }
        val host = uri.host?.lowercase(Locale.ROOT)
        require(!host.isNullOrBlank()) { "QTSP baseUrl must include a non-blank host" }
        require(uri.userInfo == null) { "QTSP baseUrl must not contain embedded userInfo" }
        require(uri.rawQuery == null && uri.rawFragment == null) {
            "QTSP baseUrl must not contain query or fragment"
        }
        validateQtspHost(host, allowLoopbackTlsForTest, requireDnsResolution = false)

        require(oauthBearerToken.isNotBlank()) { "QTSP oauthBearerToken must not be blank" }
        require(oauthBearerToken.none { it.isISOControl() || it.isWhitespace() }) {
            "QTSP oauthBearerToken must not contain whitespace or control characters"
        }
        require(tlsTrustedRootCerts.isNotEmpty()) {
            "QTSP tlsTrustedRootCerts must not be empty (fail-closed TLS server anchoring required)"
        }
        require(signingCaTrustedRootCerts.isNotEmpty()) {
            "QTSP signingCaTrustedRootCerts must not be empty (fail-closed PKIX root anchoring required)"
        }
        require(tsaTrustedRootCerts.isNotEmpty()) {
            "QTSP tsaTrustedRootCerts must not be empty (fail-closed TSA root anchoring required)"
        }
        require(mtlsSslContextOrNull == null || mtlsKeyManagersOrNull == null) {
            "Configure either mtlsKeyManagersOrNull or mtlsSslContextOrNull, not both"
        }
        require(mtlsKeyManagersOrNull == null || mtlsKeyManagersOrNull.isNotEmpty()) {
            "mtlsKeyManagersOrNull must not be empty when set"
        }
        require(!timeout.isZero && !timeout.isNegative) { "QTSP timeout must be positive" }
        require(!verifiedCredentialTtl.isZero && !verifiedCredentialTtl.isNegative && verifiedCredentialTtl <= Duration.ofHours(24)) {
            "QTSP verifiedCredentialTtl must be positive and at most 24h"
        }
        require(maxVerifiedCredentials in 1..100_000) { "QTSP maxVerifiedCredentials must be between 1 and 100000" }

        val trimmedBase = baseUrl.trim().trimEnd('/')
        val basePath = provider.defaultCscBasePath.trimEnd('/')
        normalizedEndpointBase = if (trimmedBase.endsWith(basePath)) {
            trimmedBase
        } else {
            "$trimmedBase$basePath"
        }
    }

    override fun toString(): String =
        "QtspClientConfig(provider=$provider, baseUrl='$baseUrl', oauthBearerToken=[REDACTED], " +
            "mtlsConfigured=${mtlsSslContextOrNull != null || mtlsKeyManagersOrNull != null}, " +
            "tlsRoots=${tlsTrustedRootCerts.size}, signingCaRoots=${signingCaTrustedRootCerts.size}, " +
            "tsaRoots=${tsaTrustedRootCerts.size}, crls=${revocationCrls.size}, " +
            "requireRevocationEvidence=$requireRevocationEvidence, onlineRevocationChecking=$onlineRevocationChecking, " +
            "requireQualifiedQesLeaf=$requireQualifiedQesLeaf, verifiedCredentialTtl=$verifiedCredentialTtl, " +
            "maxVerifiedCredentials=$maxVerifiedCredentials, timeout=$timeout, allowLoopbackTlsForTest=$allowLoopbackTlsForTest)"

    companion object {
        internal fun validateQtspHost(
            rawHost: String,
            allowLoopbackForTest: Boolean,
            requireDnsResolution: Boolean,
        ) {
            val bareHost = rawHost.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
            require(bareHost.isNotEmpty()) { "QTSP host must not be blank" }
            if (!allowLoopbackForTest && (bareHost == "localhost" || bareHost.endsWith(".localhost"))) {
                throw IllegalArgumentException(
                    "Loopback QTSP host '$bareHost' is refused unless allowLoopbackTlsForTest=true",
                )
            }
            val addresses = try {
                InetAddress.getAllByName(bareHost)
            } catch (ex: UnknownHostException) {
                if (requireDnsResolution) {
                    throw IllegalArgumentException("Unable to resolve QTSP host '$bareHost'", ex)
                }
                return
            }
            require(addresses.isNotEmpty()) { "QTSP host '$bareHost' resolved to no IP addresses" }
            for (addr in addresses) {
                if (isBlockedQtspAddress(addr, allowLoopbackForTest)) {
                    throw IllegalArgumentException(
                        "Disallowed QTSP SSRF target host '$bareHost' (${addr.hostAddress})",
                    )
                }
            }
        }

        private fun isBlockedQtspAddress(addr: InetAddress, allowLoopbackForTest: Boolean): Boolean {
            if (addr.isLoopbackAddress) return !allowLoopbackForTest
            if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
                return true
            }
            val bytes = addr.address
            return when (addr) {
                is Inet4Address -> isBlockedQtspIpv4(bytes, 0, allowLoopbackForTest)
                is Inet6Address -> {
                    val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                        bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
                    if (isV4Mapped) {
                        isBlockedQtspIpv4(bytes, 12, allowLoopbackForTest)
                    } else {
                        val b0 = bytes[0].toInt() and 0xFF
                        val b1 = bytes[1].toInt() and 0xFF
                        val b2 = bytes[2].toInt() and 0xFF
                        val b3 = bytes[3].toInt() and 0xFF
                        // Restrict strictly to IANA Global Unicast 2000::/3 (blocks NAT64, IPv4-compatible, SIIT, ULA, link-local, multicast, etc.)
                        if ((b0 and 0xE0) != 0x20) {
                            true
                        } else {
                            val isTeredo = b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00 // 2001:0000::/32
                            val isDocumentation = b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8 // 2001:0db8::/32
                            val is6to4 = b0 == 0x20 && b1 == 0x02 // 2002::/16
                            isTeredo || isDocumentation || is6to4
                        }
                    }
                }
                else -> true
            }
        }

        private fun isBlockedQtspIpv4(bytes: ByteArray, offset: Int, allowLoopbackForTest: Boolean): Boolean {
            val b0 = bytes[offset].toInt() and 0xFF
            val b1 = bytes[offset + 1].toInt() and 0xFF
            if (b0 == 127) return !allowLoopbackForTest
            if (b0 == 0 || b0 == 10 || b0 >= 224) return true
            if (b0 == 100 && (b1 and 0xC0) == 64) return true
            if (b0 == 169 && b1 == 254) return true
            if (b0 == 172 && b1 in 16..31) return true
            if (b0 == 192 && b1 == 168) return true
            return false
        }
    }
}

/**
 * Response from `POST /csc/v2/info`.
 */
data class CscServiceInfo(
    val specs: String,
    val name: String,
    val region: String,
    val methods: List<String>,
    val signAlgorithms: List<String>,
)

/**
 * Parsed credential metadata and X.509 certificate chain from `POST /csc/v2/credentials/info`.
 */
data class CscCredentialInfo(
    val credentialId: String,
    val keyStatus: String,
    val keyAlgorithms: List<String>,
    val keyLength: Int?,
    val certStatus: String,
    val certificates: List<X509Certificate>,
    val authMode: String?,
    val scal: String?,
)

/**
 * Signature Activation Data (SAD) authorization returned by `POST /csc/v2/credentials/authorize`.
 *
 * Deliberately NOT a data class: a `copy()` would create a fresh, unconsumed instance and defeat
 * the single-use consumption guard.
 */
class CscSadAuthorization(
    val sad: String,
    val expiresIn: Int,
    val issuedAt: Instant = Instant.now(),
    val boundCredentialId: String? = null,
    val boundHashesBase64: List<String>? = null,
    /** CSC v2.0 `hashAlgorithmOID` the SAD was authorized for; signHash must use the same OID. */
    val boundHashAlgorithmOid: String? = null,
) {
    val expiresAt: Instant = issuedAt.plusSeconds(expiresIn.toLong())
    private val consumed = AtomicBoolean(false)

    fun isExpired(now: Instant = Instant.now()): Boolean = !now.isBefore(expiresAt)

    internal fun consumeOnce(): Boolean = consumed.compareAndSet(false, true)

    override fun toString(): String =
        "CscSadAuthorization(sad=[REDACTED], expiresIn=$expiresIn, issuedAt=$issuedAt, " +
            "expiresAt=$expiresAt, boundCredentialId=$boundCredentialId, " +
            "boundHashesCount=${boundHashesBase64?.size ?: 0}, boundHashAlgorithmOid=$boundHashAlgorithmOid)"
}

/**
 * Production Cloud Signature Consortium (CSC) API v2.0 HTTPS client for Bulgarian QTSPs.
 *
 * Strictly fail-closed over TLS 1.3 with zero synthetic QES fallback.
 */
class CscV2QtspClient(
    private val config: QtspClientConfig,
    private val clock: () -> Instant = { Instant.now() },
    private val bearerTokenSupplier: (() -> String)? = null,
) : AutoCloseable {
    private class VerifiedCredential(val leaf: X509Certificate, val scal: String, val verifiedAt: Instant)

    private val verifiedCredentials = ConcurrentHashMap<String, VerifiedCredential>()
    private val credentialRefreshes = mutableMapOf<String, Any>()
    private val sslContext: SSLContext = buildSslContext(config)
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .sslContext(sslContext)
        .sslParameters(
            SSLParameters().apply {
                protocols = arrayOf("TLSv1.3")
                endpointIdentificationAlgorithm = "HTTPS"
            },
        )
        .connectTimeout(config.timeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    override fun close() {
        httpClient.close()
    }

    /**
     * `POST /csc/v2/info`
     */
    fun info(): CscServiceInfo {
        val responseObj = postJson("/info", mapOf("lang" to "en-US"))
        val specs = requireNonBlankString(responseObj, "specs")
        if (!specs.startsWith("2.")) {
            throw CscV2Exception(
                code = "UNSUPPORTED_CSC_SPEC",
                message = "Expected CSC API v2.x specification, got '$specs'",
            )
        }
        val name = requireNonBlankString(responseObj, "name")
        val region = requireNonBlankString(responseObj, "region")
        val methods = requireStringList(responseObj, "methods")
        if (methods.isEmpty()) {
            throw CscV2Exception(code = "INVALID_SERVICE_INFO", message = "CSC info returned empty methods list")
        }
        val signAlgorithms = extractSignAlgorithms(responseObj)
        if (signAlgorithms.isEmpty()) {
            throw CscV2Exception(
                code = "INVALID_SERVICE_INFO",
                message = "CSC info returned no supported signing algorithms",
            )
        }
        return CscServiceInfo(
            specs = specs,
            name = name,
            region = region,
            methods = methods,
            signAlgorithms = signAlgorithms,
        )
    }

    /**
     * `POST /csc/v2/credentials/list`
     */
    fun listCredentials(maxResults: Int = 50): List<String> {
        if (maxResults <= 0) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "maxResults must be positive")
        }
        val responseObj = postJson("/credentials/list", mapOf("maxResults" to maxResults))
        val ids = requireStringList(responseObj, "credentialIDs")
        if (ids.any { it.isBlank() }) {
            throw CscV2Exception(code = "INVALID_CREDENTIAL_LIST", message = "credentialIDs contains blank entry")
        }
        return ids
    }

    /**
     * `POST /csc/v2/credentials/info`
     *
     * Parses X.509 certificate chain and strictly verifies key status == `enabled`
     * and presence of at least one approved QES/ES256/RS256 signing algorithm OID.
     */
    fun credentialInfo(
        credentialId: String,
        certificates: String = "chain",
    ): CscCredentialInfo {
        val refresh = Any()
        synchronized(verifiedCredentials) {
            credentialRefreshes[credentialId] = refresh
            verifiedCredentials.remove(credentialId)
        }
        try {
            val info = fetchCredentialInfo(credentialId, certificates)
            val leaf = info.certificates.firstOrNull()
            if (leaf != null) {
                val entry = VerifiedCredential(leaf, checkNotNull(info.scal), clock())
                synchronized(verifiedCredentials) {
                    // A newer refresh supersedes this one, even if it has already failed.
                    if (credentialRefreshes[credentialId] === refresh) {
                        rememberVerifiedCredential(credentialId, entry)
                    }
                }
            }
            return info
        } finally {
            synchronized(verifiedCredentials) {
                credentialRefreshes.remove(credentialId, refresh)
            }
        }
    }

    private fun fetchCredentialInfo(credentialId: String, certificates: String): CscCredentialInfo {
        if (credentialId.isBlank()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "credentialId must not be blank")
        }
        if (certificates !in ALLOWED_CERT_MODES) {
            throw CscV2Exception(
                code = "INVALID_ARGUMENT",
                message = "certificates must be one of $ALLOWED_CERT_MODES, got '$certificates'",
            )
        }

        val responseObj = postJson(
            "/credentials/info",
            mapOf(
                "credentialID" to credentialId,
                "certificates" to certificates,
                "certInfo" to true,
                "authInfo" to true,
            ),
        )

        val keyObj = requireObject(responseObj, "key")
        val keyStatus = requireNonBlankString(keyObj, "status").lowercase(Locale.ROOT)
        if (keyStatus != "enabled") {
            throw CscV2Exception(
                code = "KEY_NOT_ENABLED",
                message = "QTSP credential '$credentialId' key status is '$keyStatus' (expected 'enabled')",
            )
        }
        val keyAlgos = requireStringList(keyObj, "algo")
        if (keyAlgos.none { it in APPROVED_QES_SIGN_ALGO_OIDS }) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "Credential '$credentialId' has no approved QES/ES256/RS256 algorithm OIDs: $keyAlgos",
            )
        }
        val keyLength: Int? = when (val raw = keyObj["len"]) {
            null -> null
            is Long -> {
                if (raw !in 1L..Int.MAX_VALUE.toLong()) {
                    throw CscV2Exception(
                        code = "INVALID_JSON_TYPE",
                        message = "key.len must be an integer within 1..${Int.MAX_VALUE}, got $raw",
                    )
                }
                raw.toInt()
            }
            else -> throw CscV2Exception(
                code = "INVALID_JSON_TYPE",
                message = "key.len must be an integer, got ${raw::class.java.simpleName}",
            )
        }
        validateDeclaredKeyLength(keyAlgos, keyLength)

        val certObj = requireObject(responseObj, "cert")
        val certStatus = requireNonBlankString(certObj, "status").lowercase(Locale.ROOT)
        if (certStatus != "valid") {
            throw CscV2Exception(
                code = "CERTIFICATE_NOT_VALID",
                message = "QTSP credential '$credentialId' certificate status is '$certStatus'",
            )
        }

        val parsedCerts = if (certificates == "none") {
            emptyList()
        } else {
            val encodedCerts = requireStringList(certObj, "certificates")
            if (encodedCerts.isEmpty()) {
                throw CscV2Exception(
                    code = "MISSING_CERTIFICATES",
                    message = "Credential '$credentialId' returned empty certificate chain",
                )
            }
            parseX509Chain(encodedCerts)
        }

        if (parsedCerts.isNotEmpty()) {
            verifyCertificateChain(parsedCerts, config.signingCaTrustedRootCerts)
            validateLeafCertificateKeyStrength(parsedCerts.first(), keyLength)
        }

        val authObj = responseObj["auth"] as? Map<*, *>
        val authMode = authObj?.get("mode") as? String ?: responseObj["authMode"] as? String
        val scal = responseObj["SCAL"] as? String
        // QES requires Sole Control Assurance Level 2 (hash-bound SAD); CSC defaults an absent SCAL to "1".
        if (scal != "2") {
            throw CscV2Exception(
                code = "SCAL2_REQUIRED",
                message = "QES credential '$credentialId' must declare SCAL=2 (got '${scal ?: "absent (=1)"}')",
            )
        }
        return CscCredentialInfo(
            credentialId = credentialId,
            keyStatus = keyStatus,
            keyAlgorithms = keyAlgos,
            keyLength = keyLength,
            certStatus = certStatus,
            certificates = parsedCerts,
            authMode = authMode,
            scal = scal,
        )
    }

    /**
     * `POST /csc/v2/credentials/authorize` (CSC API v2.0): sends `credentialID`, `numSignatures`,
     * `hashes`, `hashAlgorithmOID` (inferred from the digest length when [hashAlgorithmOid] is
     * null) and the explicit authentication data as `authData: [{"id":"PIN"|"OTP","value":...}]`
     * (the v1 top-level `PIN`/`OTP` members are not sent).
     */
    fun authorize(
        credentialId: String,
        hashes: List<ByteArray>,
        numSignatures: Int = hashes.size,
        pinOrNull: String? = null,
        otpOrNull: String? = null,
        description: String = "BG Open Wallet Qualified Electronic Signature",
        hashAlgorithmOid: String? = null,
    ): CscSadAuthorization {
        if (credentialId.isBlank()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "credentialId must not be blank")
        }
        if (hashes.isEmpty()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "hashes must not be empty")
        }
        if (numSignatures != hashes.size) {
            throw CscV2Exception(
                code = "HASH_COUNT_MISMATCH",
                message = "numSignatures ($numSignatures) must equal hashes.size (${hashes.size})",
            )
        }
        if (hashes.any { it.isEmpty() }) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "hashes must not contain empty byte arrays")
        }

        val hashOid = hashAlgorithmOid ?: when (hashes.first().size) {
            32 -> OID_SHA256
            48 -> OID_SHA384
            64 -> OID_SHA512
            else -> throw CscV2Exception(
                code = "INVALID_HASH_LENGTH",
                message = "cannot infer hashAlgorithmOID from a ${hashes.first().size}-byte digest",
            )
        }
        val expectedHashBytes = expectedHashLengthForOid(hashOid)
        if (hashes.any { it.size != expectedHashBytes }) {
            throw CscV2Exception(
                code = "INVALID_HASH_LENGTH",
                message = "every hash must be $expectedHashBytes bytes for hashAlgorithmOID $hashOid",
            )
        }
        val encodedHashes = hashes.map { Base64.getEncoder().encodeToString(it) }
        val payload = linkedMapOf<String, Any>(
            "credentialID" to credentialId,
            "numSignatures" to numSignatures,
            "hashes" to encodedHashes,
            "hashAlgorithmOID" to hashOid,
            "description" to description,
        )
        val authData = buildList {
            if (!pinOrNull.isNullOrBlank()) add(linkedMapOf("id" to "PIN", "value" to pinOrNull))
            if (!otpOrNull.isNullOrBlank()) add(linkedMapOf("id" to "OTP", "value" to otpOrNull))
        }
        if (authData.isNotEmpty()) {
            payload["authData"] = authData
        }

        val responseObj = postJson("/credentials/authorize", payload)
        val sad = (responseObj["SAD"] as? String)?.trim()
        if (sad.isNullOrEmpty()) {
            throw CscV2Exception(code = "EMPTY_SAD", message = "CSC authorize response returned missing or empty SAD")
        }
        val expiresIn = when (val raw = responseObj["expiresIn"]) {
            null -> DEFAULT_SAD_EXPIRES_IN_SECONDS
            is Long -> {
                if (raw <= 0L) {
                    throw CscV2Exception(
                        code = "EXPIRED_SAD",
                        message = "CSC authorize returned non-positive expiresIn=$raw",
                    )
                }
                if (raw !in 1L..MAX_SAD_EXPIRES_IN_SECONDS) {
                    throw CscV2Exception(
                        code = "INVALID_SAD_EXPIRY",
                        message = "CSC authorize expiresIn=$raw exceeds maximum $MAX_SAD_EXPIRES_IN_SECONDS seconds",
                    )
                }
                raw.toInt()
            }
            else -> throw CscV2Exception(
                code = "INVALID_SAD_EXPIRY",
                message = "expiresIn must be an integer within 1..$MAX_SAD_EXPIRES_IN_SECONDS",
            )
        }
        return CscSadAuthorization(
            sad = sad,
            expiresIn = expiresIn,
            issuedAt = clock(),
            boundCredentialId = credentialId,
            boundHashesBase64 = encodedHashes,
            boundHashAlgorithmOid = hashOid,
        )
    }

    /**
     * `POST /csc/v2/signatures/signHash` using an explicit [CscSadAuthorization] with local expiry,
     * credential/hash binding, and single-use consumption enforcement.
     */
    fun signHash(
        credentialId: String,
        authorization: CscSadAuthorization,
        hashes: List<ByteArray>,
        hashAlgoOid: String,
        signAlgoOid: String,
        signAlgoParamsOrNull: String? = null,
    ): List<ByteArray> {
        if (authorization.isExpired(clock())) {
            throw CscV2Exception(
                code = "EXPIRED_SAD",
                message = "SAD authorization expired at ${authorization.expiresAt}",
            )
        }
        // SCAL2: the SAD must be bound to exactly this credential and these hashes.
        val boundCred = authorization.boundCredentialId
        val boundHashes = authorization.boundHashesBase64
        if (boundCred == null || boundHashes == null) {
            throw CscV2Exception(
                code = "SCAL2_BINDING_REQUIRED",
                message = "SCAL2 signHash requires a SAD bound to a credentialId and hash list",
            )
        }
        if (boundCred != credentialId) {
            throw CscV2Exception(
                code = "SAD_BINDING_MISMATCH",
                message = "SAD authorization is bound to a different credentialId",
            )
        }
        val actualHashes = hashes.map { Base64.getEncoder().encodeToString(it) }
        if (actualHashes != boundHashes) {
            throw CscV2Exception(
                code = "SAD_BINDING_MISMATCH",
                message = "SAD authorization hashes do not match signHash request hashes",
            )
        }
        authorization.boundHashAlgorithmOid?.let { bound ->
            if (bound != hashAlgoOid) {
                throw CscV2Exception(
                    code = "SAD_BINDING_MISMATCH",
                    message = "SAD authorization was issued for hashAlgorithmOID $bound, not $hashAlgoOid",
                )
            }
        }
        requireVerifiedScal2Credential(credentialId)
        if (!authorization.consumeOnce()) {
            throw CscV2Exception(
                code = "SAD_ALREADY_CONSUMED",
                message = "SAD authorization has already been consumed (single-use SCAL2 enforcement)",
            )
        }
        return signHash(
            credentialId = credentialId,
            sad = authorization.sad,
            hashes = hashes,
            hashAlgoOid = hashAlgoOid,
            signAlgoOid = signAlgoOid,
            signAlgoParamsOrNull = signAlgoParamsOrNull,
        )
    }

    private fun requireVerifiedScal2Credential(credentialId: String): VerifiedCredential {
        val verified = verifiedCredentials[credentialId]
            ?: throw CscV2Exception(
                code = "CREDENTIAL_NOT_VERIFIED",
                message = "credentialInfo(certificates=single|chain) must verify credential '$credentialId' before signHash",
            )
        val now = clock()
        // L12: a cached verification is bounded in time and never outlives the leaf's validity period.
        if (!now.isBefore(verified.verifiedAt.plus(config.verifiedCredentialTtl)) || now.isBefore(verified.verifiedAt)) {
            verifiedCredentials.remove(credentialId, verified)
            throw CscV2Exception(
                code = "CREDENTIAL_NOT_VERIFIED",
                message = "Verification of credential '$credentialId' is older than ${config.verifiedCredentialTtl}; call credentialInfo again",
            )
        }
        try {
            verified.leaf.checkValidity(Date.from(now))
        } catch (failure: java.security.cert.CertificateException) {
            verifiedCredentials.remove(credentialId, verified)
            throw CscV2Exception(
                code = "CERTIFICATE_NOT_VALID",
                message = "QES credential '$credentialId' leaf certificate is not within its validity period",
                cause = failure,
            )
        }
        if (verified.scal != "2") {
            throw CscV2Exception(code = "SCAL2_REQUIRED", message = "QES credential '$credentialId' is not SCAL2")
        }
        return verified
    }

    /** Inserts [entry] under the cache monitor, dropping stale entries and enforcing the size bound. */
    private fun rememberVerifiedCredential(credentialId: String, entry: VerifiedCredential) {
        val now = entry.verifiedAt
        verifiedCredentials.entries.removeIf { (_, cached) ->
            !now.isBefore(cached.verifiedAt.plus(config.verifiedCredentialTtl)) ||
                runCatching { cached.leaf.checkValidity(Date.from(now)) }.isFailure
        }
        while (verifiedCredentials.size >= config.maxVerifiedCredentials) {
            val oldest = verifiedCredentials.entries.minByOrNull { it.value.verifiedAt } ?: break
            verifiedCredentials.remove(oldest.key, oldest.value)
        }
        verifiedCredentials[credentialId] = entry
    }

    /** Number of cached credential verifications (test visibility for the L12 bound). */
    internal fun verifiedCredentialCount(): Int = verifiedCredentials.size

    /**
     * Raw-SAD `POST /csc/v2/signatures/signHash`. Internal: it bypasses the single-use, expiry and
     * credential/hash binding enforcement of [CscSadAuthorization]; external callers must use the
     * authorization overload. Returned signatures are still verified locally against the verified
     * credential leaf certificate.
     */
    internal fun signHash(
        credentialId: String,
        sad: String,
        hashes: List<ByteArray>,
        hashAlgoOid: String,
        signAlgoOid: String,
        signAlgoParamsOrNull: String? = null,
    ): List<ByteArray> {
        if (credentialId.isBlank()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "credentialId must not be blank")
        }
        if (sad.isBlank()) {
            throw CscV2Exception(code = "EMPTY_SAD", message = "SAD must not be blank for signHash")
        }
        if (hashes.isEmpty() || hashes.any { it.isEmpty() }) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "hashes must be non-empty byte arrays")
        }
        val expectedHashBytes = expectedHashLengthForOid(hashAlgoOid)
        for ((idx, hash) in hashes.withIndex()) {
            if (hash.size != expectedHashBytes) {
                throw CscV2Exception(
                    code = "INVALID_HASH_LENGTH",
                    message = "Hash[$idx] length ${hash.size} does not match expected $expectedHashBytes bytes for OID $hashAlgoOid",
                )
            }
        }
        if (signAlgoOid !in APPROVED_QES_SIGN_ALGO_OIDS) {
            throw CscV2Exception(code = "UNSUPPORTED_SIGN_ALGORITHM", message = "Unsupported signAlgo OID '$signAlgoOid'")
        }
        SIGN_ALGO_HASH_OIDS[signAlgoOid]?.let { requiredHash ->
            if (requiredHash != hashAlgoOid) {
                throw CscV2Exception(
                    code = "SIGN_ALGORITHM_HASH_MISMATCH",
                    message = "signAlgo $signAlgoOid requires hashAlgo $requiredHash, got $hashAlgoOid",
                )
            }
        }

        val payload = linkedMapOf<String, Any>(
            "credentialID" to credentialId,
            "SAD" to sad,
            "hashes" to hashes.map { Base64.getEncoder().encodeToString(it) },
            "hashAlgorithmOID" to hashAlgoOid,
            "signAlgo" to signAlgoOid,
        )
        if (!signAlgoParamsOrNull.isNullOrBlank()) {
            payload["signAlgoParams"] = signAlgoParamsOrNull
        }

        val responseObj = postJson("/signatures/signHash", payload)
        val encodedSigs = requireStringList(responseObj, "signatures")
        if (encodedSigs.size != hashes.size) {
            throw CscV2Exception(
                code = "SIGNATURE_COUNT_MISMATCH",
                message = "Expected ${hashes.size} signatures from QTSP, got ${encodedSigs.size}",
            )
        }
        val signatures = encodedSigs.mapIndexed { idx, b64 ->
            if (b64.isBlank()) {
                throw CscV2Exception(code = "EMPTY_SIGNATURE", message = "Signature at index $idx is blank")
            }
            decodeBase64Strict(b64, "signatures[$idx]")
        }
        // L6: never return a QTSP signature that does not verify under the credential's verified leaf.
        val leaf = requireVerifiedScal2Credential(credentialId).leaf
        for ((idx, signature) in signatures.withIndex()) {
            verifyReturnedSignature(leaf, hashes[idx], signature, hashAlgoOid, signAlgoOid, signAlgoParamsOrNull, idx)
        }
        return signatures
    }

    private fun verifyReturnedSignature(
        leaf: X509Certificate,
        hash: ByteArray,
        signature: ByteArray,
        hashAlgoOid: String,
        signAlgoOid: String,
        signAlgoParamsOrNull: String?,
        index: Int,
    ) {
        val expectedHashForAlgo = SIGN_ALGO_HASH_OIDS[signAlgoOid]
        if (expectedHashForAlgo != null && expectedHashForAlgo != hashAlgoOid) {
            throw CscV2Exception(
                code = "SIGN_ALGORITHM_HASH_MISMATCH",
                message = "signAlgo $signAlgoOid requires hashAlgo $expectedHashForAlgo, got $hashAlgoOid",
            )
        }
        val publicKey = leaf.publicKey
        val valid = try {
            when (signAlgoOid) {
                in EC_SIGN_ALGO_OIDS -> {
                    if (publicKey !is ECPublicKey) throw keyMismatch(signAlgoOid)
                    Signature.getInstance("NONEwithECDSA").run {
                        initVerify(publicKey)
                        update(hash)
                        verify(signature)
                    }
                }
                OID_RSA_SHA256, OID_RSA_SHA384, OID_RSA_SHA512 -> {
                    if (publicKey !is RSAPublicKey) throw keyMismatch(signAlgoOid)
                    val digestInfo = DigestInfo(
                        AlgorithmIdentifier(ASN1ObjectIdentifier(hashAlgoOid), DERNull.INSTANCE),
                        hash,
                    ).encoded
                    Signature.getInstance("NONEwithRSA").run {
                        initVerify(publicKey)
                        update(digestInfo)
                        verify(signature)
                    }
                }
                OID_RSASSA_PSS -> {
                    if (publicKey !is RSAPublicKey) throw keyMismatch(signAlgoOid)
                    val spec = pssSpecFromSignAlgoParams(signAlgoParamsOrNull, hashAlgoOid)
                    Signature.getInstance("NONEWITHRSAPSS", BC_PROVIDER).run {
                        setParameter(spec)
                        initVerify(publicKey)
                        update(hash)
                        verify(signature)
                    }
                }
                else -> throw CscV2Exception(
                    code = "UNSUPPORTED_SIGN_ALGORITHM",
                    message = "Cannot locally verify signAlgo '$signAlgoOid'",
                )
            }
        } catch (ex: CscV2Exception) {
            throw ex
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "SIGNATURE_VERIFICATION_FAILED",
                message = "QTSP signature[$index] could not be verified: ${ex.message}",
                cause = ex,
            )
        }
        if (!valid) {
            throw CscV2Exception(
                code = "SIGNATURE_VERIFICATION_FAILED",
                message = "QTSP signature[$index] does not verify under the credential leaf certificate",
            )
        }
    }

    private fun keyMismatch(signAlgoOid: String): CscV2Exception = CscV2Exception(
        code = "SIGN_ALGORITHM_KEY_MISMATCH",
        message = "signAlgo $signAlgoOid does not match the credential leaf public key type",
    )

    private fun pssSpecFromSignAlgoParams(rawParams: String?, hashAlgoOid: String): PSSParameterSpec {
        if (rawParams.isNullOrBlank()) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RSASSA-PSS signHash requires signAlgoParams for local verification",
            )
        }
        val der = decodeBase64Strict(rawParams, "signAlgoParams")
        validateCmsRsaSsaPssParams(der, hashAlgoOid)
        val params = RSASSAPSSparams.getInstance(ASN1Primitive.fromByteArray(der))
        val hashName = JCA_HASH_NAMES.getValue(hashAlgoOid)
        return PSSParameterSpec(hashName, "MGF1", MGF1ParameterSpec(hashName), params.saltLength.intValueExact(), 1)
    }

    /**
     * `POST /csc/v2/signatures/timestamp` -> Cryptographically verified RFC 3161 TimeStampToken (DER bytes).
     */
    fun timestamp(
        hash: ByteArray,
        hashAlgoOid: String,
    ): ByteArray {
        if (hash.isEmpty()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "hash must not be empty")
        }
        val expectedHashBytes = expectedHashLengthForOid(hashAlgoOid)
        if (hash.size != expectedHashBytes) {
            throw CscV2Exception(
                code = "INVALID_HASH_LENGTH",
                message = "Hash length ${hash.size} does not match expected $expectedHashBytes bytes for OID $hashAlgoOid",
            )
        }

        val responseObj = postJson(
            "/signatures/timestamp",
            mapOf(
                "hash" to Base64.getEncoder().encodeToString(hash),
                "hashAlgo" to hashAlgoOid,
            ),
        )
        val tsB64 = requireNonBlankString(responseObj, "timestamp")
        val derBytes = decodeBase64Strict(tsB64, "timestamp")
        verifyRfc3161TimeStampToken(derBytes, hash, hashAlgoOid)
        return derBytes
    }

    private fun resolveBearerToken(): String {
        val token = bearerTokenSupplier?.invoke() ?: config.oauthBearerToken
        if (token.isBlank() || token.any { it.isISOControl() || it.isWhitespace() }) {
            throw CscV2Exception(code = "INVALID_TOKEN", message = "Supplied OAuth bearer token is invalid")
        }
        return token
    }

    private fun postJson(path: String, bodyMap: Map<String, Any>): Map<String, Any?> {
        val targetUri = URI("${config.normalizedEndpointBase}$path")
        try {
            QtspClientConfig.validateQtspHost(
                rawHost = targetUri.host ?: "",
                allowLoopbackForTest = config.allowLoopbackTlsForTest,
                requireDnsResolution = true,
            )
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "TRANSPORT_SECURITY_ERROR",
                message = "QTSP target host rejected: ${ex.message}",
                cause = ex,
            )
        }
        val jsonBody = CscJson.encode(bodyMap)
        val request = HttpRequest.newBuilder(targetUri)
            .timeout(config.timeout)
            .header("Authorization", "Bearer ${resolveBearerToken()}")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody, Charsets.UTF_8))
            .build()

        val response = try {
            sendWithTotalDeadline(httpClient, request, config.timeout) { deadline ->
                boundedQtspBodyHandler(MAX_RESPONSE_BYTES, deadline)
            }
        } catch (ex: Exception) {
            val timedOut = findQtspCause<HttpTimeoutException>(ex)
            if (timedOut != null) {
                throw CscV2Exception(
                    code = "TRANSPORT_TIMEOUT",
                    message = "CSC v2 HTTPS call to $path exceeded total deadline ${config.timeout}",
                    cause = timedOut,
                )
            }
            val oversized = findQtspCause<QtspResponseTooLargeException>(ex)
            if (oversized != null) {
                throw CscV2Exception(
                    code = "RESPONSE_TOO_LARGE",
                    message = oversized.message ?: "QTSP response exceeded $MAX_RESPONSE_BYTES bytes",
                    cause = oversized,
                )
            }
            throw CscV2Exception(
                code = "TRANSPORT_FAILURE",
                message = "CSC v2 HTTPS call to $path failed: ${ex.message}",
                cause = ex,
            )
        }

        val negotiatedProtocol = response.sslSession().orElse(null)?.protocol
        if (negotiatedProtocol != "TLSv1.3") {
            throw CscV2Exception(
                code = "INSECURE_TRANSPORT",
                message = "QTSP server negotiated non-TLSv1.3 protocol: $negotiatedProtocol",
            )
        }
        verifyTlsPeerAlignment(response)

        val responseBody = response.body().decodeToString()
        val parsed = if (responseBody.isNotBlank()) {
            try {
                CscJson.parseObject(responseBody)
            } catch (ex: Exception) {
                if (response.statusCode() !in 200..299) {
                    throw CscV2Exception(
                        code = "HTTP_ERROR",
                        httpStatus = response.statusCode(),
                        message = "QTSP returned HTTP ${response.statusCode()} with non-JSON body",
                        cause = ex,
                    )
                }
                throw CscV2Exception(
                    code = "MALFORMED_JSON",
                    httpStatus = response.statusCode(),
                    message = "QTSP returned malformed JSON: ${ex.message}",
                    cause = ex,
                )
            }
        } else {
            emptyMap()
        }

        val cscError = parsed["error"] as? String
        if (cscError != null && cscError.isNotBlank()) {
            val desc = parsed["error_description"] as? String ?: "No error_description provided"
            throw CscV2Exception(
                code = "CSC_ERROR",
                httpStatus = response.statusCode(),
                cscError = cscError,
                message = "QTSP CSC error '$cscError' (HTTP ${response.statusCode()}): $desc",
            )
        }

        if (response.statusCode() != 200) {
            throw CscV2Exception(
                code = "HTTP_ERROR",
                httpStatus = response.statusCode(),
                message = "QTSP returned unexpected HTTP status ${response.statusCode()}",
            )
        }

        if (parsed.isEmpty()) {
            throw CscV2Exception(
                code = "EMPTY_RESPONSE",
                httpStatus = response.statusCode(),
                message = "QTSP returned empty JSON object for $path",
            )
        }

        return parsed
    }

    /**
     * M4: the server certificate chain of every response must anchor in [QtspClientConfig.tlsTrustedRootCerts],
     * independent of which SSLContext performed the handshake.
     */
    private fun verifyTlsPeerAlignment(response: HttpResponse<*>) {
        val peerChain = try {
            response.sslSession().orElse(null)?.peerCertificates?.map { it as X509Certificate }.orEmpty()
        } catch (ex: Exception) {
            emptyList()
        }
        if (peerChain.isEmpty()) {
            throw CscV2Exception(
                code = "TRANSPORT_TRUST_MISALIGNED",
                message = "QTSP TLS session exposes no server certificate chain",
            )
        }
        try {
            validatePkixChain(
                leaf = peerChain.first(),
                intermediates = peerChain.drop(1),
                trustedRoots = config.tlsTrustedRootCerts,
                validationDate = Date.from(clock()),
                errorCode = "TRANSPORT_TRUST_MISALIGNED",
                label = "QTSP TLS server",
            )
        } catch (ex: CscV2Exception) {
            throw CscV2Exception(
                code = "TRANSPORT_TRUST_MISALIGNED",
                message = "QTSP TLS server certificate does not anchor in tlsTrustedRootCerts: ${ex.message}",
                cause = ex,
            )
        }
    }

    private fun extractSignAlgorithms(responseObj: Map<String, Any?>): List<String> {
        val nested = responseObj["signAlgorithms"] as? Map<*, *>
        if (nested != null) {
            val algos = nested["algos"] as? List<*>
            if (algos != null) {
                return algos.map { item ->
                    item as? String ?: throw CscV2Exception(
                        code = "INVALID_JSON_TYPE",
                        message = "signAlgorithms.algos entries must be strings",
                    )
                }
            }
        }
        val flat = responseObj["signAlgorithms"] as? List<*>
        if (flat != null) {
            return flat.map { item ->
                item as? String ?: throw CscV2Exception(
                    code = "INVALID_JSON_TYPE",
                    message = "signAlgorithms entries must be strings",
                )
            }
        }
        return emptyList()
    }

    private fun parseX509Chain(encodedCerts: List<String>): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        return encodedCerts.mapIndexed { idx, raw ->
            val cleaned = raw
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replace(Regex("\\s+"), "")
            val der = decodeBase64Strict(cleaned, "cert.certificates[$idx]")
            try {
                cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            } catch (ex: Exception) {
                throw CscV2Exception(
                    code = "INVALID_X509_CERTIFICATE",
                    message = "Failed to parse X.509 certificate at index $idx",
                    cause = ex,
                )
            }
        }
    }

    private fun verifyCertificateChain(
        chain: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
    ) {
        if (trustedRoots.isEmpty()) {
            throw CscV2Exception(
                code = "UNTRUSTED_CERTIFICATE_CHAIN",
                message = "QTSP signingCaTrustedRootCerts must not be empty",
            )
        }
        val leaf = chain.first()
        if (leaf.basicConstraints >= 0) {
            throw CscV2Exception(
                code = "INVALID_CERTIFICATE_PROFILE",
                message = "QES leaf certificate must not have CA BasicConstraints=true",
            )
        }
        val leafKu = leaf.keyUsage
        if (leafKu == null || !leafKu[1] || leafKu[5] || leafKu[6]) {
            throw CscV2Exception(
                code = "INVALID_CERTIFICATE_PROFILE",
                message = "QES leaf certificate must assert contentCommitment/nonRepudiation KeyUsage without CA bits",
            )
        }
        if (config.requireQualifiedQesLeaf) {
            val statements = qcStatements(leaf)
            if (OID_QC_COMPLIANCE !in statements || OID_QC_SSCD !in statements) {
                throw CscV2Exception(
                    code = "NOT_QUALIFIED_CERTIFICATE",
                    message = "QES leaf certificate must carry QcCompliance and QcSSCD (QSCD) qcStatements",
                )
            }
            // ETSI EN 319 412-5 QcType must be exactly id-etsi-qct-esign.
            val qcTypes = qcTypeIds(statements[OID_QC_TYPE])
            if (qcTypes != setOf(OID_QCT_ESIGN)) {
                throw CscV2Exception(
                    code = "NOT_QUALIFIED_CERTIFICATE",
                    message = "QES leaf certificate must carry only QcType id-etsi-qct-esign",
                )
            }
        }
        validatePkixChain(
            leaf = leaf,
            intermediates = chain.drop(1),
            trustedRoots = trustedRoots,
            validationDate = Date.from(clock()),
            errorCode = "UNTRUSTED_CERTIFICATE_CHAIN",
            label = "QTSP credential",
            checkRevocation = true,
        )
    }

    /** statementId -> statementInfo (null when absent); a duplicated statementId is malformed. */
    private fun qcStatements(cert: X509Certificate): Map<String, org.bouncycastle.asn1.ASN1Encodable?> {
        val raw = cert.getExtensionValue(Extension.qCStatements.id) ?: return emptyMap()
        return try {
            val sequence = org.bouncycastle.asn1.ASN1Sequence.getInstance(
                org.bouncycastle.asn1.ASN1OctetString.getInstance(raw).octets,
            )
            val result = LinkedHashMap<String, org.bouncycastle.asn1.ASN1Encodable?>()
            for (element in sequence) {
                val statement = org.bouncycastle.asn1.x509.qualified.QCStatement.getInstance(element)
                require(!result.containsKey(statement.statementId.id)) { "duplicate qcStatement" }
                result[statement.statementId.id] = statement.statementInfo
            }
            result
        } catch (failure: Exception) {
            throw CscV2Exception(
                code = "INVALID_CERTIFICATE_PROFILE",
                message = "QES leaf certificate has a malformed qcStatements extension",
                cause = failure,
            )
        }
    }

    /** QcType statementInfo (`SEQUENCE OF OBJECT IDENTIFIER`) as OIDs; null when absent, empty or malformed. */
    private fun qcTypeIds(statementInfo: org.bouncycastle.asn1.ASN1Encodable?): Set<String>? {
        if (statementInfo == null) return null
        return try {
            val ids = org.bouncycastle.asn1.ASN1Sequence.getInstance(statementInfo).map { ASN1ObjectIdentifier.getInstance(it).id }
            ids.toSet().takeIf { it.isNotEmpty() && it.size == ids.size }
        } catch (ignored: Exception) {
            null
        }
    }

    private fun validatePkixChain(
        leaf: X509Certificate,
        intermediates: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
        validationDate: Date,
        errorCode: String,
        label: String,
        checkRevocation: Boolean = false,
    ) {
        if (trustedRoots.isEmpty()) {
            throw CscV2Exception(code = errorCode, message = "$label trustedRootCerts must not be empty")
        }
        val isAnchor: (X509Certificate) -> Boolean = { candidate ->
            trustedRoots.any { it.encoded.contentEquals(candidate.encoded) }
        }
        val filteredIntermediates = mutableListOf<X509Certificate>()
        for (cert in intermediates) {
            if (isAnchor(cert)) continue
            if (cert.basicConstraints < 0) {
                throw CscV2Exception(
                    code = errorCode,
                    message = "$label intermediate certificate is not a CA (BasicConstraints < 0)",
                )
            }
            val ku = cert.keyUsage
            if (ku == null || !ku[5]) {
                throw CscV2Exception(
                    code = errorCode,
                    message = "$label intermediate CA certificate lacks keyCertSign KeyUsage",
                )
            }
            filteredIntermediates += cert
        }
        val validAnchors = trustedRoots.filter { anchor ->
            anchor.basicConstraints >= 0 &&
                (anchor.keyUsage == null || anchor.keyUsage[5]) &&
                runCatching { anchor.checkValidity(validationDate) }.isSuccess
        }
        if (validAnchors.isEmpty()) {
            throw CscV2Exception(
                code = errorCode,
                message = "No valid CA trusted root certificate is available at ${validationDate.toInstant()}",
            )
        }
        val trustAnchors = validAnchors.map { TrustAnchor(it, null) }.toSet()
        try {
            val selector = X509CertSelector().apply { certificate = leaf }
            val certStore = CertStore.getInstance(
                "Collection",
                CollectionCertStoreParameters(listOf(leaf) + filteredIntermediates),
            )
            val builderParams = PKIXBuilderParameters(trustAnchors, selector).apply {
                isRevocationEnabled = false
                date = validationDate
                addCertStore(certStore)
            }
            val built = CertPathBuilder.getInstance("PKIX").build(builderParams) as PKIXCertPathBuilderResult
            val builtPath = built.certPath
            val validator = CertPathValidator.getInstance("PKIX")
            val pkixParams = PKIXParameters(trustAnchors).apply {
                isRevocationEnabled = false
                date = validationDate
                if (checkRevocation && config.revocationCrls.isNotEmpty()) {
                    addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(config.revocationCrls)))
                }
                if (checkRevocation && config.onlineRevocationChecking) {
                    // Hard-fail: no SOFT_FAIL option, so unavailable OCSP/CRL status fails validation closed.
                    val checker = validator.revocationChecker as PKIXRevocationChecker
                    checker.options = emptySet()
                    addCertPathChecker(checker)
                }
            }
            validator.validate(builtPath, pkixParams)
            if (checkRevocation) {
                checkSuppliedRevocation(built, validationDate.toInstant(), label)
            }
        } catch (ex: CscV2Exception) {
            throw ex
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = errorCode,
                message = "$label PKIX certificate chain validation failed: ${ex.message}",
                cause = ex,
            )
        }
    }

    /**
     * M1: checks every non-anchor certificate of a validated path against [QtspClientConfig.revocationCrls]
     * whose signature verifies under the issuer key. A revoked certificate always fails closed; with
     * `requireRevocationEvidence` each certificate must also be covered by a verified, fresh CRL.
     */
    private fun checkSuppliedRevocation(result: PKIXCertPathBuilderResult, now: Instant, label: String) {
        val crls = config.revocationCrls
        if (crls.isEmpty() && !config.requireRevocationEvidence) return
        val certs = result.certPath.certificates.map { it as X509Certificate }
        val anchor = result.trustAnchor
        for ((index, cert) in certs.withIndex()) {
            val issuer: X509Certificate? = certs.getOrNull(index + 1) ?: anchor.trustedCert
            val issuerKey = issuer?.publicKey ?: anchor.caPublicKey
            val issuerPrincipal = issuer?.subjectX500Principal ?: anchor.ca
            var covered = false
            for (crl in crls) {
                if (crl.issuerX500Principal != issuerPrincipal || cert.issuerX500Principal != issuerPrincipal) continue
                if (runCatching { crl.verify(issuerKey) }.isFailure) continue
                if (crl.isRevoked(cert)) {
                    throw CscV2Exception(
                        code = "CERTIFICATE_REVOKED",
                        message = "$label certificate ${cert.subjectX500Principal} serial=${cert.serialNumber.toString(16)} is revoked",
                    )
                }
                val issuerMayIssueCrl = issuer?.keyUsage?.let { it.size > 6 && it[6] } ?: true
                val nextUpdate = crl.nextUpdate?.toInstant()
                val fresh = !crl.thisUpdate.toInstant().isAfter(now.plus(MAX_CRL_CLOCK_SKEW)) &&
                    nextUpdate != null && now.isBefore(nextUpdate)
                if (fresh && issuerMayIssueCrl && crlScopeCovers(crl, cert)) covered = true
            }
            if (config.requireRevocationEvidence && !covered) {
                throw CscV2Exception(
                    code = "REVOCATION_STATUS_UNAVAILABLE",
                    message = "$label certificate ${cert.subjectX500Principal} has no verified fresh CRL coverage at $now",
                )
            }
        }
    }

    /**
     * A-M4: a complete (non-delta, non-indirect, all-reasons) CRL whose scope includes [cert]. The
     * only accepted critical extension is `IssuingDistributionPoint` (2.5.29.28), which qualified
     * CAs routinely mark critical (RFC 5280 §5.2.5); its scope flags and distribution point must
     * match the certificate.
     */
    private fun crlScopeCovers(crl: X509CRL, cert: X509Certificate): Boolean {
        val idpOid = Extension.issuingDistributionPoint.id
        if (crl.criticalExtensionOIDs.orEmpty().any { it != idpOid }) return false
        if (crl.getExtensionValue(Extension.deltaCRLIndicator.id) != null) return false
        val rawIdp = crl.getExtensionValue(idpOid) ?: return true
        val idp = runCatching {
            org.bouncycastle.asn1.x509.IssuingDistributionPoint.getInstance(
                org.bouncycastle.asn1.ASN1OctetString.getInstance(rawIdp).octets,
            )
        }.getOrNull() ?: return false
        val isCa = cert.basicConstraints >= 0
        if (idp.onlyContainsUserCerts() && isCa) return false
        if (idp.onlyContainsCACerts() && !isCa) return false
        if (idp.onlyContainsAttributeCerts() || idp.isIndirectCRL || idp.onlySomeReasons != null) return false
        val idpName = idp.distributionPoint ?: return true
        if (idpName.type != org.bouncycastle.asn1.x509.DistributionPointName.FULL_NAME) return false
        val idpUris = generalNameUris(org.bouncycastle.asn1.x509.GeneralNames.getInstance(idpName.name))
        val rawCdp = cert.getExtensionValue(Extension.cRLDistributionPoints.id) ?: return false
        val certUris = runCatching {
            org.bouncycastle.asn1.x509.CRLDistPoint.getInstance(
                org.bouncycastle.asn1.ASN1OctetString.getInstance(rawCdp).octets,
            ).distributionPoints
                .mapNotNull { it.distributionPoint }
                .filter { it.type == org.bouncycastle.asn1.x509.DistributionPointName.FULL_NAME }
                .flatMap { generalNameUris(org.bouncycastle.asn1.x509.GeneralNames.getInstance(it.name)) }
        }.getOrDefault(emptyList())
        return idpUris.isNotEmpty() && certUris.any { it in idpUris }
    }

    private fun generalNameUris(names: org.bouncycastle.asn1.x509.GeneralNames): Set<String> = names.names
        .filter { it.tagNo == org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier }
        .map { it.name.toString() }
        .toSet()

    private fun verifyRfc3161TimeStampToken(
        derBytes: ByteArray,
        expectedHash: ByteArray,
        expectedHashAlgoOid: String,
    ) {
        try {
            // 1. Strict DER structure check with zero trailing ASN.1 bytes
            ASN1InputStream(derBytes).use { ais ->
                val primitive = ais.readObject()
                    ?: throw CscV2Exception(code = "INVALID_TIMESTAMP_TOKEN", message = "Empty ASN.1 timestamp token")
                if (ais.readObject() != null) {
                    throw CscV2Exception(
                        code = "INVALID_TIMESTAMP_TOKEN",
                        message = "Trailing ASN.1 bytes found after RFC 3161 ContentInfo",
                    )
                }
                val contentInfo = ContentInfo.getInstance(primitive)
                if (contentInfo.contentType == null) {
                    throw CscV2Exception(
                        code = "INVALID_TIMESTAMP_TOKEN",
                        message = "RFC 3161 TST missing CMS ContentInfo contentType",
                    )
                }
            }

            // 2. Parse RFC 3161 TimeStampToken and verify messageImprint algorithm, digest & genTime freshness
            val tst = TimeStampToken(CMSSignedData(derBytes))
            val info = tst.timeStampInfo
            val actualAlgOid = info.messageImprintAlgOID.id
            if (actualAlgOid != expectedHashAlgoOid) {
                throw CscV2Exception(
                    code = "TIMESTAMP_IMPRINT_MISMATCH",
                    message = "RFC 3161 messageImprintAlgOID '$actualAlgOid' != expected '$expectedHashAlgoOid'",
                )
            }
            if (!MessageDigest.isEqual(info.messageImprintDigest, expectedHash)) {
                throw CscV2Exception(
                    code = "TIMESTAMP_IMPRINT_MISMATCH",
                    message = "RFC 3161 messageImprintDigest does not match submitted hash",
                )
            }
            val nowInstant = clock()
            val genTime = info.genTime
                ?: throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_TOKEN",
                    message = "RFC 3161 TimeStampToken missing genTime",
                )
            if (Duration.between(genTime.toInstant(), nowInstant).abs() > MAX_TIMESTAMP_CLOCK_SKEW) {
                throw CscV2Exception(
                    code = "STALE_OR_FUTURE_TIMESTAMP",
                    message = "RFC 3161 TimeStampToken genTime ${genTime.toInstant()} exceeds allowed skew " +
                        "$MAX_TIMESTAMP_CLOCK_SKEW from $nowInstant",
                )
            }

            // Require a single CMS SignerInfo using an approved hash & signature algorithm OID
            val signers = tst.toCMSSignedData().signerInfos.signers
            if (signers.size != 1) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNATURE",
                    message = "RFC 3161 TimeStampToken must contain exactly 1 CMS SignerInfo (found ${signers.size})",
                )
            }
            val signer = signers.single()
            val signerDigestOid = signer.digestAlgOID
            if (signerDigestOid !in APPROVED_HASH_ALGO_OIDS) {
                throw CscV2Exception(
                    code = "UNSUPPORTED_HASH_ALGORITHM",
                    message = "RFC 3161 TimeStampToken CMS signer digest OID '$signerDigestOid' is not approved",
                )
            }
            val signerSigAlgOid = signer.encryptionAlgOID
            if (signerSigAlgOid !in APPROVED_CMS_TIMESTAMP_SIGN_ALGO_OIDS) {
                throw CscV2Exception(
                    code = "UNSUPPORTED_SIGN_ALGORITHM",
                    message = "RFC 3161 TimeStampToken CMS signer signature algorithm OID '$signerSigAlgOid' is not approved",
                )
            }
            if (signerSigAlgOid == OID_RSASSA_PSS) {
                validateCmsRsaSsaPssParams(signer.encryptionAlgParams, signerDigestOid)
            }

            // 3. Locate TSA signer certificate from embedded CMS certificates
            val certConverter = JcaX509CertificateConverter()
            val allHolders = tst.certificates.getMatches(null)
            val tsaHolder = allHolders.firstOrNull { tst.sid.match(it) }
                ?: throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNER",
                    message = "RFC 3161 TimeStampToken does not include matching TSA signer certificate",
                )
            val tsaCert = certConverter.getCertificate(tsaHolder)
            val otherCerts = allHolders
                .filter { it != tsaHolder }
                .map { certConverter.getCertificate(it) }

            // 4. Verify TSA certificate EKU (critical id-kp-timeStamping per RFC 3161 §2.3), KeyUsage & key strength
            if (tsaCert.basicConstraints >= 0) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNER",
                    message = "TSA signing certificate must not be a CA",
                )
            }
            val ekuOids = tsaCert.extendedKeyUsage.orEmpty()
            if (OID_EKU_TIMESTAMPING !in ekuOids) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNER",
                    message = "TSA signing certificate lacks required id-kp-timeStamping EKU ($OID_EKU_TIMESTAMPING)",
                )
            }
            if (Extension.extendedKeyUsage.id !in tsaCert.criticalExtensionOIDs.orEmpty()) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNER",
                    message = "TSA signing certificate ExtendedKeyUsage extension must be marked critical per RFC 3161 §2.3",
                )
            }
            tsaCert.keyUsage?.let { ku ->
                if ((!ku[0] && !ku[1]) || ku[5] || ku[6]) {
                    throw CscV2Exception(
                        code = "INVALID_TIMESTAMP_SIGNER",
                        message = "TSA signing certificate has invalid KeyUsage",
                    )
                }
            }
            validateLeafCertificateKeyStrength(tsaCert, declaredLen = null)

            // 5. Verify TSA certificate validity & PKIX chain against trustedRootCerts
            val nowDate = Date.from(nowInstant)
            validatePkixChain(
                leaf = tsaCert,
                intermediates = otherCerts,
                trustedRoots = config.tsaTrustedRootCerts,
                validationDate = nowDate,
                errorCode = "INVALID_TIMESTAMP_SIGNER",
                label = "RFC 3161 TSA",
                checkRevocation = true,
            )
            try {
                tsaCert.checkValidity(genTime)
            } catch (ex: Exception) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNER",
                    message = "TSA certificate was not valid at TST genTime ${genTime.toInstant()}",
                    cause = ex,
                )
            }

            // 6. Full RFC 3161 validation (ESSCertID/ESSCertIDv2 binding, critical EKU, validity & CMS signature)
            val verifier = JcaSimpleSignerInfoVerifierBuilder().setProvider(BC_PROVIDER).build(tsaCert)
            try {
                tst.validate(verifier)
            } catch (ex: TSPValidationException) {
                val msg = ex.message.orEmpty()
                val code = if (msg.contains("signature", ignoreCase = true)) {
                    "INVALID_TIMESTAMP_SIGNATURE"
                } else {
                    "INVALID_TIMESTAMP_SIGNER"
                }
                throw CscV2Exception(
                    code = code,
                    message = "RFC 3161 TimeStampToken validation failed: $msg",
                    cause = ex,
                )
            } catch (ex: TSPException) {
                throw CscV2Exception(
                    code = "INVALID_TIMESTAMP_SIGNATURE",
                    message = "RFC 3161 TimeStampToken cryptographic verification failed: ${ex.message}",
                    cause = ex,
                )
            }
        } catch (ex: CscV2Exception) {
            throw ex
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "INVALID_TIMESTAMP_TOKEN",
                message = "RFC 3161 TimeStampToken verification failed: ${ex.message}",
                cause = ex,
            )
        }
    }

    private fun validateCmsRsaSsaPssParams(rawParams: ByteArray?, signerDigestOid: String) {
        if (rawParams == null || rawParams.isEmpty()) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS signature missing required RSASSA-PSS-params",
            )
        }
        val pssParams = try {
            ASN1InputStream(rawParams).use { ais ->
                val obj = ais.readObject()
                if (obj == null || obj is ASN1Null) {
                    throw CscV2Exception(
                        code = "UNSUPPORTED_SIGN_ALGORITHM",
                        message = "RFC 3161 TimeStampToken RSASSA-PSS signature has null/empty RSASSA-PSS-params",
                    )
                }
                if (ais.readObject() != null) {
                    throw CscV2Exception(
                        code = "UNSUPPORTED_SIGN_ALGORITHM",
                        message = "RFC 3161 TimeStampToken RSASSA-PSS parameters contain trailing ASN.1 bytes",
                    )
                }
                RSASSAPSSparams.getInstance(obj)
            }
        } catch (ex: CscV2Exception) {
            throw ex
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS parameters are malformed: ${ex.message}",
                cause = ex,
            )
        }
        val pssHashOid = pssParams.hashAlgorithm?.algorithm?.id
        if (pssHashOid == null || pssHashOid !in APPROVED_HASH_ALGO_OIDS || pssHashOid != signerDigestOid) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS hashAlgorithm '$pssHashOid' must match approved signer digest OID '$signerDigestOid'",
            )
        }
        val hashBytes = expectedHashLengthForOid(pssHashOid)
        val mgf = pssParams.maskGenAlgorithm
        if (mgf == null || mgf.algorithm?.id != OID_MGF1) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS maskGenAlgorithm must be id-mgf1 ($OID_MGF1), got '${mgf?.algorithm?.id}'",
            )
        }
        val mgfParams = mgf.parameters
        if (mgfParams == null || mgfParams is ASN1Null) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS MGF1 missing inner hash algorithm parameters",
            )
        }
        val mgfHashOid = try {
            AlgorithmIdentifier.getInstance(mgfParams).algorithm?.id
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS MGF1 parameters are malformed: ${ex.message}",
                cause = ex,
            )
        }
        if (mgfHashOid != pssHashOid) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS MGF1 hash OID '$mgfHashOid' does not match hashAlgorithm OID '$pssHashOid'",
            )
        }
        val saltLength = pssParams.saltLength
        if (saltLength == null || saltLength < BigInteger.valueOf(hashBytes.toLong())) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS saltLength '$saltLength' is below required $hashBytes bytes",
            )
        }
        if (pssParams.trailerField != BigInteger.ONE) {
            throw CscV2Exception(
                code = "UNSUPPORTED_SIGN_ALGORITHM",
                message = "RFC 3161 TimeStampToken RSASSA-PSS trailerField must be 1 (got '${pssParams.trailerField}')",
            )
        }
    }

    private fun validateDeclaredKeyLength(keyAlgos: List<String>, keyLength: Int?) {
        if (keyLength == null) return
        val hasRsa = keyAlgos.any { it in RSA_SIGN_ALGO_OIDS }
        val hasEc = keyAlgos.any { it in EC_SIGN_ALGO_OIDS }
        if (hasRsa && keyLength < 2048) {
            throw CscV2Exception(
                code = "WEAK_KEY_LENGTH",
                message = "RSA QTSP credential key length $keyLength is below minimum 2048 bits",
            )
        }
        if (hasEc && !hasRsa && keyLength < 256) {
            throw CscV2Exception(
                code = "WEAK_KEY_LENGTH",
                message = "EC QTSP credential key length $keyLength is below minimum 256 bits",
            )
        }
    }

    private fun validateLeafCertificateKeyStrength(leaf: X509Certificate, declaredLen: Int?) {
        when (val pub = leaf.publicKey) {
            is RSAPublicKey -> {
                val bits = pub.modulus.bitLength()
                if (bits < 2048) {
                    throw CscV2Exception(
                        code = "WEAK_KEY_LENGTH",
                        message = "QES certificate RSA key length $bits is below minimum 2048 bits",
                    )
                }
                if (declaredLen != null && declaredLen < 2048) {
                    throw CscV2Exception(
                        code = "WEAK_KEY_LENGTH",
                        message = "Declared RSA key length $declaredLen is below minimum 2048 bits",
                    )
                }
            }
            is ECPublicKey -> {
                val bits = pub.params.curve.field.fieldSize
                if (bits < 256 || !isApprovedQtspNistEcCurve(pub.params)) {
                    throw CscV2Exception(
                        code = "WEAK_KEY_LENGTH",
                        message = "QES certificate EC key must use NIST P-256, P-384, or P-521 (got $bits bits)",
                    )
                }
                if (declaredLen != null && declaredLen < 256) {
                    throw CscV2Exception(
                        code = "WEAK_KEY_LENGTH",
                        message = "Declared EC key length $declaredLen is below minimum 256 bits",
                    )
                }
            }
            else -> throw CscV2Exception(
                code = "WEAK_KEY_LENGTH",
                message = "Unsupported QES certificate public key algorithm: ${pub.algorithm}",
            )
        }
    }

    private fun expectedHashLengthForOid(hashAlgoOid: String): Int = when (hashAlgoOid) {
        OID_SHA256 -> 32
        OID_SHA384 -> 48
        OID_SHA512 -> 64
        else -> throw CscV2Exception(
            code = "UNSUPPORTED_HASH_ALGORITHM",
            message = "Unsupported hashAlgo OID '$hashAlgoOid'",
        )
    }

    private fun decodeBase64Strict(raw: String, fieldName: String): ByteArray {
        val bytes = try {
            Base64.getDecoder().decode(raw.trim())
        } catch (ex: IllegalArgumentException) {
            throw CscV2Exception(code = "INVALID_BASE64", message = "Invalid Base64 in '$fieldName'", cause = ex)
        }
        if (bytes.isEmpty()) {
            throw CscV2Exception(code = "EMPTY_BINARY_FIELD", message = "Decoded empty bytes in '$fieldName'")
        }
        return bytes
    }

    private fun requireNonBlankString(obj: Map<String, Any?>, key: String): String {
        val value = obj[key] as? String
        if (value.isNullOrBlank()) {
            throw CscV2Exception(code = "MISSING_FIELD", message = "CSC response missing non-blank field '$key'")
        }
        return value
    }

    private fun requireObject(obj: Map<String, Any?>, key: String): Map<String, Any?> {
        val raw = obj[key] as? Map<*, *>
            ?: throw CscV2Exception(code = "MISSING_FIELD", message = "CSC response missing object field '$key'")
        val typed = linkedMapOf<String, Any?>()
        for ((k, v) in raw) {
            typed[k as String] = v
        }
        return typed
    }

    private fun requireStringList(obj: Map<String, Any?>, key: String): List<String> {
        val raw = obj[key] as? List<*>
            ?: throw CscV2Exception(code = "MISSING_FIELD", message = "CSC response missing array field '$key'")
        return raw.map { entry ->
            entry as? String ?: throw CscV2Exception(
                code = "INVALID_JSON_TYPE",
                message = "Expected string element in array '$key'",
            )
        }
    }

    companion object {
        const val OID_QC_COMPLIANCE: String = "0.4.0.1862.1.1"
        const val OID_QC_SSCD: String = "0.4.0.1862.1.4"
        const val OID_QC_TYPE: String = "0.4.0.1862.1.6"
        const val OID_QCT_ESIGN: String = "0.4.0.1862.1.6.1"
        const val OID_QCT_ESEAL: String = "0.4.0.1862.1.6.2"
        const val OID_QCT_WEB: String = "0.4.0.1862.1.6.3"
        const val OID_SHA256: String = "2.16.840.1.101.3.4.2.1"
        const val OID_SHA384: String = "2.16.840.1.101.3.4.2.2"
        const val OID_SHA512: String = "2.16.840.1.101.3.4.2.3"

        const val OID_ECDSA_SHA256: String = "1.2.840.10045.4.3.2"
        const val OID_ECDSA_SHA384: String = "1.2.840.10045.4.3.3"
        const val OID_ECDSA_SHA512: String = "1.2.840.10045.4.3.4"
        const val OID_RSA_ENCRYPTION: String = "1.2.840.113549.1.1.1"
        const val OID_RSA_SHA256: String = "1.2.840.113549.1.1.11"
        const val OID_RSA_SHA384: String = "1.2.840.113549.1.1.12"
        const val OID_RSA_SHA512: String = "1.2.840.113549.1.1.13"
        const val OID_RSASSA_PSS: String = "1.2.840.113549.1.1.10"
        const val OID_EKU_TIMESTAMPING: String = "1.3.6.1.5.5.7.3.8"

        private const val OID_MGF1: String = "1.2.840.113549.1.1.8"
        private const val DEFAULT_SAD_EXPIRES_IN_SECONDS: Int = 3600
        private const val MAX_SAD_EXPIRES_IN_SECONDS: Long = 86_400L
        private val MAX_TIMESTAMP_CLOCK_SKEW: Duration = Duration.ofMinutes(5)
        private const val MAX_RESPONSE_BYTES: Int = 2 * 1024 * 1024
        private val ALLOWED_CERT_MODES = setOf("none", "single", "chain")
        private val EC_SIGN_ALGO_OIDS = setOf(OID_ECDSA_SHA256, OID_ECDSA_SHA384, OID_ECDSA_SHA512)
        private val RSA_SIGN_ALGO_OIDS = setOf(OID_RSA_SHA256, OID_RSA_SHA384, OID_RSA_SHA512, OID_RSASSA_PSS)
        private val SIGN_ALGO_HASH_OIDS: Map<String, String> = mapOf(
            OID_ECDSA_SHA256 to OID_SHA256,
            OID_ECDSA_SHA384 to OID_SHA384,
            OID_ECDSA_SHA512 to OID_SHA512,
            OID_RSA_SHA256 to OID_SHA256,
            OID_RSA_SHA384 to OID_SHA384,
            OID_RSA_SHA512 to OID_SHA512,
        )
        private val JCA_HASH_NAMES: Map<String, String> = mapOf(
            OID_SHA256 to "SHA-256",
            OID_SHA384 to "SHA-384",
            OID_SHA512 to "SHA-512",
        )
        private val MAX_CRL_CLOCK_SKEW: Duration = Duration.ofMinutes(5)

        private val NIST_P256_SPEC: ECParameterSpec = loadQtspEcCurve("secp256r1")
        private val NIST_P384_SPEC: ECParameterSpec = loadQtspEcCurve("secp384r1")
        private val NIST_P521_SPEC: ECParameterSpec = loadQtspEcCurve("secp521r1")
        private val BC_PROVIDER: BouncyCastleProvider = BouncyCastleProvider()

        private fun loadQtspEcCurve(name: String): ECParameterSpec =
            AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec(name))
            }.getParameterSpec(ECParameterSpec::class.java)

        private fun isApprovedQtspNistEcCurve(spec: ECParameterSpec): Boolean =
            listOf(NIST_P256_SPEC, NIST_P384_SPEC, NIST_P521_SPEC).any { expected ->
                spec.curve == expected.curve &&
                    spec.generator == expected.generator &&
                    spec.order == expected.order &&
                    spec.cofactor == expected.cofactor
            }

        private class QtspResponseTooLargeException(message: String) : IOException(message)

        private inline fun <reified T : Throwable> findQtspCause(failure: Throwable): T? {
            var current: Throwable? = failure
            while (current != null) {
                if (current is T) return current
                current = current.cause
            }
            return null
        }

        /**
         * H1: sends with a hard total deadline covering connect, headers AND the full body
         * (`HttpRequest.timeout` stops applying once headers arrive). On expiry the exchange is
         * cancelled and an [HttpTimeoutException] is thrown.
         */
        private fun <T> sendWithTotalDeadline(
            client: HttpClient,
            request: HttpRequest,
            totalTimeout: Duration,
            handlerFactory: (deadlineNanos: Long) -> HttpResponse.BodyHandler<T>,
        ): HttpResponse<T> {
            val deadlineNanos = System.nanoTime() + totalTimeout.toNanos()
            val future = client.sendAsync(request, handlerFactory(deadlineNanos))
            try {
                return future.get(totalTimeout.toMillis().coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                future.cancel(true)
                throw HttpTimeoutException("QTSP HTTP exchange exceeded total deadline of $totalTimeout")
            } catch (ex: InterruptedException) {
                future.cancel(true)
                Thread.currentThread().interrupt()
                throw java.io.InterruptedIOException("QTSP HTTP exchange interrupted").apply { initCause(ex) }
            } catch (ex: CancellationException) {
                throw IOException("QTSP HTTP exchange cancelled", ex)
            } catch (ex: ExecutionException) {
                future.cancel(true)
                val cause = ex.cause ?: ex
                if (cause is IOException) throw cause
                throw IOException(cause.message ?: "QTSP HTTP exchange failed", cause)
            }
        }

        private fun boundedQtspBodyHandler(maxBytes: Int, deadlineNanos: Long): HttpResponse.BodyHandler<ByteArray> =
            HttpResponse.BodyHandler { responseInfo ->
                val declared = responseInfo.headers().firstValueAsLong("content-length")
                val declaredTooLarge = declared.isPresent && declared.asLong > maxBytes.toLong()
                object : HttpResponse.BodySubscriber<ByteArray> {
                    private val out = ByteArrayOutputStream()
                    private val result = CompletableFuture<ByteArray>()
                    private var subscription: Flow.Subscription? = null
                    private var total: Long = 0L
                    private var failed: Boolean = false

                    override fun onSubscribe(sub: Flow.Subscription) {
                        subscription = sub
                        if (declaredTooLarge) {
                            failed = true
                            sub.cancel()
                            result.completeExceptionally(
                                QtspResponseTooLargeException(
                                    "QTSP Content-Length ${declared.asLong} exceeds $maxBytes bytes",
                                ),
                            )
                            return
                        }
                        sub.request(Long.MAX_VALUE)
                    }

                    override fun onNext(items: List<ByteBuffer>) {
                        if (failed) return
                        if (System.nanoTime() - deadlineNanos > 0) {
                            failed = true
                            subscription?.cancel()
                            result.completeExceptionally(HttpTimeoutException("QTSP response body exceeded total deadline"))
                            return
                        }
                        for (buf in items) {
                            val rem = buf.remaining()
                            if (total + rem > maxBytes.toLong()) {
                                failed = true
                                subscription?.cancel()
                                result.completeExceptionally(
                                    QtspResponseTooLargeException("QTSP response body exceeded $maxBytes bytes"),
                                )
                                return
                            }
                            val chunk = ByteArray(rem)
                            buf.get(chunk)
                            out.write(chunk)
                            total += rem
                        }
                    }

                    override fun onError(throwable: Throwable) {
                        if (!failed) {
                            failed = true
                            result.completeExceptionally(throwable)
                        }
                    }

                    override fun onComplete() {
                        if (!failed) {
                            result.complete(out.toByteArray())
                        }
                    }

                    override fun getBody(): CompletionStage<ByteArray> = result
                }
            }

        val APPROVED_HASH_ALGO_OIDS: Set<String> = setOf(OID_SHA256, OID_SHA384, OID_SHA512)
        val APPROVED_QES_SIGN_ALGO_OIDS: Set<String> = setOf(
            OID_ECDSA_SHA256,
            OID_ECDSA_SHA384,
            OID_ECDSA_SHA512,
            OID_RSA_SHA256,
            OID_RSA_SHA384,
            OID_RSA_SHA512,
            OID_RSASSA_PSS,
        )
        val APPROVED_CMS_TIMESTAMP_SIGN_ALGO_OIDS: Set<String> = setOf(
            OID_RSA_ENCRYPTION,
            OID_RSA_SHA256,
            OID_RSA_SHA384,
            OID_RSA_SHA512,
            OID_ECDSA_SHA256,
            OID_ECDSA_SHA384,
            OID_ECDSA_SHA512,
            OID_RSASSA_PSS,
        )

        /**
         * Builds the TLS 1.3 context. Trust managers derive ONLY from the TLS trust domain
         * ([QtspClientConfig.tlsTrustedRootCerts]); signing-CA and TSA roots never anchor TLS.
         */
        private fun buildSslContext(config: QtspClientConfig): SSLContext {
            if (config.mtlsSslContextOrNull != null) {
                return config.mtlsSslContextOrNull
            }
            val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                config.tlsTrustedRootCerts.forEachIndexed { index, cert ->
                    setCertificateEntry("qtsp-tls-root-$index", cert)
                }
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(trustStore)
            }
            return SSLContext.getInstance("TLSv1.3").apply {
                init(config.mtlsKeyManagersOrNull?.toTypedArray(), tmf.trustManagers, null)
            }
        }
    }
}

/**
 * Minimal strict RFC 8259 JSON encoder and recursive-descent parser with zero external dependencies.
 */
internal object CscJson {
    fun encode(value: Any?): String {
        val sb = StringBuilder()
        writeValue(value, sb)
        return sb.toString()
    }

    fun parseObject(raw: String): Map<String, Any?> {
        val parser = Parser(raw)
        val parsed = parser.parseRoot()
        if (parsed !is Map<*, *>) {
            throw IllegalArgumentException("Expected top-level JSON object")
        }
        val result = linkedMapOf<String, Any?>()
        for ((k, v) in parsed) {
            result[k as String] = v
        }
        return result
    }

    private fun writeValue(value: Any?, sb: StringBuilder) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte -> sb.append(value.toString())
            is Double -> {
                require(value.isFinite()) { "Non-finite Double not permitted in JSON" }
                sb.append(value.toString())
            }
            is Float -> {
                require(value.isFinite()) { "Non-finite Float not permitted in JSON" }
                sb.append(value.toString())
            }
            is String -> writeString(value, sb)
            is List<*> -> {
                sb.append('[')
                value.forEachIndexed { i, item ->
                    if (i > 0) sb.append(',')
                    writeValue(item, sb)
                }
                sb.append(']')
            }
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(k.toString(), sb)
                    sb.append(':')
                    writeValue(v, sb)
                }
                sb.append('}')
            }
            else -> throw IllegalArgumentException("Unsupported JSON value type: ${value::class.java.name}")
        }
    }

    private fun writeString(text: String, sb: StringBuilder) {
        sb.append('"')
        for (ch in text) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u%04x".format(ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val src: String) {
        private var pos: Int = 0
        private var depth: Int = 0

        companion object {
            private const val MAX_DEPTH: Int = 64
        }

        fun parseRoot(): Any? {
            skipWhitespace()
            val v = parseValue()
            skipWhitespace()
            if (pos != src.length) {
                throw IllegalArgumentException("Unexpected trailing JSON content at index $pos")
            }
            return v
        }

        private fun parseValue(): Any? {
            skipWhitespace()
            if (pos >= src.length) throw IllegalArgumentException("Unexpected end of JSON")
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected JSON token '${src[pos]}' at index $pos")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            depth++
            if (depth > MAX_DEPTH) {
                throw IllegalArgumentException("JSON nesting depth exceeds maximum $MAX_DEPTH")
            }
            try {
                expect('{')
                skipWhitespace()
                val map = linkedMapOf<String, Any?>()
                if (peek() == '}') {
                    pos++
                    return map
                }
                while (true) {
                    skipWhitespace()
                    if (peek() != '"') throw IllegalArgumentException("Expected string key at index $pos")
                    val key = parseString()
                    if (map.containsKey(key)) {
                        throw IllegalArgumentException("Duplicate JSON object key '$key'")
                    }
                    skipWhitespace()
                    expect(':')
                    val value = parseValue()
                    map[key] = value
                    skipWhitespace()
                    when (peek()) {
                        ',' -> pos++
                        '}' -> {
                            pos++
                            return map
                        }
                        else -> throw IllegalArgumentException("Expected ',' or '}' in object at index $pos")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): List<Any?> {
            depth++
            if (depth > MAX_DEPTH) {
                throw IllegalArgumentException("JSON nesting depth exceeds maximum $MAX_DEPTH")
            }
            try {
                expect('[')
                skipWhitespace()
                val list = mutableListOf<Any?>()
                if (peek() == ']') {
                    pos++
                    return list
                }
                while (true) {
                    list.add(parseValue())
                    skipWhitespace()
                    when (peek()) {
                        ',' -> pos++
                        ']' -> {
                            pos++
                            return list
                        }
                        else -> throw IllegalArgumentException("Expected ',' or ']' in array at index $pos")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) throw IllegalArgumentException("Unterminated escape in JSON string")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw IllegalArgumentException("Invalid \\u escape")
                                val hex = src.substring(pos, pos + 4)
                                if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                                    throw IllegalArgumentException("Invalid hex characters in \\u escape: '$hex'")
                                }
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> throw IllegalArgumentException("Invalid JSON escape '\\$esc'")
                        }
                    }
                    ch.code < 0x20 -> throw IllegalArgumentException("Unescaped control char in JSON string")
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun parseLiteral(expected: String, result: Any?): Any? {
            if (!src.startsWith(expected, pos)) {
                throw IllegalArgumentException("Expected '$expected' at index $pos")
            }
            pos += expected.length
            return result
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            if (pos >= src.length || src[pos] !in '0'..'9') {
                throw IllegalArgumentException("Invalid JSON number at index $start")
            }
            if (src[pos] == '0') {
                pos++
            } else {
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            var isFloat = false
            if (peek() == '.') {
                isFloat = true
                pos++
                if (pos >= src.length || src[pos] !in '0'..'9') {
                    throw IllegalArgumentException("Invalid fractional JSON number at index $start")
                }
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (peek() == 'e' || peek() == 'E') {
                isFloat = true
                pos++
                if (peek() == '+' || peek() == '-') pos++
                if (pos >= src.length || src[pos] !in '0'..'9') {
                    throw IllegalArgumentException("Invalid exponent in JSON number at index $start")
                }
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            if (isFloat) {
                val parsedDouble = token.toDouble()
                if (!parsedDouble.isFinite()) {
                    throw IllegalArgumentException("Non-finite JSON number: $token")
                }
                return parsedDouble
            }
            return token.toLong()
        }

        private fun skipWhitespace() {
            while (pos < src.length && src[pos] in " \t\r\n") pos++
        }

        private fun peek(): Char? = if (pos < src.length) src[pos] else null

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) {
                throw IllegalArgumentException("Expected '$ch' at index $pos")
            }
            pos++
        }
    }
}
