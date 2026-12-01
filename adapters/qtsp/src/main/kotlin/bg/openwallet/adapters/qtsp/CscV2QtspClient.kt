package bg.openwallet.adapters.qtsp

import java.io.ByteArrayInputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.cms.ContentInfo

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
 * Real Bulgarian Qualified Trust Service Provider (QTSP) metadata profiles
 * supporting Cloud Signature Consortium (CSC) API v2.0.
 */
enum class BgQtspProvider(
    val canonicalName: String,
    val countryCode: String,
    val providerOid: String,
    val defaultCscBasePath: String = "/csc/v2",
) {
    EVROTRUST(
        canonicalName = "Evrotrust Technologies AD",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.48414",
    ),
    B_TRUST_BORICA(
        canonicalName = "BORICA AD (B-Trust)",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.19866",
    ),
    INFONOTARY(
        canonicalName = "InfoNotary PLC",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.24285",
    ),
    STAMPIT(
        canonicalName = "Information Services AD (StampIT)",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.18762",
    ),
    EUROTRUST(
        canonicalName = "Eurotrust Qualified Trust Service",
        countryCode = "BG",
        providerOid = "1.3.6.1.4.1.48414.1",
    ),
}

/**
 * Fail-closed configuration for [CscV2QtspClient].
 *
 * Rejects non-HTTPS endpoints, blank tokens, header-injection characters,
 * loopback hosts unless [allowLoopbackTlsForTest] is explicitly enabled,
 * and non-positive timeouts.
 */
data class QtspClientConfig(
    val provider: BgQtspProvider,
    val baseUrl: String,
    val oauthBearerToken: String,
    val mtlsSslContextOrNull: SSLContext? = null,
    val trustedRootCerts: List<X509Certificate> = emptyList(),
    val timeout: Duration = Duration.ofSeconds(15),
    val allowLoopbackTlsForTest: Boolean = false,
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
        if (host in LOOPBACK_HOSTS && !allowLoopbackTlsForTest) {
            throw IllegalArgumentException(
                "Loopback QTSP host '$host' is refused unless allowLoopbackTlsForTest=true",
            )
        }

        require(oauthBearerToken.isNotBlank()) { "QTSP oauthBearerToken must not be blank" }
        require(oauthBearerToken.none { it.isISOControl() || it.isWhitespace() }) {
            "QTSP oauthBearerToken must not contain whitespace or control characters"
        }
        require(!timeout.isZero && !timeout.isNegative) { "QTSP timeout must be positive" }

        val trimmedBase = baseUrl.trim().trimEnd('/')
        val basePath = provider.defaultCscBasePath.trimEnd('/')
        normalizedEndpointBase = if (trimmedBase.endsWith(basePath)) {
            trimmedBase
        } else {
            "$trimmedBase$basePath"
        }
    }

    companion object {
        private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")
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
 */
data class CscSadAuthorization(
    val sad: String,
    val expiresIn: Int,
    val issuedAt: Instant = Instant.now(),
) {
    val expiresAt: Instant = issuedAt.plusSeconds(expiresIn.toLong())

    fun isExpired(now: Instant = Instant.now()): Boolean = !now.isBefore(expiresAt)
}

/**
 * Production Cloud Signature Consortium (CSC) API v2.0 HTTPS client for Bulgarian QTSPs.
 *
 * Strictly fail-closed over TLS 1.3 with zero synthetic QES fallback.
 */
class CscV2QtspClient(
    private val config: QtspClientConfig,
    private val clock: () -> Instant = { Instant.now() },
) {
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
        val keyLength = (keyObj["len"] as? Number)?.toInt()

        val certObj = requireObject(responseObj, "cert")
        val certStatus = (certObj["status"] as? String)?.lowercase(Locale.ROOT) ?: "valid"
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
            verifyCertificateChain(parsedCerts, config.trustedRootCerts)
        }

        val authObj = responseObj["auth"] as? Map<*, *>
        val authMode = authObj?.get("mode") as? String ?: responseObj["authMode"] as? String
        val scal = responseObj["SCAL"] as? String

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
     * `POST /csc/v2/credentials/authorize`
     */
    fun authorize(
        credentialId: String,
        hashes: List<ByteArray>,
        numSignatures: Int = hashes.size,
        pinOrNull: String? = null,
        otpOrNull: String? = null,
        description: String = "BG Open Wallet Qualified Electronic Signature",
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

        val payload = linkedMapOf<String, Any>(
            "credentialID" to credentialId,
            "numSignatures" to numSignatures,
            "hashes" to hashes.map { Base64.getEncoder().encodeToString(it) },
            "description" to description,
        )
        if (!pinOrNull.isNullOrBlank()) {
            payload["PIN"] = pinOrNull
        }
        if (!otpOrNull.isNullOrBlank()) {
            payload["OTP"] = otpOrNull
        }

        val responseObj = postJson("/credentials/authorize", payload)
        val sad = (responseObj["SAD"] as? String)?.trim()
        if (sad.isNullOrEmpty()) {
            throw CscV2Exception(code = "EMPTY_SAD", message = "CSC authorize response returned missing or empty SAD")
        }
        val expiresIn = when (val raw = responseObj["expiresIn"]) {
            null -> DEFAULT_SAD_EXPIRES_IN_SECONDS
            is Number -> raw.toInt()
            else -> throw CscV2Exception(code = "INVALID_SAD_EXPIRY", message = "expiresIn must be an integer")
        }
        if (expiresIn <= 0) {
            throw CscV2Exception(
                code = "EXPIRED_SAD",
                message = "CSC authorize returned non-positive expiresIn=$expiresIn",
            )
        }
        return CscSadAuthorization(
            sad = sad,
            expiresIn = expiresIn,
            issuedAt = clock(),
        )
    }

    /**
     * `POST /csc/v2/signatures/signHash` using an explicit [CscSadAuthorization] with local expiry enforcement.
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
        return signHash(
            credentialId = credentialId,
            sad = authorization.sad,
            hashes = hashes,
            hashAlgoOid = hashAlgoOid,
            signAlgoOid = signAlgoOid,
            signAlgoParamsOrNull = signAlgoParamsOrNull,
        )
    }

    /**
     * `POST /csc/v2/signatures/signHash`
     */
    fun signHash(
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
        if (hashAlgoOid !in APPROVED_HASH_ALGO_OIDS) {
            throw CscV2Exception(code = "UNSUPPORTED_HASH_ALGORITHM", message = "Unsupported hashAlgo OID '$hashAlgoOid'")
        }
        if (signAlgoOid !in APPROVED_QES_SIGN_ALGO_OIDS) {
            throw CscV2Exception(code = "UNSUPPORTED_SIGN_ALGORITHM", message = "Unsupported signAlgo OID '$signAlgoOid'")
        }

        val payload = linkedMapOf<String, Any>(
            "credentialID" to credentialId,
            "SAD" to sad,
            "hashes" to hashes.map { Base64.getEncoder().encodeToString(it) },
            "hashAlgo" to hashAlgoOid,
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
        return encodedSigs.mapIndexed { idx, b64 ->
            if (b64.isBlank()) {
                throw CscV2Exception(code = "EMPTY_SIGNATURE", message = "Signature at index $idx is blank")
            }
            decodeBase64Strict(b64, "signatures[$idx]")
        }
    }

    /**
     * `POST /csc/v2/signatures/timestamp` -> RFC 3161 TimeStampToken (DER bytes).
     */
    fun timestamp(
        hash: ByteArray,
        hashAlgoOid: String,
    ): ByteArray {
        if (hash.isEmpty()) {
            throw CscV2Exception(code = "INVALID_ARGUMENT", message = "hash must not be empty")
        }
        if (hashAlgoOid !in APPROVED_HASH_ALGO_OIDS) {
            throw CscV2Exception(code = "UNSUPPORTED_HASH_ALGORITHM", message = "Unsupported hashAlgo OID '$hashAlgoOid'")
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
        validateRfc3161DerStructure(derBytes)
        return derBytes
    }

    private fun postJson(path: String, bodyMap: Map<String, Any>): Map<String, Any?> {
        val targetUri = URI("${config.normalizedEndpointBase}$path")
        val jsonBody = CscJson.encode(bodyMap)
        val request = HttpRequest.newBuilder(targetUri)
            .timeout(config.timeout)
            .header("Authorization", "Bearer ${config.oauthBearerToken}")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody, Charsets.UTF_8))
            .build()

        val response = try {
            httpClient.send(request, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "TRANSPORT_FAILURE",
                message = "CSC v2 HTTPS call to $path failed: ${ex.message}",
                cause = ex,
            )
        }

        val responseBody = response.body()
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
        for (i in 0 until chain.size - 1) {
            val child = chain[i]
            val issuer = chain[i + 1]
            try {
                child.verify(issuer.publicKey)
            } catch (ex: Exception) {
                throw CscV2Exception(
                    code = "BROKEN_CERTIFICATE_CHAIN",
                    message = "Certificate at index $i failed signature verification against issuer at ${i + 1}",
                    cause = ex,
                )
            }
        }
        if (trustedRoots.isNotEmpty()) {
            val top = chain.last()
            val anchored = trustedRoots.any { root ->
                if (top.encoded.contentEquals(root.encoded)) {
                    true
                } else {
                    try {
                        top.verify(root.publicKey)
                        true
                    } catch (_: Exception) {
                        false
                    }
                }
            }
            if (!anchored) {
                throw CscV2Exception(
                    code = "UNTRUSTED_CERTIFICATE_CHAIN",
                    message = "QTSP credential certificate chain does not anchor to configured trustedRootCerts",
                )
            }
        }
    }

    private fun validateRfc3161DerStructure(derBytes: ByteArray) {
        try {
            ASN1InputStream(derBytes).use { ais ->
                val primitive = ais.readObject()
                    ?: throw CscV2Exception(code = "INVALID_TIMESTAMP_TOKEN", message = "Empty ASN.1 timestamp token")
                val contentInfo = ContentInfo.getInstance(primitive)
                if (contentInfo.contentType == null) {
                    throw CscV2Exception(
                        code = "INVALID_TIMESTAMP_TOKEN",
                        message = "RFC 3161 TST missing CMS ContentInfo contentType",
                    )
                }
            }
        } catch (ex: CscV2Exception) {
            throw ex
        } catch (ex: Exception) {
            throw CscV2Exception(
                code = "INVALID_TIMESTAMP_TOKEN",
                message = "Timestamp response is not a valid ASN.1 CMS ContentInfo / RFC 3161 TST",
                cause = ex,
            )
        }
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
        const val OID_SHA256: String = "2.16.840.1.101.3.4.2.1"
        const val OID_SHA384: String = "2.16.840.1.101.3.4.2.2"
        const val OID_SHA512: String = "2.16.840.1.101.3.4.2.3"

        const val OID_ECDSA_SHA256: String = "1.2.840.10045.4.3.2"
        const val OID_ECDSA_SHA384: String = "1.2.840.10045.4.3.3"
        const val OID_ECDSA_SHA512: String = "1.2.840.10045.4.3.4"
        const val OID_RSA_SHA256: String = "1.2.840.113549.1.1.11"
        const val OID_RSA_SHA384: String = "1.2.840.113549.1.1.12"
        const val OID_RSA_SHA512: String = "1.2.840.113549.1.1.13"
        const val OID_RSASSA_PSS: String = "1.2.840.113549.1.1.10"

        private const val DEFAULT_SAD_EXPIRES_IN_SECONDS: Int = 3600
        private val ALLOWED_CERT_MODES = setOf("none", "single", "chain")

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

        private fun buildSslContext(config: QtspClientConfig): SSLContext {
            if (config.mtlsSslContextOrNull != null) {
                return config.mtlsSslContextOrNull
            }
            if (config.trustedRootCerts.isNotEmpty()) {
                val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                    load(null, null)
                    config.trustedRootCerts.forEachIndexed { index, cert ->
                        setCertificateEntry("qtsp-root-$index", cert)
                    }
                }
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                    init(trustStore)
                }
                return SSLContext.getInstance("TLSv1.3").apply {
                    init(null, tmf.trustManagers, null)
                }
            }
            return SSLContext.getDefault()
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
        }

        private fun parseArray(): List<Any?> {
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
            return if (isFloat) token.toDouble() else token.toLong()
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
