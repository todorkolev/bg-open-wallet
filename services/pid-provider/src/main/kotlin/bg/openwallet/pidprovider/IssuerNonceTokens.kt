package bg.openwallet.pidprovider

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal const val ENV_INTERNAL_TLS_CA_FILE = "BGOW_INTERNAL_TLS_CA_FILE"
internal const val ENV_INTERNAL_TLS_CERT_FILE = "BGOW_INTERNAL_TLS_CERT_FILE"
internal const val ENV_INTERNAL_TLS_KEY_FILE = "BGOW_INTERNAL_TLS_KEY_FILE"

internal fun defaultInternalNonceHttpClient(
    sslContext: SSLContext = SSLContext.getDefault(),
    connectTimeout: Duration = Duration.ofSeconds(2),
): HttpClient =
    HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(connectTimeout)
        .sslContext(sslContext)
        .sslParameters(SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
            endpointIdentificationAlgorithm = "HTTPS"
        })
        .build()

internal fun internalTlsHttpClientFromEnvironment(
    environment: Map<String, String>,
    connectTimeout: Duration = Duration.ofSeconds(2),
): HttpClient {
    val ca = environment[ENV_INTERNAL_TLS_CA_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val cert = environment[ENV_INTERNAL_TLS_CERT_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val key = environment[ENV_INTERNAL_TLS_KEY_FILE]?.trim()?.takeIf(String::isNotEmpty)
    if (ca == null && cert == null && key == null) {
        return defaultInternalNonceHttpClient(SSLContext.getDefault(), connectTimeout)
    }
    require(ca != null && cert != null && key != null) {
        "Internal TLS mTLS client requires all of $ENV_INTERNAL_TLS_CA_FILE, $ENV_INTERNAL_TLS_CERT_FILE, and $ENV_INTERNAL_TLS_KEY_FILE"
    }
    return defaultInternalNonceHttpClient(loadInternalMtlsSslContext(Path.of(ca), Path.of(cert), Path.of(key)), connectTimeout)
}

internal fun loadInternalMtlsSslContext(caFile: Path, certFile: Path, keyFile: Path): SSLContext {
    fun readableFile(path: Path, label: String): ByteArray {
        require(Files.isRegularFile(path) && Files.isReadable(path)) { "$label is not a readable regular file: $path" }
        val bytes = Files.readAllBytes(path)
        require(bytes.isNotEmpty()) { "$label must not be empty: $path" }
        return bytes
    }
    val certFactory = CertificateFactory.getInstance("X.509")
    val caCerts = certFactory.generateCertificates(readableFile(caFile, ENV_INTERNAL_TLS_CA_FILE).inputStream())
        .map { it as X509Certificate }
    require(caCerts.isNotEmpty()) { "$ENV_INTERNAL_TLS_CA_FILE contains no X.509 certificates" }
    val clientChain = certFactory.generateCertificates(readableFile(certFile, ENV_INTERNAL_TLS_CERT_FILE).inputStream())
        .map { it as X509Certificate }
    require(clientChain.isNotEmpty()) { "$ENV_INTERNAL_TLS_CERT_FILE contains no X.509 certificates" }
    val privateKey = parsePkcs8PemPrivateKey(readableFile(keyFile, ENV_INTERNAL_TLS_KEY_FILE).toString(Charsets.US_ASCII))

    val trustStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        caCerts.forEachIndexed { index, cert -> setCertificateEntry("ca-$index", cert) }
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }

    val password = CharArray(0)
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("client", privateKey, password, clientChain.toTypedArray())
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
}

private fun parsePkcs8PemPrivateKey(pem: String): PrivateKey {
    val begin = "-----BEGIN PRIVATE KEY-----"
    val end = "-----END PRIVATE KEY-----"
    val start = pem.indexOf(begin)
    val stop = pem.indexOf(end)
    require(start >= 0 && stop > start) { "$ENV_INTERNAL_TLS_KEY_FILE must contain a PKCS#8 PEM private key" }
    val body = pem.substring(start + begin.length, stop).replace(Regex("\\s+"), "")
    val der = Base64.getDecoder().decode(body)
    val spec = PKCS8EncodedKeySpec(der)
    for (algorithm in listOf("EC", "RSA", "Ed25519")) {
        try {
            return KeyFactory.getInstance(algorithm).generatePrivate(spec)
        } catch (_: Exception) {
            // Try next supported key algorithm.
        }
    }
    throw IllegalArgumentException("$ENV_INTERNAL_TLS_KEY_FILE does not hold a supported EC, RSA, or Ed25519 PKCS#8 private key")
}

class IssuerNonceTokens(
    private val signer: KeyPair,
    callbackBaseUrl: String? = null,
    callbackSecret: ByteArray? = null,
    client: HttpClient = defaultInternalNonceHttpClient(),
    allowLoopbackHttpForTest: Boolean = false,
) {
    private val callback = callbackBaseUrl?.let { base ->
        val secret = callbackSecret ?: throw IllegalArgumentException("Wallet Provider nonce callback requires a deployment HMAC key")
        IssuerNonceCallback(base, secret, client, allowLoopbackHttpForTest)
    }

    init {
        require(PublicJwk.fromKey(signer.public).crv == "P-256") { "Issuer nonce signer must use P-256" }
        requireBoundSigningKey(signer, signer.public, FailureReason.SIGNER_UNAVAILABLE)
    }

    internal fun issue(issuer: String, id: String, issuedAt: Instant, expiresAt: Instant): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-issuer-nonce+jwt"),
        JSON.createObjectNode().put("iss", issuer).put("jti", id)
            .put("iat", issuedAt.epochSecond).put("exp", expiresAt.epochSecond),
        signer,
    )

    internal fun verifies(nonce: String, issuer: String): Boolean = runCatching {
        val jws = Jose.decode(nonce)
        Jose.exact(jws.header, setOf("alg", "typ"), FailureReason.INVALID_NONCE)
        Jose.exact(jws.payload, setOf("iss", "jti", "iat", "exp"), FailureReason.INVALID_NONCE)
        require(jws.header["alg"].asString() == "ES256" && jws.header["typ"].asString() == "bgow-issuer-nonce+jwt" &&
            jws.payload["iss"].asString() == issuer && isCanonicalB64Octets(jws.payload["jti"].asString(), 16))
        Jose.verify(jws, signer.public)
        true
    }.getOrDefault(false)

    internal fun register(nonce: String, now: Instant) {
        callback?.register(Jcs.encode(JSON.createObjectNode().put("signed_nonce", nonce)), now)
    }
}

class IssuerNonceCallback(
    baseUrl: String,
    secret: ByteArray,
    private val client: HttpClient = defaultInternalNonceHttpClient(),
    allowLoopbackHttpForTest: Boolean = false,
) {
    private val endpoint = baseUrl.let { base ->
        val uri = try {
            URI(base)
        } catch (failure: java.net.URISyntaxException) {
            throw IllegalArgumentException("BGOW_WP_INTERNAL_BASE_URL must be an HTTPS origin with a valid port", failure)
        }
        val loopbackHost = uri.host in setOf("127.0.0.1", "::1", "[::1]", "localhost")
        val schemeAllowed = uri.scheme == "https" || (allowLoopbackHttpForTest && uri.scheme == "http" && loopbackHost)
        require(schemeAllowed && hasValidUriAuthority(uri) &&
            uri.rawQuery == null && uri.rawFragment == null &&
            uri.rawPath in setOf("", "/")) {
            "BGOW_WP_INTERNAL_BASE_URL must be an HTTPS origin with a valid port"
        }
        URI.create(base.trimEnd('/') + "/internal/v1/issuer-nonces")
    }
    private val secret = secret.copyOf()

    init {
        require(this.secret.size >= 32) {
            "Wallet Provider nonce callback requires a deployment HMAC key"
        }
    }

    internal fun registerPid(runId: String, nonce: NonceResult, now: Instant) {
        register(
            Jcs.encode(
                JSON.createObjectNode()
                    .put("pid_nonce", nonce.nonce)
                    .put("run_id", runId)
                    .put("issued_at", nonce.issuedAt.toString())
                    .put("expires_at", nonce.expiresAt.toString()),
            ),
            now,
        )
    }

    internal fun register(body: ByteArray, now: Instant) {
        val timestamp = now.epochSecond.toString()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val signature = B64.encodeToString(mac.doFinal("$timestamp.".toByteArray(Charsets.US_ASCII) + body))
        val request = HttpRequest.newBuilder(endpoint).version(HttpClient.Version.HTTP_1_1).timeout(Duration.ofSeconds(3))
            .header("Content-Type", "application/json")
            .header("X-BGOW-Issuer-Timestamp", timestamp)
            .header("X-BGOW-Issuer-Signature", signature)
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build()
        val response = try {
            client.send(request, HttpResponse.BodyHandlers.discarding())
        } catch (_: java.io.IOException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        if (response.statusCode() != 200) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }
}
