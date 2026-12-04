package bg.openwallet.walletprovider

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsExchange
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.concurrent.Executors
import javax.naming.ldap.LdapName
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal const val ENV_WP_INTERNAL_TLS_ENABLED = "BGOW_WP_INTERNAL_TLS_ENABLED"
internal const val ENV_WP_INTERNAL_PORT = "BGOW_WP_INTERNAL_PORT"
internal const val ENV_WP_INTERNAL_BIND_HOST = "BGOW_WP_INTERNAL_BIND_HOST"
internal const val ENV_WP_INTERNAL_TLS_CERT_FILE = "BGOW_WP_INTERNAL_TLS_CERT_FILE"
internal const val ENV_WP_INTERNAL_TLS_KEY_FILE = "BGOW_WP_INTERNAL_TLS_KEY_FILE"
internal const val ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE = "BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE"
internal const val DEFAULT_WP_INTERNAL_PORT = 8444

data class InternalTlsListenerConfig(
    val host: String,
    val port: Int,
    val certFile: Path,
    val keyFile: Path,
    val clientCaFile: Path,
)

internal fun internalTlsListenerConfigFromEnvironment(environment: Map<String, String>): InternalTlsListenerConfig? {
    val rawEnabled = environment[ENV_WP_INTERNAL_TLS_ENABLED]?.trim()
    val cert = environment[ENV_WP_INTERNAL_TLS_CERT_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val key = environment[ENV_WP_INTERNAL_TLS_KEY_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val clientCa = environment[ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val enabled = when {
        rawEnabled == null || rawEnabled.isEmpty() -> cert != null || key != null || clientCa != null
        rawEnabled.equals("true", ignoreCase = true) -> true
        rawEnabled.equals("false", ignoreCase = true) -> {
            require(cert == null && key == null && clientCa == null) {
                "$ENV_WP_INTERNAL_TLS_ENABLED=false conflicts with internal TLS file variables"
            }
            false
        }
        else -> throw IllegalArgumentException("$ENV_WP_INTERNAL_TLS_ENABLED must be 'true' or 'false'")
    }
    if (!enabled) return null
    require(cert != null && key != null && clientCa != null) {
        "Internal TLS mTLS listener requires $ENV_WP_INTERNAL_TLS_CERT_FILE, $ENV_WP_INTERNAL_TLS_KEY_FILE, and $ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE"
    }
    val rawPort = environment[ENV_WP_INTERNAL_PORT]?.trim()?.takeIf(String::isNotEmpty)
    val port = if (rawPort == null) DEFAULT_WP_INTERNAL_PORT else {
        requireNotNull(rawPort.toIntOrNull()?.takeIf { it in 1..65_535 }) {
            "$ENV_WP_INTERNAL_PORT must be an integer within 1..65535"
        }
    }
    val host = environment[ENV_WP_INTERNAL_BIND_HOST]?.trim()?.takeIf(String::isNotEmpty) ?: "0.0.0.0"
    return InternalTlsListenerConfig(host, port, Path.of(cert), Path.of(key), Path.of(clientCa))
}

internal fun loadServerMtlsSslContext(certFile: Path, keyFile: Path, clientCaFile: Path): SSLContext {
    fun readableFile(path: Path, label: String): ByteArray {
        require(Files.isRegularFile(path) && Files.isReadable(path)) { "$label is not a readable regular file: $path" }
        val bytes = Files.readAllBytes(path)
        require(bytes.isNotEmpty()) { "$label must not be empty: $path" }
        return bytes
    }
    val certFactory = CertificateFactory.getInstance("X.509")
    val serverChain = certFactory.generateCertificates(readableFile(certFile, ENV_WP_INTERNAL_TLS_CERT_FILE).inputStream())
        .map { it as X509Certificate }
    require(serverChain.isNotEmpty()) { "$ENV_WP_INTERNAL_TLS_CERT_FILE contains no X.509 certificates" }
    val clientCaCerts = certFactory.generateCertificates(readableFile(clientCaFile, ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE).inputStream())
        .map { it as X509Certificate }
    require(clientCaCerts.isNotEmpty()) { "$ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE contains no X.509 certificates" }
    val privateKey = parsePkcs8PemPrivateKey(readableFile(keyFile, ENV_WP_INTERNAL_TLS_KEY_FILE).toString(Charsets.US_ASCII))

    val password = CharArray(0)
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("server", privateKey, password, serverChain.toTypedArray())
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
    val trustStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        clientCaCerts.forEachIndexed { index, cert -> setCertificateEntry("client-ca-$index", cert) }
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
}

internal fun parsePkcs8PemPrivateKey(pem: String): PrivateKey {
    val begin = "-----BEGIN PRIVATE KEY-----"
    val end = "-----END PRIVATE KEY-----"
    val start = pem.indexOf(begin)
    val stop = pem.indexOf(end)
    require(start >= 0 && stop > start) { "$ENV_WP_INTERNAL_TLS_KEY_FILE must contain a PKCS#8 PEM private key" }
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
    throw IllegalArgumentException("$ENV_WP_INTERNAL_TLS_KEY_FILE does not hold a supported EC, RSA, or Ed25519 PKCS#8 private key")
}

internal fun extractVerifiedPeerIdentity(certificate: X509Certificate): String {
    val sans = certificate.subjectAlternativeNames.orEmpty()
    val spiffeUris = sans.mapNotNull { entry ->
        if (entry.size >= 2 && entry[0] == 6) (entry[1] as? String)?.takeIf { it.startsWith("spiffe://") } else null
    }
    if (spiffeUris.size > 1) throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
    if (spiffeUris.size == 1) return spiffeUris.single()

    val uriSans = sans.mapNotNull { entry ->
        if (entry.size >= 2 && entry[0] == 6) (entry[1] as? String)?.takeIf(String::isNotBlank) else null
    }
    if (uriSans.size > 1) throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
    if (uriSans.size == 1) return uriSans.single()

    val dnsSans = sans.mapNotNull { entry ->
        if (entry.size >= 2 && entry[0] == 2) (entry[1] as? String)?.takeIf(String::isNotBlank) else null
    }
    if (dnsSans.size > 1) throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
    if (dnsSans.size == 1) return dnsSans.single()

    val cns = runCatching { LdapName(certificate.subjectX500Principal.name).rdns }.getOrNull().orEmpty()
        .flatMap { rdn ->
            val values = rdn.toAttributes().get("CN")?.all ?: return@flatMap emptyList()
            buildList { while (values.hasMore()) add(values.next()?.toString()?.trim()) }
        }
        .filterNotNull()
        .filter(String::isNotEmpty)
    if (cns.size == 1) return cns.single()
    throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
}

private fun verifiedPeerIdentity(exchange: HttpExchange): String {
    val https = exchange as? HttpsExchange ?: throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
    val leaf = runCatching { https.sslSession.peerCertificates.firstOrNull() as? X509Certificate }.getOrNull()
        ?: throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
    return extractVerifiedPeerIdentity(leaf)
}

/**
 * Dedicated internal TLS 1.3 + mutual-TLS listener serving issuer-nonce handoff, WIA/KA cleanup,
 * and PoA epoch terminalization callbacks for `SVC-PID` and `SVC-ATTEST`.
 */
class WalletProviderInternalTlsServer private constructor(
    private val server: HttpsServer,
    private val executor: java.util.concurrent.ExecutorService,
) : AutoCloseable {
    val port: Int get() = server.address.port

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }

    companion object {
        private const val MAX_INTERNAL_BODY_BYTES = 1_048_576
        private val ISSUER_NONCE_HEADERS = setOf(
            "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
            "x-bgow-issuer-timestamp", "x-bgow-issuer-signature", "connection",
        )

        fun start(
            service: WalletProviderService,
            config: InternalTlsListenerConfig,
        ): WalletProviderInternalTlsServer = start(
            service = service,
            sslContext = loadServerMtlsSslContext(config.certFile, config.keyFile, config.clientCaFile),
            host = config.host,
            port = config.port,
        )

        fun start(
            service: WalletProviderService,
            sslContext: SSLContext,
            host: String = "127.0.0.1",
            port: Int = 0,
        ): WalletProviderInternalTlsServer {
            val server = HttpsServer.create(InetSocketAddress(host, port), 50)
            server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
                override fun configure(params: HttpsParameters) {
                    val sslParams = sslContext.defaultSSLParameters.apply {
                        protocols = arrayOf("TLSv1.3")
                        needClientAuth = true
                    }
                    params.setSSLParameters(sslParams)
                }
            }
            val executor = Executors.newVirtualThreadPerTaskExecutor()
            server.executor = executor
            server.createContext("/internal/v1/issuer-nonces") { exchange ->
                handleIssuerNonces(exchange, service)
            }
            server.createContext("/internal/v1/wia-ka-cleanups") { exchange ->
                handleCleanups(exchange, service)
            }
            server.createContext("/internal/v1/poa/epoch-terminalization") { exchange ->
                handleEpochTerminalization(exchange, service)
            }
            server.start()
            return WalletProviderInternalTlsServer(server, executor)
        }

        private fun handleIssuerNonces(exchange: HttpExchange, service: WalletProviderService) {
            exchange.use {
                if (!exchange.requestMethod.equals("POST", ignoreCase = false) || exchange.requestURI.rawQuery != null) {
                    respond(exchange, 400, "application/json", "{\"code\":\"WUA_REQUEST_INVALID\"}")
                    return
                }
                val contentType = exchange.requestHeaders["Content-Type"]?.singleOrNull()
                if (contentType == null || !contentType.substringBefore(';').trim().equals("application/json", ignoreCase = true)) {
                    respond(exchange, 415, "application/json", "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}")
                    return
                }
                val unknownHeader = exchange.requestHeaders.keys.any { it.lowercase() !in ISSUER_NONCE_HEADERS }
                if (unknownHeader) {
                    respond(exchange, 400, "application/json", "{\"code\":\"WUA_REQUEST_INVALID\"}")
                    return
                }
                try {
                    val peerIdentity = verifiedPeerIdentity(exchange)
                    val timestamp = exchange.requestHeaders["X-BGOW-Issuer-Timestamp"]?.singleOrNull()
                        ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                    val signature = exchange.requestHeaders["X-BGOW-Issuer-Signature"]?.singleOrNull()?.let(Encoding::decodeBase64Url)
                        ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                    val body = readBounded(exchange, MAX_INTERNAL_BODY_BYTES)
                        ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                    val (receiptId, expiresAt) = service.handleIssuerNonceCallback(
                        body, timestamp, signature, authenticatedPeerIdentity = peerIdentity,
                    )
                    val payload = Json.objectOf(
                        "expires_at" to Json.quote(expiresAt.toString()),
                        "receipt_id" to Json.quote(receiptId),
                    )
                    respond(exchange, 200, "application/json", payload)
                } catch (error: WalletProviderException) {
                    respond(exchange, errorStatus(error), "application/json", Json.objectOf("code" to Json.quote(errorCode(error))))
                } catch (_: RuntimeException) {
                    respond(exchange, 401, "application/json", "{\"code\":\"WUA_BINDING_FAILED\"}")
                }
            }
        }

        private val CLEANUP_HEADERS = setOf(
            "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length", "connection",
            "x-bgow-lifecycle-audience", "x-bgow-lifecycle-signature", "x-bgow-lifecycle-timestamp",
            "x-bgow-workload-credential", "x-bgow-workload-id",
        )

        private fun handleCleanups(exchange: HttpExchange, service: WalletProviderService) {
            exchange.use {
                if (!exchange.requestMethod.equals("POST", ignoreCase = false) || exchange.requestURI.rawQuery != null) {
                    respond(exchange, 400, "application/json", "{\"code\":\"WUA_REQUEST_INVALID\"}")
                    return
                }
                val contentType = exchange.requestHeaders["Content-Type"]?.singleOrNull()
                if (contentType == null || !contentType.substringBefore(';').trim().equals("application/json", ignoreCase = true)) {
                    respond(exchange, 415, "application/json", "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}")
                    return
                }
                val unknownHeader = exchange.requestHeaders.keys.any { it.lowercase() !in CLEANUP_HEADERS }
                if (unknownHeader) {
                    respond(exchange, 400, "application/json", "{\"code\":\"WUA_REQUEST_INVALID\"}")
                    return
                }
                try {
                    service.requirePidIssuerPeer(verifiedPeerIdentity(exchange))
                    fun header(name: String): String =
                        exchange.requestHeaders[name]?.singleOrNull()
                            ?: throw WalletProviderException("WUA_BINDING_FAILED")
                    val proof = WalletWorkloadProof(
                        header("X-BGOW-Workload-Credential"),
                        header("X-BGOW-Workload-Id"),
                        header("X-BGOW-Lifecycle-Audience"),
                        header("X-BGOW-Lifecycle-Timestamp"),
                        Encoding.decodeBase64Url(header("X-BGOW-Lifecycle-Signature")),
                    )
                    val body = readBounded(exchange, MAX_INTERNAL_BODY_BYTES)
                        ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                    val request = parseJsonObject(String(body, StandardCharsets.UTF_8), setOf(
                        "command_sha256", "issuance_id", "ka_sha256", "run_id", "wia_sha256",
                    ))
                    val receipt = service.cleanup(
                        CleanupCommand(
                            request.string("command_sha256"), request.string("run_id"), request.string("issuance_id"),
                            request.string("wia_sha256"), request.string("ka_sha256"),
                        ),
                        proof, body,
                    ).compactReceipt
                    respond(exchange, 200, "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt", receipt)
                } catch (error: WalletProviderException) {
                    respond(exchange, errorStatus(error), "application/json", Json.objectOf("code" to Json.quote(errorCode(error))))
                } catch (_: RuntimeException) {
                    respond(exchange, 401, "application/json", "{\"code\":\"WUA_BINDING_FAILED\"}")
                }
            }
        }

        private fun handleEpochTerminalization(exchange: HttpExchange, service: WalletProviderService) {
            exchange.use {
                if (!exchange.requestMethod.equals("POST", ignoreCase = false) || exchange.requestURI.rawQuery != null) {
                    respond(exchange, 400, "application/json", "{\"code\":\"WUA_REQUEST_INVALID\"}")
                    return
                }
                val contentType = exchange.requestHeaders["Content-Type"]?.singleOrNull()
                if (contentType == null || !contentType.substringBefore(';').trim().equals("application/json", ignoreCase = true)) {
                    respond(exchange, 415, "application/json", "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}")
                    return
                }
                try {
                    service.requirePoaIssuerPeer(verifiedPeerIdentity(exchange))
                    val auth = exchange.requestHeaders["Authorization"]?.singleOrNull()
                        ?: throw WalletProviderException("WUA_BINDING_FAILED")
                    service.requireTerminalizationBearer(auth)
                    val body = readBounded(exchange, 2048) ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                    val raw = String(body, StandardCharsets.UTF_8)
                    val request = parseJsonObject(raw, setOf(
                        "access_token_jti", "epoch_id", "grant_jti", "ka_sha256", "profile_id", "run_id", "wia_sha256",
                    ))
                    if (Json.canonical(request) != raw) throw WalletProviderException("WUA_REQUEST_INVALID")
                    val responseBody = service.terminalizeEpoch(request)
                    respond(exchange, 200, "application/json", responseBody)
                } catch (error: WalletProviderException) {
                    respond(exchange, errorStatus(error), "application/json", Json.objectOf("code" to Json.quote(errorCode(error))))
                } catch (_: RuntimeException) {
                    respond(exchange, 401, "application/json", "{\"code\":\"WUA_BINDING_FAILED\"}")
                }
            }
        }

        private fun parseJsonObject(raw: String, requiredKeys: Set<String>): JsonValue.Object {
            val parsed = Json.parse(raw) as? JsonValue.Object ?: throw WalletProviderException("WUA_REQUEST_INVALID")
            if (parsed.fields.keys != requiredKeys) throw WalletProviderException("WUA_REQUEST_INVALID")
            return parsed
        }

        private fun readBounded(exchange: HttpExchange, maxBytes: Int): ByteArray? =
            exchange.requestBody.use { stream ->
                val bytes = stream.readNBytes(maxBytes + 1)
                bytes.takeIf { it.size <= maxBytes }
            }

        private fun respond(exchange: HttpExchange, status: Int, contentType: String, body: String) {
            val bytes = body.toByteArray(StandardCharsets.UTF_8)
            exchange.responseHeaders.set("Content-Type", contentType)
            exchange.responseHeaders.set("Cache-Control", "no-store")
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }

        private fun errorCode(error: WalletProviderException): String = when (error.code) {
            "WUA_ATTESTATION_EXPIRED", "WUA_CHALLENGE_EXPIRED", "WUA_NONCE_EXPIRED", "WUA_STATUS_HORIZON_INVALID" ->
                "WUA_ATTESTATION_EXPIRED"
            "WUA_ATTESTATION_REPLAY", "WUA_NONCE_REPLAY", "WUA_ISSUER_NONCE_REPLAY" ->
                "WUA_ATTESTATION_REPLAY"
            "WUA_REQUEST_INVALID", "WUA_ISSUER_NONCE_INVALID", "WUA_ISSUER_PEER_FORBIDDEN" -> error.code
            else -> "WUA_BINDING_FAILED"
        }

        private fun errorStatus(error: WalletProviderException): Int = when (errorCode(error)) {
            "WUA_BINDING_FAILED" -> 401
            "WUA_ISSUER_PEER_FORBIDDEN" -> 403
            "WUA_ATTESTATION_REPLAY" -> 409
            else -> 400
        }
    }
}
