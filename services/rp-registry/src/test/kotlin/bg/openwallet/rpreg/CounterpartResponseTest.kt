package bg.openwallet.rpreg

import com.sun.net.httpserver.HttpServer
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyStore
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal fun boundedCounterpartResponses() {
    val limit = 1_048_576
    val releaseBody = CountDownLatch(1)
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        server.executor = executor
        server.createContext("/") { exchange ->
            exchange.use {
                exchange.requestBody.readAllBytes()
                val path = exchange.requestURI.path
                exchange.sendResponseHeaders(if (path == "/error") 503 else 200, 0)
                val body = exchange.responseBody
                if (path != "/error") {
                    val chunk = ByteArray(8192) { 0x20 }
                    repeat(limit / chunk.size) { body.write(chunk) }
                    if (path == "/exact") return@createContext
                    body.write(0x20)
                }
                body.flush()
                check(releaseBody.await(10, TimeUnit.SECONDS))
            }
        }
        server.start()
        try {
            HttpClient.newHttpClient().use { client ->
                val refusal = RefusalCode.SIGNER_UNAVAILABLE
                fun post(path: String) = postJcs(URI("http://127.0.0.1:${server.address.port}$path"), byteArrayOf(), client, refusal)
                check(post("/exact").size == limit)
                for (path in listOf("/oversize", "/error")) {
                    val call = executor.submit<Throwable?> { runCatching { post(path) }.exceptionOrNull() }
                    // The peer is still holding the chunked response open when the refusal arrives.
                    val failure = call.get(5, TimeUnit.SECONDS) as? RegistryRefusal
                    check(failure?.code == refusal)
                }
            }
        } finally {
            releaseBody.countDown()
            server.stop(0)
        }
    }
    productionCounterpartClientEnforcesTls13AndNoRedirects()
}

private fun productionCounterpartClientEnforcesTls13AndNoRedirects() {
    productionCounterpartHttpClient().use { defaultClient ->
        check(defaultClient.connectTimeout().orElseThrow() == Duration.ofSeconds(5))
        check(defaultClient.followRedirects() == HttpClient.Redirect.NEVER)
        check(defaultClient.sslParameters().protocols.contentEquals(arrayOf("TLSv1.3")))
    }

    val tlsContext = loopbackTlsContext()
    val tls12Server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { server ->
        server.httpsConfigurator = object : HttpsConfigurator(tlsContext) {
            override fun configure(parameters: HttpsParameters) {
                parameters.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2") })
            }
        }
        server.createContext("/") { exchange ->
            exchange.use {
                it.requestBody.readAllBytes()
                val body = "{}".toByteArray()
                it.responseHeaders.set("Content-Type", "application/jcs+json")
                it.sendResponseHeaders(200, body.size.toLong())
                it.responseBody.write(body)
            }
        }
        server.start()
    }
    val redirectHits = AtomicInteger()
    val redirectServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { server ->
        server.httpsConfigurator = object : HttpsConfigurator(tlsContext) {
            override fun configure(parameters: HttpsParameters) {
                parameters.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
            }
        }
        server.createContext("/redirect") { exchange ->
            exchange.use {
                it.requestBody.readAllBytes()
                it.responseHeaders.set("Location", "https://127.0.0.1:${server.address.port}/target")
                it.sendResponseHeaders(302, -1)
            }
        }
        server.createContext("/target") { exchange ->
            exchange.use {
                redirectHits.incrementAndGet()
                it.requestBody.readAllBytes()
                val body = "{}".toByteArray()
                it.responseHeaders.set("Content-Type", "application/jcs+json")
                it.sendResponseHeaders(200, body.size.toLong())
                it.responseBody.write(body)
            }
        }
        server.start()
    }
    try {
        val tls12Uri = URI("https://127.0.0.1:${tls12Server.address.port}/")
        HttpClient.newBuilder().sslContext(tlsContext)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2") }).build().use { control ->
                val response = control.send(HttpRequest.newBuilder(tls12Uri).GET().build(), HttpResponse.BodyHandlers.ofString())
                check(response.statusCode() == 200 && response.sslSession().orElseThrow().protocol == "TLSv1.2")
            }

        productionCounterpartHttpClient(tlsContext).use { client ->
            val tls12Failure = runCatching {
                postJcs(tls12Uri, "{}".toByteArray(), client, RefusalCode.SIGNER_UNAVAILABLE)
            }.exceptionOrNull() as? RegistryRefusal
            check(tls12Failure?.code == RefusalCode.SIGNER_UNAVAILABLE)
            check(generateSequence<Throwable>(tls12Failure) { it.cause }.any { it is SSLHandshakeException }) {
                "expected TLS 1.2 counterpart handshake failure, got ${tls12Failure.cause}"
            }

            val redirectUri = URI("https://127.0.0.1:${redirectServer.address.port}/redirect")
            val redirectFailure = runCatching {
                postJcs(redirectUri, "{}".toByteArray(), client, RefusalCode.SIGNER_UNAVAILABLE)
            }.exceptionOrNull() as? RegistryRefusal
            check(redirectFailure?.code == RefusalCode.SIGNER_UNAVAILABLE)
            check(runCatching { HttpCanonicalAuditCounterpart(redirectUri, client).requireAvailable() }.isFailure)
            check(redirectHits.get() == 0) { "production counterpart HTTP client followed a redirect" }
        }
    } finally {
        tls12Server.stop(0)
        redirectServer.stop(0)
    }
}

private fun loopbackTlsContext(): SSLContext {
    val pair = p256()
    val name = X500Name("CN=127.0.0.1")
    val now = Instant.now()
    val holder = JcaX509v3CertificateBuilder(
        name, BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE), Date.from(now.minus(Duration.ofDays(1))),
        Date.from(now.plus(Duration.ofDays(1))), name, pair.public,
    ).addExtension(
        Extension.subjectAlternativeName, false,
        GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")),
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
    val certificate = JcaX509CertificateConverter().getCertificate(holder).also { it.verify(pair.public) }
    val password = "counterpart-test".toCharArray()
    val store = KeyStore.getInstance("PKCS12").also {
        it.load(null)
        it.setKeyEntry("server", pair.private, password, arrayOf(certificate))
    }
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).also { it.init(store, password) }
    val trustStore = KeyStore.getInstance("PKCS12").also {
        it.load(null)
        it.setCertificateEntry("server", certificate)
    }
    val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(trustStore) }
    return SSLContext.getInstance("TLS").also { it.init(keyManagers.keyManagers, trustManagers.trustManagers, SecureRandom()) }
}
