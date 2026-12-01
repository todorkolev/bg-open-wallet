package bg.openwallet.adapters.notifications

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.net.http.HttpClient
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

private data class LoopbackTlsContext(
    val serverSslContext: SSLContext,
    val clientSslContext: SSLContext,
)

private fun createLoopbackTlsContext(): LoopbackTlsContext {
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(2048, SecureRandom())
    val kp = kpg.generateKeyPair()
    val now = Instant.now()
    val subject = X500Name("CN=localhost,O=BGOW Test")
    val certBuilder = JcaX509v3CertificateBuilder(
        subject,
        BigInteger(64, SecureRandom()).abs().add(BigInteger.ONE),
        Date.from(now.minusSeconds(300)),
        Date.from(now.plusSeconds(86400)),
        subject,
        kp.public,
    )
    val sans = GeneralNames(
        arrayOf(
            GeneralName(GeneralName.dNSName, "localhost"),
            GeneralName(GeneralName.iPAddress, "127.0.0.1"),
        ),
    )
    certBuilder.addExtension(Extension.subjectAlternativeName, false, sans)
    val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
    val cert: X509Certificate = JcaX509CertificateConverter().getCertificate(certBuilder.build(signer))

    val password = "test-tls-password".toCharArray()
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("server", kp.private, password, arrayOf(cert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(keyStore, password)
    }
    val trustStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setCertificateEntry("localhost-ca", cert)
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(trustStore)
    }
    val serverSsl = SSLContext.getInstance("TLSv1.3").apply {
        init(kmf.keyManagers, null, SecureRandom())
    }
    val clientSsl = SSLContext.getInstance("TLSv1.3").apply {
        init(null, tmf.trustManagers, SecureRandom())
    }
    return LoopbackTlsContext(serverSsl, clientSsl)
}

private fun startTls13LoopbackServer(
    sslContext: SSLContext,
    handler: (HttpExchange) -> Unit,
): HttpsServer {
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
        override fun configure(params: HttpsParameters) {
            val sslParams = sslContext.defaultSSLParameters
            sslParams.protocols = arrayOf("TLSv1.3")
            params.setSSLParameters(sslParams)
        }
    }
    server.createContext("/") { exchange -> handler(exchange) }
    server.start()
    return server
}

private fun respond(exchange: HttpExchange, status: Int, body: String, headers: Map<String, String> = emptyMap()) {
    val bytes = body.toByteArray(StandardCharsets.UTF_8)
    exchange.responseHeaders.add("Content-Type", "application/json")
    for ((k, v) in headers) {
        exchange.responseHeaders.add(k, v)
    }
    exchange.sendResponseHeaders(status, bytes.size.toLong())
    exchange.responseBody.use { it.write(bytes) }
}

private fun verifyRs256Jwt(jwt: String, publicKey: RSAPublicKey): Pair<String, String> {
    val parts = jwt.split('.')
    check(parts.size == 3) { "Expected 3 JWT parts, got ${parts.size}" }
    val signingInput = "${parts[0]}.${parts[1]}"
    val sigBytes = Base64.getUrlDecoder().decode(parts[2])
    val verifier = Signature.getInstance("SHA256withRSA")
    verifier.initVerify(publicKey)
    verifier.update(signingInput.toByteArray(StandardCharsets.US_ASCII))
    check(verifier.verify(sigBytes)) { "RS256 JWT signature verification failed" }
    val header = String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8)
    val claims = String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
    return header to claims
}

private fun verifyEs256Jwt(jwt: String, publicKey: ECPublicKey): Pair<String, String> {
    val parts = jwt.split('.')
    check(parts.size == 3) { "Expected 3 JWT parts, got ${parts.size}" }
    val signingInput = "${parts[0]}.${parts[1]}"
    val sigBytes = Base64.getUrlDecoder().decode(parts[2])
    check(sigBytes.size == 64) { "Expected 64-byte IEEE P1363 ES256 signature, got ${sigBytes.size}" }
    val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
    verifier.initVerify(publicKey)
    verifier.update(signingInput.toByteArray(StandardCharsets.US_ASCII))
    check(verifier.verify(sigBytes)) { "ES256 JWT signature verification failed" }
    val header = String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8)
    val claims = String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
    return header to claims
}

private inline fun <reified T : Throwable> assertThrows(description: String, block: () -> Unit) {
    val thrown = try {
        block()
        null
    } catch (t: Throwable) {
        t
    }
    check(thrown != null) { "Expected ${T::class.simpleName} for '$description', but nothing was thrown" }
    check(thrown is T) {
        "Expected ${T::class.simpleName} for '$description', got ${thrown::class.simpleName}: ${thrown.message}"
    }
}

private fun testFcmV1LoopbackAndRs256Jwt(tls: LoopbackTlsContext) {
    val rsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }.generateKeyPair()
    val fixedNow = Instant.parse("2026-11-15T10:30:00Z")
    val fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC)
    val tokenCalls = AtomicInteger(0)
    val sendCalls = AtomicInteger(0)
    val capturedBody = AtomicReference<String>()
    val capturedAuth = AtomicReference<String>()
    val capturedPath = AtomicReference<String>()

    val server = startTls13LoopbackServer(tls.serverSslContext) { exchange ->
        val path = exchange.requestURI.path
        val reqBody = exchange.requestBody.readAllBytes().toString(StandardCharsets.UTF_8)
        when (path) {
            "/token" -> {
                tokenCalls.incrementAndGet()
                val params = reqBody.split('&').associate { kv ->
                    val idx = kv.indexOf('=')
                    URLDecoder.decode(kv.substring(0, idx), StandardCharsets.UTF_8) to
                        URLDecoder.decode(kv.substring(idx + 1), StandardCharsets.UTF_8)
                }
                check(params["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer") {
                    "Unexpected OAuth2 grant_type: ${params["grant_type"]}"
                }
                val assertion = requireNotNull(params["assertion"]) { "Missing JWT assertion" }
                val (header, claims) = verifyRs256Jwt(assertion, rsaKp.public as RSAPublicKey)
                check(header.contains("\"alg\":\"RS256\"")) { "Header missing RS256: $header" }
                check(header.contains("\"kid\":\"sa-key-01\"")) { "Header missing kid: $header" }
                check(claims.contains("\"iss\":\"bgow-push@bgow-prod.iam.gserviceaccount.com\"")) {
                    "Claims missing iss: $claims"
                }
                check(claims.contains("\"scope\":\"${FcmV1Sender.FCM_SCOPE}\"")) {
                    "Claims missing scope: $claims"
                }
                respond(exchange, 200, "{\"access_token\":\"ya29.test-fcm-token\",\"expires_in\":3600}")
            }
            else -> {
                sendCalls.incrementAndGet()
                capturedPath.set(path)
                capturedAuth.set(exchange.requestHeaders.getFirst("Authorization"))
                capturedBody.set(reqBody)
                respond(exchange, 200, "{\"name\":\"projects/bgow-wallet-prod/messages/msg-987654\"}")
            }
        }
    }

    try {
        val port = server.address.port
        val sender = FcmV1Sender(
            FcmV1Config(
                projectId = "bgow-wallet-prod",
                serviceAccountEmail = "bgow-push@bgow-prod.iam.gserviceaccount.com",
                serviceAccountPrivateKey = rsaKp.private as RSAPrivateKey,
                privateKeyId = "sa-key-01",
                tokenEndpoint = URI.create("https://127.0.0.1:$port/token"),
                fcmEndpointBase = URI.create("https://127.0.0.1:$port"),
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        val payload = PrivacySafePayload(
            eventId = "evt_a1b2c3d4e5f6",
            eventType = NotificationEventType.CREDENTIAL_ISSUANCE_READY,
            opaqueCorrelationId = "corr_7f8e9d0c1b2a",
            timestampEpochSeconds = fixedNow.epochSecond,
        )
        val result = sender.send("fcm-opaque-device-token-abc123", payload)
        check(result.transport == "fcm-v1") { "Unexpected transport: ${result.transport}" }
        check(result.statusCode == 200) { "Unexpected status: ${result.statusCode}" }
        check(result.remoteMessageId == "projects/bgow-wallet-prod/messages/msg-987654") {
            "Unexpected remoteMessageId: ${result.remoteMessageId}"
        }
        check(tokenCalls.get() == 1) { "Expected 1 OAuth2 token call, got ${tokenCalls.get()}" }
        check(sendCalls.get() == 1) { "Expected 1 FCM send call, got ${sendCalls.get()}" }
        check(capturedPath.get() == "/v1/projects/bgow-wallet-prod/messages:send") {
            "Unexpected FCM path: ${capturedPath.get()}"
        }
        check(capturedAuth.get() == "Bearer ya29.test-fcm-token") {
            "Unexpected Authorization header: ${capturedAuth.get()}"
        }
        check(capturedBody.get().contains("\"event_type\":\"CREDENTIAL_ISSUANCE_READY\"")) {
            "Payload missing event_type: ${capturedBody.get()}"
        }
        check(!capturedBody.get().contains("\"notification\"")) {
            "FCM payload must be silent data-only without notification block"
        }

        // Second send reuses cached OAuth2 access token.
        sender.send(
            "fcm-opaque-device-token-abc123",
            payload.copy(eventId = "evt_f6e5d4c3b2a1", eventType = NotificationEventType.BATCH_REPLENISHMENT_DUE),
        )
        check(tokenCalls.get() == 1) { "Expected cached OAuth2 token reuse, got ${tokenCalls.get()} calls" }
        check(sendCalls.get() == 2) { "Expected 2 FCM send calls, got ${sendCalls.get()}" }
    } finally {
        server.stop(0)
    }
}

private fun testApnsHttp2LoopbackAndEs256Jwt(tls: LoopbackTlsContext) {
    val ecKp = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    }.generateKeyPair()
    val fixedNow = Instant.parse("2026-11-15T10:35:00Z")
    val fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC)
    val capturedPath = AtomicReference<String>()
    val capturedTopic = AtomicReference<String>()
    val capturedPushType = AtomicReference<String>()
    val capturedPriority = AtomicReference<String>()
    val capturedBody = AtomicReference<String>()

    val server = startTls13LoopbackServer(tls.serverSslContext) { exchange ->
        capturedPath.set(exchange.requestURI.path)
        capturedTopic.set(exchange.requestHeaders.getFirst("apns-topic"))
        capturedPushType.set(exchange.requestHeaders.getFirst("apns-push-type"))
        capturedPriority.set(exchange.requestHeaders.getFirst("apns-priority"))
        capturedBody.set(exchange.requestBody.readAllBytes().toString(StandardCharsets.UTF_8))

        val authHeader = exchange.requestHeaders.getFirst("authorization")
            ?: error("Missing APNs authorization header")
        check(authHeader.startsWith("bearer ")) { "Expected bearer token, got $authHeader" }
        val jwt = authHeader.removePrefix("bearer ")
        val (header, claims) = verifyEs256Jwt(jwt, ecKp.public as ECPublicKey)
        check(header == "{\"alg\":\"ES256\",\"kid\":\"KEY1234567\"}") { "Unexpected APNs JWT header: $header" }
        check(claims == "{\"iss\":\"TEAM987654\",\"iat\":${fixedNow.epochSecond}}") {
            "Unexpected APNs JWT claims: $claims"
        }
        val apnsId = exchange.requestHeaders.getFirst("apns-id") ?: "apns-fallback-id"
        respond(exchange, 200, "", mapOf("apns-id" to apnsId))
    }

    try {
        val port = server.address.port
        val sender = ApnsHttp2Sender(
            ApnsConfig(
                teamId = "TEAM987654",
                keyId = "KEY1234567",
                bundleTopic = "bg.egov.openwallet",
                signingKey = ecKp.private as ECPrivateKey,
                apnsEndpointBase = URI.create("https://127.0.0.1:$port"),
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        check(sender.httpClient.version() == HttpClient.Version.HTTP_2) {
            "APNs client must be configured for HTTP/2"
        }
        val deviceToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val payload = PrivacySafePayload(
            eventId = "evt_apns0001",
            eventType = NotificationEventType.WALLET_UNIT_ACTION_REQUIRED,
            opaqueCorrelationId = "corr_apns_9a8b7c6d",
            timestampEpochSeconds = fixedNow.epochSecond,
        )
        val result = sender.send(deviceToken, payload)
        check(result.transport == "apns-http2") { "Unexpected transport: ${result.transport}" }
        check(result.statusCode == 200) { "Unexpected APNs status: ${result.statusCode}" }
        check(capturedPath.get() == "/3/device/$deviceToken") { "Unexpected APNs path: ${capturedPath.get()}" }
        check(capturedTopic.get() == "bg.egov.openwallet") { "Unexpected apns-topic: ${capturedTopic.get()}" }
        check(capturedPushType.get() == "background") { "Unexpected apns-push-type: ${capturedPushType.get()}" }
        check(capturedPriority.get() == "5") { "Unexpected apns-priority: ${capturedPriority.get()}" }
        check(capturedBody.get().contains("\"content-available\":1")) {
            "APNs body missing background content-available: ${capturedBody.get()}"
        }
        check(capturedBody.get().contains("\"event_type\":\"WALLET_UNIT_ACTION_REQUIRED\"")) {
            "APNs body missing event_type: ${capturedBody.get()}"
        }
    } finally {
        server.stop(0)
    }
}

private fun testSignedWebhookLoopbackAndVerification(tls: LoopbackTlsContext) {
    val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val fixedNow = Instant.parse("2026-11-15T10:40:00Z")
    val fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC)
    val verifiedOnServer = AtomicReference<Boolean>(false)
    val capturedBody = AtomicReference<String>()

    val server = startTls13LoopbackServer(tls.serverSslContext) { exchange ->
        val rawBody = exchange.requestBody.readAllBytes()
        val tsHeader = exchange.requestHeaders.getFirst(WebhookSignature.HEADER_TIMESTAMP)
            ?: error("Missing ${WebhookSignature.HEADER_TIMESTAMP}")
        val sigHeader = exchange.requestHeaders.getFirst(WebhookSignature.HEADER_SIGNATURE)
            ?: error("Missing ${WebhookSignature.HEADER_SIGNATURE}")
        val ts = tsHeader.toLong()
        val valid = WebhookSignature.verify(
            secret = secret,
            timestampEpochSeconds = ts,
            body = rawBody,
            signatureHeader = sigHeader,
            now = fixedNow,
        )
        verifiedOnServer.set(valid)
        capturedBody.set(String(rawBody, StandardCharsets.UTF_8))
        respond(exchange, 202, "{\"accepted\":true}", mapOf("X-BGOW-Delivery-Id" to "wh-deliv-42"))
    }

    try {
        val port = server.address.port
        val webhookSender = SignedWebhookSender(
            SignedWebhookConfig(
                endpoint = URI.create("https://127.0.0.1:$port/hooks/bgow"),
                hmacSecret = secret,
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        val adapter = NotificationAdapter(webhookSender = webhookSender)
        val payload = PrivacySafePayload(
            eventId = "evt_wh_9988aabb",
            eventType = NotificationEventType.CREDENTIAL_REVOCATION_SYNC,
            opaqueCorrelationId = "corr_rev_112233aa",
            timestampEpochSeconds = fixedNow.epochSecond,
        )
        val result = adapter.dispatch(NotificationTarget.SignedWebhook, payload)
        check(result.transport == "signed-webhook") { "Unexpected transport: ${result.transport}" }
        check(result.statusCode == 202) { "Unexpected webhook status: ${result.statusCode}" }
        check(result.remoteMessageId == "wh-deliv-42") { "Unexpected deliveryId: ${result.remoteMessageId}" }
        check(verifiedOnServer.get()) { "Webhook HMAC-SHA256 verification failed on server" }
        check(capturedBody.get() == payload.toCanonicalJson()) {
            "Webhook payload mismatch: ${capturedBody.get()}"
        }
    } finally {
        server.stop(0)
    }
}

private fun testNegativeZeroPiiEnforcement() {
    val ts = 1763203200L

    // 10-digit Bulgarian EGN / LNCh patterns rejected before any send.
    assertThrows<PrivacyPolicyViolationException>("10-digit EGN in correlationId") {
        PrivacySafePayload("evt_valid001", NotificationEventType.CREDENTIAL_ISSUANCE_READY, "9001011234", ts)
    }
    assertThrows<PrivacyPolicyViolationException>("embedded 10-digit EGN in eventId") {
        PrivacySafePayload("evt_9001011234_x", NotificationEventType.CREDENTIAL_ISSUANCE_READY, "corr_valid001", ts)
    }
    // Email address rejected.
    assertThrows<PrivacyPolicyViolationException>("email in correlationId") {
        PrivacySafePayload("evt_valid002", NotificationEventType.CREDENTIAL_REVOCATION_SYNC, "ivan.petrov@example.bg", ts)
    }
    // Free-form holder name (Latin with space, underscore TitleCase, and Cyrillic) rejected.
    assertThrows<PrivacyPolicyViolationException>("free-form Latin holder name") {
        PrivacySafePayload("evt_valid003", NotificationEventType.WALLET_UNIT_ACTION_REQUIRED, "Ivan Petrov", ts)
    }
    assertThrows<PrivacyPolicyViolationException>("underscore TitleCase holder name") {
        PrivacySafePayload("evt_valid004", NotificationEventType.WALLET_UNIT_ACTION_REQUIRED, "Ivan_Petrov", ts)
    }
    assertThrows<PrivacyPolicyViolationException>("Cyrillic holder name") {
        PrivacySafePayload("evt_valid005", NotificationEventType.BATCH_REPLENISHMENT_DUE, "ИванПетров", ts)
    }
    // Explicit PII field marker rejected.
    assertThrows<PrivacyPolicyViolationException>("PII marker keyword") {
        PrivacySafePayload("evt_valid006", NotificationEventType.CREDENTIAL_ISSUANCE_READY, "user_egn_ref", ts)
    }
}

private fun testNegativeNonHttpsAndHmacTampering() {
    val rsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }.generateKeyPair()
    val ecKp = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    }.generateKeyPair()
    val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }

    assertThrows<NotificationTransportSecurityException>("FCM non-HTTPS fcmEndpointBase") {
        FcmV1Config(
            projectId = "bgow-wallet-prod",
            serviceAccountEmail = "sa@bgow.iam.gserviceaccount.com",
            serviceAccountPrivateKey = rsaKp.private as RSAPrivateKey,
            fcmEndpointBase = URI.create("http://fcm.googleapis.com"),
        )
    }
    assertThrows<NotificationTransportSecurityException>("FCM non-HTTPS tokenEndpoint") {
        FcmV1Config(
            projectId = "bgow-wallet-prod",
            serviceAccountEmail = "sa@bgow.iam.gserviceaccount.com",
            serviceAccountPrivateKey = rsaKp.private as RSAPrivateKey,
            tokenEndpoint = URI.create("http://oauth2.googleapis.com/token"),
        )
    }
    assertThrows<NotificationTransportSecurityException>("APNs non-HTTPS endpoint") {
        ApnsConfig(
            teamId = "TEAM987654",
            keyId = "KEY1234567",
            bundleTopic = "bg.egov.openwallet",
            signingKey = ecKp.private as ECPrivateKey,
            apnsEndpointBase = URI.create("http://api.push.apple.com"),
        )
    }
    assertThrows<NotificationTransportSecurityException>("Webhook non-HTTPS endpoint") {
        SignedWebhookConfig(
            endpoint = URI.create("http://rp.example.bg/webhook"),
            hmacSecret = secret,
        )
    }
    assertThrows<IllegalArgumentException>("Webhook short HMAC secret") {
        SignedWebhookConfig(
            endpoint = URI.create("https://rp.example.bg/webhook"),
            hmacSecret = ByteArray(16),
        )
    }

    // HMAC tampering and replay skew checks.
    val now = Instant.parse("2026-11-15T11:00:00Z")
    val body = "{\"event_id\":\"evt_abc12345\"}".toByteArray(StandardCharsets.UTF_8)
    val sig = WebhookSignature.sign(secret, now.epochSecond, body)
    check(WebhookSignature.verify(secret, now.epochSecond, body, sig, now)) {
        "Valid HMAC signature should verify"
    }
    val tamperedSig = sig.dropLast(1) + if (sig.last() == 'a') 'b' else 'a'
    check(!WebhookSignature.verify(secret, now.epochSecond, body, tamperedSig, now)) {
        "Tampered HMAC signature must be rejected"
    }
    val tamperedBody = "{\"event_id\":\"evt_abc12346\"}".toByteArray(StandardCharsets.UTF_8)
    check(!WebhookSignature.verify(secret, now.epochSecond, tamperedBody, sig, now)) {
        "Tampered webhook body must be rejected"
    }
    val expiredTs = now.epochSecond - 600L
    val expiredSig = WebhookSignature.sign(secret, expiredTs, body)
    check(!WebhookSignature.verify(secret, expiredTs, body, expiredSig, now)) {
        "Replay outside skew window must be rejected"
    }
}

private fun testNegativeHttp4xxAnd5xxFailClosed(tls: LoopbackTlsContext) {
    val rsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }.generateKeyPair()
    val ecKp = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    }.generateKeyPair()
    val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val fixedNow = Instant.parse("2026-11-15T12:00:00Z")
    val fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC)
    val payload = PrivacySafePayload(
        eventId = "evt_failclosed1",
        eventType = NotificationEventType.CREDENTIAL_ISSUANCE_READY,
        opaqueCorrelationId = "corr_failclosed1",
        timestampEpochSeconds = fixedNow.epochSecond,
    )

    val server = startTls13LoopbackServer(tls.serverSslContext) { exchange ->
        when (exchange.requestURI.path) {
            "/token-ok" -> respond(exchange, 200, "{\"access_token\":\"ok-token\",\"expires_in\":3600}")
            "/token-401" -> respond(exchange, 401, "{\"error\":\"invalid_grant\"}")
            "/v1/projects/bgow-fail-503/messages:send" -> respond(exchange, 503, "{\"error\":\"UNAVAILABLE\"}")
            "/3/device/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ->
                respond(exchange, 410, "{\"reason\":\"Unregistered\"}")
            "/hook-500" -> respond(exchange, 500, "{\"error\":\"internal\"}")
            else -> respond(exchange, 404, "{\"error\":\"not_found\"}")
        }
    }

    try {
        val port = server.address.port
        val fcmTokenFail = FcmV1Sender(
            FcmV1Config(
                projectId = "bgow-fail-401",
                serviceAccountEmail = "sa@bgow.iam.gserviceaccount.com",
                serviceAccountPrivateKey = rsaKp.private as RSAPrivateKey,
                tokenEndpoint = URI.create("https://127.0.0.1:$port/token-401"),
                fcmEndpointBase = URI.create("https://127.0.0.1:$port"),
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        assertThrows<NotificationDeliveryException>("FCM 401 token exchange failure") {
            fcmTokenFail.send("fcm-token-12345678", payload)
        }

        val fcmSendFail = FcmV1Sender(
            FcmV1Config(
                projectId = "bgow-fail-503",
                serviceAccountEmail = "sa@bgow.iam.gserviceaccount.com",
                serviceAccountPrivateKey = rsaKp.private as RSAPrivateKey,
                tokenEndpoint = URI.create("https://127.0.0.1:$port/token-ok"),
                fcmEndpointBase = URI.create("https://127.0.0.1:$port"),
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        assertThrows<NotificationDeliveryException>("FCM 503 send failure") {
            fcmSendFail.send("fcm-token-12345678", payload)
        }

        val apnsFail = ApnsHttp2Sender(
            ApnsConfig(
                teamId = "TEAM987654",
                keyId = "KEY1234567",
                bundleTopic = "bg.egov.openwallet",
                signingKey = ecKp.private as ECPrivateKey,
                apnsEndpointBase = URI.create("https://127.0.0.1:$port"),
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        assertThrows<NotificationDeliveryException>("APNs 410 Unregistered failure") {
            apnsFail.send("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", payload)
        }

        val webhookFail = SignedWebhookSender(
            SignedWebhookConfig(
                endpoint = URI.create("https://127.0.0.1:$port/hook-500"),
                hmacSecret = secret,
                sslContext = tls.clientSslContext,
                clock = fixedClock,
            ),
        )
        assertThrows<NotificationDeliveryException>("Webhook 500 failure") {
            webhookFail.send(payload)
        }
    } finally {
        server.stop(0)
    }
}

fun main() {
    val tls = createLoopbackTlsContext()
    testFcmV1LoopbackAndRs256Jwt(tls)
    testApnsHttp2LoopbackAndEs256Jwt(tls)
    testSignedWebhookLoopbackAndVerification(tls)
    testNegativeZeroPiiEnforcement()
    testNegativeNonHttpsAndHmacTampering()
    testNegativeHttp4xxAnd5xxFailClosed(tls)
    println("NotificationAdapterTest: ALL PASSED")
}
