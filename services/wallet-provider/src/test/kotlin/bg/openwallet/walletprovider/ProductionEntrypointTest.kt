package bg.openwallet.walletprovider

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private const val ENTRYPOINT_CLASS = "bg.openwallet.walletprovider.MainKt"

/**
 * Starts the deployed wallet-provider entrypoint as a separate JVM on the main classpath only,
 * with every input supplied by production environment variables.
 *
 * The hazard this discharges is a startability claim that no process ever proved. It is removed by
 * construction rather than detected: the child classpath contains no test classes, so no test
 * double, in-process bean registration or hand-built collaborator can reach the composition under
 * observation. Whatever answers on the port is what `main()` built from the environment alone.
 */
internal fun productionEntrypointStartability() {
    val mainClasspath = requireNotNull(System.getProperty("bgow.wallet-provider.main-classpath")) {
        "bgow.wallet-provider.main-classpath is required"
    }
    check(mainClasspath.split(File.pathSeparator).none { it.endsWith("/classes/test") }) {
        "production entrypoint probe accidentally included test classes"
    }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.wallet-provider.test-scratch")) {
        "bgow.wallet-provider.test-scratch is required"
    })
    deleteTree(scratch)
    Files.createDirectories(scratch)

    val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
    val reserved = listOf("pid.bg-open-wallet.test", "pid.example", "pid.invalid", "pid.localhost", "pid.example.org")
    for (host in listOf(null) + reserved) {
        val rejectedLog = scratch.resolve("invalid-pid-origin.log")
        val rejected = ProcessBuilder(java, "-cp", mainClasspath, ENTRYPOINT_CLASS)
            .redirectErrorStream(true).redirectOutput(rejectedLog.toFile()).also { builder ->
                builder.environment().apply {
                    clear()
                    put("BGOW_ENVIRONMENT", if (host == null) "prod" else "production")
                    host?.let { put("BGOW_PID_PUBLIC_ORIGIN", "https://$it") }
                }
            }.start()
        try {
            check(rejected.waitFor(5, TimeUnit.SECONDS) && rejected.exitValue() != 0)
            val reason = if (host == null) "is required in production" else "must use a public hostname"
            check("BGOW_PID_PUBLIC_ORIGIN $reason" in Files.readString(rejectedLog))
        } finally {
            if (rejected.isAlive) rejected.destroyForcibly()
        }
    }

    val keyProbes = AtomicInteger()
    val keyOperations = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { server ->
        server.createContext("/readyz") { exchange -> keyReadiness(exchange, keyProbes) }
        server.start()
    }
    val childLog = scratch.resolve("main.log")
    val servicePort = ephemeralPort()
    val publicH2Port = ephemeralPort()
    val internalTlsPort = ephemeralPort()
    val unreachableDatabasePort = ephemeralPort()
    val runStart = Instant.now().truncatedTo(ChronoUnit.SECONDS)

    val tlsDir = scratch.resolve("tls").also(Files::createDirectories)
    val caKey = p256()
    val caDer = r24IssueCertDer("BGOW Prod Entrypoint CA", caKey.public, "BGOW Prod Entrypoint CA", caKey.private, 1, isCa = true)
    val serverKey = p256()
    val serverDer = r24IssueCertDer(
        "wallet-provider.bg-open-wallet.test", serverKey.public, "BGOW Prod Entrypoint CA", caKey.private, 2,
        isCa = false, dnsSan = "localhost", ipSan = byteArrayOf(127, 0, 0, 1),
    )
    val caFile = tlsDir.resolve("ca.pem").also { Files.writeString(it, r24ToPem("CERTIFICATE", caDer)) }
    val serverCertFile = tlsDir.resolve("server.crt").also { Files.writeString(it, r24ToPem("CERTIFICATE", serverDer)) }
    val serverKeyFile = tlsDir.resolve("server.key").also { Files.writeString(it, r24ToPem("PRIVATE KEY", serverKey.private.encoded)) }

    val child = ProcessBuilder(
        java, "-cp", mainClasspath, ENTRYPOINT_CLASS,
    ).redirectErrorStream(true).redirectOutput(childLog.toFile()).also { builder ->
        builder.environment().apply {
            clear()
            put("BGOW_ENVIRONMENT", "production")
            put("BGOW_PID_PUBLIC_ORIGIN", "https://pid.wallet.egov.bg:443")
            put("BGOW_SELFCARE_HOST", "selfcare.staging.wallet.egov.bg")
            put("BGOW_RUN_ID", "AAAAAAAAAAAAAAAAAAAAAA")
            put("BGOW_PLANNED_TEARDOWN", runStart.plus(Duration.ofDays(2)).toString())
            put("BGOW_STATUS_ROOT_NOT_AFTER", runStart.plus(Duration.ofDays(60)).toString())
            put("BGOW_WALLET_VERSION", "1.0.0-production-entrypoint")
            put("BGOW_WP_PORT", servicePort.toString())
            put("BGOW_WP_PUBLIC_H2_ENABLED", "true")
            put("BGOW_WP_PUBLIC_H2_BIND_HOST", "127.0.0.1")
            put("BGOW_WP_PUBLIC_H2_PORT", publicH2Port.toString())
            put("BGOW_WP_PUBLIC_H2_TLS_CERT_FILE", serverCertFile.toString())
            put("BGOW_WP_PUBLIC_H2_TLS_KEY_FILE", serverKeyFile.toString())
            put("BGOW_WP_INTERNAL_TLS_ENABLED", "true")
            put("BGOW_WP_INTERNAL_BIND_HOST", "127.0.0.1")
            put("BGOW_WP_INTERNAL_PORT", internalTlsPort.toString())
            put("BGOW_WP_INTERNAL_TLS_CERT_FILE", serverCertFile.toString())
            put("BGOW_WP_INTERNAL_TLS_KEY_FILE", serverKeyFile.toString())
            put("BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE", caFile.toString())
            put("BGOW_WP_JDBC_URL", "jdbc:postgresql://127.0.0.1:$unreachableDatabasePort/wallet_provider")
            put("BGOW_WP_DATABASE_USER", "wallet_provider")
            put("BGOW_WP_DATABASE_PASSWORD", "production-entrypoint")
            put("BGOW_WP_OPS_KEYS_URL", "http://127.0.0.1:${keyOperations.address.port}")
            put("BGOW_WP_OPS_KEYS_TOKEN", "production-entrypoint-token")
            put("BGOW_WP_SYNTHETIC_ADAPTER_PUBLIC_KEY_X509", standardBase64(p256().public.encoded))
            put("BGOW_WP_WIA_SIGNING_X5C", TestSigningMaterial.wiaLeaf)
            put("BGOW_WP_WIA_SIGNING_TRUST_ROOT", TestSigningMaterial.wiaRoot)
            put("BGOW_WP_KA_SIGNING_X5C", TestSigningMaterial.kaLeaf)
            put("BGOW_WP_KA_SIGNING_TRUST_ROOT", TestSigningMaterial.kaRoot)
            put("BGOW_WP_ISSUER_CALLBACK_SECRET", Encoding.base64Url(ByteArray(32) { 1 }))
            put("BGOW_WP_LIFECYCLE_RECEIPT_SECRET", Encoding.base64Url(ByteArray(32) { 2 }))
            put("BGOW_WP_LIFECYCLE_WORKLOAD_AUTHORIZATIONS", workloadAuthorization())
        }
    }.start()

    try {
        val client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .version(HttpClient.Version.HTTP_1_1)
            .build()
        val base = URI("http://127.0.0.1:$servicePort")
        val live = awaitStart(client, base, child, childLog)
        check(live.body() == "{\"status\":\"live\"}") { "unexpected liveness body: ${live.body()}" }
        check(child.isAlive && child.pid() != ProcessHandle.current().pid())

        // Zone 2 #7 + #4: When internal mTLS & public H2 are configured, cleartext CIO port MUST NOT serve internal or H2 cover routes!
        for (gatedPath in listOf(
            "/internal/v1/issuer-nonces",
            "/internal/v1/wia-ka-cleanups",
            "/internal/v1/poa/epoch-terminalization",
            "/proof-of-age/v1/AAAAAAAAAAAAAAAAAAAAAA/wallet-attestations",
        )) {
            val resp = client.send(
                HttpRequest.newBuilder(base.resolve(gatedPath)).timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString(),
            )
            check(resp.statusCode() == 404) {
                "cleartext CIO listener must return 404 for $gatedPath when TLS listeners are active, got ${resp.statusCode()}"
            }
        }

        // Zone 2 #4: Verify deployed MainKt ACTUALLY started WalletAttestationH2Server on BGOW_WP_PUBLIC_H2_PORT
        // enforcing TLS 1.3 ALPN h2 + 4 HTTP/2 pseudo-header order on live traffic!
        val cf = CertificateFactory.getInstance("X.509")
        val caCert = cf.generateCertificate(caDer.inputStream()) as X509Certificate
        val ts = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("ca", caCert) }
        val tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply { init(ts) }
        val clientSsl = javax.net.ssl.SSLContext.getInstance("TLSv1.3").apply { init(null, tmf.trustManagers, SecureRandom()) }
        val (h2Status, h2Body) = sendLiveH2WireProbe(
            clientSsl = clientSsl,
            port = publicH2Port,
            headers = listOf(
                ":method" to "POST",
                ":scheme" to "https",
                ":path" to "/proof-of-age/v1/AAAAAAAAAAAAAAAAAAAAAA/wallet-attestations",
                ":authority" to "wallet-provider.bg-open-wallet.test",
                "wallet-unit-authorization" to "invalid",
                "content-type" to "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
                "content-encoding" to "bgow-pad-v1",
                "accept-encoding" to "bgow-pad-v1",
                "content-length" to WALLET_ATTESTATION_BODY_BYTES.toString(),
                "cache-control" to "no-store",
            ),
            body = BgowPad.encode("{}".toByteArray(Charsets.UTF_8), WALLET_ATTESTATION_BODY_BYTES, SecureRandom()),
        )
        check(h2Status == 400 && h2Body.size == WALLET_ATTESTATION_BODY_BYTES) {
            "deployed WalletAttestationH2Server must enforce HTTP/2 pseudo-header order with padded 400, got $h2Status size=${h2Body.size}"
        }
        val decodedError = String(BgowPad.decode(h2Body, WALLET_ATTESTATION_BODY_BYTES), Charsets.UTF_8)
        check("WUA_WIA_WIRE_INVALID" in decodedError) { "unexpected H2 wire error: $decodedError" }

        val ready = client.send(
            HttpRequest.newBuilder(base.resolve("/readyz")).timeout(Duration.ofSeconds(10)).GET().build(),
            HttpResponse.BodyHandlers.ofString(),
        )
        check(ready.statusCode() == 503 && ready.body() == "{\"status\":\"not-ready\"}") {
            "unexpected readiness outcome: ${ready.statusCode()} ${ready.body()}"
        }
        check(keyProbes.get() >= 1) {
            "the started entrypoint never contacted the configured BGOW_WP_OPS_KEYS_URL"
        }
        println(
            "PROOF production-entrypoint+ZONE2-#4/#7 entrypoint=$ENTRYPOINT_CLASS process=separate-jvm " +
                "classpath=main-only-no-test-classes inputs=environment-only livez=${live.statusCode()} " +
                "readyz=${ready.statusCode()} public_h2_wire_order_status=$h2Status cleartext_gated=404 " +
                "ops_keys_probes=${keyProbes.get()} database=unreachable readiness=fail-closed",
        )
    } finally {
        if (child.isAlive) {
            child.destroy()
            if (!child.waitFor(5, TimeUnit.SECONDS)) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
        }
        keyOperations.stop(0)
        deleteTree(scratch)
    }
}

private fun awaitStart(
    client: HttpClient,
    base: URI,
    child: Process,
    childLog: Path,
): HttpResponse<String> {
    val request = HttpRequest.newBuilder(base.resolve("/livez")).timeout(Duration.ofSeconds(5)).GET().build()
    val deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos()
    while (System.nanoTime() < deadline) {
        if (!child.isAlive) break
        val response = runCatching { client.send(request, HttpResponse.BodyHandlers.ofString()) }.getOrNull()
        if (response != null && response.statusCode() == 200) return response
        Thread.sleep(50)
    }
    error(
        "production $ENTRYPOINT_CLASS did not serve its production port; alive=${child.isAlive} " +
            "log=${runCatching { Files.readString(childLog) }.getOrDefault("")}",
    )
}

private fun keyReadiness(exchange: HttpExchange, probes: AtomicInteger) {
    exchange.requestBody.use { it.readAllBytes() }
    probes.incrementAndGet()
    exchange.sendResponseHeaders(200, -1)
    exchange.close()
}

private fun workloadAuthorization(): String {
    val key = p256().public as ECPublicKey
    val x = Encoding.base64Url(coordinate(key.w.affineX.toByteArray()))
    val y = Encoding.base64Url(coordinate(key.w.affineY.toByteArray()))
    return listOf(
        "production-entrypoint-credential", "production-entrypoint-workload",
        WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE, "production-entrypoint-account",
        "production-entrypoint-unit", LifecycleWorkloadCapability.entries.joinToString(",") { it.name }, x, y,
    ).joinToString("|")
}

private fun coordinate(value: ByteArray): ByteArray {
    val trimmed = value.dropWhile { it == 0.toByte() }.toByteArray()
    check(trimmed.size <= 32)
    return ByteArray(32).also { trimmed.copyInto(it, 32 - trimmed.size) }
}

private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun standardBase64(value: ByteArray): String = Base64.getEncoder().encodeToString(value)

private fun ephemeralPort(): Int = ServerSocket(0).use { it.localPort }

private fun sendLiveH2WireProbe(
    clientSsl: javax.net.ssl.SSLContext,
    port: Int,
    headers: List<Pair<String, String>>,
    body: ByteArray,
): Pair<Int, ByteArray> {
    fun encodeNeverIndexed(entries: List<Pair<String, String>>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((name, value) in entries) {
            out.write(0x10)
            val nb = name.toByteArray(Charsets.US_ASCII)
            val vb = value.toByteArray(Charsets.US_ASCII)
            fun writeLen(len: Int) {
                if (len < 127) out.write(len) else {
                    out.write(127)
                    var rem = len - 127
                    while (rem >= 128) { out.write((rem and 0x7f) or 0x80); rem = rem ushr 7 }
                    out.write(rem)
                }
            }
            writeLen(nb.size); out.write(nb)
            writeLen(vb.size); out.write(vb)
        }
        return out.toByteArray()
    }
    fun writeFrame(out: java.io.OutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        out.write(byteArrayOf(
            ((payload.size ushr 16) and 0xff).toByte(),
            ((payload.size ushr 8) and 0xff).toByte(),
            (payload.size and 0xff).toByte(),
            type.toByte(), flags.toByte(),
            ((stream ushr 24) and 0x7f).toByte(), ((stream ushr 16) and 0xff).toByte(),
            ((stream ushr 8) and 0xff).toByte(), (stream and 0xff).toByte(),
        ))
        out.write(payload)
    }
    (clientSsl.socketFactory.createSocket("127.0.0.1", port) as javax.net.ssl.SSLSocket).use { tls ->
        tls.enabledProtocols = arrayOf("TLSv1.3")
        tls.sslParameters = tls.sslParameters.apply { applicationProtocols = arrayOf("h2") }
        tls.soTimeout = 15_000
        tls.startHandshake()
        check(tls.applicationProtocol == "h2") { "expected ALPN h2 on deployed WalletAttestationH2Server" }
        val out = java.io.BufferedOutputStream(tls.getOutputStream())
        val inp = java.io.BufferedInputStream(tls.getInputStream())
        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
        writeFrame(out, 4, 0, 0, byteArrayOf(0, 1, 0, 0, 0, 0))
        writeFrame(out, 1, 4, 1, encodeNeverIndexed(headers))
        var off = 0
        while (off < body.size) {
            val chunk = minOf(16_384, body.size - off)
            val end = off + chunk == body.size
            writeFrame(out, 0, if (end) 1 else 0, 1, body.copyOfRange(off, off + chunk))
            off += chunk
        }
        out.flush()
        var respStatus = -1
        val respBody = java.io.ByteArrayOutputStream()
        while (true) {
            val hdr = ByteArray(9)
            var r = 0
            while (r < 9) { val n = inp.read(hdr, r, 9 - r); check(n >= 0); r += n }
            val len = ((hdr[0].toInt() and 0xff) shl 16) or ((hdr[1].toInt() and 0xff) shl 8) or (hdr[2].toInt() and 0xff)
            val type = hdr[3].toInt() and 0xff
            val flags = hdr[4].toInt() and 0xff
            val payload = ByteArray(len)
            var pr = 0
            while (pr < len) { val n = inp.read(payload, pr, len - pr); check(n >= 0); pr += n }
            when (type) {
                4 -> if (flags and 1 == 0) { writeFrame(out, 4, 1, 0, ByteArray(0)); out.flush() }
                1 -> {
                    val txt = String(payload, Charsets.US_ASCII)
                    val idx = txt.indexOf(":status")
                    check(idx >= 0)
                    respStatus = txt.substring(idx + 8, idx + 11).toInt()
                }
                0 -> {
                    respBody.write(payload)
                    if (flags and 1 != 0) return respStatus to respBody.toByteArray()
                }
            }
        }
    }
}

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
