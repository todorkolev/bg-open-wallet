package bg.openwallet.pidprovider

import java.io.File
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.sql.DriverManager
import java.security.KeyPair
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.TimeUnit

private const val ENTRYPOINT_CLASS = "bg.openwallet.pidprovider.MainKt"

/** The `@Bean` producers `PidProviderApplication` declares, plus the classes its scan contributes. */
private val PRODUCTION_BEANS = listOf(
    "clock", "connectionFactory", "pidStateStore", "pidIssuanceService", "teardownWorker", "jwks",
    "pidController", "pidFailureAdvice",
)

/** The one production producer that contacts the database; declared last in `PidProviderApplication`. */
private const val DATABASE_BEAN = "migrations"

/**
 * Runs the deployed PID provider entrypoint the way `:svc-pid:bootRun` runs it — a separate JVM on
 * main classes and main resources only, every input taken from the process environment — and
 * records exactly how far the production composition gets.
 *
 * The hazard this removes rather than guards is that `PidProviderApplication` could not be parsed
 * at all: Kotlin classes and `@Bean` methods are final, no `allopen`/`kotlin-spring` plugin is
 * applied, and the `@Configuration` default `proxyBeanMethods = true` requires a CGLIB subclass, so
 * every start aborted in `ConfigurationClassPostProcessor` with "may not be final" before a single
 * bean existed. `Main.kt` now declares lite mode, so there is no subclass to create. This probe
 * fails if that regresses.
 *
 * The sealed test runtime starts the pinned PostgreSQL distribution on loopback first. The deployed
 * composition therefore runs its real migration bean, finishes refresh, binds its real WebFlux
 * server, and answers a production metadata route. No production bean, profile or initializer is
 * replaced. A removed producer is absent from Spring's own creation record and fails this test.
 */
internal fun testProductionCompositionStartup() {
    val mainClasspath = requireNotNull(System.getProperty("bgow.pid-provider.main-classpath")) {
        "bgow.pid-provider.main-classpath is required"
    }
    check(mainClasspath.split(File.pathSeparator).none { it.endsWith("/classes/test") }) {
        "production composition probe accidentally included test classes"
    }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.pid-provider.test-scratch")) {
        "bgow.pid-provider.test-scratch is required"
    })
    deleteTree(scratch)
    Files.createDirectories(scratch)
    val servicePort = ephemeralPort()
    val database = EmbeddedPostgres.current()
    val childLog = scratch.resolve("main.log")
    val javaScratch = scratch.resolve("java-tmp")
    val nettyScratch = scratch.resolve("netty")
    Files.createDirectories(javaScratch)
    Files.createDirectories(nettyScratch)
    val command = mutableListOf(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "-Djava.io.tmpdir=$javaScratch",
        "-Dio.netty.native.workdir=$nettyScratch",
    )
    command += listOf(
        "-cp", mainClasspath, ENTRYPOINT_CLASS,
        "--server.port=$servicePort",
        "--spring.main.banner-mode=off",
        // Spring's own record of which singletons the container built, in creation order.
        "--logging.level.org.springframework.beans.factory.support.DefaultListableBeanFactory=DEBUG",
    )
    val callbackSecret = ByteArray(32) { (it + 7).toByte() }
    val recordedNonces = java.util.concurrent.CopyOnWriteArrayList<String>()
    val tlsDir = scratch.resolve("internal-tls").also(Files::createDirectories)
    val certNow = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val caKey = ecKey()
    val caCert = issueInternalTestCert(certNow, "CN=BGOW Prod Comp CA", caKey.public, "CN=BGOW Prod Comp CA", caKey.private, java.math.BigInteger.ONE, isCa = true)
    val serverKey = ecKey()
    val serverCert = issueInternalTestCert(certNow, "CN=wallet-provider-internal", serverKey.public, "CN=BGOW Prod Comp CA", caKey.private, java.math.BigInteger.TWO, isCa = false, loopbackSan = true)
    val clientKey = ecKey()
    val clientCert = issueInternalTestCert(
        certNow, "CN=svc-pid-client", clientKey.public, "CN=BGOW Prod Comp CA", caKey.private, java.math.BigInteger.valueOf(3),
        isCa = false, spiffeUri = "spiffe://bg-open-wallet.test/pid-provider",
    )
    val caFile = tlsDir.resolve("ca.pem").also { Files.writeString(it, pemEncode("CERTIFICATE", caCert.encoded)) }
    val serverCertFile = tlsDir.resolve("server.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", serverCert.encoded)) }
    val serverKeyFile = tlsDir.resolve("server.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", serverKey.private.encoded)) }
    val clientCertFile = tlsDir.resolve("client.crt").also { Files.writeString(it, pemEncode("CERTIFICATE", clientCert.encoded)) }
    val clientKeyFile = tlsDir.resolve("client.key").also { Files.writeString(it, pemEncode("PRIVATE KEY", clientKey.private.encoded)) }
    val serverSsl = bg.openwallet.walletprovider.loadServerMtlsSslContext(serverCertFile, serverKeyFile, caFile)
    val wpCallbackServer = com.sun.net.httpserver.HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : com.sun.net.httpserver.HttpsConfigurator(serverSsl) {
            override fun configure(params: com.sun.net.httpserver.HttpsParameters) {
                params.setSSLParameters(serverSsl.defaultSSLParameters.apply {
                    protocols = arrayOf("TLSv1.3")
                    needClientAuth = true
                })
            }
        }
        createContext("/internal/v1/issuer-nonces") { exchange ->
            exchange.use {
                val body = exchange.requestBody.readAllBytes()
                val ts = exchange.requestHeaders.getFirst("X-BGOW-Issuer-Timestamp")
                val sig = exchange.requestHeaders.getFirst("X-BGOW-Issuer-Signature")
                val mac = javax.crypto.Mac.getInstance("HmacSHA256").run {
                    init(javax.crypto.spec.SecretKeySpec(callbackSecret, "HmacSHA256"))
                    Base64.getUrlEncoder().withoutPadding().encodeToString(doFinal("$ts.".toByteArray(Charsets.US_ASCII) + body))
                }
                val parsed = JSON.readTree(body)
                if (sig != mac || parsed["pid_nonce"] == null) {
                    exchange.sendResponseHeaders(401, -1)
                } else {
                    recordedNonces += parsed["pid_nonce"].asString()
                    val reply = "{\"receipt_id\":\"ok\",\"expires_at\":\"${parsed["expires_at"].asString()}\"}"
                        .toByteArray(Charsets.UTF_8)
                    exchange.responseHeaders.add("Content-Type", "application/json")
                    exchange.sendResponseHeaders(200, reply.size.toLong())
                    exchange.responseBody.use { it.write(reply) }
                }
            }
        }
        start()
    }
    val environment = productionEnvironment(
        database, scratch,
        wpInternalBaseUrl = "https://127.0.0.1:${wpCallbackServer.address.port}",
        wpCallbackSecret = callbackSecret,
    ) + mapOf(
        ENV_INTERNAL_TLS_CA_FILE to caFile.toString(),
        ENV_INTERNAL_TLS_CERT_FILE to clientCertFile.toString(),
        ENV_INTERNAL_TLS_KEY_FILE to clientKeyFile.toString(),
    )
    fun start(log: Path, env: Map<String, String>) = ProcessBuilder(command).redirectErrorStream(true)
        .redirectOutput(log.toFile()).also { builder -> builder.environment().apply { clear(); putAll(env) } }.start()
    val missingCallbackLog = scratch.resolve("missing-wp-callback.log")
    val missingCallback = start(missingCallbackLog, environment - "BGOW_WP_INTERNAL_BASE_URL")
    try {
        check(missingCallback.waitFor(30, TimeUnit.SECONDS) && missingCallback.exitValue() != 0 && !portAccepts(servicePort))
        check("BGOW_WP_INTERNAL_BASE_URL" in Files.readString(missingCallbackLog)) {
            "production entrypoint must fail closed without BGOW_WP_INTERNAL_BASE_URL: ${Files.readString(missingCallbackLog)}"
        }
    } finally {
        if (missingCallback.isAlive) missingCallback.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
    }
    val cleartextCallbackLog = scratch.resolve("cleartext-wp-callback.log")
    val cleartextCallback = start(
        cleartextCallbackLog,
        environment + ("BGOW_WP_INTERNAL_BASE_URL" to "http://127.0.0.1:${wpCallbackServer.address.port}"),
    )
    try {
        check(cleartextCallback.waitFor(30, TimeUnit.SECONDS) && cleartextCallback.exitValue() != 0 && !portAccepts(servicePort))
        check("HTTPS" in Files.readString(cleartextCallbackLog)) {
            "production entrypoint must reject cleartext http:// BGOW_WP_INTERNAL_BASE_URL: ${Files.readString(cleartextCallbackLog)}"
        }
    } finally {
        if (cleartextCallback.isAlive) cleartextCallback.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
    }
    val invalidLog = scratch.resolve("invalid-teardown.log")
    val invalid = start(invalidLog, environment + ("BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT" to
        environment.getValue("BGOW_PLANNED_TEARDOWN")))
    try {
        check(invalid.waitFor(30, TimeUnit.SECONDS) && invalid.exitValue() != 0 && !portAccepts(servicePort))
        check("must be 31 days after BGOW_PLANNED_TEARDOWN" in Files.readString(invalidLog))
    } finally {
        if (invalid.isAlive) invalid.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
    }
    val child = start(childLog, environment)
    try {
        val deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos()
        while (!portAccepts(servicePort) && child.isAlive && System.nanoTime() < deadline) Thread.sleep(100)
        val observedHttpServerStarted = child.isAlive && portAccepts(servicePort)
        check(observedHttpServerStarted) {
            "production $ENTRYPOINT_CLASS did not bind HTTP: ${Files.readString(childLog)}"
        }
        val response = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build().use { client ->
            fun call(path: String, method: String = "GET", source: String? = null) = client.send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:$servicePort$path")).timeout(Duration.ofSeconds(10))
                    .method(method, HttpRequest.BodyPublishers.noBody())
                    .also { if (source != null) it.header("X-Forwarded-For", source) }.build(), HttpResponse.BodyHandlers.ofString(),
            )
            val health = call("/health")
            check(health.statusCode() == 200 && health.headers().firstValue("Cache-Control").orElse("") == "no-store")
            val metadata = call("/.well-known/oauth-authorization-server")
            val document = JSON.readTree(metadata.body())
            check(metadata.statusCode() == 200 && document["issuer"].asString() == "https://pid.bg-open-wallet.test")
            val jwksPath = URI(document["jwks_uri"].asString()).path
            val jwks = call(jwksPath)
            val keys = JSON.readTree(jwks.body())["keys"]
            check(jwks.statusCode() == 200 && keys.size() == 1 && keys[0]["alg"].asString() == "ES256")
            check(keys[0].propertyNames().toSet() == setOf("alg", "use", "kid", "kty", "crv", "x", "y"))
            check(call("/oauth/foreign-run/jwks.json").statusCode() == 400)
            val issuer = call("/.well-known/openid-credential-issuer")
            val noncePath = URI(JSON.readTree(issuer.body())["nonce_endpoint"].asString()).path
            val nonce = call(noncePath, "POST", "192.0.2.5")
            check(nonce.statusCode() == 200 && nonce.headers().firstValue("Cache-Control").orElse("") == "no-store")
            val nonceValue = JSON.readTree(nonce.body())["c_nonce"].asString()
            check(nonceValue in recordedNonces) { "production PID nonce must be handed off to SVC-WP before returning to client" }
            DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
                connection.prepareStatement("SELECT source_ip FROM pid_issuer_nonce WHERE nonce=?").use {
                    it.setString(1, nonceValue)
                    it.executeQuery().use { rows -> check(rows.next() && rows.getString(1) == "192.0.2.5") }
                }
            }
            issuer
        }
        check(response.statusCode() == 200 && "credential_issuer" in response.body()) {
            "production metadata route was not served: status=${response.statusCode()} body=${response.body()}"
        }
        val log = Files.readString(childLog)
        val observedEntrypoint = listOf(ENTRYPOINT_CLASS, "MainKt").singleOrNull {
            "Starting $it" in log && "Started $it" in log
        } ?: error("the production entrypoint did not complete startup: $log")
        val startedMarker = "Started $observedEntrypoint"
        val observedStartedMarker = log.lineSequence().first { startedMarker in it }.let { line ->
            line.substring(line.indexOf(startedMarker), line.indexOf(startedMarker) + startedMarker.length)
        }
        val observedContextState = observedStartedMarker.substringBefore(' ').lowercase()
        check(observedContextState == "started")

        check("may not be final" !in log && "BeanDefinitionParsingException" !in log) {
            "PidProviderApplication is no longer parseable as a configuration class: $log"
        }

        val created = createdSingletons(log)
        val missing = PRODUCTION_BEANS.filterNot(created::contains)
        check(missing.isEmpty()) { "the production composition never built $missing; built=$created log=$log" }
        check(DATABASE_BEAN in created) { "the production composition never reached $DATABASE_BEAN; built=$created" }
        val observedProductionBeans = created.filter { it in PRODUCTION_BEANS || it == DATABASE_BEAN }.distinct()
        val observedRoot = created.single { it == "pidProviderApplication" }
        val observedIssuance = created.single { it == "pidIssuanceService" }
        val observedHttpBeans = created.filter { it == "pidController" || it == "pidFailureAdvice" }
        val observedDatabaseBean = created.single { it == DATABASE_BEAN }
        check(observedHttpBeans.size == 2)
        productionCompositionObservation = ProductionCompositionObservation(
            observedEntrypoint, observedContextState, observedRoot, observedIssuance, observedHttpBeans,
            observedProductionBeans, response.statusCode(),
        )

        val expectedProofTokens = listOf(
            "entrypoint" to observedEntrypoint,
            "configuration_root" to observedRoot,
            "context_state" to observedContextState,
            "production_beans_built" to observedProductionBeans,
            "database_bean" to observedDatabaseBean,
            "http_server_started" to observedHttpServerStarted,
            "http_status" to response.statusCode(),
        )
        printVerifiedProof(
            "production-composition-startup",
            expectedProofTokens,
            listOf(
                "entrypoint" to observedEntrypoint,
                "configuration_root" to observedRoot,
                "context_state" to observedContextState,
                "production_beans_built" to observedProductionBeans,
                "database_bean" to observedDatabaseBean,
                "http_server_started" to observedHttpServerStarted,
                "http_status" to response.statusCode(),
            ),
        )
    } finally {
        wpCallbackServer.stop(0)
        if (child.isAlive) {
            child.destroy()
            if (!child.waitFor(5, TimeUnit.SECONDS)) child.destroyForcibly().also { it.waitFor(5, TimeUnit.SECONDS) }
        }
        deleteTree(scratch)
    }
}

internal data class ProductionCompositionObservation(
    val entrypoint: String,
    val contextState: String,
    val compositionRoot: String,
    val issuanceBean: String,
    val httpBeans: List<String>,
    val productionBeans: List<String>,
    val httpStatus: Int,
)

private var productionCompositionObservation: ProductionCompositionObservation? = null

internal fun observedProductionComposition(): ProductionCompositionObservation =
    productionCompositionObservation ?: run { testProductionCompositionStartup(); checkNotNull(productionCompositionObservation) }

/**
 * Keeps a proof line honest after its observations have passed their behavioural checks. The two
 * lists are deliberately assembled independently: replacing any or every emitted value with a
 * decoy must fail before false evidence can be printed.
 */
internal fun printVerifiedProof(
    name: String,
    expected: List<Pair<String, Any?>>,
    emitted: List<Pair<String, Any?>>,
) {
    check(emitted == expected) { "proof line $name does not match its observations: expected=$expected emitted=$emitted" }
    println("PROOF $name " + emitted.joinToString(" ") { (token, value) -> "$token=$value" })
}

/** Singleton bean names in the order the container created them, read from Spring's own log. */
private fun createdSingletons(log: String): List<String> {
    val marker = "Creating shared instance of singleton bean '"
    return log.lineSequence().filter { marker in it }
        .map { it.substringAfter(marker).substringBefore('\'') }.toList()
}

/** The part of the log from the first Spring failure report onwards. */
/**
 * A complete deployed configuration for the PID provider. Every value is produced here and passed
 * only through the child process environment, so the composition parses its own inputs exactly as
 * it does in production; nothing is injected into the child.
 */
private fun productionEnvironment(
    database: EmbeddedPostgres,
    scratch: Path,
    wpInternalBaseUrl: String,
    wpCallbackSecret: ByteArray,
): Map<String, String> {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val signer = certificates(now)
    val walletRoot = attestationCertificates(now)
    val ka = attestationCertificates(now, walletRoot, "KA")
    val wiaStatus = attestationCertificates(now, label = "WIA Status")
    val kaStatus = attestationCertificates(now, wiaStatus, "KA Status")
    val runId = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { (it + 3).toByte() })
    val sdIssuer = attestationCertificates(now)
    val receipt = ecKey()
    val poaGrant = ecKey()
    val poaAccessToken = ecKey()
    val cleanupAuthority = ecKey()
    val consentAuthority = ecKey()
    val unitInvalidationAuthority = ecKey()
    return buildMap {
        put("BGOW_RUN_ID", runId)
        put("BGOW_WALLET_VERSION", "1.0.0-production-composition")
        put("BGOW_PLANNED_TEARDOWN", signer.teardown.toString())
        put("BGOW_PID_R2DBC_URL", database.r2dbcUrl)
        put("BGOW_PID_JDBC_URL", database.jdbcUrl)
        put("BGOW_PID_DATABASE_USER", database.user)
        put("BGOW_PID_DATABASE_PASSWORD", database.password)
        put("BGOW_PID_TRUSTED_PROXY_IP", "127.0.0.1")
        put("SERVER_FORWARD_HEADERS_STRATEGY", "framework")
        put("BGOW_PID_SAGA_ENCRYPTION_KEY_BASE64", der(ByteArray(32) { 31 }))
        put("BGOW_PID_WALLET_ROOT_PUBLIC_KEY_X509", spki(walletRoot.rootKey))
        put("BGOW_PID_WALLET_ROOT_CERTIFICATE_DER", der(walletRoot.root.encoded))
        put("BGOW_PID_WIA_SIGNER_SPKIS", spki(walletRoot.leafKey))
        put("BGOW_PID_KA_SIGNER_SPKIS", spki(ka.leafKey))
        put("BGOW_PID_STATUS_ROOT_CERTIFICATE_DER", der(wiaStatus.root.encoded))
        put("BGOW_PID_WIA_STATUS_SIGNER_SPKIS", spki(wiaStatus.leafKey))
        put("BGOW_PID_KA_STATUS_SIGNER_SPKIS", spki(kaStatus.leafKey))
        val wiaUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, runId, "list-1")
        val kaUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, runId, "list-1")
        put("BGOW_PID_WIA_STATUS_PROJECTION_FILE", Files.writeString(scratch.resolve("wia-status.jwt"),
            signedAttestationStatusProjection(AttestationSignerRole.WIA, wiaStatus, runId, wiaUri, now)).toString())
        put("BGOW_PID_KA_STATUS_PROJECTION_FILE", Files.writeString(scratch.resolve("ka-status.jwt"),
            signedAttestationStatusProjection(AttestationSignerRole.KA, kaStatus, runId, kaUri, now)).toString())
        putAll(keyMaterial("BGOW_PID_RECEIPT", receipt))
        putAll(keyMaterial("BGOW_PID_POA_GRANT", poaGrant))
        putAll(keyMaterial("BGOW_PID_POA_ACCESS_TOKEN", poaAccessToken))
        putAll(keyMaterial("BGOW_PID_SD_JWT", sdIssuer.leafKey))
        put("BGOW_PID_SD_JWT_SIGNER_KEY_VERSION", deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, sdIssuer.leafKey.public))
        put("BGOW_PID_SD_JWT_CERTIFICATE_CHAIN_DER", der(sdIssuer.leaf.encoded))
        putAll(keyMaterial("BGOW_PID_DOCUMENT_SIGNER", signer.material.keyPair))
        put("BGOW_PID_DOCUMENT_SIGNER_KEY_VERSION", signer.material.keyVersionId)
        put("BGOW_PID_DOCUMENT_SIGNER_ACTIVATED_AT", signer.activation.toString())
        put("BGOW_PID_DOCUMENT_SIGNER_CERTIFICATE_DER", der(signer.ds.encoded))
        put("BGOW_PID_IACA_CERTIFICATE_DER", der(signer.iaca.encoded))
        put("BGOW_PID_DOCUMENT_SIGNER_CRL_DER", der(signer.crl.encoded))
        put("BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT", signer.teardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS).toString())
        put("BGOW_PID_WIA_STATUS_INDEX", "7")
        put("BGOW_PID_KA_STATUS_INDEX", "11")
        put("BGOW_PID_WALLET_CLEANUP_AUTHORITY_PUBLIC_KEY_X509", spki(cleanupAuthority))
        put("BGOW_PID_POA_CONSENT_AUTHORITY_PUBLIC_KEY_X509", spki(consentAuthority))
        put("BGOW_PID_UNIT_INVALIDATION_AUTHORITY_PUBLIC_KEY_X509", spki(unitInvalidationAuthority))
        put("BGOW_WP_INTERNAL_BASE_URL", wpInternalBaseUrl)
        put("BGOW_WP_ISSUER_CALLBACK_SECRET", Base64.getUrlEncoder().withoutPadding().encodeToString(wpCallbackSecret))
    }
}

private fun keyMaterial(prefix: String, key: KeyPair): Map<String, String> = mapOf(
    "${prefix}_PUBLIC_KEY_X509" to spki(key),
    "${prefix}_PRIVATE_KEY_PKCS8" to der(key.private.encoded),
)

private fun spki(key: KeyPair): String = der(key.public.encoded)

private fun der(value: ByteArray): String = Base64.getEncoder().encodeToString(value)

private fun ephemeralPort(): Int = ServerSocket(0).use { it.localPort }

private fun portAccepts(port: Int): Boolean = try {
    Socket().use {
        it.connect(InetSocketAddress("127.0.0.1", port), Duration.ofSeconds(2).toMillis().toInt())
        true
    }
} catch (_: ConnectException) {
    false
}

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
