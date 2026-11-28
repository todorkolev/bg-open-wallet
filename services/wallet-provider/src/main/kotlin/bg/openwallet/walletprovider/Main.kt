package bg.openwallet.walletprovider

import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopping
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class HttpKeyOperations(
    private val baseUri: URI,
    private val bearerToken: String,
    private val client: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build(),
) : KeyOperations {
    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        val requestBody = Json.objectOf(
            "algorithm" to Json.quote("ES256"),
            "logical_key_id" to Json.quote(logicalKeyId),
            "signing_input" to Json.quote(Encoding.base64Url(signingInput)),
        )
        val request = HttpRequest.newBuilder(baseUri.resolve("/v1/sign"))
            .timeout(Duration.ofSeconds(3))
            .header("Authorization", "Bearer $bearerToken")
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        if (response.statusCode() != 200) throw WalletProviderException("WUA_SIGNING_FAILED")
        val body = Json.parse(response.body()) as? JsonValue.Object ?: throw WalletProviderException("WUA_SIGNING_FAILED")
        return Encoding.decodeBase64Url(body.string("signature"))
    }

    override fun ready(): Boolean = try {
        val request = HttpRequest.newBuilder(baseUri.resolve("/readyz")).timeout(Duration.ofSeconds(2)).GET().build()
        client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() == 200
    } catch (_: Exception) {
        false
    }
}

class HttpSyntheticNotificationSink(
    private val client: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build(),
) : SyntheticNotificationSink {
    override val endpoint: URI = WalletLifecycleService.SYNTHETIC_MAILBOX_ENDPOINT
    override val boundary: String = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY

    override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
        val body = Json.objectOf(
            "destination" to Json.quote(destination),
            "one_time_reference" to Json.quote(oneTimeReference),
            "template" to Json.quote(template),
        )
        val request = HttpRequest.newBuilder(endpoint.resolve("/v1/messages"))
            .timeout(Duration.ofSeconds(3))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
            .build()
        val status = client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode()
        return status == 200 || status == 202
    }
}

class LifecycleNotificationWorker internal constructor(
    private val lifecycle: WalletLifecycleService,
    private val sink: SyntheticNotificationSink,
    private val pollInterval: Duration = Duration.ofSeconds(1),
) : AutoCloseable {
    private val started = AtomicBoolean()
    private val executor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { operation ->
        Thread(operation, "wallet-provider-notification-worker").apply { isDaemon = true }
    }

    fun install(application: Application) {
        check(started.compareAndSet(false, true))
        executor.scheduleWithFixedDelay(
            {
                runCatching {
                    lifecycle.queuedNotificationCommandIds().forEach { lifecycle.deliverNotification(it, sink) }
                }
            },
            0,
            pollInterval.toMillis(),
            TimeUnit.MILLISECONDS,
        )
        application.monitor.subscribe(ApplicationStopping) { close() }
    }

    override fun close() {
        executor.shutdownNow()
        executor.awaitTermination(2, TimeUnit.SECONDS)
    }
}

internal fun Application.walletProviderMainApplication(
    service: WalletProviderService,
    lifecycle: WalletLifecycleService,
    notificationSink: SyntheticNotificationSink,
    notificationPollInterval: Duration = Duration.ofSeconds(1),
    trustedProxyCidrs: List<String> = emptyList(),
) {
    walletProviderApi(
        service,
        lifecycle,
        LifecycleNotificationWorker(lifecycle, notificationSink, notificationPollInterval),
        trustedProxyCidrs,
    )
}

internal fun parseLifecycleWorkloadAuthorizations(value: String): Set<LifecycleWorkloadAuthorization> =
    value.split(';').filter(String::isNotBlank).mapTo(linkedSetOf()) { encoded ->
        val fields = encoded.split('|')
        require(fields.size == 8) { "invalid lifecycle workload authorization" }
        LifecycleWorkloadAuthorization(
            credentialId = fields[0],
            workloadId = fields[1],
            audience = fields[2],
            accountHandle = fields[3],
            unitHandle = fields[4],
            capabilities = fields[5].split(',').filter(String::isNotBlank)
                .mapTo(linkedSetOf(), LifecycleWorkloadCapability::valueOf),
            publicKey = P256PublicJwk(fields[6], fields[7]),
        )
    }.also { require(it.isNotEmpty()) { "lifecycle workload authorizations are empty" } }

internal fun verifierWalletProvisioning(environment: Map<String, String>, overlay: String?): VerifierWalletProvisioning? {
    if (overlay != FULL_EXECUTION_OVERLAY) return null
    val fixtures = environment["BGOW_WP_VERIFIER_READER_FIXTURES"] ?: return null
    fun required(name: String) = requireNotNull(environment[name]?.takeIf(String::isNotBlank)) { "Missing $name" }
    val readerRoot = required("BGOW_WP_VERIFIER_READER_ROOT")
    val readers = linkedMapOf<String, SignerBinding>()
    for (fixture in fixtures.split(';')) {
        val fields = fixture.split('|', limit = 2)
        require(fields.size == 2 && fields[0] !in readers) { "Invalid verifier reader fixture" }
        readers[fields[0]] = SignerBinding("reader-auth-fixture", fields[1].split(','), readerRoot)
    }
    return VerifierWalletProvisioning(
        required("BGOW_WP_VERIFIER_FIXTURE_RUN_ID"),
        SignerBinding(
            "wp-verifier-status-signer",
            required("BGOW_WP_VERIFIER_STATUS_X5C").split(','),
            required("BGOW_WP_VERIFIER_STATUS_ROOT"),
        ),
        readers,
    )
}

internal fun hardwareAttestationVerifier(environment: Map<String, String>): HardwareDeviceEvidenceVerifier? {
    if (environment["BGOW_WP_HARDWARE_ATTESTATION_ENABLED"] != "true") return null
    fun required(name: String) = requireNotNull(environment[name]?.takeIf(String::isNotBlank)) { "Missing $name" }
    fun values(name: String) = required(name).split(',').map(String::trim).also { entries ->
        require(entries.none(String::isEmpty)) { "Empty value in $name" }
    }
    fun roots(name: String): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return values(name).map { value ->
            val der = decodeAttestationBase64(value, maxBytes = 16 * 1024)
            val certificate = factory.generateCertificate(der.inputStream()) as X509Certificate
            require(certificate.encoded.contentEquals(der)) { "$name must contain DER certificates" }
            certificate
        }
    }
    val appleEnvironments = if (environment["BGOW_WP_APPLE_APP_ATTEST_ALLOW_DEVELOPMENT"] == "true") {
        AppleAppAttestEnvironment.entries.toSet()
    } else setOf(AppleAppAttestEnvironment.PRODUCTION)
    return HardwareDeviceEvidenceVerifier(
        android = AndroidKeyAttestationVerifier(
            roots("BGOW_WP_ANDROID_ATTESTATION_TRUST_ROOTS"),
            expectedPackageNames = values("BGOW_WP_ANDROID_ATTESTATION_PACKAGE_NAMES").toSet(),
            expectedSignatureDigestsSha256 = values("BGOW_WP_ANDROID_ATTESTATION_SIGNING_CERT_SHA256").map {
                HexFormat.of().parseHex(it)
            }.toSet(),
        ),
        apple = AppleAppAttestVerifier(
            roots("BGOW_WP_APPLE_APP_ATTEST_TRUST_ROOTS"), required("BGOW_WP_APPLE_APP_ATTEST_APP_ID"), appleEnvironments,
        ),
    )
}

fun main() {
    val environment = System.getenv()
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")

    val clock = Clock.systemUTC()
    val jdbcUrl = required("BGOW_WP_JDBC_URL")
    val databaseUser = required("BGOW_WP_DATABASE_USER")
    val databasePassword = required("BGOW_WP_DATABASE_PASSWORD")
    val lifecycleStore = JdbcLifecycleStore(jdbcUrl, databaseUser, databasePassword, clock)
    val executionOverlay = environment["BGOW_EXECUTION_OVERLAY"]
    val repository = JdbcWalletRepository(
        jdbcUrl, databaseUser, databasePassword, lifecycleStore = lifecycleStore,
        fullSelfCareEnabled = executionOverlay == FULL_EXECUTION_OVERLAY,
    )
    val keyOperations = HttpKeyOperations(URI(required("BGOW_WP_OPS_KEYS_URL")), required("BGOW_WP_OPS_KEYS_TOKEN"))
    val adapterKey = publicKeyFromX509(Base64.getDecoder().decode(required("BGOW_WP_SYNTHETIC_ADAPTER_PUBLIC_KEY_X509")))
    val config = WalletProviderConfig(
        profileId = "onboarding-synthetic-v1",
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
        runId = required("BGOW_RUN_ID"),
        plannedTeardown = Instant.parse(required("BGOW_PLANNED_TEARDOWN")),
        statusRootNotAfter = Instant.parse(required("BGOW_STATUS_ROOT_NOT_AFTER")),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/${required("BGOW_RUN_ID")}/active",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/${required("BGOW_RUN_ID")}/active",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = required("BGOW_WALLET_VERSION"),
        walletLink = "https://wallet.bg-open-wallet.test/info",
        wiaSigner = SignerBinding(
            "wp-wia-signer", required("BGOW_WP_WIA_SIGNING_X5C").split(',').filter(String::isNotBlank),
            required("BGOW_WP_WIA_SIGNING_TRUST_ROOT"),
        ),
        kaSigner = SignerBinding(
            "wp-ka-signer", required("BGOW_WP_KA_SIGNING_X5C").split(',').filter(String::isNotBlank),
            required("BGOW_WP_KA_SIGNING_TRUST_ROOT"),
        ),
        cleanupSigner = SignerBinding(
            "wp-wia-signer", required("BGOW_WP_WIA_SIGNING_X5C").split(',').filter(String::isNotBlank),
            required("BGOW_WP_WIA_SIGNING_TRUST_ROOT"),
        ),
        expectedIssuers = mapOf(
            IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = Encoding.decodeBase64Url(required("BGOW_WP_ISSUER_CALLBACK_SECRET")),
        executionOverlay = executionOverlay,
        verifierWalletProvisioning = verifierWalletProvisioning(environment, executionOverlay),
        pidCleanupWorkloadKey = environment["BGOW_WP_PID_CLEANUP_PUBLIC_KEY_X509"]?.let {
            publicKeyFromX509(Base64.getDecoder().decode(it))
        },
    )
    val lifecycle = WalletLifecycleService(
        clock, lifecycleStore,
        LifecycleReceiptAuthenticator(
            Encoding.decodeBase64Url(required("BGOW_WP_LIFECYCLE_RECEIPT_SECRET")),
        ),
        workloadAuthorizations = parseLifecycleWorkloadAuthorizations(
            required("BGOW_WP_LIFECYCLE_WORKLOAD_AUTHORIZATIONS"),
        ),
    )
    val statusLayout = WalletStatusLayout(
        Path.of(environment["BGOW_WP_STATUS_LAYOUT_DIR"] ?: "wallet-status"), repository::assignedStatusIndices,
    )
    val service = WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(adapterKey),
        keyOperations,
        config,
        clock,
        lifecycle = lifecycle,
        statusCandidates = statusLayout,
        hardwareDeviceEvidenceVerifier = hardwareAttestationVerifier(environment),
    )
    val port = environment["BGOW_WP_PORT"]?.toIntOrNull() ?: 8080
    val trustedProxyCidrs = environment["BGOW_SELFCARE_TRUSTED_PROXY_CIDRS"].orEmpty()
        .split(',').map(String::trim).filter(String::isNotEmpty)
    embeddedServer(CIO, port = port, host = "0.0.0.0") {
        walletProviderMainApplication(service, lifecycle, HttpSyntheticNotificationSink(), trustedProxyCidrs = trustedProxyCidrs)
    }.start(wait = true)
}
