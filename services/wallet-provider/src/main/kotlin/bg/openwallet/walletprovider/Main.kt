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
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class HttpKeyOperations(
    private val baseUri: URI,
    private val bearerToken: String,
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(2))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build(),
) : KeyOperations {
    init {
        require(
            baseUri.scheme in setOf("http", "https") &&
                hasValidUriAuthority(baseUri) &&
                baseUri.rawQuery == null &&
                baseUri.rawFragment == null,
        ) { "BGOW_WP_OPS_KEYS_URL must be an HTTP(S) URI with a valid host and port" }
    }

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
        val response = try {
            client.send(
                request,
                HttpResponse.BodyHandler {
                    HttpResponse.BodySubscribers.limiting(HttpResponse.BodySubscribers.ofByteArray(), 16_384L)
                },
            )
        } catch (_: Exception) {
            throw WalletProviderException("WUA_SIGNING_FAILED")
        }
        if (response.statusCode() != 200) throw WalletProviderException("WUA_SIGNING_FAILED")
        val body = Json.parse(response.body().toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_SIGNING_FAILED")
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
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(2))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build(),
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
    internalMtlsEnabled: Boolean = false,
    publicAttestationH2Enabled: Boolean = false,
) {
    val recoveryCleanup = Executors.newSingleThreadScheduledExecutor { operation ->
        Thread(operation, "wallet-provider-recovery-cleanup").apply { isDaemon = true }
    }
    recoveryCleanup.scheduleWithFixedDelay({
        try {
            if (service.purgeAttestationRecoveryAtTeardown()) recoveryCleanup.shutdown()
        } catch (failure: Exception) {
            System.getLogger("wallet-provider-recovery-cleanup")
                .log(System.Logger.Level.WARNING, "Attestation recovery cleanup failed", failure)
        }
    }, 0, 1, TimeUnit.SECONDS)
    monitor.subscribe(ApplicationStopping) { recoveryCleanup.shutdownNow() }
    walletProviderApi(
        service,
        lifecycle,
        LifecycleNotificationWorker(lifecycle, notificationSink, notificationPollInterval),
        trustedProxyCidrs,
        internalMtlsEnabled = internalMtlsEnabled,
        publicAttestationH2Enabled = publicAttestationH2Enabled,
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

internal fun defaultWiaStatusUri(runId: String): String =
    "https://status.bg-open-wallet.test/wia/v1/$runId/list-1"

internal fun defaultKaStatusUri(runId: String): String =
    "https://status.bg-open-wallet.test/ka/v1/$runId/list-1"

internal fun walletLifecycleServiceForEnvironment(
    clock: Clock,
    lifecycleStore: LifecycleStore,
    receiptAuthenticator: LifecycleReceiptAuthenticator,
    workloadAuthorizations: Set<LifecycleWorkloadAuthorization>,
    hardwareVerifier: HardwareDeviceEvidenceVerifier?,
    pidIssuer: String = WalletLifecycleService.PID_ISSUER,
    selfCareHost: String = SELFCARE_RP_ID,
): WalletLifecycleService = WalletLifecycleService(
    clock = clock,
    store = lifecycleStore,
    receiptAuthenticator = receiptAuthenticator,
    workloadAuthorizations = workloadAuthorizations,
    additionalAndroidOrigins = hardwareVerifier?.androidWebAuthnOrigins.orEmpty(),
    allowedAndroidPackages = hardwareVerifier?.androidPackageNames.orEmpty(),
    pidIssuer = pidIssuer,
    selfCareHost = selfCareHost,
)

internal fun configuredIssuerNonceVerificationKeys(
    environment: Map<String, String>,
    pidOrigin: String = configuredPidPublicOrigin(environment),
): Map<String, java.security.PublicKey> {
    val pidNonceIssuer = environment["BGOW_WP_PID_NONCE_ISSUER"]?.takeIf(String::isNotBlank)
        ?.let { canonicalHttpsOrigin(it, allowTrailingSlash = true, label = "BGOW_WP_PID_NONCE_ISSUER") }
        ?: canonicalHttpsOrigin(pidOrigin, allowTrailingSlash = true, label = "BGOW_PID_PUBLIC_ORIGIN")
    val attestNonceIssuer = environment["BGOW_WP_ATTEST_NONCE_ISSUER"]?.takeIf(String::isNotBlank)
        ?.let { canonicalHttpsOrigin(it, allowTrailingSlash = true, label = "BGOW_WP_ATTEST_NONCE_ISSUER") }
        ?: "https://attest.bg-open-wallet.test"
    return buildMap {
        for ((issuer, variable) in listOf(
            pidNonceIssuer to "BGOW_WP_PID_NONCE_PUBLIC_KEY_X509",
            attestNonceIssuer to "BGOW_WP_ATTEST_NONCE_PUBLIC_KEY_X509",
        )) {
            environment[variable]?.takeIf(String::isNotBlank)?.let {
                require(issuer !in this) { "Issuer nonce pins must use distinct origins" }
                put(issuer, publicKeyFromX509(Base64.getDecoder().decode(it)))
            }
        }
    }
}

fun main() {
    val environment = System.getenv()
    val pidOrigin = configuredPidPublicOrigin(environment)
    val selfCareHost = configuredSelfCareHost(environment)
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
    val runId = required("BGOW_RUN_ID")
    val syntheticWireHighCompat = environment["BGOW_WP_SYNTHETIC_WIRE_HIGH_COMPAT"] == "true"
    val hardwareVerifier = hardwareDeviceEvidenceVerifierFromEnvironment(environment)
    val nonceVerificationKeys = configuredIssuerNonceVerificationKeys(environment, pidOrigin)
    val config = WalletProviderConfig(
        profileId = "onboarding-synthetic-v1",
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
        runId = runId,
        plannedTeardown = Instant.parse(required("BGOW_PLANNED_TEARDOWN")),
        statusRootNotAfter = Instant.parse(required("BGOW_STATUS_ROOT_NOT_AFTER")),
        wiaStatusUri = defaultWiaStatusUri(runId),
        kaStatusUri = defaultKaStatusUri(runId),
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
            IssuanceKind.PID_MDOC to pidOrigin,
            IssuanceKind.PID_SD_JWT_VC to pidOrigin,
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = Encoding.decodeBase64Url(required("BGOW_WP_ISSUER_CALLBACK_SECRET")),
        executionOverlay = executionOverlay,
        verifierWalletProvisioning = verifierWalletProvisioning(environment, executionOverlay),
        pidCleanupWorkloadKey = environment["BGOW_WP_PID_CLEANUP_PUBLIC_KEY_X509"]?.let {
            publicKeyFromX509(Base64.getDecoder().decode(it))
        },
        terminalizationBearer = environment["BGOW_WP_TERMINALIZATION_BEARER_TOKEN"]?.takeIf(String::isNotBlank),
        mobileTrustList = environment["BGOW_WP_TRUST_LIST_JWS_FILE"]?.let { location ->
            java.nio.file.Files.newInputStream(Path.of(location)).use { source ->
                val bytes = source.readNBytes(MAX_MOBILE_TRUST_LIST_BYTES + 1)
                require(bytes.size <= MAX_MOBILE_TRUST_LIST_BYTES) { "Wallet trust list file is too large" }
                bytes.toString(Charsets.US_ASCII).trimEnd('\r', '\n')
            }
        },
        syntheticWireHighCompat = syntheticWireHighCompat,
        strictAssuranceRequired = !syntheticWireHighCompat,
        issuerNonceVerificationKeys = nonceVerificationKeys,
        selfCareHost = selfCareHost,
        pidIssuerPeerIdentity = environment["BGOW_WP_PID_ISSUER_SVID"]?.trim()?.takeIf(String::isNotEmpty)
            ?: DEFAULT_PID_ISSUER_SVID,
        poaIssuerPeerIdentity = environment["BGOW_WP_POA_ISSUER_SVID"]?.trim()?.takeIf(String::isNotEmpty)
            ?: DEFAULT_POA_ISSUER_SVID,
        pidIssuerCallbackSecret = environment["BGOW_WP_PID_ISSUER_CALLBACK_SECRET"]?.trim()?.takeIf(String::isNotEmpty)
            ?.let(Encoding::decodeBase64Url),
        poaIssuerCallbackSecret = environment["BGOW_WP_POA_ISSUER_CALLBACK_SECRET"]?.trim()?.takeIf(String::isNotEmpty)
            ?.let(Encoding::decodeBase64Url),
    )
    val lifecycle = walletLifecycleServiceForEnvironment(
        clock = clock,
        lifecycleStore = lifecycleStore,
        receiptAuthenticator = LifecycleReceiptAuthenticator(
            Encoding.decodeBase64Url(required("BGOW_WP_LIFECYCLE_RECEIPT_SECRET")),
        ),
        workloadAuthorizations = parseLifecycleWorkloadAuthorizations(
            required("BGOW_WP_LIFECYCLE_WORKLOAD_AUTHORIZATIONS"),
        ),
        hardwareVerifier = hardwareVerifier,
        pidIssuer = pidOrigin,
        selfCareHost = selfCareHost,
    )
    val statusLayout = WalletStatusLayout(
        Path.of(environment["BGOW_WP_STATUS_LAYOUT_DIR"] ?: "wallet-status"), repository::assignedStatusIndices,
    )
    val service = WalletProviderService(
        repository,
        WebAuthnVerifier(clock, selfCareHost, "https://$selfCareHost"),
        DeviceEvidenceVerifier(adapterKey),
        keyOperations,
        config,
        clock,
        lifecycle = lifecycle,
        statusCandidates = statusLayout,
        hardwareDeviceEvidenceVerifier = hardwareVerifier,
    )
    val port = environment["BGOW_WP_PORT"]?.toIntOrNull() ?: 8080
    val internalTlsConfig = internalTlsListenerConfigFromEnvironment(environment)
    val publicH2Config = publicH2ListenerConfigFromEnvironment(environment)
    require(internalTlsConfig == null || internalTlsConfig.port != port) {
        "BGOW_WP_INTERNAL_PORT must differ from BGOW_WP_PORT"
    }
    require(publicH2Config == null || publicH2Config.port != port) {
        "BGOW_WP_PUBLIC_H2_PORT must differ from BGOW_WP_PORT"
    }
    require(internalTlsConfig == null || publicH2Config == null || internalTlsConfig.port != publicH2Config.port) {
        "BGOW_WP_PUBLIC_H2_PORT must differ from BGOW_WP_INTERNAL_PORT"
    }
    val internalTlsServer = internalTlsConfig?.let { WalletProviderInternalTlsServer.start(service, it) }
    val publicH2Server = try {
        publicH2Config?.let { WalletAttestationH2Server.start(service, it) }
    } catch (failure: Throwable) {
        runCatching { internalTlsServer?.close() }
        throw failure
    }
    // Ingress peers allowed to supply X-Forwarded-For for self-care and lifecycle client resolution.
    val trustedProxyCidrs = (environment["BGOW_WP_TRUSTED_PROXY_CIDRS"] ?: environment["BGOW_SELFCARE_TRUSTED_PROXY_CIDRS"]).orEmpty()
        .split(',').map(String::trim).filter(String::isNotEmpty)
    try {
        embeddedServer(CIO, port = port, host = "0.0.0.0") {
            walletProviderMainApplication(
                service,
                lifecycle,
                HttpSyntheticNotificationSink(),
                trustedProxyCidrs = trustedProxyCidrs,
                internalMtlsEnabled = internalTlsConfig != null,
                publicAttestationH2Enabled = publicH2Config != null,
            )
        }.start(wait = true)
    } finally {
        runCatching { publicH2Server?.close() }
        runCatching { internalTlsServer?.close() }
    }
}
