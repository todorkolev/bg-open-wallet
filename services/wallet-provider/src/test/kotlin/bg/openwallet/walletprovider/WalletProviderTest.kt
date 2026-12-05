package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private class MutableClock(private var value: Instant) : Clock() {
    override fun instant(): Instant = value
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advance(duration: Duration) { value = value.plus(duration) }
}

private class FakeKeyOperations : TestKeyOperations()

private data class Activated(
    val context: TestContext,
    val bootstrap: StartBootstrapResult,
    val activation: ActivationResult,
    val targetKeys: List<DeviceKey>,
    val recoveryKey: KeyPair,
)

private class TestContext(
    statusCandidate: (() -> Int)? = null,
    statusRootOffsetDays: Long = 61,
    teardownOffsetDays: Long = 1,
    withLifecycle: Boolean = false,
    executionOverlay: String? = null,
    verifierWalletProvisioning: VerifierWalletProvisioning? = null,
    now: Instant = Instant.parse("2026-08-24T12:00:00Z"),
    clockOverride: Clock? = null,
    private val hardwareVerifier: HardwareDeviceEvidenceVerifier? = null,
    mobileTrustList: String? = null,
    terminalizationBearer: String? = null,
    syntheticWireHighCompat: Boolean = true,
    selfCareHost: String = SELFCARE_RP_ID,
    plannedTeardownOffset: Duration = Duration.ofDays(teardownOffsetDays),
) {
    val testClock = MutableClock(now)
    val clock = clockOverride ?: testClock
    private val lifecycleStore = InMemoryLifecycleStore(clock)
    val repository = InMemoryWalletRepository(lifecycleStore.takeIf { withLifecycle })
    val keyOperations = FakeKeyOperations()
    val adapterKeyPair = ecKeyPair()
    val pidCleanupKeyPair = ecKeyPair()
    private val callbackSecret = ByteArray(32) { (it + 1).toByte() }
    private val candidates = AtomicInteger(17)
    private val statusAllocator = statusCandidate ?: { candidates.getAndIncrement() % 12_288 }
    val lifecycle: WalletLifecycleService? = if (withLifecycle) {
        WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(ByteArray(32) { (it + 41).toByte() }),
            selfCareHost = selfCareHost)
    } else {
        null
    }
    val activationRecoveryKeys = mutableMapOf<String, KeyPair>()
    val activationPopKeys = mutableMapOf<String, KeyPair>()
    val config = WalletProviderConfig(
        profileId = "onboarding-synthetic-v1",
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
        runId = "AAAAAAAAAAAAAAAAAAAAAA",
        plannedTeardown = clock.instant().plus(plannedTeardownOffset),
        statusRootNotAfter = clock.instant().plus(Duration.ofDays(statusRootOffsetDays)),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = "synthetic-test-v1",
        walletLink = "https://wallet.bg-open-wallet.test/info",
        wiaSigner = TestSigningMaterial.wiaSigner,
        kaSigner = TestSigningMaterial.kaSigner,
        cleanupSigner = TestSigningMaterial.cleanupSigner,
        expectedIssuers = mapOf(
            IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = callbackSecret,
        executionOverlay = executionOverlay,
        verifierWalletProvisioning = verifierWalletProvisioning,
        pidCleanupWorkloadKey = pidCleanupKeyPair.public,
        syntheticWireHighCompat = syntheticWireHighCompat,
        strictAssuranceRequired = !syntheticWireHighCompat,
        mobileTrustList = mobileTrustList,
        terminalizationBearer = terminalizationBearer,
        selfCareHost = selfCareHost,
    )
    val service = newService(repository, keyOperations)

    fun newService(
        repository: WalletRepository,
        keys: KeyOperations,
        hardwareVerifier: HardwareDeviceEvidenceVerifier? = this.hardwareVerifier,
    ): WalletProviderService = WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(adapterKeyPair.public),
        keys,
        config,
        clock,
        SecureValues(),
        statusAllocator,
        lifecycle,
        hardwareDeviceEvidenceVerifier = hardwareVerifier,
    )

    private var mostRecentActivation: Activated? = null

    fun activate(keyCount: Int = 31): Activated {
        val start = service.startBootstrap(StartBootstrapCommand())
        val (command, targetKeys) = activationCommand(start.attemptId, start, keyCount)
        val result = service.activate(command)
        return Activated(this, start, result, targetKeys, activationRecoveryKeys.getValue(start.attemptId))
            .also { mostRecentActivation = it }
    }

    fun activationCommand(
        attemptId: String,
        start: StartBootstrapResult,
        keyCount: Int = 31,
    ): Pair<ActivateCommand, List<DeviceKey>> {
        val webAuthnKey = ecKeyPair()
        activationRecoveryKeys[attemptId] = webAuthnKey
        val clientData = webAuthnClientData(start)
        val walletPop = ecKeyPair()
        activationPopKeys[attemptId] = walletPop
        val evidenceKeys = listOf(DeviceKey(WalletProviderService.WIA_POP_HANDLE, walletPop.public.toJwk()))
        val targetKeys = List(keyCount) { index -> DeviceKey("target-$index", ecKeyPair().public.toJwk()) }
        val evidence = deviceEvidence(start, evidenceKeys)
        return ActivateCommand(
            attemptId,
            start.bindingSecret,
            clientData,
            attestation(start, webAuthnKey, SecureValues().id128()),
            evidence,
            sign(adapterKeyPair.private, evidence),
        ) to targetKeys
    }

    fun issueCommand(
        activation: Activated,
        nonce: IssuerNonce,
        kind: IssuanceKind = nonce.issuanceKind,
        processId: String = SecureValues().id128(),
        targetIndexes: List<Int> = listOf(0),
        unitAuthorization: String = activation.activation.sessionToken!!,
    ): IssueCommand {
        val targetKeys = targetIndexes.map { activation.targetKeys[it].publicKey }
        val evidence = targetKeyEvidence(adapterKeyPair, config.runId, nonce.unitHandle, processId, nonce.nonce,
            targetKeys, clock.instant())
        val canonical = attestationInner(config.profileId, nonce, kind, processId, targetKeys, evidence)
        return IssueCommand(
            unitAuthorization, processId, kind, nonce.issuer, nonce.nonce, targetKeys,
            Encoding.sha256Hex(canonical.toByteArray(StandardCharsets.UTF_8)), evidence,
        )
    }

    fun nonce(
        issuer: String = "https://pid.bg-open-wallet.test",
        kind: IssuanceKind = if (issuer == "https://attest.bg-open-wallet.test") {
            IssuanceKind.PROOF_OF_AGE
        } else {
            IssuanceKind.PID_MDOC
        },
        activation: Activated = mostRecentActivation ?: error("activation required before nonce"),
        extra: Pair<String, String>? = null,
        maximumValidityDays: Long = 1,
    ): IssuerNonce {
        val fields = mutableListOf(
            "account_handle" to Json.quote(activation.activation.accountHandle),
            "issuance_kind" to Json.quote(kind.name),
            "issuer" to Json.quote(issuer),
            "maximum_credential_valid_until" to Json.quote(clock.instant().plus(Duration.ofDays(maximumValidityDays)).toString()),
            "nonce" to Json.quote(SecureValues().challenge256()),
            "session_handle" to Json.quote(activation.activation.sessionHandle!!),
            "unit_handle" to Json.quote(activation.activation.unitHandle),
        )
        if (extra != null) fields += extra.first to Json.quote(extra.second)
        val payload = Json.objectOf(*fields.toTypedArray()).toByteArray(StandardCharsets.UTF_8)
        val timestamp = clock.instant().epochSecond.toString()
        return service.registerIssuerNonce(payload, timestamp, issuerMac(timestamp, payload))
    }

    fun rawNoncePayload(
        issuer: String = "https://pid.bg-open-wallet.test",
        kind: IssuanceKind = IssuanceKind.PID_MDOC,
        activation: Activated = mostRecentActivation ?: error("activation required before nonce"),
    ): ByteArray = Json.objectOf(
        "account_handle" to Json.quote(activation.activation.accountHandle),
        "issuance_kind" to Json.quote(kind.name),
        "issuer" to Json.quote(issuer),
        "maximum_credential_valid_until" to Json.quote(clock.instant().plus(Duration.ofDays(1)).toString()),
        "nonce" to Json.quote(SecureValues().challenge256()),
        "session_handle" to Json.quote(activation.activation.sessionHandle!!),
        "unit_handle" to Json.quote(activation.activation.unitHandle),
    ).toByteArray(StandardCharsets.UTF_8)

    fun issuerMac(timestamp: String, payload: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(callbackSecret, "HmacSHA256"))
        return mac.doFinal(timestamp.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + payload)
    }

    fun deviceEvidence(
        start: StartBootstrapResult,
        keys: List<DeviceKey>,
        assurance: String = "NONE",
        lane: String = "SYNTHETIC_TEST",
        userControl: Boolean = true,
    ): ByteArray = Json.objectOf(
        "assurance_claim" to Json.quote(assurance),
        "challenge" to Json.quote(start.deviceChallenge),
        "keys" to keys.joinToString(prefix = "[", postfix = "]") { key ->
            Json.objectOf(
                "crv" to Json.quote("P-256"),
                "handle" to Json.quote(key.handle),
                "kty" to Json.quote("EC"),
                "x" to Json.quote(key.publicKey.x),
                "y" to Json.quote(key.publicKey.y),
            )
        },
        "lane" to Json.quote(lane),
        "unit_handle" to Json.quote(start.unitHandle),
        "user_control" to userControl.toString(),
    ).toByteArray(StandardCharsets.UTF_8)
}

private data class RouteResponse(
    val status: Int,
    val bodyBytes: ByteArray,
    val contentType: String?,
    val contentEncoding: String?,
    val cacheControl: String?,
    val contentTypeOptions: String? = null,
    val headerNames: Set<String> = emptySet(),
) {
    val body: String get() = bodyBytes.toString(StandardCharsets.UTF_8)
}

private class RunningRoutes(
    service: WalletProviderService,
    lifecycle: WalletLifecycleService? = null,
    coverReleaseDelay: Duration = Duration.ZERO,
    coverReleaseWindowMax: Duration = if (coverReleaseDelay > Duration.ZERO) coverReleaseDelay.plusMillis(100) else Duration.ZERO,
    coverNanoTime: () -> Long = System::nanoTime,
    coverDelay: suspend (Duration) -> Unit = { kotlinx.coroutines.delay(it.toMillis()) },
) : AutoCloseable {
    private val port = ServerSocket(0).use { it.localPort }
    private val server = embeddedServer(CIO, port = port, host = "127.0.0.1") {
        walletProviderApi(
            service, lifecycle,
            coverReleaseDelay = coverReleaseDelay,
            coverReleaseWindowMax = coverReleaseWindowMax,
            coverNanoTime = coverNanoTime,
            coverDelay = coverDelay,
        )
    }
    private val client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(2))
        .version(HttpClient.Version.HTTP_1_1)
        .build()

    init {
        server.start(wait = false)
    }

    fun post(
        path: String,
        body: String,
        contentType: String? = "application/json",
        headers: Map<String, String> = emptyMap(),
    ): RouteResponse = request(path, body, listOfNotNull(contentType), headers, "POST")

    fun postWithContentTypes(
        path: String,
        body: String,
        contentTypes: List<String>,
        headers: Map<String, String> = emptyMap(),
    ): RouteResponse = request(path, body, contentTypes, headers, "POST")

    fun postBytes(
        path: String,
        body: ByteArray,
        contentType: String,
        headers: Map<String, String>,
        uploadPauseMillis: Long = 0,
        method: String = "POST",
        rawOrderedHeaders: List<Pair<String, String>>? = null,
    ): RouteResponse = if (path.endsWith("/wallet-attestations")) {
        java.net.Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 7_000
            val canonicalKeys = setOf(
                "wallet-unit-authorization", "content-type", "content-encoding", "accept-encoding", "content-length", "cache-control",
            )
            val request = buildString {
                append("$method $path HTTP/1.1\r\nHost: wallet-provider.bg-open-wallet.test\r\n")
                if (rawOrderedHeaders != null) {
                    rawOrderedHeaders.forEach { (name, value) -> append("$name: $value\r\n") }
                } else {
                    headers.entries.firstOrNull { it.key.equals("Wallet-Unit-Authorization", ignoreCase = true) }?.let {
                        append("${it.key}: ${it.value}\r\n")
                    }
                    append("Content-Type: $contentType\r\n")
                    headers.entries.firstOrNull { it.key.equals("Content-Encoding", ignoreCase = true) }?.let {
                        append("${it.key}: ${it.value}\r\n")
                    }
                    headers.entries.firstOrNull { it.key.equals("Accept-Encoding", ignoreCase = true) }?.let {
                        append("${it.key}: ${it.value}\r\n")
                    }
                    append("Content-Length: ${body.size}\r\n")
                    headers.entries.firstOrNull { it.key.equals("Cache-Control", ignoreCase = true) }?.let {
                        append("${it.key}: ${it.value}\r\n")
                    }
                    headers.forEach { (name, value) ->
                        if (name.lowercase() !in canonicalKeys) append("$name: $value\r\n")
                    }
                }
                append("\r\n")
            }
            socket.getOutputStream().apply {
                write(request.toByteArray(Charsets.US_ASCII))
                if (uploadPauseMillis > 0 && body.isNotEmpty()) {
                    write(body, 0, body.size - 1)
                    flush()
                    Thread.sleep(uploadPauseMillis)
                    write(body.last().toInt())
                } else if (body.isNotEmpty()) {
                    write(body)
                }
                flush()
            }
            val input = socket.getInputStream().buffered()
            fun line(): String {
                val bytes = ByteArrayOutputStream()
                while (true) {
                    val byte = input.read()
                    if (byte < 0) throw java.io.EOFException("Cover exchange aborted")
                    if (byte == '\n'.code) return bytes.toString(Charsets.US_ASCII).trimEnd('\r')
                    bytes.write(byte)
                }
            }
            val status = line().split(' ')[1].toInt()
            val responseHeaders = generateSequence(::line).takeWhile(String::isNotEmpty).associate {
                it.substringBefore(':').lowercase() to it.substringAfter(':').trim()
            }
            val length = responseHeaders["content-length"]?.toInt() ?: 0
            RouteResponse(status, input.readNBytes(length), responseHeaders["content-type"], responseHeaders["content-encoding"],
                responseHeaders["cache-control"], responseHeaders["x-content-type-options"], responseHeaders.keys)
        }
    } else requestBytes(path, body, listOf(contentType), headers, "POST")

    fun get(path: String, body: String? = null, contentType: String? = null, headers: Map<String, String> = emptyMap()): RouteResponse =
        request(path, body, listOfNotNull(contentType), headers, "GET")

    private fun request(
        path: String,
        body: String?,
        contentTypes: List<String>,
        headers: Map<String, String>,
        method: String,
    ): RouteResponse {
        val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path"))
            .timeout(Duration.ofSeconds(5))
        contentTypes.forEach { builder.header("Content-Type", it) }
        headers.forEach(builder::header)
        if (body == null) builder.method(method, HttpRequest.BodyPublishers.noBody())
        else builder.method(method, HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
        val response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
        return routeResponse(response)
    }

    private fun requestBytes(
        path: String,
        body: ByteArray,
        contentTypes: List<String>,
        headers: Map<String, String>,
        method: String,
    ): RouteResponse {
        val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path")).timeout(Duration.ofSeconds(5))
        contentTypes.forEach { builder.header("Content-Type", it) }
        headers.forEach(builder::header)
        builder.method(method, HttpRequest.BodyPublishers.ofByteArray(body))
        val response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
        return routeResponse(response)
    }

    private fun routeResponse(response: HttpResponse<ByteArray>) = RouteResponse(
        response.statusCode(),
        response.body(),
        response.headers().firstValue("Content-Type").orElse(null),
        response.headers().firstValue("Content-Encoding").orElse(null),
        response.headers().firstValue("Cache-Control").orElse(null),
        response.headers().firstValue("X-Content-Type-Options").orElse(null),
    )

    override fun close() {
        server.stop(100, 1_000)
    }
}

private class DelayedRepository(
    private val delayMillis: Long,
    private val readiness: Boolean,
    private val delegate: WalletRepository = InMemoryWalletRepository(),
) : WalletRepository by delegate {
    override fun ping(): Boolean = delayed(delayMillis, readiness)
}

private class BootstrapObservationBarrierRepository(
    private val delegate: WalletRepository,
) : WalletRepository by delegate {
    private val observations = AtomicInteger()
    private val bothObserved = CountDownLatch(2)

    override fun findBootstrap(attemptId: String): Bootstrap? {
        val result = delegate.findBootstrap(attemptId)
        if (observations.getAndIncrement() < 2) {
            bothObserved.countDown()
            check(bothObserved.await(2, TimeUnit.SECONDS)) { "both service instances did not observe the bootstrap" }
        }
        return result
    }
}

private class AbandoningRepository(
    private val started: CountDownLatch,
    private val release: CountDownLatch,
    private val delegate: WalletRepository = InMemoryWalletRepository(),
) : WalletRepository by delegate {
    override fun ping(): Boolean {
        started.countDown()
        while (true) {
            try {
                release.await()
                return false
            } catch (_: InterruptedException) {
                // The regression deliberately models a dependency probe that abandons interruption cooperation.
            }
        }
    }
}

private class CountingAbandoningRepository(
    private val started: CountDownLatch,
    private val release: CountDownLatch,
    private val delegate: WalletRepository = InMemoryWalletRepository(),
) : WalletRepository by delegate {
    val starts = AtomicInteger()
    val inFlight = AtomicInteger()
    val maximumInFlight = AtomicInteger()

    override fun ping(): Boolean {
        starts.incrementAndGet()
        val current = inFlight.incrementAndGet()
        maximumInFlight.accumulateAndGet(current, ::maxOf)
        started.countDown()
        try {
            while (true) {
                try {
                    release.await()
                    return false
                } catch (_: InterruptedException) {
                    // Deliberately models a dependency implementation that ignores interruption.
                }
            }
        } finally {
            inFlight.decrementAndGet()
        }
    }
}

private class DelayedKeyOperations(private val delayMillis: Long, private val readiness: Boolean) : KeyOperations {
    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray = ByteArray(64)
    override fun ready(): Boolean = delayed(delayMillis, readiness)
}

private fun delayed(delayMillis: Long, result: Boolean): Boolean = try {
    Thread.sleep(delayMillis)
    result
} catch (_: InterruptedException) {
    Thread.currentThread().interrupt()
    false
}

private class UnresponsiveTcpPeer : AutoCloseable {
    private val listener = ServerSocket(0)
    private val release = CountDownLatch(1)
    private val accepted = CountDownLatch(1)
    private val peer = Thread {
        try {
            listener.accept().use {
                accepted.countDown()
                release.await()
            }
        } catch (_: java.net.SocketException) {
            Unit
        }
    }.also(Thread::start)

    val uri: URI = URI("http://127.0.0.1:${listener.localPort}")
    val jdbcUrl: String = "jdbc:postgresql://127.0.0.1:${listener.localPort}/wallet"

    fun assertAccepted() {
        check(accepted.await(1, TimeUnit.SECONDS)) { "dependency probe did not reach the unresponsive endpoint" }
    }

    override fun close() {
        release.countDown()
        listener.close()
        peer.join(1_000)
    }
}

private fun activationBody(context: TestContext, start: StartBootstrapResult): String {
    val (command) = context.activationCommand(start.attemptId, start)
    return activationBody(command)
}

private fun activationBody(command: ActivateCommand): String {
    return Json.objectOf(
        "attempt_id" to Json.quote(command.attemptId),
        "attestation_object" to Json.quote(Encoding.base64Url(command.attestationObject)),
        "binding_secret" to Json.quote(command.bindingSecret),
        "client_data_json" to Json.quote(Encoding.base64Url(command.clientDataJson)),
        "device_evidence" to Json.quote(Encoding.base64Url(command.deviceEvidence)),
        "device_evidence_signature" to Json.quote(Encoding.base64Url(command.deviceEvidenceSignature)),
    )
}

private fun webAuthnClientData(start: StartBootstrapResult) = Json.objectOf(
    "challenge" to Json.quote(start.webauthnChallenge),
    "crossOrigin" to "false",
    "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
    "type" to Json.quote("webauthn.create"),
).toByteArray(StandardCharsets.UTF_8)

private fun physicalActivationBody(
    start: StartBootstrapResult,
    evidence: JsonValue.Object,
    includeRegistration: Boolean = true,
    credentialId: String = SecureValues().id128(),
): String {
    val common = arrayOf(
        "attempt_id" to Json.quote(start.attemptId),
        "binding_secret" to Json.quote(start.bindingSecret),
        "physical_device_evidence" to Json.canonical(evidence),
    )
    return if (includeRegistration) Json.objectOf(
        *common,
        "client_data_json" to Json.quote(Encoding.base64Url(webAuthnClientData(start))),
        "attestation_object" to Json.quote(Encoding.base64Url(attestation(start, ecKeyPair(), credentialId))),
    ) else Json.objectOf(*common)
}

private val noStoreRequest = mapOf("Cache-Control" to "no-store")
private fun RouteResponse.requireStatus(expected: Int): RouteResponse = apply { check(status == expected) { "$status $body" } }

private fun RunningRoutes.startPhysicalBootstrap(headers: Map<String, String> = noStoreRequest): StartBootstrapResult {
    val response = post("/v1/bootstrap", "{}", headers = headers).requireStatus(200).json()
    return StartBootstrapResult(
        response.string("attempt_id"), response.string("binding_secret"), response.string("account_handle"),
        response.string("unit_handle"), response.string("webauthn_challenge"), response.string("device_challenge"),
        Instant.parse(response.string("expires_at")),
    )
}

private fun testPublicMobileRoutesAcceptLanguage() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    val headers = noStoreRequest + ("Accept-Language" to "bg-BG,en;q=0.9")
    RunningRoutes(context.service).use { routes ->
        val start = routes.startPhysicalBootstrap(headers)
        val activation = routes.post("/v1/bootstrap/activate", physicalActivationBody(start, fixture.apple(start)), headers = headers)
            .requireStatus(200).json()
        routes.post("/v1/unit/session/challenge", Json.objectOf("unit_handle" to Json.quote(start.unitHandle)), headers = headers)
            .requireStatus(200)
        routes.post(
            "/v1/device-evidence/apple-assertion/challenge", "{}",
            headers = headers + ("Authorization" to "Bearer ${activation.string("session_token")}"),
        ).requireStatus(200)
    }
}

private fun testStandardPhysicalActivationAcceptsPlatformCredentialId() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    val credentialId = Encoding.base64Url(ByteArray(32) { it.toByte() })
    RunningRoutes(context.service).use { routes ->
        val physical = routes.startPhysicalBootstrap()
        val body = physicalActivationBody(physical, fixture.android(physical), credentialId = credentialId)
        routes.post("/v1/bootstrap/activate", body).requireStatus(200)
        check(context.repository.findUnit(physical.unitHandle)?.webAuthn?.credentialId == credentialId)

        val synthetic = context.service.startBootstrap(StartBootstrapCommand())
        val (command) = context.activationCommand(synthetic.attemptId, synthetic, keyCount = 0)
        val syntheticBody = activationBody(command.copy(attestationObject = attestation(synthetic, ecKeyPair(), credentialId)))
        val refused = routes.post("/v1/bootstrap/activate", syntheticBody).requireStatus(401)
        check(refused.json().string("code") == "WUA_BINDING_FAILED")
        check(context.repository.findUnit(synthetic.unitHandle) == null)
    }
}

private fun testPhysicalActivationReplayWithoutHardwareVerifier() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val body = physicalActivationBody(start, fixture.android(start))
    val activationPath = "/v1/bootstrap/activate"
    val committed = RunningRoutes(context.service).use { routes ->
        routes.post(activationPath, body).requireStatus(200).json()
    }
    val reopened = context.newService(context.repository, context.keyOperations, hardwareVerifier = null)
    RunningRoutes(reopened).use { routes ->
        val replay = routes.post(activationPath, body).requireStatus(200).json()
        check(replay.fields["idempotent_replay"] == JsonValue.BooleanValue(true))
        check(replay.fields["session_token"] == JsonValue.NullValue)
        check(replay.string("unit_handle") == committed.string("unit_handle"))
        check(replay.string("session_handle") == committed.string("session_handle"))

        val fresh = routes.startPhysicalBootstrap()
        val refused = routes.post(activationPath, physicalActivationBody(fresh, fixture.android(fresh))).requireStatus(403)
        check(refused.json().string("code") == "WUA_NON_SYNTHETIC_ADMISSION_REJECTED")
        check(context.repository.findUnit(fresh.unitHandle) == null)
    }
}

private fun testPhysicalActivationAndAppleAssertionRoutes() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    val activationPath = "/v1/bootstrap/activate"
    val assertionPath = "/v1/device-evidence/apple-assertion"
    val challengePath = "$assertionPath/challenge"
    fun body(
        start: StartBootstrapResult,
        evidence: JsonValue.Object,
        extra: Map<String, JsonValue> = emptyMap(),
    ): String {
        val activation = Json.parse(physicalActivationBody(start, evidence)) as JsonValue.Object
        return Json.canonical(JsonValue.Object(activation.fields + extra))
    }

    val disabled = TestContext()
    RunningRoutes(disabled.service).use { routes ->
        val start = disabled.service.startBootstrap(StartBootstrapCommand())
        val result = routes.post(activationPath, body(start, fixture.android(start))).requireStatus(403)
        check(result.json().string("code") == "WUA_NON_SYNTHETIC_ADMISSION_REJECTED")
        check(disabled.repository.findUnit(start.unitHandle) == null)
    }

    RunningRoutes(context.service).use { routes ->
        val android = routes.startPhysicalBootstrap()
        val androidEvidence = fixture.android(android)
        routes.post(activationPath, physicalActivationBody(android, androidEvidence, includeRegistration = false))
            .requireStatus(401)
        check(context.repository.findUnit(android.unitHandle) == null)
        routes.post(activationPath, body(android, androidEvidence, mapOf("device_evidence" to JsonValue.NullValue)))
            .requireStatus(401)
        routes.post(activationPath, body(android, androidEvidence, mapOf("unexpected" to JsonValue.NullValue)))
            .requireStatus(401)
        routes.post(activationPath, body(android, JsonValue.Object(androidEvidence.fields + ("challenge" to JsonValue.NullValue))))
            .requireStatus(400)
        routes.post(activationPath, body(android, fixture.android(android, "unbound"))).requireStatus(400)
        val androidBody = body(android, androidEvidence)
        val androidToken = routes.post(activationPath, androidBody, headers = noStoreRequest)
            .requireStatus(200).json().string("session_token")
        val replay = routes.post(activationPath, androidBody).requireStatus(200).json()
        check(replay.fields["idempotent_replay"] == JsonValue.BooleanValue(true))
        check(replay.fields["session_token"] == JsonValue.NullValue)
        check(context.repository.findUnit(android.unitHandle)?.deviceKeys?.keys == setOf("verified-unit-key"))

        val apple = context.service.startBootstrap(StartBootstrapCommand())
        val appleEvidence = fixture.apple(apple)
        val swapped = routes.post(activationPath, body(apple, fixture.substituteAppleUnitKey(apple, appleEvidence)))
            .requireStatus(400)
        check(swapped.json().string("code") == "WUA_APP_ATTEST_INVALID")
        check(context.repository.findUnit(apple.unitHandle) == null)
        check(context.repository.findAppleAppAttestCredential(apple.unitHandle, fixture.appleKeyId) == null)
        val appleBody = body(apple, appleEvidence)
        context.repository.failAfterActivationUnitWrite = true
        routes.post(activationPath, appleBody).requireStatus(409)
        check(context.repository.findUnit(apple.unitHandle) == null)
        check(context.repository.findAppleAppAttestCredential(apple.unitHandle, fixture.appleKeyId) == null)
        context.repository.failAfterActivationUnitWrite = false
        val appleToken = routes.post(activationPath, appleBody).requireStatus(200).json().string("session_token")
        val credential = checkNotNull(context.repository.findAppleAppAttestCredential(apple.unitHandle, fixture.appleKeyId))
        check(credential.signCount == 0L && credential.environment == AppleAppAttestEnvironment.PRODUCTION)
        val headers = noStoreRequest + ("Authorization" to "Bearer $appleToken")
        fun challenge(): JsonValue.Object = routes.post(challengePath, "", contentType = null, headers = headers)
            .requireStatus(200).json()
        val defaultDigest = Encoding.sha256Hex(byteArrayOf())
        fun assertion(
            challenge: JsonValue.Object, counter: Long, digest: String = defaultDigest,
            includeDigest: Boolean = false,
        ): String {
            val encoded = fixture.assertion(challenge.string("challenge"), apple.unitHandle, counter, digest)
            return Json.objectOf(
                "challenge_id" to Json.quote(challenge.string("challenge_id")),
                "assertion_object" to Json.quote(encoded),
                "key_id" to Json.quote(fixture.appleKeyId.trimEnd('=')),
                *(if (includeDigest) arrayOf("request_sha256" to Json.quote(digest)) else emptyArray()),
            )
        }

        routes.post(challengePath, "{}").requireStatus(401)
        val first = challenge()
        check(Encoding.decodeBase64Url(first.string("challenge")).size == 32)
        check(Instant.parse(first.string("expires_at")) == context.clock.instant().plusSeconds(300))
        val firstAssertion = assertion(first, 1)
        routes.post(assertionPath, firstAssertion, headers = mapOf("Authorization" to "Bearer $androidToken")).requireStatus(400)
        val result = routes.post(assertionPath, firstAssertion, headers = headers).requireStatus(200).json()
        check(result.string("assurance_claim") == "NONE" && result.string("platform_verdict") == "UNVERIFIED")
        check(result.string("signal_role") == "APP_INTEGRITY_RISK_SIGNAL" && result.string("unit_handle") == apple.unitHandle)
        check(result.string("key_id") == fixture.appleKeyId && result.fields["sign_count"] == JsonValue.NumberValue("1"))
        routes.post(assertionPath, firstAssertion, headers = headers).requireStatus(400)
        val stale = routes.post(assertionPath, assertion(challenge(), 1), headers = headers).requireStatus(409)
        check(stale.json().string("code") == "WUA_APP_ATTEST_REPLAY")
        val digest = Encoding.sha256Hex("asserted request".toByteArray())
        routes.post(assertionPath, assertion(challenge(), 2, digest, includeDigest = true), headers = headers).requireStatus(200)
        val expired = challenge()
        context.testClock.advance(Duration.ofMinutes(5))
        routes.post(assertionPath, assertion(expired, 3), headers = headers).requireStatus(400)
        check(context.repository.findAppleAppAttestCredential(apple.unitHandle, fixture.appleKeyId)?.signCount == 2L)
        context.testClock.advance(Duration.ofDays(1))
        routes.post(challengePath, "{}", headers = headers).requireStatus(401)
    }

    SelfCareFixture(hardwareVerifier = fixture.verifier).use { full ->
        val start = full.bootstrap
        val body = physicalActivationBody(start, fixture.android(start), includeRegistration = false)
        val missing = full.routes.post(activationPath, body, headers = noStoreRequest).requireStatus(401)
        check(missing.json().string("code") == "WUA_RECOVERY_ENROLLMENT_REQUIRED")
        check(full.context.repository.findUnit(start.unitHandle) == null)
        full.enroll()
        full.routes.post(activationPath, body, headers = noStoreRequest).requireStatus(200)
    }
}

private fun testUnitSessionRecovery() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    verifyUnitSessionRecovery(
        fixture, context.service, context.clock, context.config.plannedTeardown, context.testClock::advance,
    )
}

private fun testFallbackPopCannotBeAttestedAsHolder() {
    val fixture = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = fixture.verifier)
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val (command, holderKeys) = context.activationCommand(start.attemptId, start, keyCount = 1)
    val activation = context.service.activate(command.copy(
        deviceEvidence = byteArrayOf(), deviceEvidenceSignature = byteArrayOf(), physicalDeviceEvidence = fixture.android(start),
    ))
    val unit = checkNotNull(context.repository.findUnit(start.unitHandle))
    val pop = unit.deviceKeys.values.single()
    check(pop.handle != WalletProviderService.WIA_POP_HANDLE)
    val activated = Activated(context, start, activation, listOf(pop) + holderKeys,
        context.activationRecoveryKeys.getValue(start.attemptId))
    val nonce = context.nonce(activation = activated)

    val canonicalFailure = runCatching { context.service.issue(context.issueCommand(activated, nonce)) }.exceptionOrNull()
    check(canonicalFailure is WalletProviderException && canonicalFailure.code == "WUA_KEY_BINDING_MISMATCH")
    val mobileFailure = runCatching {
        context.service.mobileKeyAttestation(unit, nonce.nonce, listOf(pop.publicKey))
    }.exceptionOrNull()
    check(mobileFailure is WalletProviderException && mobileFailure.code == "WUA_KEY_BINDING_MISMATCH")
    check(context.repository.findNonce(nonce.receiptId)?.consumed == false)
    val issued = context.service.issue(context.issueCommand(activated, nonce, targetIndexes = listOf(1)))
    check(issued.ka.targetKeys.single().publicKey == holderKeys.single().publicKey)
}

internal fun enrollSecondaryWalletPop(
    wallet: WalletProviderService, unit: UnitRecord, now: Instant, primary: KeyPair, secondary: KeyPair, target: P256PublicJwk,
) {
    fun proof(type: String, key: KeyPair, extraClaims: Map<String, String> = emptyMap()): String {
        val header = Json.objectOf("alg" to Json.quote("ES256"), "typ" to Json.quote(type))
        val claims = Json.objectOf(
            "ath" to Json.quote(Encoding.base64Url(java.util.HexFormat.of().parseHex(unit.sessionTokenHash))),
            "iat" to now.epochSecond.toString(),
            "exp" to now.plusSeconds(60).epochSecond.toString(),
            *extraClaims.entries.map { (name, value) -> name to Json.quote(value) }.toTypedArray(),
        )
        val input = "${Encoding.base64Url(header.toByteArray())}.${Encoding.base64Url(claims.toByteArray())}"
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        return "$input.${Encoding.base64Url(signature)}"
    }

    val thumbprint = Encoding.base64Url(Encoding.sha256(target.canonicalJson().toByteArray(Charsets.UTF_8)))
    val attestation = wallet.mobileWalletInstanceAttestation(
        unit, target, proof("bgow-wallet-key-proof+jwt", secondary),
        proof("bgow-wallet-key-authorization+jwt", primary, mapOf("jkt" to thumbprint)),
    )
    val claims = Json.parse(String(Encoding.decodeBase64Url(attestation.split('.')[1]))) as JsonValue.Object
    val confirmation = claims.fields.getValue("cnf") as JsonValue.Object
    check(Json.canonical(confirmation.fields.getValue("jwk")) == target.canonicalJson())
}

internal fun assertSecondaryWalletPopRefused(
    repository: WalletRepository, wallet: WalletProviderService, staleUnit: UnitRecord,
    nonce: IssuerNonce, command: IssueCommand, code: String,
) {
    refusedWith(code) { wallet.issue(command) }
    val preparation = IssuancePreparation(
        command.requestDigest, command.processId, command.kind, staleUnit, nonce,
        listOf(DeviceKey("target-0", command.targetKeys.single())),
    )
    refusedWith(code) { repository.commitIssuance(preparation) { _, _ -> error("holder key reached issuance") } }
    check(repository.findNonce(nonce.receiptId)?.consumed == false)
    check(repository.findStoredIssuance(command.processId, command.kind) == null)
}

private fun testSecondaryPopCannotBeAttestedAsHolder() {
    val context = TestContext()
    val primary = ecKeyPair()
    val secondary = ecKeyPair()
    val target = secondary.public.toJwk()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val (command, _) = context.activationCommand(start.attemptId, start, keyCount = 0)
    val evidence = context.deviceEvidence(start, listOf(DeviceKey(WalletProviderService.WIA_POP_HANDLE, primary.public.toJwk())))
    val activation = context.service.activate(command.copy(deviceEvidence = evidence,
        deviceEvidenceSignature = sign(context.adapterKeyPair.private, evidence)))
    val staleUnit = checkNotNull(context.repository.findUnit(start.unitHandle))
    val holder = DeviceKey("target-0", target)
    val owner = Activated(context, start, activation, listOf(holder), context.activationRecoveryKeys.getValue(start.attemptId))
    val other = context.activate(keyCount = 0).copy(targetKeys = listOf(holder))

    enrollSecondaryWalletPop(context.service, staleUnit, context.clock.instant(), primary, secondary, target)
    val enrolled = checkNotNull(context.repository.findUnit(start.unitHandle))
    check(enrolled.deviceKeys.getValue(MOBILE_WIA_PREFIX + Encoding.sha256Hex(target.canonicalJson().toByteArray())).publicKey == target)

    val ownNonce = context.nonce(activation = owner)
    assertSecondaryWalletPopRefused(
        context.repository, context.service, staleUnit, ownNonce, context.issueCommand(owner, ownNonce), "WUA_KEY_BINDING_MISMATCH",
    )
    val otherNonce = context.nonce(activation = other)
    val otherUnit = checkNotNull(context.repository.findUnit(other.activation.unitHandle))
    assertSecondaryWalletPopRefused(
        context.repository, context.service, otherUnit, otherNonce, context.issueCommand(other, otherNonce), "UNIT_KEY_CLONING_FORBIDDEN",
    )
}

private fun testMobileUnitCredentialRoutes() {
    val context = TestContext(withLifecycle = true, mobileTrustList = "eyJhbGciOiJFUzI1NiJ9.e30.YQ")
    val lifecycle = checkNotNull(context.lifecycle)
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val pop = ecKeyPair().public.toJwk()
    val key = ecKeyPair().public.toJwk()
    val canonicalKey = ecKeyPair().public.toJwk()
    val registered = listOf(
        DeviceKey("secondary-mobile-key", key),
        DeviceKey("secondary-canonical-key", canonicalKey),
        DeviceKey(WalletProviderService.WIA_POP_HANDLE, pop),
    )
    val evidence = context.deviceEvidence(start, registered)
    val (command, _) = context.activationCommand(start.attemptId, start, keyCount = 0)
    val activation = context.service.activate(command.copy(deviceEvidence = evidence,
        deviceEvidenceSignature = sign(context.adapterKeyPair.private, evidence)))
    val unit = checkNotNull(context.repository.findUnit(start.unitHandle))
    val recoveryKey = context.activationRecoveryKeys.getValue(start.attemptId)
    val activated = Activated(context, start, activation, registered, recoveryKey)
    val nonce = context.nonce(activation = activated)
    val headers = mapOf("Authorization" to "Bearer ${activation.sessionToken}")
    val instancePath = "/v1/unit/credential-attestations/wallet-instance"
    val keyPath = "/v1/unit/credential-attestations/key"
    val trustPath = "/v1/unit/trust-list"
    val instanceBody = Json.objectOf("jwk" to pop.canonicalJson())
    val keyBody = Json.objectOf("keys" to "[${key.canonicalJson()}]", "nonce" to Json.quote(nonce.nonce))
    RunningRoutes(context.service).use { routes ->
        routes.post(instancePath, instanceBody).requireStatus(401)
        routes.post(keyPath, keyBody).requireStatus(401)
        routes.get(trustPath).requireStatus(401)
        routes.post(instancePath, "{}", headers = headers).requireStatus(400)
        routes.post(keyPath, "{}", headers = headers).requireStatus(400)
        routes.post(keyPath, keyBody, headers = headers + ("X-Unexpected" to "value")).requireStatus(400)
        routes.post(trustPath, "{\"extra\":true}", headers = headers).requireStatus(400)
        val wia = routes.post(instancePath, instanceBody, headers = headers).requireStatus(200)
            .json().string("wallet_instance_attestation")
        check(wia.split('.').size == 3)
        val ka = routes.post(keyPath, keyBody, headers = headers).requireStatus(200).json().string("key_attestation")
        val claim = Json.parse(String(Encoding.decodeBase64Url(ka.split('.')[1]))) as JsonValue.Object
        check(claim.string("nonce") == nonce.nonce)
        check(Json.canonical((claim.fields["attested_keys"] as JsonValue.Array).values.single()) == key.canonicalJson())
        check(context.repository.findNonce(nonce.receiptId)?.consumed == true)
        val canonicalReuseNonce = context.nonce(activation = activated)
        val failure = runCatching { context.service.issue(context.issueCommand(activated, canonicalReuseNonce)) }.exceptionOrNull()
        check(failure is WalletProviderException && failure.code == "WUA_KEY_BINDING_MISMATCH")
        check(context.repository.findNonce(canonicalReuseNonce.receiptId)?.consumed == false)

        val canonicalCommand = context.issueCommand(activated, canonicalReuseNonce, targetIndexes = listOf(1))
        val canonical = context.service.issue(canonicalCommand)
        check(canonical.ka.targetKeys.single().publicKey == canonicalKey)
        check(context.service.issue(canonicalCommand) == canonical)
        val mobileReuseNonce = context.nonce(activation = activated)
        val canonicalReuse = Json.objectOf(
            "keys" to "[${canonicalKey.canonicalJson()}]", "nonce" to Json.quote(mobileReuseNonce.nonce),
        )
        routes.post(keyPath, canonicalReuse, headers = headers).requireStatus(409)
        check(context.repository.findNonce(mobileReuseNonce.receiptId)?.consumed == false)

        check(routes.post(keyPath, keyBody, headers = headers).status != 200)
        val freshNonce = context.nonce(activation = activated)
        val reuse = Json.objectOf("keys" to "[${key.canonicalJson()}]", "nonce" to Json.quote(freshNonce.nonce))
        routes.post(keyPath, reuse, headers = headers).requireStatus(409)
        check(context.repository.findNonce(freshNonce.receiptId)?.consumed == false)
        check(routes.get(trustPath, headers = headers).requireStatus(200).json().string("trust_list") == context.config.mobileTrustList)
        routes.post(trustPath, "{}", headers = headers).requireStatus(200)
        context.testClock.advance(Duration.ofMinutes(1))
        repeat(16) { routes.get(trustPath, headers = headers).requireStatus(200) }
        routes.get(trustPath, headers = headers).requireStatus(429)

        val source = "127.0.0.1"
        val challenge = lifecycle.issueChallenge(unit.accountHandle, unit.unitHandle, source)
        val clientData = Json.objectOf("type" to Json.quote("webauthn.get"), "challenge" to Json.quote(challenge.challenge),
            "origin" to Json.quote(SELFCARE_ORIGIN), "crossOrigin" to "false").toByteArray()
        val authenticatorData = Encoding.sha256(SELFCARE_RP_ID.toByteArray()) + byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(2).array()
        val proof = HolderAssertion("mobile-revoke", unit.unitHandle, unit.accountHandle, unit.webAuthn.credentialId,
            challenge.challengeId, source, clientData, authenticatorData,
            sign(recoveryKey.private, authenticatorData + Encoding.sha256(clientData)))
        check(lifecycle.terminalize(TerminalCommand("mobile-revoke", proof, "binding")).state == UnitState.REVOKED)
        check(context.clock.instant().isBefore(unit.sessionExpiresAt))
        routes.post(instancePath, instanceBody, headers = headers).requireStatus(401)
        routes.post(keyPath, keyBody, headers = headers).requireStatus(401)
        routes.get(trustPath, headers = headers).requireStatus(401)
    }
}

private fun testMobileHolderHardwareAttestation() {
    val hardware = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = hardware.verifier, syntheticWireHighCompat = false)
    val activated = context.activate()
    val session = checkNotNull(activated.activation.sessionToken)
    val unit = checkNotNull(context.repository.findUnit(activated.activation.unitHandle))
    val androidNonce = context.nonce()
    val appleNonce = context.nonce()
    val keys = List(10) { ecKeyPair() }
    val sessionHash = Encoding.base64Url(Encoding.sha256(session.toByteArray(Charsets.US_ASCII)))
    val header = Encoding.base64Url("""{"alg":"ES256","typ":"bgow-wallet-key-proof+jwt"}""".toByteArray())
    fun keyProof(key: KeyPair, nonce: String): String {
        val now = context.clock.instant().epochSecond
        val claims = Json.objectOf("ath" to Json.quote(sessionHash), "iat" to now.toString(), "exp" to (now + 60).toString(),
            "nonce" to Json.quote(nonce))
        val input = "$header.${Encoding.base64Url(claims.toByteArray())}"
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        return "$input.${Encoding.base64Url(signature)}"
    }
    fun body(keys: List<KeyPair>, nonce: String, evidence: String): String = Json.objectOf(
        "nonce" to Json.quote(nonce),
        "keys" to keys.joinToString(",", "[", "]") { it.public.toJwk().canonicalJson() },
        "key_proofs" to keys.joinToString(",", "[", "]") { Json.quote(keyProof(it, nonce)) },
        "hardware_attestation" to evidence,
    )
    val headers = mapOf("Authorization" to "Bearer $session", "Accept-Encoding" to "gzip", "Cache-Control" to "no-store")
    RunningRoutes(context.service).use { routes ->
        val path = "/v1/unit/credential-attestations/key"
        val invalid = body(keys, androidNonce.nonce, hardware.androidHolderAttestation(keys, ByteArray(32)))
        check(routes.post(path, invalid, headers = headers).status != 200)
        check(context.repository.findNonce(androidNonce.receiptId)?.consumed == false)
        val android = body(keys, androidNonce.nonce,
            hardware.androidHolderAttestation(keys, Encoding.decodeBase64Url(androidNonce.nonce)))
        val androidKa = routes.post(path, android, headers = headers).requireStatus(200).json().string("key_attestation")
        val androidClaims = Json.parse(String(Encoding.decodeBase64Url(androidKa.split('.')[1]))) as JsonValue.Object
        check(Json.canonical(androidClaims.fields.getValue("key_storage")) == """["iso_18045_enhanced-basic"]""")
        check((androidClaims.fields.getValue("attested_keys") as JsonValue.Array).values.size == 10)
        check(context.repository.findNonce(androidNonce.receiptId)?.consumed == true)

        val apple = hardware.appleHolderKey()
        val clientDataHash = KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
            context.config.runId, unit.unitHandle, unit.sessionHandle, appleNonce.nonce, listOf(apple.public.toJwk()),
        )
        val appleBody = body(listOf(apple), appleNonce.nonce, hardware.appleHolderAttestation(clientDataHash))
        val appleKa = routes.post(path, appleBody, headers = headers).requireStatus(200).json().string("key_attestation")
        val appleClaims = Json.parse(String(Encoding.decodeBase64Url(appleKa.split('.')[1]))) as JsonValue.Object
        check(Json.canonical(appleClaims.fields.getValue("key_storage")) == """["iso_18045_moderate"]""")
        check(Json.canonical(appleClaims.fields.getValue("user_authentication")) == """["iso_18045_basic"]""")
        check(context.repository.findUnit(unit.unitHandle)?.deviceKeys?.size == 12)
    }
}

private fun testUnitSessionRecoveryRequiresDesignatedPopKey() {
    val context = TestContext()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val popKey = ecKeyPair()
    val secondaryKey = ecKeyPair()
    val popHandle = WalletProviderService.WIA_POP_HANDLE
    val secondaryHandle = "secondary-key"
    val evidence = context.deviceEvidence(start, listOf(
        DeviceKey(popHandle, popKey.public.toJwk()), DeviceKey(secondaryHandle, secondaryKey.public.toJwk()),
    ))
    val (command) = context.activationCommand(start.attemptId, start, keyCount = 0)
    val activated = context.service.activate(command.copy(
        deviceEvidence = evidence, deviceEvidenceSignature = sign(context.adapterKeyPair.private, evidence),
    ))
    val unitHandle = start.unitHandle
    RunningRoutes(context.service).use { routes ->
        fun reauthenticate(handle: String, key: KeyPair): RouteResponse {
            val challenge = routes.post("/v1/unit/session/challenge", Json.objectOf("unit_handle" to Json.quote(unitHandle)))
                .requireStatus(200).json()
            val id = challenge.string("challenge_id")
            val transcript = "bgow-unit-session-v1\n$unitHandle\n$id\n${challenge.string("challenge")}"
            val signature = sign(key.private, transcript.toByteArray(Charsets.UTF_8))
            val body = Json.objectOf(
                "challenge_id" to Json.quote(id),
                "key_id" to Json.quote(handle),
                "proof_signature" to Json.quote(Base64.getEncoder().encodeToString(signature)),
                "unit_handle" to Json.quote(unitHandle),
            )
            return routes.post("/v1/unit/session/reauthenticate", body)
        }

        val refused = reauthenticate(secondaryHandle, secondaryKey).requireStatus(401)
        check(refused.json().string("code") == "WUA_BINDING_FAILED")
        check(context.repository.findUnit(unitHandle)?.sessionHandle == activated.sessionHandle)
        val recovered = reauthenticate(popHandle, popKey).requireStatus(200).json()
        check(recovered.string("session_handle") != activated.sessionHandle)
    }
}

internal fun verifyUnitSessionRecovery(
    fixture: PhysicalActivationFixture,
    service: WalletProviderService,
    clock: Clock,
    plannedTeardown: Instant,
    advanceClock: (Duration) -> Unit,
    reopenService: () -> WalletProviderService = { service },
) {
    val activationPath = "/v1/bootstrap/activate"
    val challengePath = "/v1/unit/session/challenge"
    val reauthenticatePath = "/v1/unit/session/reauthenticate"
    fun requestChallenge(unitHandle: String) = Json.objectOf("unit_handle" to Json.quote(unitHandle))
    fun RunningRoutes.bearerProbe(token: String, expected: Int) =
        post(
            "/v1/device-evidence/apple-assertion/challenge", "{}",
            headers = noStoreRequest + ("Authorization" to "Bearer $token"),
        ).requireStatus(expected)

    val (start, activated, challenge) = RunningRoutes(service).use { routes ->
        routes.post(challengePath, requestChallenge(SecureValues().id128()), headers = noStoreRequest).requireStatus(401)
        val start = routes.startPhysicalBootstrap()
        val activationBody = physicalActivationBody(start, fixture.apple(start))
        val activated = routes.post(activationPath, activationBody, headers = noStoreRequest).requireStatus(200).json()
        routes.bearerProbe(activated.string("session_token"), 200)
        val replay = routes.post(activationPath, activationBody, headers = noStoreRequest).requireStatus(200).json()
        check(replay.fields["idempotent_replay"] == JsonValue.BooleanValue(true))
        check(replay.fields["session_token"] == JsonValue.NullValue)
        check(replay.string("session_handle") == activated.string("session_handle"))
        val response = routes.post(challengePath, requestChallenge(start.unitHandle), headers = noStoreRequest)
            .requireStatus(200)
        check(response.cacheControl == "no-store")
        Triple(start, activated, response.json())
    }
    check(challenge.fields.keys == setOf("challenge", "challenge_id", "expires_at"))
    check(Encoding.decodeBase64Url(challenge.string("challenge")).size == 32)
    check(Instant.parse(challenge.string("expires_at")) == clock.instant().plusSeconds(300))

    fun reauthentication(challenge: JsonValue.Object, wrongTranscript: Boolean = false): String {
        val id = challenge.string("challenge_id")
        val value = challenge.string("challenge")
        return Json.objectOf(
            "challenge_id" to Json.quote(id),
            "key_id" to Json.quote("verified-unit-key"),
            "proof_signature" to Json.quote(fixture.sessionProof(start.unitHandle, id, if (wrongTranscript) "wrong" else value)),
            "unit_handle" to Json.quote(start.unitHandle),
        )
    }
    RunningRoutes(reopenService()).use { routes ->
        val proof = reauthentication(challenge)
        val response = routes.post(reauthenticatePath, proof, headers = noStoreRequest).requireStatus(200)
        check(response.cacheControl == "no-store")
        val recovered = response.json()
        val fresh = recovered.string("session_token")
        val old = activated.string("session_token")
        check(recovered.fields.keys == setOf(
            "account_handle", "session_expires_at", "session_handle", "session_token", "state", "unit_handle",
        ))
        check(recovered.string("unit_handle") == start.unitHandle)
        check(recovered.string("account_handle") == start.accountHandle)
        check(recovered.string("state") == UnitState.OPERATIONAL.name)
        check(recovered.string("session_handle") != activated.string("session_handle") && fresh != old)
        check(Instant.parse(recovered.string("session_expires_at")) == plannedTeardown)
        routes.bearerProbe(fresh, 200)
        routes.bearerProbe(old, 401)
        routes.post(reauthenticatePath, proof, headers = noStoreRequest).requireStatus(401)

        fun freshChallenge() = routes.post(challengePath, requestChallenge(start.unitHandle), headers = noStoreRequest)
            .requireStatus(200).json()
        val badProof = freshChallenge()
        routes.post(reauthenticatePath, reauthentication(badProof, wrongTranscript = true), headers = noStoreRequest)
            .requireStatus(401)
        routes.post(reauthenticatePath, reauthentication(badProof), headers = noStoreRequest).requireStatus(401)
        routes.bearerProbe(fresh, 200)

        val expiring = freshChallenge()
        advanceClock(Duration.ofMinutes(5))
        routes.post(reauthenticatePath, reauthentication(expiring), headers = noStoreRequest).requireStatus(401)
        val atTeardown = freshChallenge()
        advanceClock(Duration.between(clock.instant(), plannedTeardown))
        routes.post(challengePath, requestChallenge(start.unitHandle), headers = noStoreRequest).requireStatus(401)
        routes.post(reauthenticatePath, reauthentication(atTeardown), headers = noStoreRequest).requireStatus(401)
    }
}

internal fun targetKeyEvidence(
    adapter: KeyPair,
    runId: String,
    unitHandle: String,
    processId: String,
    nonce: String,
    keys: List<P256PublicJwk>,
    issuedAt: Instant,
): TargetKeyDeviceEvidence {
    val digest = MessageDigest.getInstance("SHA-256")
    keys.forEach { digest.update(it.toPublicKey().encoded) }
    val payload = Json.objectOf(
        "purpose" to Json.quote("bgow-ka-target-key-evidence-v1"),
        "run_id" to Json.quote(runId),
        "unit_handle" to Json.quote(unitHandle),
        "issuance_process_id" to Json.quote(processId),
        "c_nonce" to Json.quote(nonce),
        "ordered_target_spki_sha256" to Json.quote(HexFormat.of().formatHex(digest.digest())),
        "key_storage" to Json.quote(KA_HIGH_ASSURANCE),
        "user_authentication" to Json.quote(KA_HIGH_ASSURANCE),
        "issued_at" to Json.quote(issuedAt.toString()),
    ).toByteArray(StandardCharsets.UTF_8)
    return TargetKeyDeviceEvidence(payload, sign(adapter.private, payload))
}

private fun attestationInner(
    context: TestContext,
    activation: Activated,
    nonce: IssuerNonce,
    processId: String = SecureValues().id128(),
    targetIndexes: List<Int> = listOf(0),
    profileId: String = context.config.profileId,
): String {
    val keys = targetIndexes.map { activation.targetKeys[it].publicKey }
    val evidence = targetKeyEvidence(context.adapterKeyPair, context.config.runId, activation.activation.unitHandle,
        processId, nonce.nonce, keys, context.clock.instant())
    return attestationInner(profileId, nonce, nonce.issuanceKind, processId, keys, evidence)
}

private fun attestationInner(
    profileId: String, nonce: IssuerNonce, kind: IssuanceKind, processId: String,
    keys: List<P256PublicJwk>, evidence: TargetKeyDeviceEvidence?,
): String {
    val fields = mutableListOf(
        "c_nonce" to Json.quote(nonce.nonce),
        "credential_format" to Json.quote(kind.name),
        "issuance_process_id" to Json.quote(processId),
        "ordered_target_public_keys" to keys.joinToString(prefix = "[", postfix = "]", separator = ",") { it.canonicalJson() },
        "profile_id" to Json.quote(profileId),
        "target_issuer" to Json.quote(nonce.issuer),
    )
    if (evidence != null) {
        fields += "device_evidence" to Json.quote(Encoding.base64Url(evidence.payload))
        fields += "device_evidence_signature" to Json.quote(Encoding.base64Url(evidence.signature))
    }
    return Json.objectOf(*fields.toTypedArray())
}

private fun attestationHeaders(activation: Activated, body: ByteArray): Map<String, String> {
    val context = activation.context
    val token = activation.activation.sessionToken!!
    val inner = runCatching { BgowPad.decode(body, 65_536) }.getOrDefault(body)
    val signingKey = context.activationPopKeys.getValue(activation.bootstrap.attemptId).private
    val endpoint = "https://wallet-provider.bg-open-wallet.test/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val authorization = walletAttestationAuthorization(token, endpoint, Encoding.sha256Hex(inner), signingKey, context.clock.instant())
    return mapOf(
        "Accept-Encoding" to "bgow-pad-v1",
        "Cache-Control" to "no-store",
        "Content-Encoding" to "bgow-pad-v1",
        "Wallet-Unit-Authorization" to authorization,
    )
}

internal fun walletAttestationAuthorization(
    token: String,
    endpoint: String,
    digest: String,
    key: java.security.PrivateKey,
    now: Instant,
): String {
    val iat = now.epochSecond
    val header = Json.objectOf("alg" to Json.quote("ES256"), "typ" to Json.quote(WALLET_ATTESTATION_PROOF_TYPE))
    val payload = Json.objectOf(
        "ath" to Json.quote(Encoding.base64Url(Encoding.sha256(token.toByteArray(Charsets.US_ASCII)))),
        "body_sha256" to Json.quote(digest),
        "htm" to Json.quote("POST"),
        "htu" to Json.quote(endpoint),
        "iat" to iat.toString(),
        "exp" to (iat + 60).toString(),
        "jti" to Json.quote(SecureValues().id128()),
    )
    val signingInput = listOf(header, payload).joinToString(".") { Encoding.base64Url(it.toByteArray(Charsets.UTF_8)) }
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key)
        update(signingInput.toByteArray(Charsets.US_ASCII))
        sign()
    }
    return "$signingInput.${Encoding.base64Url(signature)}"
}

private fun paddedAttestation(inner: String): ByteArray =
    BgowPad.encode(inner.toByteArray(StandardCharsets.UTF_8), 65_536)

private fun decodedAttestation(response: RouteResponse): JsonValue.Object =
    Json.parse(BgowPad.decode(response.bodyBytes, 65_536).toString(StandardCharsets.UTF_8)) as JsonValue.Object

private fun withUnknownMember(body: String, name: String): String {
    check(body.endsWith('}'))
    val separator = if (body == "{}") "" else ","
    return body.dropLast(1) + separator + Json.quote(name) + ":\"asserted\"}"
}

private fun assertStable(response: RouteResponse, status: Int, body: String) {
    check(response.status == status) { "expected HTTP $status, got ${response.status}: ${response.body}" }
    check(response.body == body) { "unexpected response body: ${response.body}" }
    check(response.contentType?.startsWith("application/json") == true) { "unexpected content type: ${response.contentType}" }
}

private fun testActivationPrerequisitesRefuseIndependently() {
    val context = TestContext()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val attempt = start.attemptId
    val bootstrap = context.repository.findBootstrap(attempt) ?: error("bootstrap missing")
    val webKey = ecKeyPair()
    fun client(origin: String) = Json.objectOf(
        "challenge" to Json.quote(start.webauthnChallenge),
        "crossOrigin" to "false",
        "origin" to Json.quote(origin),
        "type" to Json.quote("webauthn.create"),
    ).toByteArray(StandardCharsets.UTF_8)
    val verifier = WebAuthnVerifier(context.clock)
    refused { verifier.verify(bootstrap, client("https://phishing.invalid"), attestation(start, webKey, SecureValues().id128())) }
    refused {
        verifier.verify(
            bootstrap,
            client("https://selfcare.bg-open-wallet.test"),
            attestation(start, webKey, SecureValues().id128(), rpId = "wrong.bg-open-wallet.test"),
        )
    }
    refused {
        verifier.verify(
            bootstrap,
            client("https://selfcare.bg-open-wallet.test"),
            attestation(start, webKey, SecureValues().id128(), flags = 0x41),
        )
    }

    val distinctKeys = listOf(
        DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk()),
        DeviceKey("target-0", ecKeyPair().public.toJwk()),
    )
    val evidence = context.deviceEvidence(start, distinctKeys)
    refused { DeviceEvidenceVerifier(context.adapterKeyPair.public).verify(evidence, ByteArray(72)) }
    val realLane = context.deviceEvidence(start, distinctKeys, assurance = "PHYSICAL", lane = "PHYSICAL_DEVICE")
    refused {
        DeviceEvidenceVerifier(context.adapterKeyPair.public).verify(
            realLane,
            sign(context.adapterKeyPair.private, realLane),
        )
    }
    val overlapping = listOf(
        DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk()),
        DeviceKey("target-0", webKey.public.toJwk()),
    )
    val overlappingEvidence = context.deviceEvidence(start, overlapping)
    refused {
        context.service.activate(
            ActivateCommand(
                attempt,
                start.bindingSecret,
                client("https://selfcare.bg-open-wallet.test"),
                attestation(start, webKey, SecureValues().id128()),
                overlappingEvidence,
                sign(context.adapterKeyPair.private, overlappingEvidence),
            ),
        )
    }
}

private fun testOffCurveRecoveryKeyNeverBecomesOperational() {
    val context = TestContext()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val recovery = ecKeyPair()
    val clientData = Json.objectOf(
        "challenge" to Json.quote(start.webauthnChallenge),
        "crossOrigin" to "false",
        "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
        "type" to Json.quote("webauthn.create"),
    ).toByteArray(StandardCharsets.UTF_8)
    val evidenceKeys = listOf(DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk()))
    val evidence = context.deviceEvidence(start, evidenceKeys)
    val offCurve = P256PublicJwk(Encoding.base64Url(ByteArray(32)), Encoding.base64Url(ByteArray(32)))
    val command = ActivateCommand(
        start.attemptId,
        start.bindingSecret,
        clientData,
        attestation(start, recovery, SecureValues().id128(), recoveryJwk = offCurve),
        evidence,
        sign(context.adapterKeyPair.private, evidence),
    )
    refusedWith("WUA_RECOVERY_ENROLLMENT_REQUIRED") { context.service.activate(command) }
    check(context.repository.findUnit(start.unitHandle) == null)
    check(context.repository.findBootstrap(start.attemptId)?.disposition == BootstrapDisposition.OPEN)
    println("PROOF recovery-public-key off-curve=refused operational-state=absent")
}

private fun testActivationAndIdempotency() {
    val context = TestContext()
    val first = context.service.startBootstrap(StartBootstrapCommand())
    val command = StartBootstrapCommand(first.attemptId, first.bindingSecret)
    val second = context.service.startBootstrap(command)
    check(first == second)
    check(Encoding.decodeBase64Url(first.accountHandle).size == 16)
    check(Encoding.decodeBase64Url(first.unitHandle).size == 16)
    refused { context.service.startBootstrap(command.copy(bindingSecret = SecureValues().sessionToken())) }

    val activated = context.activate()
    check(activated.activation.state == UnitState.OPERATIONAL)
    check(activated.activation.sessionToken != null)
    check(activated.activation.credentialFlowWiaCount == 0)
    check(activated.activation.credentialFlowKaCount == 0)
    check(context.keyOperations.signingInputs.isEmpty())
    val unit = context.repository.findUnit(activated.activation.unitHandle) ?: error("unit missing")
    check(unit.webAuthn.publicKey !in unit.deviceKeys.values.map { it.publicKey })
}

private fun testCancelledAndAbandonedBootstrapRefuseActivation() {
    for (abandoned in listOf(false, true)) {
        val context = TestContext()
        val start = context.service.startBootstrap(StartBootstrapCommand())
        val attemptId = start.attemptId
        val (command) = context.activationCommand(attemptId, start)
        context.service.cancelBootstrap(attemptId, abandoned)
        check(context.repository.findBootstrap(attemptId)?.disposition == if (abandoned) {
            BootstrapDisposition.ABANDONED
        } else {
            BootstrapDisposition.CANCELLED
        })
        refused { context.service.activate(command) }
    }
}

private fun testIssuerNonceAuthenticationAndServerEstablishedValues() {
    val context = TestContext()
    context.activate()
    val payload = context.rawNoncePayload()
    val timestamp = context.clock.instant().epochSecond.toString()
    refused { context.service.registerIssuerNonce(payload, timestamp, ByteArray(32)) }
    refused { context.nonce(extra = "client_id" to "caller-selected") }
    refused { context.nonce(extra = "issued_at" to "1900-01-01T00:00:00Z") }
    refused { context.nonce(extra = "expires_at" to "2999-01-01T00:00:00Z") }
    refused { context.nonce(extra = "target_jwk" to "caller-selected") }
    val accepted = context.service.registerIssuerNonce(payload, timestamp, context.issuerMac(timestamp, payload))
    check(accepted.issuedAt == context.clock.instant())
    check(accepted.expiresAt == context.clock.instant().plus(Duration.ofMinutes(5)))
    refused { context.service.registerIssuerNonce(payload, timestamp, context.issuerMac(timestamp, payload)) }
    refused { context.service.registerIssuerNonce(payload, (context.clock.instant().epochSecond - 61).toString(), context.issuerMac((context.clock.instant().epochSecond - 61).toString(), payload)) }
}

private fun testEveryRouteBodyRejectsUnknownFields() {
    val unknownCandidates = setOf(
        "account_handle", "binding_digest", "client_id", "expires_at", "issued_at", "nonce",
        "session_handle", "target_jwk", "unit_handle",
    )

    val bootstrap = TestContext()
    RunningRoutes(bootstrap.service).use { routes ->
        for (unknown in unknownCandidates - setOf("attempt_id", "binding_secret")) {
            assertStable(
                routes.post("/v1/bootstrap", withUnknownMember("{}", unknown)),
                401,
                "{\"code\":\"WUA_BINDING_FAILED\"}",
            )
            check(routes.post("/v1/bootstrap", "{}").status == 200)
        }
    }

    val activation = TestContext()
    RunningRoutes(activation.service).use { routes ->
        val allowed = setOf(
            "attempt_id", "attestation_object", "binding_secret", "client_data_json", "device_evidence",
            "device_evidence_signature",
        )
        for (unknown in unknownCandidates - allowed) {
            val start = activation.service.startBootstrap(StartBootstrapCommand())
            val body = activationBody(activation, start)
            assertStable(
                routes.post("/v1/bootstrap/activate", withUnknownMember(body, unknown)),
                401,
                "{\"code\":\"WUA_BINDING_FAILED\"}",
            )
            check(routes.post("/v1/bootstrap/activate", body).status == 200)
        }
    }

    val issuer = TestContext()
    issuer.activate()
    RunningRoutes(issuer.service).use { routes ->
        val allowed = setOf(
            "account_handle", "issuance_kind", "issuer", "maximum_credential_valid_until", "nonce",
            "session_handle", "unit_handle",
        )
        for (unknown in unknownCandidates - allowed) {
            val body = issuer.rawNoncePayload().toString(StandardCharsets.UTF_8)
            val mutated = withUnknownMember(body, unknown)
            val timestamp = issuer.clock.instant().epochSecond.toString()
            val mutatedHeaders = mapOf(
                "X-BGOW-Issuer-Timestamp" to timestamp,
                "X-BGOW-Issuer-Signature" to Encoding.base64Url(
                    issuer.issuerMac(timestamp, mutated.toByteArray(StandardCharsets.UTF_8)),
                ),
            )
            assertStable(
                routes.post("/internal/v1/issuer-nonces", mutated, headers = mutatedHeaders),
                401,
                "{\"code\":\"WUA_BINDING_FAILED\"}",
            )
            val headers = mapOf(
                "X-BGOW-Issuer-Timestamp" to timestamp,
                "X-BGOW-Issuer-Signature" to Encoding.base64Url(
                    issuer.issuerMac(timestamp, body.toByteArray(StandardCharsets.UTF_8)),
                ),
            )
            check(routes.post("/internal/v1/issuer-nonces", body, headers = headers).status == 200)
        }
    }

    val issuance = TestContext()
    val activated = issuance.activate()
    RunningRoutes(issuance.service).use { routes ->
        val allowed = setOf(
            "c_nonce", "credential_format", "device_evidence", "device_evidence_signature", "issuance_process_id",
            "ordered_target_public_keys", "profile_id", "target_issuer",
        )
        (unknownCandidates - allowed).forEachIndexed { index, unknown ->
            val nonce = issuance.nonce()
            val body = attestationInner(issuance, activated, nonce, targetIndexes = listOf(index))
            val padded = paddedAttestation(withUnknownMember(body, unknown))
            val rejected = routes.postBytes(
                "/proof-of-age/v1/${issuance.config.runId}/wallet-attestations",
                padded,
                "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
                attestationHeaders(activated, padded),
            )
            check(rejected.status == 400)
            check((decodedAttestation(rejected)).string("code") == "WUA_WIA_WIRE_INVALID")
        }
    }
}

private fun testCanonicalWalletAttestationWire() {
    val context = TestContext()
    val activated = context.activate()
    val nonce = context.nonce()
    val inner = attestationInner(context, activated, nonce)
    check(Json.canonical(Json.parse(inner)) == inner) {
        "test request is not canonical: inner=$inner canonical=${Json.canonical(Json.parse(inner))}"
    }
    val encoded = paddedAttestation(inner)
    check(encoded.size == 65_536)
    RunningRoutes(context.service).use { routes ->
        val headers = attestationHeaders(activated, encoded)
        val response = routes.postBytes(
            "/proof-of-age/v1/${context.config.runId}/wallet-attestations",
            encoded,
            "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            headers,
        )
        check(response.status == 200) { "canonical issuance returned ${response.status}: ${decodedAttestation(response).fields}" }
        check(response.bodyBytes.size == 65_536)
        check(response.contentType == "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json")
        check(response.contentEncoding == "bgow-pad-v1")
        check(response.cacheControl == "no-store")
        check(response.headerNames == setOf("content-type", "content-encoding", "content-length", "cache-control"))
        val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
        val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
        val replay = routes.postBytes(path, encoded, mediaType, headers)
        check(replay.status == 409 && decodedAttestation(replay).string("code") == "WUA_REPLAY")
        val freshRetry = routes.postBytes(path, encoded, mediaType, attestationHeaders(activated, encoded))
        check(freshRetry.status == 200 && freshRetry.bodyBytes.contentEquals(response.bodyBytes))
        val rawToken = routes.postBytes(path, encoded, mediaType,
            headers + ("Wallet-Unit-Authorization" to activated.activation.sessionToken!!))
        check(rawToken.status == 401)
        val mismatched = paddedAttestation(attestationInner(context, activated, context.nonce(), targetIndexes = listOf(1)))
        check(routes.postBytes(path, mismatched, mediaType, attestationHeaders(activated, encoded)).status == 401)
        for (extra in listOf("Cookie", "User-Agent", "X-Extra")) {
            val rejected = routes.postBytes(path, encoded, mediaType, attestationHeaders(activated, encoded) + (extra to "extra"))
            check(rejected.status == 400 && rejected.headerNames == response.headerNames)
        }
        val result = decodedAttestation(response)
        check(result.fields.keys == setOf("issuance_process_id", "ka_compact_jwt", "wia_compact_jwt"))
        check(routes.post("/v1/issuance", "{}").status == 404)

        var nextTargetIndex = 1
        fun assertWireGuard(
            field: String,
            status: Int,
            code: String,
            runId: String = context.config.runId,
            mediaType: String = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            contentEncoding: String = "bgow-pad-v1",
            cacheControl: String = "no-store",
            profileId: String = context.config.profileId,
        ) {
            val candidateNonce = context.nonce(activation = activated)
            val targetIndex = nextTargetIndex++
            val candidateBody = paddedAttestation(
                attestationInner(context, activated, candidateNonce, targetIndexes = listOf(targetIndex), profileId = profileId),
            )
            val candidate = routes.postBytes(
                "/proof-of-age/v1/$runId/wallet-attestations", candidateBody,
                mediaType,
                attestationHeaders(activated, candidateBody) + mapOf(
                    "Content-Encoding" to contentEncoding,
                    "Cache-Control" to cacheControl,
                ),
            )
            check(candidate.status == status) {
                "$field guard: expected HTTP $status, got ${candidate.status}"
            }
            check(decodedAttestation(candidate).string("code") == code) {
                "$field guard: expected $code, got ${decodedAttestation(candidate).fields}"
            }
        }
        assertWireGuard("path run_id", 401, "WUA_BINDING_FAILED", runId = "AQEBAQEBAQEBAQEBAQEBAQ")
        assertWireGuard("request media type", 400, "WUA_WIA_WIRE_INVALID", mediaType = "application/json")
        assertWireGuard("Content-Encoding", 400, "WUA_WIA_WIRE_INVALID", contentEncoding = "identity")
        assertWireGuard("Cache-Control", 400, "WUA_WIA_WIRE_INVALID", cacheControl = "no-cache")
        assertWireGuard("body profile_id", 401, "WUA_BINDING_FAILED", profileId = "onboarding-synthetic-v2")

        val malformed = routes.postBytes(
            "/proof-of-age/v1/${context.config.runId}/wallet-attestations",
            encoded.copyOf(65_535),
            "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            attestationHeaders(activated, encoded),
        )
        check(malformed.status == 400)
        check(malformed.bodyBytes.size == 65_536)
        check(decodedAttestation(malformed).string("code") == "WUA_WIA_WIRE_INVALID")
        println(
            "PROOF canonical-wallet-attestation route=present old-route=absent request-bytes=${encoded.size} " +
                "response-bytes=${response.bodyBytes.size} content-encoding=${response.contentEncoding} cache=${response.cacheControl}",
        )
    }
}

private fun testCanonicalHardwareAttestationConsumesProofOnce() {
    val hardware = PhysicalActivationFixture()
    val context = TestContext(hardwareVerifier = hardware.verifier, syntheticWireHighCompat = false)
    val wallet = context.activate()
    val nonce = context.nonce()
    val holder = ecKeyPair()
    val keys = listOf(holder.public.toJwk())
    val processId = SecureValues().id128()
    val evidence = targetKeyEvidence(context.adapterKeyPair, context.config.runId, wallet.activation.unitHandle,
        processId, nonce.nonce, keys, context.clock.instant())
    val base = Json.parse(attestationInner(context.config.profileId, nonce, nonce.issuanceKind, processId, keys, evidence)) as JsonValue.Object
    val attestation = Json.parse(hardware.androidHolderAttestation(listOf(holder), Encoding.decodeBase64Url(nonce.nonce)))
    val body = paddedAttestation(Json.canonical(JsonValue.Object(base.fields + ("hardware_attestation" to attestation))))
    val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
    val headers = attestationHeaders(wallet, body)
    RunningRoutes(context.service).use { routes ->
        val issued = routes.postBytes(path, body, mediaType, headers)
        check(issued.status == 200) { decodedAttestation(issued).fields }
        val replay = routes.postBytes(path, body, mediaType, headers)
        check(replay.status == 409 && decodedAttestation(replay).string("code") == "WUA_REPLAY")
    }
}

private fun testWalletAttestationClosesAtCoverRelease() {
    val context = TestContext(plannedTeardownOffset = Duration.ofSeconds(6))
    val wallet = context.activate()
    val nonce = context.nonce()
    val processId = SecureValues().id128()
    val padded = paddedAttestation(attestationInner(context, wallet, nonce, processId = processId))
    var erasureAttempts = 0
    var failErasure = true
    val repository = object : WalletRepository by context.repository {
        override fun eraseAttestationRecovery() {
            erasureAttempts++
            if (failErasure) throw IllegalStateException("test repository erasure unavailable")
            context.repository.eraseAttestationRecovery()
        }
    }
    val service = context.newService(repository, context.keyOperations)
    val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
    val responseMediaType = "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json"
    RunningRoutes(service, coverReleaseDelay = Duration.ofSeconds(5), coverDelay = { delay ->
        context.testClock.advance(Duration.ofSeconds(6))
        check(runCatching { service.purgeAttestationRecoveryAtTeardown() }.isFailure)
        kotlinx.coroutines.delay(delay.toMillis() + 1)
    }).use { routes ->
        val started = System.nanoTime()
        val late = routes.postBytes(path, padded, mediaType, attestationHeaders(wallet, padded))
        check(Duration.ofNanos(System.nanoTime() - started).toMillis() in 5_000..5_200)
        check(late.status == 400 && late.bodyBytes.size == 65_536 && late.contentType == responseMediaType)
        check(late.contentEncoding == "bgow-pad-v1" && late.cacheControl == "no-store")
        check(BgowPad.decode(late.bodyBytes, 65_536).decodeToString() == """{"code":"WUA_ATTESTATION_EXPIRED"}""")
        check(erasureAttempts == 1)
    }
    RunningRoutes(service).use { routes ->
        val replay = routes.postBytes(path, padded, mediaType, attestationHeaders(wallet, padded))
        check(replay.status == 400 && decodedAttestation(replay).string("code") == "WUA_ATTESTATION_EXPIRED")
        check(erasureAttempts == 1)
    }
    failErasure = false
    check(service.purgeAttestationRecoveryAtTeardown() && erasureAttempts == 2)
    val erased = checkNotNull(context.repository.findStoredIssuance(processId, nonce.issuanceKind))
    check(erased.invalidated && erased.result.paddedResponse == null)
    check(erased.result.wia.compactJwt.isEmpty() && erased.result.ka.compactJwt.isEmpty())
}

private fun testLegacyWalletAttestationRefusesPaddedRecovery() {
    val context = TestContext()
    val wallet = context.activate()
    val nonce = context.nonce()
    val body = paddedAttestation(attestationInner(context, wallet, nonce, processId = SecureValues().id128()))
    val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
    RunningRoutes(context.service).use { routes ->
        check(routes.postBytes(path, body, mediaType, attestationHeaders(wallet, body)).status == 200)
    }
    val legacy = object : WalletRepository by context.repository {
        override fun findStoredIssuance(processId: String, kind: IssuanceKind): StoredIssuance? =
            context.repository.findStoredIssuance(processId, kind)?.let { it.copy(result = it.result.copy(paddedResponse = null)) }
    }
    val upgraded = context.newService(legacy, context.keyOperations)
    RunningRoutes(upgraded, coverReleaseDelay = Duration.ofSeconds(5)).use { routes ->
        val response = routes.postBytes(path, body, mediaType, attestationHeaders(wallet, body))
        check(response.status == 409 && response.bodyBytes.size == 65_536)
        check(decodedAttestation(response).string("code") == "WUA_AMBIGUOUS_RESULT")
    }
}

private fun testWalletAttestationRecoveryExpiresDuringCover() {
    val context = TestContext()
    context.testClock.advance(Duration.ofMillis(750))
    val wallet = context.activate()
    val nonce = context.nonce()
    val processId = SecureValues().id128()
    val body = paddedAttestation(attestationInner(context, wallet, nonce, processId = processId))
    val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
    RunningRoutes(context.service).use { routes ->
        check(routes.postBytes(path, body, mediaType, attestationHeaders(wallet, body)).status == 200)
    }
    val signedExpiry = Instant.ofEpochSecond(context.clock.instant().epochSecond + 900)
    context.testClock.advance(Duration.ofSeconds(898))
    RunningRoutes(context.service, coverReleaseDelay = Duration.ofSeconds(5), coverDelay = {
        val retained = checkNotNull(context.repository.findStoredIssuance(processId, nonce.issuanceKind))
        check(context.clock.instant() < retained.result.wia.expiresAt && context.clock.instant() < retained.result.ka.expiresAt)
        context.testClock.advance(Duration.between(context.clock.instant(), signedExpiry))
        check(context.clock.instant() < retained.result.wia.expiresAt && context.clock.instant() < retained.result.ka.expiresAt)
    }).use { routes ->
        val expired = routes.postBytes(path, body, mediaType, attestationHeaders(wallet, body))
        check(expired.status == 400 && decodedAttestation(expired).string("code") == "WUA_ATTESTATION_EXPIRED")
    }
}

private fun testWalletAttestationSlowOversizedBody() {
    val context = TestContext()
    val oversized = ByteArray(WALLET_ATTESTATION_BODY_BYTES + 1)
    RunningRoutes(context.service, coverReleaseDelay = Duration.ofSeconds(5)).use { routes ->
        val started = System.nanoTime()
        val rejected = routes.postBytes("/proof-of-age/v1/${context.config.runId}/wallet-attestations", oversized,
            "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json", emptyMap(), uploadPauseMillis = 2_000)
        val elapsed = Duration.ofNanos(System.nanoTime() - started)
        check(rejected.status == 400 && rejected.bodyBytes.size == WALLET_ATTESTATION_BODY_BYTES)
        check(elapsed >= Duration.ofSeconds(7)) { "Cover delay started before oversized body rejection: $elapsed" }
    }
}

/** R16 #11: Enforce mandatory Accept-Encoding: bgow-pad-v1 and 5,000–5,100 ms cover release window on wallet-attestations. */
private fun testWalletAttestationCoverExchangeContract() {
    val context = TestContext()
    val activated = context.activate()
    val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
    val mediaType = "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"

    // 1. Missing or wrong Accept-Encoding -> 400 padded response HELD for remaining 5,000 ms window after full body read!
    val recordedDelays = java.util.concurrent.CopyOnWriteArrayList<Duration>()
    val monotonicNanos = java.util.concurrent.atomic.AtomicLong(1_000_000_000L)
    RunningRoutes(
        context.service,
        coverReleaseDelay = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS),
        coverReleaseWindowMax = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MAX_MS),
        coverNanoTime = { monotonicNanos.addAndGet(10_000_000L) }, // +10ms per observation
        coverDelay = { d -> recordedDelays.add(d) },
    ).use { routes ->
        val nonce1 = context.nonce(activation = activated)
        val body1 = paddedAttestation(attestationInner(context, activated, nonce1, targetIndexes = listOf(0)))
        val missingAccept = routes.postBytes(path, body1, mediaType, attestationHeaders(activated, body1) - "Accept-Encoding")
        check(missingAccept.status == 400 && missingAccept.bodyBytes.size == 65_536 &&
            missingAccept.contentEncoding == "bgow-pad-v1" &&
            decodedAttestation(missingAccept).string("code") == "WUA_WIA_WIRE_INVALID") {
            "missing Accept-Encoding: bgow-pad-v1 must return 400 padded error, got ${missingAccept.status}"
        }
        check(recordedDelays.size == 1 && recordedDelays[0] == Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS - 10L)) {
            "missing Accept-Encoding error must still hold 5,000 ms cover release window, got $recordedDelays"
        }

        val wrongAccept = routes.postBytes(path, body1, mediaType, attestationHeaders(activated, body1) + ("Accept-Encoding" to "gzip"))
        check(wrongAccept.status == 400 && wrongAccept.bodyBytes.size == 65_536 &&
            decodedAttestation(wrongAccept).string("code") == "WUA_WIA_WIRE_INVALID")
        check(recordedDelays.size == 2 && recordedDelays[1] == Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS - 10L))

        // Valid request -> 200 padded response ALSO held for remaining 5,000 ms window after full body read!
        val ok = routes.postBytes(path, body1, mediaType, attestationHeaders(activated, body1))
        check(ok.status == 200 && ok.bodyBytes.size == 65_536 && ok.contentEncoding == "bgow-pad-v1") {
            "valid wallet attestation with Accept-Encoding: bgow-pad-v1 must return 200, got ${ok.status}"
        }
        check(recordedDelays.size == 3 && recordedDelays[2] == Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS - 10L))
    }

    // 2. Abort if the cover delay pushes the actual release boundary past 5,100 ms.
    val overrunCalls = java.util.concurrent.atomic.AtomicLong(0)
    RunningRoutes(
        context.service,
        coverReleaseDelay = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS),
        coverReleaseWindowMax = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MAX_MS),
        coverNanoTime = {
            val c = overrunCalls.incrementAndGet()
            // Advance past the ceiling after the scheduled delay completes.
            if (c <= 2L) 1_000_000_000L else 7_000_000_000L
        },
        coverDelay = {},
    ).use { routes ->
        val nonce2 = context.nonce(activation = activated)
        val body2 = paddedAttestation(attestationInner(context, activated, nonce2, targetIndexes = listOf(1)))
        val overrun = runCatching { routes.postBytes(path, body2, mediaType, attestationHeaders(activated, body2)) }
        check(overrun.exceptionOrNull().let { it is java.io.EOFException || it is java.net.SocketException }) {
            "Cover overrun must abort the exchange: $overrun"
        }
    }
    val workerInterrupted = CountDownLatch(1)
    val slowRepository = object : WalletRepository by context.repository {
        override fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord? {
            try {
                Thread.sleep(6_000)
            } catch (failure: InterruptedException) {
                workerInterrupted.countDown()
                throw failure
            }
            return context.repository.findUnitBySessionTokenHash(sessionTokenHash)
        }
    }
    val slowService = context.newService(slowRepository, context.keyOperations)
    val slowBody = paddedAttestation(attestationInner(context, activated, context.nonce(), targetIndexes = listOf(2)))
    RunningRoutes(slowService, coverReleaseDelay = Duration.ofMillis(5_000)).use { routes ->
        val start = System.nanoTime()
        val response = routes.postBytes(path, slowBody, mediaType, attestationHeaders(activated, slowBody))
        val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
        check(elapsed in 5_000..5_200) { "Cover deadline escaped the worker budget: ${elapsed}ms" }
        check(response.status == 409 && decodedAttestation(response).string("code") == "WUA_AMBIGUOUS_RESULT")
        check(workerInterrupted.await(100, TimeUnit.MILLISECONDS))
    }
    // R23 #6: Out-of-order wire headers and non-POST HTTP methods on wallet-attestations return padded 65,536-byte cover errors.
    RunningRoutes(context.service, coverReleaseDelay = Duration.ZERO).use { routes ->
        val validBody = paddedAttestation(attestationInner(context, activated, context.nonce(), targetIndexes = listOf(3)))
        val validHeaders = attestationHeaders(activated, validBody)
        val swappedHeaders = listOf(
            "Content-Type" to mediaType,
            "Wallet-Unit-Authorization" to validHeaders.getValue("Wallet-Unit-Authorization"),
            "Content-Encoding" to "bgow-pad-v1",
            "Accept-Encoding" to "bgow-pad-v1",
            "Content-Length" to validBody.size.toString(),
            "Cache-Control" to "no-store",
        )
        val reordered = routes.postBytes(path, validBody, mediaType, emptyMap(), rawOrderedHeaders = swappedHeaders)
        check(reordered.status == 400 && reordered.bodyBytes.size == WALLET_ATTESTATION_BODY_BYTES &&
            reordered.contentEncoding == "bgow-pad-v1" && decodedAttestation(reordered).string("code") == "WUA_WIA_WIRE_INVALID")
        for (wrongMethod in listOf("GET", "PUT", "DELETE")) {
            val methodResp = routes.postBytes(path, ByteArray(0), mediaType, validHeaders, method = wrongMethod)
            check(methodResp.status == 400 && methodResp.bodyBytes.size == WALLET_ATTESTATION_BODY_BYTES &&
                methodResp.contentEncoding == "bgow-pad-v1" && methodResp.cacheControl == "no-store" &&
                decodedAttestation(methodResp).string("code") == "WUA_WIA_WIRE_INVALID") {
                "non-POST $wrongMethod on wallet-attestations must return padded 400, got ${methodResp.status} size=${methodResp.bodyBytes.size}"
            }
        }
    }
    println("PROOF R16-#11+R23-#6 wallet-attestations accept_encoding=mandatory header_order=strict non_post=padded release_window_ms=5000..5100 overrun=aborted")
}

private data class MediaTypeShape(val name: String, val declarations: List<String>, val accepted: Boolean)

private fun testEveryPostRouteEnforcesJsonContentType() {
    val shapes = listOf(
        MediaTypeShape("missing", emptyList(), false),
        MediaTypeShape("empty", listOf(""), false),
        MediaTypeShape("plain", listOf("text/plain"), false),
        MediaTypeShape("xml", listOf("application/xml"), false),
        MediaTypeShape("structured-suffix", listOf("application/problem+json"), false),
        MediaTypeShape("combined-mixed", listOf("application/json, text/plain"), false),
        MediaTypeShape("combined-json", listOf("application/json, application/json"), false),
        MediaTypeShape("duplicate-mixed", listOf("application/json", "text/plain"), false),
        MediaTypeShape("duplicate-json", listOf("application/json", "application/json"), false),
        MediaTypeShape("json", listOf("application/json"), true),
        MediaTypeShape("case-insensitive", listOf("Application/JSON"), true),
        MediaTypeShape("token-parameter", listOf("application/json; charset=UTF-8"), true),
        MediaTypeShape("quoted-parameter", listOf("application/json; profile=\"example\""), true),
        MediaTypeShape("quoted-comma", listOf("application/json; profile=\"a,b\""), true),
        MediaTypeShape("empty-quoted", listOf("application/json; profile=\"\""), true),
        MediaTypeShape("escaped-quoted", listOf("application/json; profile=\"a\\\"b\\\\c\""), true),
        MediaTypeShape(
            "multiple-parameters",
            listOf("application/json; charset=UTF-8; profile=\"a,b\""),
            true,
        ),
        MediaTypeShape("trailing-semicolon", listOf("application/json;"), false),
        MediaTypeShape("missing-value", listOf("application/json; profile="), false),
        MediaTypeShape("unterminated-quoted", listOf("application/json; profile=\"a,b"), false),
        MediaTypeShape("unquoted-comma", listOf("application/json; profile=a,b"), false),
        MediaTypeShape("whitespace-around-equals", listOf("application/json; profile = value"), false),
        MediaTypeShape("empty-parameter", listOf("application/json;;profile=value"), false),
    )
    val statuses = shapes.associate { it.name to mutableListOf<Int>() }

    fun record(shape: MediaTypeShape, response: RouteResponse, acceptedStatus: Int, internal: Boolean = false) {
        statuses.getValue(shape.name) += response.status
        if (shape.accepted) {
            check(response.status == acceptedStatus) {
                "${shape.name}: expected HTTP $acceptedStatus, got ${response.status}: ${response.body}"
            }
        } else {
            assertStable(
                response,
                415,
                if (internal) {
                    "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}"
                } else {
                    "{\"code\":\"WUA_WIA_WIRE_INVALID\"}"
                },
            )
        }
    }

    val bootstrap = TestContext()
    RunningRoutes(bootstrap.service).use { routes ->
        shapes.forEach { shape ->
            record(shape, routes.postWithContentTypes("/v1/bootstrap", "{}", shape.declarations), 200)
        }
    }

    val activation = TestContext()
    val start = activation.service.startBootstrap(StartBootstrapCommand())
    val body = activationBody(activation, start)
    RunningRoutes(activation.service).use { routes ->
        shapes.forEach { shape ->
            record(shape, routes.postWithContentTypes("/v1/bootstrap/activate", body, shape.declarations), 200)
        }
    }

    val issuer = TestContext()
    issuer.activate()
    RunningRoutes(issuer.service).use { routes ->
        shapes.forEach { shape ->
            val nonceBody = issuer.rawNoncePayload().toString(StandardCharsets.UTF_8)
            val timestamp = issuer.clock.instant().epochSecond.toString()
            val headers = mapOf(
                "X-BGOW-Issuer-Timestamp" to timestamp,
                "X-BGOW-Issuer-Signature" to Encoding.base64Url(
                    issuer.issuerMac(timestamp, nonceBody.toByteArray(StandardCharsets.UTF_8)),
                ),
            )
            record(
                shape,
                routes.postWithContentTypes("/internal/v1/issuer-nonces", nonceBody, shape.declarations, headers),
                200,
                internal = true,
            )
        }
    }

    val wus = TestContext()
    RunningRoutes(wus.service).use { routes ->
        shapes.forEach { shape ->
            record(shape, routes.postWithContentTypes("/v1/wus", "{}", shape.declarations), 401)
        }
    }

    shapes.forEach { shape ->
        val values = statuses.getValue(shape.name)
        check(values.size == 4)
        println(
            "CONTENT_TYPE ${shape.name} bootstrap=${values[0]} activation=${values[1]} " +
                "issuer_nonce=${values[2]} wus=${values[3]}",
        )
    }
}

private fun testHealthRoutesRejectUnexpectedBodiesStably() {
    val context = TestContext()
    val bodyShapes = listOf(
        "{\"extra\":{\"nested\":true}}" to "application/json",
        "{\"extra\":true,\"extra\":false}" to "application/json",
        "{\"ExTrA\":true}" to "application/json",
        "  { \" extra \" : true }  " to "application/json",
        "[\"extra\"]" to "application/json",
        "unexpected" to "text/plain",
    )
    RunningRoutes(context.service).use { routes ->
        assertStable(routes.get("/livez"), 200, "{\"status\":\"live\"}")
        assertStable(routes.get("/readyz"), 200, "{\"status\":\"ready\"}")
        for (path in listOf("/livez", "/readyz")) {
            bodyShapes.forEach { (body, contentType) ->
                assertStable(
                    routes.get(path, body, contentType),
                    400,
                    "{\"code\":\"WUA_WIA_WIRE_INVALID\"}",
                )
            }
        }
    }
}

private fun testNonceSessionIssuerKindAndBearerBindings() {
    val context = TestContext()
    val first = context.activate()
    val second = context.activate()

    val firstNonce = context.nonce(activation = first)
    refused {
        context.service.issue(
            context.issueCommand(second, firstNonce),
        )
    }

    val issuerNonce = context.nonce(activation = first).copy(
        receiptId = SecureValues().id128(),
        issuer = "https://attest.bg-open-wallet.test",
        nonce = SecureValues().challenge256(),
    )
    check(context.repository.saveNonce(issuerNonce))
    refused {
        context.service.issue(
            context.issueCommand(first, issuerNonce),
        )
    }

    val firstPid = context.service.issue(
        context.issueCommand(first, context.nonce(activation = first)),
    )
    val wrongKind = context.nonce(kind = IssuanceKind.PID_MDOC, activation = first)
    refused {
        context.service.issue(
            context.issueCommand(first, wrongKind, IssuanceKind.PID_SD_JWT_VC, firstPid.processId, listOf(1)),
        )
    }
}

private fun testExactExpiryBoundariesRefuse() {
    val challengeContext = TestContext()
    val start = challengeContext.service.startBootstrap(StartBootstrapCommand())
    val (activation) = challengeContext.activationCommand(start.attemptId, start, 1)
    challengeContext.testClock.advance(Duration.ofMinutes(5))
    refused { challengeContext.service.activate(activation) }

    val session = TestContext().activate(keyCount = 1)
    val nonceTemplate = session.context.nonce()
    session.context.testClock.advance(Duration.ofDays(1))
    val nonce = nonceTemplate.copy(
        receiptId = SecureValues().id128(),
        nonce = SecureValues().challenge256(),
        issuedAt = session.context.clock.instant(),
        expiresAt = session.context.clock.instant().plus(Duration.ofMinutes(5)),
        maximumCredentialValidUntil = session.context.clock.instant().plus(Duration.ofDays(1)),
    )
    check(session.context.repository.saveNonce(nonce))
    val signingCalls = session.context.keyOperations.signingInputs.size
    val teardownCommand = session.context.issueCommand(session, nonce)
    refusedWith("WUA_ATTESTATION_EXPIRED") {
        session.context.service.issue(teardownCommand)
    }
    check(session.context.keyOperations.signingInputs.size == signingCalls)
    check(session.context.repository.findNonce(nonce.receiptId)?.consumed == false)
    check(session.context.repository.findProcess(teardownCommand.processId) == null)
    println("PROOF teardown-boundary now=planned-teardown issuance=refused signing-calls-added=0 nonce-consumed=false")

    val nonceBoundary = TestContext().activate(keyCount = 1)
    val expiringNonce = nonceBoundary.context.nonce()
    nonceBoundary.context.testClock.advance(Duration.ofMinutes(5))
    refused {
        nonceBoundary.context.service.issue(
            nonceBoundary.context.issueCommand(nonceBoundary, expiringNonce),
        )
    }
}

private fun testActivationCommitIsAtomicAndRetryable() {
    val context = TestContext()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val (activation) = context.activationCommand(start.attemptId, start, 1)
    context.repository.failAfterActivationUnitWrite = true
    refused { context.service.activate(activation) }
    check(context.repository.findUnit(start.unitHandle) == null)
    check(context.repository.findBootstrap(start.attemptId)?.disposition == BootstrapDisposition.OPEN)
    context.repository.failAfterActivationUnitWrite = false
    val retried = context.service.activate(activation)
    check(retried.state == UnitState.OPERATIONAL)
    check(context.repository.findBootstrap(start.attemptId)?.disposition == BootstrapDisposition.COMMITTED)
}

private fun testConcurrentIdenticalActivationReconcilesAcrossServices() {
    val context = TestContext()
    val start = context.service.startBootstrap(StartBootstrapCommand())
    val (command) = context.activationCommand(start.attemptId, start, 1)
    val sharedRepository = BootstrapObservationBarrierRepository(context.repository)
    val services = List(2) { context.newService(sharedRepository, FakeKeyOperations()) }
    val results = arrayOfNulls<ActivationResult>(2)
    val failures = arrayOfNulls<Throwable>(2)
    val callers = services.mapIndexed { index, service ->
        Thread {
            try {
                results[index] = service.activate(command)
            } catch (error: Throwable) {
                failures[index] = error
            }
        }.also(Thread::start)
    }
    callers.forEach { it.join(5_000) }
    check(callers.none(Thread::isAlive)) { "concurrent activation did not finish" }
    check(failures.all { it == null }) { "concurrent activation failed: ${failures.filterNotNull()}" }
    val committedResults = results.map { requireNotNull(it) }
    val projections = committedResults.map { result ->
        listOf(
            result.accountHandle,
            result.unitHandle,
            result.state.name,
            result.sessionHandle,
            result.sessionExpiresAt?.toString(),
            result.credentialFlowWiaCount.toString(),
            result.credentialFlowKaCount.toString(),
        )
    }
    check(projections.distinct().size == 1) { "activations did not return the same committed unit result" }
    check(committedResults.count { it.idempotentReplay } == 1)
    check(committedResults.count { it.sessionToken != null } == 1)
    check(context.repository.findBootstrap(start.attemptId)?.disposition == BootstrapDisposition.COMMITTED)
}

private fun testActivationReplayRequiresCanonicalRequestDigest() {
    val mutations = linkedMapOf<String, (ActivateCommand) -> ActivateCommand>(
        "attestation_object" to { command ->
            command.copy(attestationObject = command.attestationObject + byteArrayOf(0))
        },
        "client_data_json" to { command ->
            command.copy(clientDataJson = command.clientDataJson + byteArrayOf(0))
        },
        "device_evidence" to { command ->
            command.copy(deviceEvidence = command.deviceEvidence + byteArrayOf(0))
        },
        "device_evidence_signature" to { command ->
            command.copy(deviceEvidenceSignature = command.deviceEvidenceSignature + byteArrayOf(0))
        },
    )
    check(mutations.keys == ACTIVATION_REQUEST_DIGEST_FIELDS) {
        "activation digest field coverage changed: ${mutations.keys} != $ACTIVATION_REQUEST_DIGEST_FIELDS"
    }

    mutations.forEach { (field, mutate) ->
        val context = TestContext()
        val start = context.service.startBootstrap(StartBootstrapCommand())
        val (command) = context.activationCommand(start.attemptId, start, 1)
        RunningRoutes(context.service).use { routes ->
            check(routes.post("/v1/bootstrap/activate", activationBody(command)).status == 200)
            assertStable(
                routes.post("/v1/bootstrap/activate", activationBody(mutate(command))),
                401,
                "{\"code\":\"WUA_BINDING_FAILED\"}",
            )
        }
        val committed = context.repository.findBootstrap(start.attemptId) ?: error("bootstrap missing for $field")
        check(committed.activationRequestDigest == command.canonicalRequestDigest())
    }

    val identical = TestContext()
    val identicalStart = identical.service.startBootstrap(StartBootstrapCommand())
    val (identicalCommand) = identical.activationCommand(identicalStart.attemptId, identicalStart, 1)
    RunningRoutes(identical.service).use { routes ->
        val first = routes.post("/v1/bootstrap/activate", activationBody(identicalCommand))
        val replay = routes.post("/v1/bootstrap/activate", activationBody(identicalCommand))
        check(first.status == 200 && replay.status == 200)
        val firstBody = Json.parse(first.body) as JsonValue.Object
        val replayBody = Json.parse(replay.body) as JsonValue.Object
        setOf("account_handle", "session_expires_at", "session_handle", "state", "unit_handle").forEach { field ->
            check(firstBody.fields[field] == replayBody.fields[field]) { "replay changed committed $field" }
        }
        check((firstBody.fields["idempotent_replay"] as JsonValue.BooleanValue).value == false)
        check((replayBody.fields["idempotent_replay"] as JsonValue.BooleanValue).value)
        check(firstBody.fields["session_token"] is JsonValue.StringValue)
        check(replayBody.fields["session_token"] == JsonValue.NullValue)
    }

    val changedAttempt = TestContext()
    val original = changedAttempt.service.startBootstrap(StartBootstrapCommand())
    val other = changedAttempt.service.startBootstrap(StartBootstrapCommand())
    val (originalCommand) = changedAttempt.activationCommand(original.attemptId, original, 1)
    refusedWith("WUA_BINDING_FAILED") {
        changedAttempt.service.activate(originalCommand.copy(attemptId = other.attemptId))
    }

    val concurrent = TestContext()
    val concurrentStart = concurrent.service.startBootstrap(StartBootstrapCommand())
    val commands = List(2) { concurrent.activationCommand(concurrentStart.attemptId, concurrentStart, 1).first }
    val sharedRepository = BootstrapObservationBarrierRepository(concurrent.repository)
    val services = List(2) { concurrent.newService(sharedRepository, FakeKeyOperations()) }
    val results = arrayOfNulls<ActivationResult>(2)
    val failures = arrayOfNulls<Throwable>(2)
    val callers = services.mapIndexed { index, service ->
        Thread {
            try {
                results[index] = service.activate(commands[index])
            } catch (error: Throwable) {
                failures[index] = error
            }
        }.also(Thread::start)
    }
    callers.forEach { it.join(5_000) }
    check(callers.none(Thread::isAlive)) { "conflicting concurrent activation did not finish" }
    check(results.count { it != null } == 1)
    val conflict = failures.filterNotNull().single() as? WalletProviderException
        ?: error("conflicting activation did not return a Wallet Provider error")
    check(conflict.code == "WUA_BINDING_FAILED")
    val winner = results.indexOfFirst { it != null }
    check(
        concurrent.repository.findBootstrap(concurrentStart.attemptId)?.activationRequestDigest ==
            commands[winner].canonicalRequestDigest(),
    )
}

private fun testAuthenticatedPidIssuanceAndExactBindings() {
    val activated = TestContext().activate()
    val context = activated.context
    val firstNonce = context.nonce()
    refused {
        context.service.issue(
            context.issueCommand(activated, firstNonce, unitAuthorization = "wrong"),
        )
    }
    val callerProcess = context.nonce()
    refused {
        context.service.issue(
            context.issueCommand(activated, callerProcess, processId = "caller-selected"),
        )
    }
    val firstCommand = context.issueCommand(activated, firstNonce)
    val first = context.service.issue(firstCommand)
    val processId = first.processId
    val wiaHeader = jwtPart(first.wia.compactJwt, 0)
    val wiaPayload = jwtPart(first.wia.compactJwt, 1)
    val kaHeader = jwtPart(first.ka.compactJwt, 0)
    val kaPayload = jwtPart(first.ka.compactJwt, 1)
    check(wiaHeader.string("alg") == "ES256")
    check(wiaHeader.string("typ") == "oauth-client-attestation+jwt")
    check("kid" !in wiaHeader.fields)
    check(wiaPayload.string("sub") == context.config.clientId)
    check("nonce" !in wiaPayload.fields)
    check((wiaPayload.fields["exp"] as JsonValue.NumberValue).value.toLong() == context.clock.instant().plusSeconds(900).epochSecond)
    check(kaHeader.string("typ") == "key-attestation+jwt")
    check(wiaHeader.fields["x5c"] != kaHeader.fields["x5c"])
    check("kid" !in kaHeader.fields)
    check(kaPayload.string("nonce") == firstNonce.nonce)
    check((kaPayload.fields["attested_keys"] as JsonValue.Array).values.size == 1)
    check(first.wia.status.index != first.ka.status.index)
    check(first.wia.status.expiresAt == context.config.plannedTeardown.plus(Duration.ofDays(31)))
    check(first.ka.status.expiresAt.isAfter(firstNonce.maximumCredentialValidUntil))
    val signingCallsAfterCommit = context.keyOperations.signingInputs.size
    context.testClock.advance(Duration.ofMinutes(5))
    val recovered = context.service.issue(firstCommand)
    check(recovered == first)
    check(context.keyOperations.signingInputs.size == signingCallsAfterCommit)
    refused {
        context.service.issue(
            context.issueCommand(activated, firstNonce, targetIndexes = listOf(2)),
        )
    }

    val secondNonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
    val second = context.service.issue(
        context.issueCommand(activated, secondNonce, processId = processId, targetIndexes = listOf(1)),
    )
    check(second.wia.compactJwt == first.wia.compactJwt)
    check(second.ka.compactJwt != first.ka.compactJwt)
    check(second.ka.status.index != first.ka.status.index)
    refused {
        val nonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
        context.service.issue(
            context.issueCommand(activated, nonce, processId = processId, targetIndexes = listOf(2)),
        )
    }
}

private fun testSignerChainAndSignatureGuards() {
    check(runCatching {
        SignerBinding("mismatched-chain", listOf(TestSigningMaterial.wiaLeaf), TestSigningMaterial.kaRoot)
    }.isFailure)
    val context = TestContext()
    val validConfig = context.config
    check(runCatching {
        WalletProviderConfig(
            validConfig.profileId, validConfig.clientId, validConfig.runId, validConfig.plannedTeardown,
            validConfig.statusRootNotAfter, validConfig.wiaStatusUri, validConfig.kaStatusUri,
            validConfig.certificationUri, validConfig.walletCertificationUri, validConfig.walletVersion,
            validConfig.walletLink, validConfig.wiaSigner, validConfig.wiaSigner, validConfig.cleanupSigner,
            validConfig.expectedIssuers, validConfig.issuerCallbackSecret,
        )
    }.isFailure)
    val activated = context.activate(keyCount = 2)
    val highS = object : KeyOperations {
        override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
            val low = TestSigningMaterial.sign(logicalKeyId, signingInput)
            val s = BigInteger(1, low.copyOfRange(32, 64))
            return low.copyOfRange(0, 32) + (P256_ORDER.subtract(s)).fixed32()
        }
        override fun ready() = true
    }
    val highNonce = context.nonce(activation = activated)
    refusedWith("WUA_WIA_WIRE_INVALID") {
        context.newService(context.repository, highS).issue(context.issueCommand(activated, highNonce))
    }
    check(context.repository.findNonce(highNonce.receiptId)?.consumed == false)

    val wrongKey = object : KeyOperations {
        override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray =
            TestSigningMaterial.sign(TestSigningMaterial.kaSigner.logicalKeyId, signingInput)
        override fun ready() = true
    }
    val mismatchNonce = context.nonce(activation = activated)
    refusedWith("WUA_WIA_WIRE_INVALID") {
        context.newService(context.repository, wrongKey).issue(
            context.issueCommand(activated, mismatchNonce, targetIndexes = listOf(1)),
        )
    }
    check(context.repository.findNonce(mismatchNonce.receiptId)?.consumed == false)
    println("PROOF signer-guards chain-mismatch=refused high-s=refused leaf-key-mismatch=refused")
}

private fun testPidOrderAndPoaThirtyKeyBinding() {
    val activated = TestContext().activate()
    val context = activated.context
    refused {
        val nonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
        context.service.issue(
            context.issueCommand(activated, nonce),
        )
    }
    val poaNonce = context.nonce("https://attest.bg-open-wallet.test")
    val result = context.service.issue(
        context.issueCommand(activated, poaNonce, targetIndexes = (0 until 30).toList()),
    )
    val keys = (jwtPart(result.ka.compactJwt, 1).fields["attested_keys"] as JsonValue.Array).values
    check(keys.size == 30)
    check((keys.first() as JsonValue.Object).string("x") == activated.targetKeys[0].publicKey.x)
    refused {
        val nonce = context.nonce("https://attest.bg-open-wallet.test")
        context.service.issue(
            context.issueCommand(activated, nonce, targetIndexes = (0 until 29).toList()),
        )
    }
}

private fun testFreshAdapterEvidenceRequiredForTargetKeys() {
    val context = TestContext()
    val activated = context.activate()
    val nonce = context.nonce(issuer = "https://attest.bg-open-wallet.test")
    val processId = SecureValues().id128()
    val keys = activated.targetKeys.take(30).map(DeviceKey::publicKey)
    fun proof(cNonce: String = nonce.nonce, process: String = processId, targets: List<P256PublicJwk> = keys) =
        targetKeyEvidence(context.adapterKeyPair, context.config.runId, activated.activation.unitHandle,
            process, cNonce, targets, context.clock.instant())
    val correct = proof()
    val superseded = context.nonce(issuer = "https://attest.bg-open-wallet.test")
    val unaffiliated = targetKeyEvidence(ecKeyPair(), context.config.runId, activated.activation.unitHandle,
        processId, nonce.nonce, keys, context.clock.instant())
    RunningRoutes(context.service).use { routes ->
        fun send(evidence: TargetKeyDeviceEvidence?, process: String = processId, issuerNonce: IssuerNonce = nonce): RouteResponse {
            val body = paddedAttestation(attestationInner(context.config.profileId, issuerNonce, issuerNonce.issuanceKind,
                process, keys, evidence))
            return routes.postBytes("/proof-of-age/v1/${context.config.runId}/wallet-attestations",
                body, "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json", attestationHeaders(activated, body))
        }
        val signingCalls = context.keyOperations.signingInputs.size
        for (response in listOf(send(null), send(proof(cNonce = superseded.nonce)),
            send(proof(targets = keys.reversed())), send(unaffiliated))) {
            check(response.status in 400..499)
            check("ka_compact_jwt" !in decodedAttestation(response).fields)
        }
        context.testClock.advance(Duration.ofSeconds(60))
        check(send(correct).status == 400)
        check(context.keyOperations.signingInputs.size == signingCalls)
        check(context.repository.findNonce(nonce.receiptId)?.consumed == false)

        val fresh = proof()
        val response = send(fresh)
        check(response.status == 200)
        val ka = jwtPart(decodedAttestation(response).string("ka_compact_jwt"), 1)
        val expected = JsonValue.Array(listOf(JsonValue.StringValue(KA_HIGH_ASSURANCE)))
        check(ka.fields["key_storage"] == expected && ka.fields["user_authentication"] == expected)
        check(send(fresh, process = SecureValues().id128()).status == 400)
        check(send(fresh, issuerNonce = superseded).status == 400)
        check(context.repository.findNonce(superseded.receiptId)?.consumed == false)
        check(context.keyOperations.signingInputs.size == signingCalls + 2)
    }
}

private fun testOversizedRequestRejectedBeforeEndOfStream() = runBlocking {
    withTimeout(5_000) {
        val body = ByteChannel(autoFlush = true)
        val producer = launch {
            val chunk = ByteArray(8192)
            repeat(129) { body.writeFully(chunk) }
            awaitCancellation()
        }
        try {
            check(body.readBoundedBytes(1_048_576) == null)
            check(producer.isActive && !body.isClosedForRead)
        } finally {
            producer.cancel()
        }
    }
}

private fun testRequestTimeEnrollmentAndGlobalTargetFreshness() {
    val context = TestContext()
    val first = context.activate(keyCount = 1)
    check(context.repository.findUnit(first.activation.unitHandle)?.deviceKeys?.keys == setOf(WalletProviderService.WIA_POP_HANDLE))
    context.service.issue(context.issueCommand(first, context.nonce(activation = first)))

    val laterEpoch = context.activate(keyCount = 1)
    val laterNonce = context.nonce(activation = laterEpoch)
    val ordinary = context.issueCommand(laterEpoch, laterNonce)
    val reusedKeys = listOf(first.targetKeys.single().publicKey)
    val reused = ordinary.copy(
        targetKeys = reusedKeys,
        deviceEvidence = targetKeyEvidence(context.adapterKeyPair, context.config.runId, laterEpoch.activation.unitHandle,
            ordinary.processId, laterNonce.nonce, reusedKeys, context.clock.instant()),
        requestDigest = Encoding.sha256Hex("globally-reused-target-key".toByteArray(StandardCharsets.UTF_8)),
    )
    refusedWith("WUA_KEY_BINDING_MISMATCH") { context.service.issue(reused) }
    check(context.repository.findNonce(laterNonce.receiptId)?.consumed == false)
    println("PROOF target-key-enrollment=request-time global-freshness=cross-unit-cross-epoch stale-key=refused")
}

private fun testPidPeerCompatibleCleanupRoute() {
    val terminalizationBearer = "test-epoch-terminalization-token"
    val context = TestContext(terminalizationBearer = terminalizationBearer)
    val activated = context.activate(keyCount = 1)
    val command = context.issueCommand(activated, context.nonce(activation = activated))
    val issued = context.service.issue(command)
    val otherActivated = context.activate(keyCount = 1)
    val otherCommand = context.issueCommand(otherActivated, context.nonce(activation = otherActivated))
    val otherIssued = context.service.issue(otherCommand)
    fun cleanupBody(
        issuanceId: String = issued.processId,
        wiaDigest: String = issued.wia.digest,
        kaDigest: String = issued.ka.digest,
        runId: String = context.config.runId,
        commandDigest: String? = null,
    ): String {
        val binding = Json.objectOf(
            "issuance_id" to Json.quote(issuanceId),
            "ka_sha256" to Json.quote(kaDigest),
            "run_id" to Json.quote(runId),
            "wia_sha256" to Json.quote(wiaDigest),
        )
        return Json.objectOf(
            "command_sha256" to Json.quote(
                commandDigest ?: Encoding.sha256Hex(binding.toByteArray(StandardCharsets.UTF_8)),
            ),
            "issuance_id" to Json.quote(issuanceId),
            "ka_sha256" to Json.quote(kaDigest),
            "run_id" to Json.quote(runId),
            "wia_sha256" to Json.quote(wiaDigest),
        )
    }
    val body = cleanupBody()
    RunningRoutes(context.service).use { routes ->
        val path = "/internal/v1/wia-ka-cleanups"
        val bindingFailure = "{\"code\":\"WUA_BINDING_FAILED\"}"
        fun signedPost(
            body: String, key: KeyPair = context.pidCleanupKeyPair, scope: String = PID_CLEANUP_CAPABILITY,
            audience: String = WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE, signedBody: String = body,
        ): RouteResponse {
            val ts = context.clock.instant().epochSecond.toString()
            val signature = sign(key.private, workloadSigningBytes(
                PID_CLEANUP_CREDENTIAL, PID_CLEANUP_WORKLOAD, audience, scope, ts, signedBody.toByteArray(),
            ))
            return routes.post(path, body, headers = mapOf(
                "X-BGOW-Workload-Credential" to PID_CLEANUP_CREDENTIAL,
                "X-BGOW-Workload-Id" to PID_CLEANUP_WORKLOAD,
                "X-BGOW-Lifecycle-Audience" to audience,
                "X-BGOW-Lifecycle-Timestamp" to ts,
                "X-BGOW-Lifecycle-Signature" to Encoding.base64Url(signature),
            ))
        }
        val signingCalls = context.keyOperations.signingInputs.size
        assertStable(routes.post(path, body), 401, bindingFailure)
        assertStable(signedPost(body, scope = "REGISTER_POA_ASSOCIATION"), 401, bindingFailure)
        assertStable(signedPost(body, key = ecKeyPair()), 401, bindingFailure)
        assertStable(signedPost(body, audience = "https://pid.bg-open-wallet.test"), 401, bindingFailure)
        assertStable(signedPost(body, signedBody = body + " "), 401, bindingFailure)
        check(context.keyOperations.signingInputs.size == signingCalls)
        check(context.service.issue(command) == issued && context.service.issue(otherCommand) == otherIssued)

        assertStable(signedPost(cleanupBody(commandDigest = "0".repeat(64))), 401, bindingFailure)
        assertStable(signedPost(cleanupBody(runId = "AQEBAQEBAQEBAQEBAQEBAQ")), 401, bindingFailure)
        assertStable(signedPost(cleanupBody(issuanceId = otherIssued.processId)), 401, bindingFailure)
        assertStable(signedPost(cleanupBody(wiaDigest = otherIssued.wia.digest)), 401, bindingFailure)
        assertStable(signedPost(cleanupBody(kaDigest = otherIssued.ka.digest)), 401, bindingFailure)
        val first = signedPost(body)
        val replay = signedPost(body)
        check(first.status == 200 && replay.status == 200 && first.body == replay.body)
        check(first.contentType == "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt")
        val header = jwtPart(first.body, 0)
        val payload = jwtPart(first.body, 1)
        check(header.fields.keys == setOf("alg", "typ"))
        check(header.string("typ") == "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt")
        check(payload.fields.keys == setOf(
            "command_sha256", "committed", "exp", "iat", "issuance_id", "ka_sha256", "profile_id", "run_id", "wia_sha256",
        ))
        check(payload.string("profile_id") == "onboarding-synthetic-v1")
        check(payload.string("command_sha256") == (Json.parse(body) as JsonValue.Object).string("command_sha256"))
        check(payload.string("issuance_id") == issued.processId)
        check(payload.string("ka_sha256") == issued.ka.digest)
        check(payload.string("run_id") == context.config.runId)
        check(payload.string("wia_sha256") == issued.wia.digest)

        val terminalizationPath = "/internal/v1/poa/epoch-terminalization"
        fun terminalizationBody(kaDigest: String) = Json.objectOf(
            "access_token_jti" to Json.quote("AAAAAAAAAAAAAAAAAAAAAQ"),
            "epoch_id" to "\"1\"",
            "grant_jti" to Json.quote("AAAAAAAAAAAAAAAAAAAAAg"),
            "ka_sha256" to Json.quote(kaDigest),
            "profile_id" to Json.quote("synthetic-proof-of-age-mdoc-v1"),
            "run_id" to Json.quote(context.config.runId),
            "wia_sha256" to Json.quote(otherIssued.wia.digest),
        )
        val terminalization = terminalizationBody(otherIssued.ka.digest)
        val workloadHeaders = mapOf("Authorization" to "Bearer $terminalizationBearer")
        assertStable(routes.post(terminalizationPath, terminalization), 401, bindingFailure)
        assertStable(routes.post(terminalizationPath, terminalizationBody(issued.ka.digest), headers = workloadHeaders), 401, bindingFailure)
        check(context.service.issue(otherCommand) == otherIssued)
        repeat(2) {
            val response = routes.post(terminalizationPath, terminalization, headers = workloadHeaders)
            check(response.status == 200)
            val evidence = Json.parse(response.body) as JsonValue.Object
            val digest = Encoding.sha256Hex(terminalization.toByteArray(Charsets.UTF_8))
            check(evidence.string("command_digest") == digest)
            check(evidence.fields["committed_at"] == JsonValue.NumberValue(context.clock.instant().epochSecond.toString()))
            context.config.cleanupSigner.verifyLowSEs256(digest.toByteArray(Charsets.US_ASCII),
                Encoding.decodeBase64Url(evidence.string("signature")), "WUA_BINDING_FAILED")
        }
    }
    refusedWith("WUA_ATTESTATION_REPLAY") { context.service.issue(command) }
    refusedWith("WUA_ATTESTATION_REPLAY") { context.service.issue(otherCommand) }
    println("PROOF cleanup-route pid-peer-shape=exact receipt-replay=byte-identical issuance-bound=true every-command-field=negative-probed")
}

private val NORMAL_RECONCILIATION_PROPERTIES = setOf(
    "canonical-wallet-attestation-wire", "authenticated-pid-issuance", "target-key-global-freshness",
    "signer-chain-signature-guards",
    "recovery-key-curve-validation", "lifecycle-replacement-gate", "route-unknown-fields",
    "exact-expiry-boundaries", "pid-peer-cleanup-route",
)

private fun testReconciliationObligationMap() {
    val obligations = mapOf(
        "AC-1" to setOf("canonical-wallet-attestation-wire"),
        "AC-2" to setOf("authenticated-pid-issuance", "signer-chain-signature-guards"),
        "AC-3" to setOf("postgres-atomicity-and-recovery"),
        "AC-4" to setOf("postgres-cross-process-format-claim"),
        "AC-5" to setOf("target-key-global-freshness"),
        "AC-6" to setOf("recovery-key-curve-validation"),
        "AC-7" to setOf("lifecycle-replacement-gate"),
        "AC-8" to setOf("route-unknown-fields", "canonical-wallet-attestation-wire"),
        "AC-9" to setOf("exact-expiry-boundaries"),
        "FINDING-10" to setOf("pid-peer-cleanup-route", "postgres-cleanup-commit"),
    )
    check(obligations.keys == (1..9).mapTo(linkedSetOf()) { "AC-$it" } + "FINDING-10")
    val executableProperties = NORMAL_RECONCILIATION_PROPERTIES + setOf(
        "postgres-atomicity-and-recovery", "postgres-cross-process-format-claim", "postgres-cleanup-commit",
    )
    check(obligations.values.flatten().toSet() == executableProperties)
    println("PROOF reconciliation-obligation-map obligations=${obligations.size} executable-properties=${executableProperties.size}")
}

private fun testInFlightStatusCollisionRetries() {
    val activated = TestContext(statusCandidate = { 41 }).activate()
    val context = activated.context
    val first = context.service.issue(context.issueCommand(activated, context.nonce()))
    val second = context.service.issue(context.issueCommand(activated, context.nonce(), targetIndexes = listOf(1)))
    check(first.wia.status.index == 41 && first.ka.status.index != 41)
    check(second.wia.status.index != first.wia.status.index && second.ka.status.index != first.ka.status.index)
}

internal class TestWalletStatusLayouts : WalletStatusCandidates {
    private val random = java.security.SecureRandom()
    private val layouts = mutableMapOf<Pair<WalletStatusKind, String>, IntArray>()

    fun allocatable(kind: WalletStatusKind, uri: String): IntArray = layouts.getOrPut(kind to uri) {
        val seed = uri.hashCode() xor kind.ordinal
        val decoys = (0 until WALLET_STATUS_ENTRY_COUNT - 1).shuffled(kotlin.random.Random(seed)).take(4_096).toSet()
        (0 until WALLET_STATUS_ENTRY_COUNT).filterNot(decoys::contains).toIntArray()
    }

    override fun candidates(kind: WalletStatusKind, listUri: String): Sequence<Int> = sequence {
        yield(WALLET_STATUS_ENTRY_COUNT - 1)
        yieldAll(shuffledWalletStatusIndices(allocatable(kind, listUri), random))
    }
}

private fun testIndependentStatusRollover() {
    val layouts = TestWalletStatusLayouts()
    val assigned = mutableMapOf<Pair<WalletStatusKind, String>, MutableSet<Int>>()
    val reservations = object : WalletStatusReservations {
        override fun assignmentCount(kind: WalletStatusKind, listUri: String) = assigned[kind to listUri].orEmpty().size
        override fun reserve(kind: WalletStatusKind, listUri: String, index: Int) =
            assigned.getOrPut(kind to listUri, ::mutableSetOf).add(index)
    }
    val initialUris = WalletStatusKind.entries.associateWith { "https://status.test/${it.name.lowercase()}/v1/run/list-1" }
    val available = initialUris.mapValues { (kind, uri) -> layouts.allocatable(kind, uri).toSet() }
    check(available.values.all { it.size == 12_288 })
    check(available.getValue(WalletStatusKind.WIA) != available.getValue(WalletStatusKind.KA))

    fun allocate(kind: WalletStatusKind) = allocateWalletStatus(
        kind, initialUris.getValue(kind), Instant.MAX, layouts, reservations,
    )

    for (kind in WalletStatusKind.entries) {
        val uri = initialUris.getValue(kind)
        val other = WalletStatusKind.entries.single { it != kind }
        val otherCount = reservations.assignmentCount(other, initialUris.getValue(other))
        val first = allocate(kind)
        check(first == StatusReference(uri, 16_383, Instant.MAX))
        repeat(9_215) {
            val next = allocate(kind)
            check(next.uri == uri && next.index in available.getValue(kind))
        }
        check(reservations.assignmentCount(kind, uri) == 9_216)
        check(assigned.getValue(kind to uri).any { it !in available.getValue(other) })
        val successor = allocate(kind)
        check(successor == StatusReference(uri.removeSuffix("1") + "2", first.index, first.expiresAt))
        check(first.index in assigned.getValue(kind to first.uri))
        check(reservations.assignmentCount(kind, uri) == 9_216)
        check(reservations.assignmentCount(other, initialUris.getValue(other)) == otherCount)
    }
}

private fun testPersistentWalletStatusLayout() {
    val directory = Files.createTempDirectory("wallet-status-layout-")
    val legacyIndices = setOf(0, WALLET_STATUS_ENTRY_COUNT - 1)
    try {
        val layout = WalletStatusLayout(directory) { _, _ -> legacyIndices }
        val publisher = WalletStatusLayout(directory) { _, _ -> error("Publisher must reuse the stored layout") }
        for (kind in WalletStatusKind.entries) {
            val initialUri = "https://status.test/${kind.name.lowercase()}/v1/run/list-1"
            for (generation in 1..2) {
                val uri = walletStatusListUri(initialUri, generation)
                val candidates = layout.candidates(kind, uri).toList()
                val values = publisher.values(kind, uri)
                check(values.size == 16_384 && values.count { it == 1 } == 4_096)
                check(candidates.size == 12_288 && candidates.toSet() == values.indices.filter { values[it] == 0 }.toSet())
                check(legacyIndices.all { values[it] == 0 })
                val reservations = object : WalletStatusReservations {
                    override fun assignmentCount(kind: WalletStatusKind, listUri: String): Int =
                        if (listUri == uri) 0 else WALLET_STATUS_ROLLOVER_ASSIGNMENTS

                    override fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean {
                        check(listUri == uri && values[index] == 0)
                        return index !in legacyIndices
                    }
                }
                check(allocateWalletStatus(kind, initialUri, Instant.MAX, layout, reservations).uri == uri)
            }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testStatusHorizonRefusals() {
    val rootCap = TestContext(statusRootOffsetDays = 31).activate(keyCount = 1)
    refused {
        val nonce = rootCap.context.nonce()
        rootCap.context.service.issue(
            rootCap.context.issueCommand(rootCap, nonce),
        )
    }
    val credentialEnd = TestContext().activate(keyCount = 1)
    refused {
        val nonce = credentialEnd.context.nonce(maximumValidityDays = 40)
        credentialEnd.context.service.issue(
            credentialEnd.context.issueCommand(credentialEnd, nonce),
        )
    }
    val maintenance = TestContext().activate(keyCount = 1)
    maintenance.context.testClock.advance(Duration.ofDays(3))
    refused {
        val nonce = maintenance.context.nonce()
        maintenance.context.service.issue(
            maintenance.context.issueCommand(maintenance, nonce),
        )
    }
}

private fun testConcurrentNonceReplayIsDeterministic() {
    repeat(100) {
        val activated = TestContext().activate(keyCount = 2)
        val nonce = activated.context.nonce()
        val gate = CountDownLatch(1)
        val successes = AtomicInteger()
        val threads = (0..1).map { target ->
            Thread {
                gate.await()
                try {
                    activated.context.service.issue(
                        activated.context.issueCommand(activated, nonce, targetIndexes = listOf(target)),
                    )
                    successes.incrementAndGet()
                } catch (_: WalletProviderException) {
                    Unit
                }
            }.also(Thread::start)
        }
        gate.countDown()
        threads.forEach(Thread::join)
        check(successes.get() == 1)
    }
}

private fun testReadinessFailsClosedWhenDependenciesStop() {
    val context = TestContext()
    check(context.service.ready())
    context.repository.available = false
    check(!context.service.ready())
    context.repository.available = true
    context.keyOperations.available = false
    check(!context.service.ready())
}

private fun testDatabaseReadinessTimeoutIsBounded() {
    ServerSocket(0).use { listener ->
        val accepted = CountDownLatch(1)
        val peer = Thread {
            listener.accept().use {
                accepted.countDown()
                Thread.sleep(4_000)
            }
        }.also(Thread::start)
        val repository = JdbcWalletRepository("jdbc:postgresql://127.0.0.1:${listener.localPort}/wallet", "wallet", "secret")
        val started = System.nanoTime()
        check(!repository.ping())
        val elapsedMillis = Duration.ofNanos(System.nanoTime() - started).toMillis()
        check(accepted.await(1, java.util.concurrent.TimeUnit.SECONDS))
        check(elapsedMillis in 1..3_500) { "readiness wait was not bounded: ${elapsedMillis}ms" }
        peer.join()
    }
}

private fun testReadinessTotalDeadlineAtRoute() {
    fun prove(service: WalletProviderService, minimumMillis: Long): Long {
        RunningRoutes(service).use { routes ->
            val started = System.nanoTime()
            val response = routes.get("/readyz")
            val elapsed = Duration.ofNanos(System.nanoTime() - started).toMillis()
            assertStable(response, 503, "{\"status\":\"not-ready\"}")
            check(elapsed >= minimumMillis) { "readiness path did not exercise its slow dependency: ${elapsed}ms" }
            check(elapsed <= WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS + 500) {
                "whole readiness evaluation exceeded its total bound: ${elapsed}ms"
            }
            return elapsed
        }
    }

    UnresponsiveTcpPeer().use { keyEndpoint ->
        val context = TestContext()
        val service = context.newService(
            DelayedRepository(1_500, true),
            HttpKeyOperations(keyEndpoint.uri, "readiness-test"),
        )
        prove(service, 1_400)
        keyEndpoint.assertAccepted()
    }

    UnresponsiveTcpPeer().use { databaseEndpoint ->
        val context = TestContext()
        val service = context.newService(
            JdbcWalletRepository(databaseEndpoint.jdbcUrl, "wallet", "secret"),
            DelayedKeyOperations(1_500, true),
        )
        prove(service, 1_400)
        databaseEndpoint.assertAccepted()
    }

    val context = TestContext()
    prove(
        context.newService(DelayedRepository(4_000, true), DelayedKeyOperations(4_000, true)),
        WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS - 300,
    )
}

private fun testReadinessFiveDependencyStatesStayWithinDeadline() {
    fun measure(label: String, service: WalletProviderService, expectedStatus: Int, minimumMillis: Long = 0): Long {
        RunningRoutes(service).use { routes ->
            val started = System.nanoTime()
            val response = routes.get("/readyz")
            val elapsed = Duration.ofNanos(System.nanoTime() - started).toMillis()
            val body = if (expectedStatus == 200) "{\"status\":\"ready\"}" else "{\"status\":\"not-ready\"}"
            assertStable(response, expectedStatus, body)
            check(elapsed >= minimumMillis) { "$label did not exercise its slow dependency: ${elapsed}ms" }
            check(elapsed <= WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS + 500) {
                "$label exceeded the readiness deadline: ${elapsed}ms"
            }
            println("READINESS_STATE state=$label status=$expectedStatus elapsed_ms=$elapsed")
            return elapsed
        }
    }

    val healthy = TestContext()
    measure("healthy", healthy.service, 200)

    val stoppedPort = ServerSocket(0).use { it.localPort }
    val stopped = TestContext()
    measure(
        "database-stopped",
        stopped.newService(
            JdbcWalletRepository("jdbc:postgresql://127.0.0.1:$stoppedPort/wallet", "wallet", "secret"),
            FakeKeyOperations(),
        ),
        503,
    )

    val schemaAbsent = TestContext()
    measure(
        "schema-absent",
        schemaAbsent.newService(DelayedRepository(250, false), FakeKeyOperations()),
        503,
        200,
    )

    UnresponsiveTcpPeer().use { keyEndpoint ->
        val silentKey = TestContext()
        measure(
            "silent-key-endpoint",
            silentKey.newService(DelayedRepository(250, true), HttpKeyOperations(keyEndpoint.uri, "readiness-test")),
            503,
            1_800,
        )
        keyEndpoint.assertAccepted()
    }

    UnresponsiveTcpPeer().use { databaseEndpoint ->
        UnresponsiveTcpPeer().use { keyEndpoint ->
            val unresponsive = TestContext()
            measure(
                "everything-unresponsive",
                unresponsive.newService(
                    JdbcWalletRepository(databaseEndpoint.jdbcUrl, "wallet", "secret"),
                    HttpKeyOperations(keyEndpoint.uri, "readiness-test"),
                ),
                503,
                1_800,
            )
            databaseEndpoint.assertAccepted()
            keyEndpoint.assertAccepted()
        }
    }
}

private fun testAbandonedReadinessProbesDoNotExhaustLaterEvaluations() {
    val evaluationCount = 6
    val started = CountDownLatch(evaluationCount)
    val release = CountDownLatch(1)
    val callers = (0 until evaluationCount).map {
        val context = TestContext()
        val service = context.newService(AbandoningRepository(started, release), FakeKeyOperations())
        Thread { check(!service.ready()) }.also(Thread::start)
    }
    try {
        check(started.await(1, TimeUnit.SECONDS)) {
            "readiness probes accumulated behind a bounded worker queue instead of starting independently"
        }
        callers.forEach { it.join(WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS + 1_000) }
        check(callers.none(Thread::isAlive)) { "abandoned readiness evaluations exceeded their deadline" }

        val healthy = TestContext()
        val healthyStarted = System.nanoTime()
        check(healthy.service.ready()) { "abandoned probes exhausted readiness capacity for a healthy service" }
        val healthyMillis = Duration.ofNanos(System.nanoTime() - healthyStarted).toMillis()
        check(healthyMillis <= 1_000) { "healthy readiness was delayed by abandoned probes: ${healthyMillis}ms" }
    } finally {
        release.countDown()
        callers.forEach { it.join(1_000) }
    }
}

private fun testReadinessInFlightProbeCountIsBoundedAcross128Evaluations() {
    val started = CountDownLatch(1)
    val release = CountDownLatch(1)
    val repository = CountingAbandoningRepository(started, release)
    val context = TestContext()
    val service = context.newService(repository, FakeKeyOperations())
    val callers = mutableListOf<Thread>()
    var evaluations = 0
    try {
        repeat(4) { cycle ->
            val gate = CountDownLatch(1)
            val cycleCallers = List(32) {
                Thread {
                    gate.await()
                    check(!service.ready())
                }.also {
                    callers += it
                    it.start()
                }
            }
            evaluations += cycleCallers.size
            gate.countDown()
            check(started.await(1, TimeUnit.SECONDS)) { "the hostile dependency probe did not start" }
            cycleCallers.forEach { it.join(WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS + 1_000) }
            check(cycleCallers.none(Thread::isAlive)) { "hostile readiness cycle $cycle exceeded its deadline" }
            check(repository.starts.get() == 1) {
                "hostile evaluations started ${repository.starts.get()} probes while one was outstanding"
            }
            check(repository.inFlight.get() == 1) {
                "expected one outstanding hostile probe, got ${repository.inFlight.get()}"
            }
            check(repository.maximumInFlight.get() == 1) {
                "hostile in-flight probes grew to ${repository.maximumInFlight.get()}"
            }
            println(
                "READINESS_HOSTILE cycle=${cycle + 1} evaluations=$evaluations " +
                    "starts=${repository.starts.get()} in_flight=${repository.inFlight.get()} " +
                    "maximum=${repository.maximumInFlight.get()}",
            )
        }
        check(evaluations == 128)

        val healthy = TestContext()
        val healthyStarted = System.nanoTime()
        check(healthy.service.ready()) { "hostile probe delayed an independent healthy service" }
        val healthyMillis = Duration.ofNanos(System.nanoTime() - healthyStarted).toMillis()
        check(healthyMillis <= 1_000) { "healthy readiness was delayed by hostile probes: ${healthyMillis}ms" }
        println("READINESS_HEALTHY_AFTER_HOSTILE elapsed_ms=$healthyMillis")
    } finally {
        release.countDown()
        callers.forEach { it.join(1_000) }
        repeat(100) {
            if (repository.inFlight.get() == 0) return@repeat
            Thread.sleep(10)
        }
        check(repository.inFlight.get() == 0) { "released hostile dependency probe did not return" }
    }
}

private fun testConcurrentHealthyReadinessProbesCoalesceWithoutSpuriousFailure() {
    val started = CountDownLatch(1)
    val release = CountDownLatch(1)
    val calls = java.util.concurrent.atomic.AtomicInteger(0)
    val repository = object : WalletRepository by InMemoryWalletRepository() {
        override fun ping(): Boolean {
            calls.incrementAndGet()
            started.countDown()
            release.await(2, TimeUnit.SECONDS)
            return true
        }
    }
    val context = TestContext()
    val service = context.newService(repository, FakeKeyOperations())
    val gate = CountDownLatch(1)
    val results = java.util.concurrent.atomic.AtomicReferenceArray<Boolean>(8)
    val callers = List(8) { index ->
        Thread {
            gate.await()
            results.set(index, service.ready())
        }.also(Thread::start)
    }
    try {
        gate.countDown()
        check(started.await(1, TimeUnit.SECONDS)) { "coalesced healthy readiness probe did not start" }
        Thread.sleep(50)
        release.countDown()
        callers.forEach { it.join(WalletProviderService.READINESS_TOTAL_TIMEOUT_MILLIS + 1_000) }
        check(callers.none(Thread::isAlive)) { "coalesced healthy readiness callers hung" }
        check((0 until 8).all { results.get(it) == true }) {
            "overlapping healthy readiness probes returned spurious not-ready"
        }
        check(calls.get() == 1) { "expected single-flight coalescing (1 ping), got ${calls.get()}" }
    } finally {
        release.countDown()
        callers.forEach { it.join(1_000) }
    }
}

private fun testWusRouteHasNoStatefulFallback() {
    val context = TestContext()
    refused { context.service.rejectWusInvocation() }
    check(context.repository.findProcess(SecureValues().id128()) == null)
}

private fun testEveryByteArrayBoundaryDefensivelyCopies() {
    val source = List(4) { index -> ByteArray(8) { (index * 10 + it).toByte() } }
    val command = ActivateCommand("attempt", "binding", source[0], source[1], source[2], source[3])
    val expected = source.map(ByteArray::copyOf)
    source.forEach { it.fill(0) }
    val firstRead = listOf(
        command.clientDataJson,
        command.attestationObject,
        command.deviceEvidence,
        command.deviceEvidenceSignature,
    )
    firstRead.zip(expected).forEach { (actual, pinned) -> check(actual.contentEquals(pinned)) }
    firstRead.forEach { it.fill(1) }
    val secondRead = listOf(
        command.clientDataJson,
        command.attestationObject,
        command.deviceEvidence,
        command.deviceEvidenceSignature,
    )
    secondRead.zip(expected).forEach { (actual, pinned) -> check(actual.contentEquals(pinned)) }

    val secret = ByteArray(32) { it.toByte() }
    val config = TestContext().config
    val isolated = WalletProviderConfig(
        profileId = config.profileId,
        clientId = config.clientId,
        runId = config.runId,
        plannedTeardown = config.plannedTeardown,
        statusRootNotAfter = config.statusRootNotAfter,
        wiaStatusUri = config.wiaStatusUri,
        kaStatusUri = config.kaStatusUri,
        certificationUri = config.certificationUri,
        walletCertificationUri = config.walletCertificationUri,
        walletVersion = config.walletVersion,
        walletLink = config.walletLink,
        wiaSigner = config.wiaSigner,
        kaSigner = config.kaSigner,
        cleanupSigner = config.cleanupSigner,
        expectedIssuers = config.expectedIssuers,
        issuerCallbackSecret = secret,
    )
    val expectedSecret = secret.copyOf()
    secret.fill(0)
    check(isolated.issuerCallbackSecret.contentEquals(expectedSecret))
    isolated.issuerCallbackSecret.fill(1)
    check(isolated.issuerCallbackSecret.contentEquals(expectedSecret))

    val cborInput = byteArrayOf(1, 2, 3)
    val cbor = CborValue.Bytes(cborInput)
    cborInput.fill(0)
    check(cbor.value.contentEquals(byteArrayOf(1, 2, 3)))
    cbor.value.fill(0)
    check(cbor.value.contentEquals(byteArrayOf(1, 2, 3)))
    println("PROOF byte-array-boundaries constructor_input=isolated getter_output=isolated signer_boundary=isolated")
}

private fun testTerminalLifecycleRefusesIssuanceBeforeAnyIssuanceMutation() {
    val terminalContext = TestContext(withLifecycle = true)
    val activated = terminalContext.activate()
    val nonce = terminalContext.nonce(activation = activated)
    val lifecycle = terminalContext.lifecycle ?: error("lifecycle missing")
    val source = "127.0.0.1"
    val challenge = lifecycle.issueChallenge(
        activated.activation.accountHandle,
        activated.activation.unitHandle,
        source,
    )
    val clientData = Json.objectOf(
        "challenge" to Json.quote(challenge.challenge),
        "crossOrigin" to "false",
        "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
        "type" to Json.quote("webauthn.get"),
    ).toByteArray(StandardCharsets.UTF_8)
    val authenticatorData = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
        byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(1).array()
    val unit = terminalContext.repository.findUnit(activated.activation.unitHandle) ?: error("wallet unit missing")
    val assertion = HolderAssertion(
        "post-terminal-issuance-request",
        activated.activation.unitHandle,
        activated.activation.accountHandle,
        unit.webAuthn.credentialId,
        challenge.challengeId,
        source,
        clientData,
        authenticatorData,
        sign(activated.recoveryKey.private, authenticatorData + Encoding.sha256(clientData)),
    )
    val terminalResult = lifecycle.terminalize(
        TerminalCommand("post-terminal-issuance-terminal", assertion, "post-terminal-issuance-binding"),
    )
    check(terminalResult.progress == TerminalProgress.COMPLETE)
    val signingCallsBefore = terminalContext.keyOperations.signingInputs.size
    RunningRoutes(terminalContext.service, lifecycle).use { routes ->
        val bearer = mapOf("Authorization" to "Bearer ${activated.activation.sessionToken}")
        val pop = unit.deviceKeys.getValue(WalletProviderService.WIA_POP_HANDLE).publicKey.canonicalJson()
        routes.post("/v1/unit/credential-attestations/wallet-instance", Json.objectOf("jwk" to pop), headers = bearer)
            .requireStatus(401)
        routes.post("/v1/unit/credential-attestations/key",
            Json.objectOf("nonce" to Json.quote(nonce.nonce), "keys" to "[$pop]"), headers = bearer).requireStatus(401)
        routes.get("/v1/unit/trust-list", headers = bearer).requireStatus(401)
        val body = paddedAttestation(attestationInner(terminalContext, activated, nonce))
        val issuanceResponse = routes.postBytes(
            "/proof-of-age/v1/${terminalContext.config.runId}/wallet-attestations",
            body,
            "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            attestationHeaders(activated, body),
        )
        check(issuanceResponse.status == 409)
        check(decodedAttestation(issuanceResponse).string("code") == "WUA_ATTESTATION_REPLAY")
        check(terminalContext.keyOperations.signingInputs.size == signingCallsBefore)
        check(terminalContext.repository.findNonce(nonce.receiptId)?.consumed == false)
        val unchanged = lifecycle.terminalStatus("post-terminal-issuance-terminal")
        check(unchanged.progress == TerminalProgress.COMPLETE && unchanged.pendingReasons.isEmpty())
        check(lifecycle.unit(activated.activation.unitHandle)?.state == UnitState.REVOKED)
        println(
            "POST_TERMINAL_ISSUANCE nonce_registered=true terminal=${terminalResult.state}/${terminalResult.progress} " +
                "issuance=${issuanceResponse.status} code=${decodedAttestation(issuanceResponse).string("code")} " +
                "signing_calls_added=0 nonce_consumed=false " +
                "terminal_progress=${unchanged.progress} pending=${unchanged.pendingReasons.size}",
        )
    }

    val normalContext = TestContext(withLifecycle = true)
    val normalActivation = normalContext.activate()
    val normalNonce = normalContext.nonce(activation = normalActivation)
    RunningRoutes(normalContext.service, normalContext.lifecycle).use { routes ->
        val body = paddedAttestation(attestationInner(normalContext, normalActivation, normalNonce))
        val response = routes.postBytes(
            "/proof-of-age/v1/${normalContext.config.runId}/wallet-attestations",
            body,
            "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            attestationHeaders(normalActivation, body),
        )
        check(response.status == 200)
        val result = decodedAttestation(response)
        check(result.string("wia_compact_jwt").isNotBlank() && result.string("ka_compact_jwt").isNotBlank())
        println("PRE_TERMINAL_ISSUANCE response=${response.status} wia=true ka=true process=${result.string("issuance_process_id")}")
    }
}

private class SelfCareFixture(
    private val browserGrease: Boolean = false,
    now: Instant = Instant.parse("2026-08-24T12:00:00Z"),
    clock: Clock? = null,
    hardwareVerifier: HardwareDeviceEvidenceVerifier? = null,
    private val selfCareHost: String = SELFCARE_RP_ID,
) : AutoCloseable {
    val context = TestContext(
        withLifecycle = true, executionOverlay = "SYNTHETIC_FULL_V1", now = now, clockOverride = clock,
        hardwareVerifier = hardwareVerifier,
        selfCareHost = selfCareHost,
    )
    val routes = RunningRoutes(context.service, context.lifecycle)
    val lifecycle = checkNotNull(context.lifecycle)
    val bootstrap = context.service.startBootstrap(StartBootstrapCommand())
    val registrationKey = ecKeyPair()
    val credentialId = Encoding.base64Url(ByteArray(32) { it.toByte() })
    val binding = mapOf("accountReference" to bootstrap.accountHandle, "attemptId" to bootstrap.attemptId)
    private val browserExtension = if (browserGrease) {
        listOf("other_keys_can_be_added_here" to Json.quote("synthetic browser extension"))
    } else emptyList()

    fun post(operation: String, value: Map<String, String>, csrf: String? = null, session: String? = null,
             origin: String = "https://$selfCareHost"): RouteResponse =
        routes.post(
            "/v1/selfcare/$operation", Json.objectOf(*value.map { (key, item) -> key to Json.quote(item) }.toTypedArray()),
            headers = buildMap {
                put("Origin", origin)
                csrf?.let { put("X-CSRF-Token", it) }
                session?.let { put("Authorization", "Bearer $it") }
            },
        )

    fun begin(enrollmentBinding: Map<String, String> = binding, secret: String = bootstrap.bindingSecret) =
        post("enrollment/start", enrollmentBinding + ("bindingSecret" to secret))

    fun evidence(
        issued: JsonValue.Object,
        origin: String = "https://$selfCareHost",
        rpId: String = selfCareHost,
        flags: Int = 0x45,
        confirmationFlags: Int = 0x05,
        signingKey: KeyPair = registrationKey,
        registeredKey: KeyPair = registrationKey,
    ): Map<String, String> {
        val challenge = issued.string("challenge")
        val registration = Json.objectOf(
            "type" to Json.quote("webauthn.create"), "challenge" to Json.quote(challenge),
            "origin" to Json.quote(origin), "crossOrigin" to "false",
            *browserExtension.toTypedArray(),
        )
        val proof = assertion(issued.string("confirmation"), 1, signingKey, confirmationFlags)
        return binding + mapOf(
            "challenge" to challenge,
            "credentialId" to credentialId,
            "clientDataJSON" to Encoding.base64Url(registration.toByteArray()),
            "attestationObject" to Encoding.base64Url(attestation(bootstrap, registeredKey, credentialId, rpId, flags)),
            "confirmationCredentialId" to proof.getValue("credentialId"),
            "confirmationClientDataJSON" to proof.getValue("clientDataJSON"),
            "confirmationAuthenticatorData" to proof.getValue("authenticatorData"),
            "confirmationSignature" to proof.getValue("signature"),
        )
    }

    fun assertion(
        challenge: String, count: Int, key: KeyPair = registrationKey, flags: Int = 0x05,
        origin: String = "https://$selfCareHost",
    ): Map<String, String> {
        val client = Json.objectOf(
            "type" to Json.quote("webauthn.get"), "challenge" to Json.quote(challenge),
            "origin" to Json.quote(origin), "crossOrigin" to "false",
            *browserExtension.toTypedArray(),
        ).toByteArray()
        val auth = Encoding.sha256(selfCareHost.toByteArray()) +
            byteArrayOf(flags.toByte()) + ByteBuffer.allocate(4).putInt(count).array()
        return mapOf(
            "challenge" to challenge, "credentialId" to credentialId,
            "clientDataJSON" to Encoding.base64Url(client), "authenticatorData" to Encoding.base64Url(auth),
            "signature" to Encoding.base64Url(sign(key.private, auth + Encoding.sha256(client))),
        )
    }

    fun enroll() {
        val issued = begin().json()
        check(Encoding.decodeBase64Url(issued.string("challenge")).size == 32)
        check(Encoding.decodeBase64Url(issued.string("confirmation")).size == 32)
        check(issued.string("challenge") != issued.string("confirmation"))
        val response = post("enrollment/complete", evidence(issued), csrf = issued.string("csrfToken"))
        check(response.status == 200 && response.json().fields == mapOf("state" to JsonValue.StringValue("ENROLLED"))) {
            "enrollment result: ${response.status} ${response.body}"
        }
    }

    fun activate(walletKey: KeyPair = ecKeyPair(), bootstrap: StartBootstrapResult = this.bootstrap): RouteResponse {
        val keys = listOf(DeviceKey(WalletProviderService.WIA_POP_HANDLE, walletKey.public.toJwk()))
        val evidence = context.deviceEvidence(bootstrap, keys)
        return routes.post("/v1/bootstrap/activate", Json.objectOf(
            "attempt_id" to Json.quote(bootstrap.attemptId), "binding_secret" to Json.quote(bootstrap.bindingSecret),
            "device_evidence" to Json.quote(Encoding.base64Url(evidence)),
            "device_evidence_signature" to Json.quote(Encoding.base64Url(sign(context.adapterKeyPair.private, evidence))),
        ))
    }

    fun login(account: String = bootstrap.accountHandle, count: Int = 2): RouteResponse {
        val issued = post("auth/start", mapOf("accountReference" to account)).json()
        return post("auth/complete", assertion(issued.string("challenge"), count))
    }

    fun units(session: JsonValue.Object): Map<String, String> =
        (authorized("units", emptyMap(), session).json().fields.getValue("units") as JsonValue.Array).values.associate {
            val unit = it as JsonValue.Object
            unit.string("unitReference") to unit.string("state")
        }

    fun authorized(operation: String, value: Map<String, String>, session: JsonValue.Object): RouteResponse =
        post(operation, value, session.string("csrfToken"), session.string("sessionId"))

    fun beginAdditional(bootstrap: StartBootstrapResult, session: JsonValue.Object): RouteResponse =
        authorized("activation/start", mapOf("attemptId" to bootstrap.attemptId, "bindingSecret" to bootstrap.bindingSecret), session)

    fun requireNonOperational() {
        val activation = activate()
        check(activation.status != 200 && activation.json().string("code") == "WUA_RECOVERY_ENROLLMENT_REQUIRED") {
            "unit reached activation without a verified enrollment: ${activation.body}"
        }
        check(context.repository.findUnit(bootstrap.unitHandle) == null)
        check(lifecycle.unit(bootstrap.unitHandle) == null)
        check(lifecycle.queuedNotificationCommandIds().isEmpty())
    }

    override fun close() = routes.close()
}

private fun RouteResponse.json() = Json.parse(body) as JsonValue.Object

private fun testFullSelfCareLifecycle() = SelfCareFixture().use { fixture ->
    fixture.requireNonOperational()
    fixture.enroll()
    check(fixture.context.repository.findUnit(fixture.bootstrap.unitHandle) == null)
    check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())
    check(fixture.login().json().string("error") == "ASSERTION_REJECTED")
    check(fixture.activate().json().string("state") == "OPERATIONAL")
    check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())

    val session = fixture.login().json()
    val token = session.string("sessionId")
    val csrf = session.string("csrfToken")
    check(fixture.post("lifecycle/start", mapOf("action" to "REVOKE"), session = token).json().string("error") == "CSRF_REJECTED")
    val issued = fixture.post("lifecycle/start", mapOf("action" to "REVOKE"), csrf, token).json()
    val assertion = fixture.assertion(issued.string("challenge"), 3)
    val result = fixture.post("lifecycle/complete", assertion, csrf, token).json()
    check(result.string("state") == "REVOKED")
    val receipt = result.string("receipt")

    val replay = fixture.post("lifecycle/complete", assertion, csrf, token)
    check(replay.status == 400 && replay.json().string("error") == "ASSERTION_REJECTED")
    check(fixture.lifecycle.queuedNotificationCommandIds() == listOf(receipt))
    val received = mutableListOf<Map<String, String>>()
    val sink = object : SyntheticNotificationSink {
        override val endpoint = java.net.URI("https://mailbox.bg-open-wallet.test")
        override val boundary = "synthetic-notification-sink-v1"
        override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
            received += mapOf("destination" to destination, "template" to template, "one_time_reference" to oneTimeReference)
            return true
        }
    }
    fixture.lifecycle.deliverNotification(receipt, sink)
    check(received.size == 1)
    check(received.single().getValue("template") == "UNIT_REVOKED_BG_EN_V1")
    check(received.single().getValue("destination").matches(Regex("[a-f0-9]{32}")))
    check(received.single().getValue("one_time_reference").matches(Regex("[a-f0-9]{32}")))
    fixture.lifecycle.deliverNotification(receipt, sink)
    check(received.size == 1)
    check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())

    val recovered = fixture.login(count = 4).json()
    check(token != recovered.string("sessionId"))
    check(fixture.units(recovered) == mapOf(fixture.bootstrap.unitHandle to "REVOKED"))
    fixture.context.testClock.advance(Duration.ofMinutes(15))
    check(fixture.post("units", emptyMap(), csrf, token).json().string("error") == "SESSION_EXPIRED")
}

private fun testFullSelfCareProfileIsolation() {
    val context = TestContext(withLifecycle = true, executionOverlay = "SYNTHETIC_E2E_V1")
    RunningRoutes(context.service, context.lifecycle).use { routes ->
        val headers = mapOf("Origin" to "https://selfcare.bg-open-wallet.test")
        check(routes.post("/v1/selfcare/enrollment/start", "{}", headers = headers).status == 404)
        check(routes.post("/v1/selfcare/auth/start", "{}", headers = headers).status == 404)
        check(routes.post("/v1/selfcare/activation/start", "{}", headers = headers).status == 404)
        val provision = routes.post("/v1/w2w/verifier-provisioning", "{}")
        check(provision.status == 403 && provision.json().string("code") == "W2W_PROFILE_DISABLED")
        val status = routes.get("/internal/v1/w2w/verifier-unit-status")
        check(status.status == 403 && status.json().string("code") == "W2W_PROFILE_DISABLED")
        check(context.activate().activation.state == UnitState.OPERATIONAL)
    }
}

private fun testFullSimultaneousUnits() = SelfCareFixture(browserGrease = true).use { fixture ->
    fixture.enroll()
    val firstKey = ecKeyPair()
    val first = fixture.bootstrap.unitHandle
    check(fixture.activate(firstKey).status == 200)
    val session = fixture.login().json()
    check(fixture.units(session) == mapOf(first to "OPERATIONAL"))
    val secondBootstrap = fixture.context.service.startBootstrap(StartBootstrapCommand())
    val second = secondBootstrap.unitHandle
    check(fixture.activate(bootstrap = secondBootstrap).json().string("code") == "WUA_RECOVERY_ENROLLMENT_REQUIRED")
    val challenge = fixture.beginAdditional(secondBootstrap, session).json().string("challenge")
    val wrong = fixture.authorized("activation/complete", fixture.assertion(challenge, 3, ecKeyPair()), session)
    check(wrong.status == 400 && wrong.json().string("error") == "ASSERTION_REJECTED")
    val fresh = fixture.beginAdditional(secondBootstrap, session).json().string("challenge")
    check(challenge != fresh)
    val proof = fixture.assertion(fresh, 3)
    val approved = fixture.authorized("activation/complete", proof, session).json()
    check(approved.string("state") == "ACTIVATION_APPROVED" && approved.string("unitReference") == second)
    check(fixture.authorized("activation/complete", proof, session).json().string("error") == "ASSERTION_REJECTED")
    val cloning = fixture.activate(firstKey, secondBootstrap)
    check(cloning.status == 409 && cloning.json().string("code") == "UNIT_KEY_CLONING_FORBIDDEN")
    val secondKey = ecKeyPair()
    val activation = fixture.activate(secondKey, secondBootstrap).json()
    check(activation.string("account_handle") == fixture.bootstrap.accountHandle)
    check(activation.fields.getValue("credential_flow_wia_count") == JsonValue.NumberValue("0"))
    check(activation.fields.getValue("credential_flow_ka_count") == JsonValue.NumberValue("0"))
    val firstUnit = checkNotNull(fixture.context.repository.findUnit(first))
    val secondUnit = checkNotNull(fixture.context.repository.findUnit(second))
    check(firstUnit.sessionHandle != secondUnit.sessionHandle && firstUnit.deviceKeys != secondUnit.deviceKeys)
    check(firstUnit.webAuthn.credentialId == secondUnit.webAuthn.credentialId)
    check(fixture.units(session) == mapOf(first to "OPERATIONAL", second to "OPERATIONAL"))
    check(fixture.authorized("lifecycle/start", mapOf("action" to "REVOKE"), session).json().string("error") == "UNIT_REFERENCE_REQUIRED")

    val third = fixture.context.service.startBootstrap(StartBootstrapCommand())
    val thirdChallenge = fixture.beginAdditional(third, session).json().string("challenge")
    check(fixture.authorized("activation/complete", fixture.assertion(thirdChallenge, 4), session).status == 200)
    val full = fixture.activate(bootstrap = third)
    check(full.status == 409 && full.json().string("code") == "MAX_ACTIVE_UNITS_EXCEEDED")
    check(fixture.context.repository.findUnit(third.unitHandle) == null)

    fun act(action: String, count: Int) {
        val issued = fixture.authorized("lifecycle/start", mapOf("action" to action, "unitReference" to first), session)
        check(issued.status == 200)
        check(fixture.authorized("lifecycle/complete", fixture.assertion(issued.json().string("challenge"), count), session).status == 200)
    }
    act("HOLD", 5)
    check(fixture.units(session) == mapOf(first to "HELD", second to "OPERATIONAL"))
    check(fixture.activate(bootstrap = third).json().string("code") == "MAX_ACTIVE_UNITS_EXCEEDED")
    act("REVOKE", 6)
    check(fixture.units(session) == mapOf(first to "REVOKED", second to "OPERATIONAL"))
    check(fixture.login(count = 7).status == 200)
    check(fixture.activate(firstKey, third).json().string("code") == "UNIT_KEY_CLONING_FORBIDDEN")
    check(fixture.activate(bootstrap = third).status == 200)
    check(fixture.units(session) == mapOf(first to "REVOKED", second to "OPERATIONAL", third.unitHandle to "OPERATIONAL"))
}

private fun testVerifierWalletProvisioningAndStatus() {
    val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    val first = SecureValues().id128()
    val second = SecureValues().id128()
    val readers = mapOf(first to TestSigningMaterial.verifierReader, second to TestSigningMaterial.secondVerifierReader)
    val statusSigner = TestSigningMaterial.verifierStatusSigner
    check(runCatching { VerifierWalletProvisioning(runId, statusSigner, mapOf(first to TestSigningMaterial.wiaSigner)) }.isFailure)
    check(runCatching { VerifierWalletProvisioning(runId, statusSigner, mapOf(first to readers.getValue(first), second to readers.getValue(first))) }.isFailure)
    val provisioning = VerifierWalletProvisioning(runId, statusSigner, readers)
    check(runCatching { TestContext(withLifecycle = true, executionOverlay = "SYNTHETIC_E2E_V1", verifierWalletProvisioning = provisioning) }.isFailure)
    val context = TestContext(withLifecycle = true, executionOverlay = FULL_EXECUTION_OVERLAY, verifierWalletProvisioning = provisioning)
    val lifecycle = checkNotNull(context.lifecycle)
    val publisher = checkNotNull(context.service.verifierStatusPublisher)
    val account = SecureValues().id128()
    val recovery = ecKeyPair()
    val recoveryId = SecureValues().id128()
    val now = context.clock.instant()
    fun seed(reference: String, accountHandle: String = SecureValues().id128(), credential: WebAuthnCredential? = null): String {
        val entropy = SecureValues()
        val bootstrap = Bootstrap(
            entropy.id128(), "unused", accountHandle, reference, entropy.challenge256(), entropy.challenge256(), now, now.plusSeconds(300),
        )
        check(context.repository.insertBootstrap(bootstrap))
        val token = entropy.sessionToken()
        val key = DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk())
        val unit = UnitRecord(
            accountHandle, reference, UnitState.OPERATIONAL,
            credential ?: WebAuthnCredential(entropy.id128(), ecKeyPair().public.toJwk(), 1),
            mapOf(key.handle to key), entropy.id128(), Encoding.sha256Hex(token.toByteArray()), now, now.plusSeconds(86_400),
        )
        check(context.repository.commitActivation(bootstrap.attemptId, "digest", unit, FULL_MAX_ACTIVE_UNITS).newlyCommitted)
        return "Bearer $token"
    }
    val firstBearer = seed(first, account, WebAuthnCredential(recoveryId, recovery.public.toJwk(), 1))
    val secondBearer = seed(second)
    val unknownBearer = seed(SecureValues().id128())

    fun statusPayload(compact: String): JsonValue.Object {
        val parts = compact.split('.')
        check(parts.size == 3)
        statusSigner.verifyLowSEs256(
            parts.take(2).joinToString(".").toByteArray(), Encoding.decodeBase64Url(parts.last()), "SIGNATURE_FAILED",
        )
        val header = Json.parse(Encoding.decodeBase64Url(parts[0]).toString(Charsets.UTF_8)) as JsonValue.Object
        check(header.string("typ") == VERIFIER_UNIT_STATUS_TYPE)
        return Json.parse(Encoding.decodeBase64Url(parts[1]).toString(Charsets.UTF_8)) as JsonValue.Object
    }
    fun verifyStates(compact: String, expected: Map<String, String>) {
        val payload = statusPayload(compact)
        check(payload.string("run_id") == runId && payload.string("profile") == FULL_EXECUTION_OVERLAY)
        check(payload.fields.keys == setOf("exp", "iat", "profile", "run_id", "units"))
        val entries = (payload.fields.getValue("units") as JsonValue.Array).values
        val states = entries.associate {
            val entry = it as JsonValue.Object
            val reference = entry.string("unit_reference")
            check(entry.string("certificate_sha256") == verifierCertificateDigest(readers.getValue(reference)))
            reference to entry.string("state")
        }
        check(states == expected)
        check(account !in Json.canonical(payload) && recoveryId !in Json.canonical(payload))
    }
    check(runCatching { context.service.verifierStatus() }.exceptionOrNull().let {
        it is WalletProviderException && it.code == "W2W_VERIFIER_STATUS_STALE"
    })
    publisher.refreshNow()
    verifyStates(context.service.verifierStatus(), mapOf(first to "ACTIVE", second to "ACTIVE"))
    RunningRoutes(context.service, lifecycle).use { routes ->
        fun provision(bearer: String) = routes.post("/v1/w2w/verifier-provisioning", "{}", headers = mapOf("Authorization" to bearer))
        repeat(5) {
            val response = provision(firstBearer)
            check(response.status == 200 && response.json().string("unit_reference") == first)
            check(response.json().stringList("reader_auth_x5c") == readers.getValue(first).x5c)
        }
        val capped = provision(firstBearer)
        check(capped.status == 429 && capped.json().string("code") == "W2W_VERIFIER_RATE_LIMIT_EXCEEDED")
        check(provision(secondBearer).status == 200)
        check(provision(unknownBearer).json().string("code") == "W2W_VERIFIER_UNIT_UNKNOWN")
        val path = "/internal/v1/w2w/verifier-unit-status"
        val current = routes.get(path).json().string("signed_status")
        verifyStates(current, mapOf(first to "ACTIVE", second to "ACTIVE"))
        check(routes.get(path).json().string("signed_status") == current)
        check(routes.get("$path?unit=$first").json().string("code") == "W2W_REQUEST_INVALID")

        lifecycle.applyEvidenceBasedRiskHold(RiskHoldCommand("hold", first, "finding", "synthetic-assessor"))
        check(provision(firstBearer).json().string("code") == "W2W_VERIFIER_UNIT_SUSPENDED")
        context.testClock.advance(Duration.ofMinutes(5))
        publisher.refreshNow()
        verifyStates(context.service.verifierStatus(), mapOf(first to "SUSPENDED", second to "ACTIVE"))

        val challenge = lifecycle.issueChallenge(account, first, "127.0.0.1")
        val clientData = Json.objectOf(
            "type" to Json.quote("webauthn.get"), "challenge" to Json.quote(challenge.challenge),
            "origin" to Json.quote(SELFCARE_ORIGIN), "crossOrigin" to "false",
        ).toByteArray()
        val auth = Encoding.sha256(SELFCARE_RP_ID.toByteArray()) + byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(2).array()
        val proof = HolderAssertion(
            "revoke", first, account, recoveryId, challenge.challengeId, "127.0.0.1", clientData, auth,
            sign(recovery.private, auth + Encoding.sha256(clientData)),
        )
        check(lifecycle.terminalize(TerminalCommand("revoke", proof, "binding")).state == UnitState.REVOKED)
        check(provision(firstBearer).json().string("code") == "W2W_VERIFIER_UNIT_REVOKED")
        context.testClock.advance(Duration.ofMinutes(5))
        publisher.refreshNow()
        verifyStates(context.service.verifierStatus(), mapOf(first to "REVOKED", second to "ACTIVE"))
        context.testClock.advance(Duration.ofMinutes(15))
        check(routes.get(path).json().string("code") == "W2W_VERIFIER_STATUS_STALE")
    }
}

private fun testVerifierProvisioningWindows() {
    val now = Instant.parse("2026-08-24T12:00:00Z")
    fun expect(code: String, timestamps: List<Instant>) {
        check(runCatching { checkVerifierProvisioningQuota(timestamps, now) }.exceptionOrNull().let {
            it is WalletProviderException && it.code == code
        })
    }
    val limited = "W2W_VERIFIER_RATE_LIMIT_EXCEEDED"
    expect(limited, List(5) { now.minusSeconds(it.toLong()) })
    expect(limited, List(20) { now.minus(Duration.ofHours(it + 1L)).plusSeconds(1) })
    expect(limited, List(50) { now.minus(Duration.ofHours(25 + it.toLong())) })
    expect("W2W_VERIFIER_QUOTA_UNAVAILABLE", listOf(now.plusSeconds(1)))
    checkVerifierProvisioningQuota(List(50) { now.minus(Duration.ofDays(7)) } + List(4) { now }, now)
}

private fun testSelfCareBffFullWorkflow() = SelfCareFixture(browserGrease = true).use { fixture ->
    SelfCareBffClient(fixture.context.service, fixture.lifecycle).use { client ->
        val api = "/api/selfcare"
        val auth = "/auth/selfcare"
        val account = mapOf("accountReference" to fixture.bootstrap.accountHandle)
        val enrollment = fixture.binding + ("bindingSecret" to fixture.bootstrap.bindingSecret)
        val action = mapOf("action" to "REVOKE", "unitReference" to fixture.bootstrap.unitHandle)
        val unitsPath = "$api/units"
        fun startEnrollment() = client.request("$api/enrollment/start", enrollment).json()
        fun login(current: SelfCareBffClient.Session? = null, count: Int): SelfCareBffClient.Session {
            val challenge = client.request("$auth/start", account).json().string("challenge")
            val response = client.request("$auth/complete", fixture.assertion(challenge, count), session = current)
            return client.session(response).also {
                check(it.expiresAt == fixture.context.clock.instant().plusSeconds(900).toEpochMilli())
            }
        }
        fun inventory(current: SelfCareBffClient.Session): Map<String, String> {
            val units = client.request(unitsPath, session = current, origin = null)
            check(units.statusCode() == 200)
            return (units.json().fields.getValue("units") as JsonValue.Array).values.associate {
                val unit = it as JsonValue.Object
                unit.string("unitReference") to unit.string("state")
            }
        }

        check(client.request("$api/enrollment/start", enrollment, origin = "https://example.test").statusCode() == 403)
        check(client.request("$api/enrollment/start", enrollment, origin = null).statusCode() == 403)
        check(client.request("$api/enrollment/start", enrollment, source = "192.0.2.34, 127.0.0.1").statusCode() == 400)
        val cancelled = startEnrollment()
        val cancelRequest = fixture.binding + ("challenge" to cancelled.string("challenge"))
        check(client.request("$api/enrollment/cancel", cancelRequest, csrf = cancelled.string("csrfToken")).json()
            .string("state") == "CANCELLED")
        check(client.request("$api/enrollment/complete", fixture.evidence(cancelled), csrf = cancelled.string("csrfToken")).statusCode() == 400)

        val invalidRp = startEnrollment()
        check(client.request("$api/enrollment/complete", fixture.evidence(invalidRp, rpId = "example.test"),
            csrf = invalidRp.string("csrfToken")).statusCode() == 400)
        val issued = startEnrollment()
        val proof = fixture.evidence(issued)
        val enrollmentCsrf = issued.string("csrfToken")
        check(client.request("$api/enrollment/complete", proof).json().string("error") == "ENROLLMENT_REFUSED")
        check(client.request("$api/enrollment/complete", proof, csrf = enrollmentCsrf, source = "192.0.2.98").statusCode() == 400)
        check(client.request("$api/enrollment/complete", proof, csrf = enrollmentCsrf).json().string("state") == "ENROLLED")
        check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())
        val first = fixture.bootstrap.unitHandle
        check(fixture.activate().status == 200)
        val cancelledLogin = client.request("$auth/start", account).json().string("challenge")
        val cancelLogin = mapOf("challenge" to cancelledLogin)
        check(client.request("$auth/cancel", cancelLogin, source = "192.0.2.98").statusCode() == 400)
        check(client.request("$auth/cancel", cancelLogin).json().string("state") == "CANCELLED")
        check(client.request("$auth/complete", fixture.assertion(cancelledLogin, 2)).json()
            .string("error") == "ASSERTION_REJECTED")
        var session = login(count = 2)
        check(inventory(session) == mapOf(first to "OPERATIONAL"))
        check(client.request(unitsPath, csrf = session.csrf, bearer = session.cookie.substringAfter('=')).statusCode() == 401)
        check(client.request(unitsPath, session = session, csrf = null).statusCode() == 403)
        check(client.request(unitsPath, cookie = session.cookie + "; " + session.cookie, csrf = session.csrf).statusCode() == 401)

        val secondBootstrap = fixture.context.service.startBootstrap(StartBootstrapCommand())
        val second = secondBootstrap.unitHandle
        val activation = client.request("$api/activation/start", mapOf(
            "attemptId" to secondBootstrap.attemptId, "bindingSecret" to secondBootstrap.bindingSecret,
        ), session).json().string("challenge")
        check(client.request("$api/activation/complete", fixture.assertion(activation, 3), session).json()
            .string("state") == "ACTIVATION_APPROVED")
        check(fixture.activate(bootstrap = secondBootstrap).status == 200)
        check(inventory(session) == mapOf(first to "OPERATIONAL", second to "OPERATIONAL"))
        check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())

        val migration = "$api/migration/guidance"
        val selected = mapOf("scope" to "TRANSFERABLE_CREDENTIAL", "transferMode" to "FULL_TRANSFER")
        check(client.request(migration, selected).statusCode() == 401)
        check(client.request(migration, selected, session, csrf = null).statusCode() == 403)
        check(client.request(migration, selected + ("scope" to "DEVICE_BOUND_CREDENTIAL"), session)
            .json().string("error") == "MIGRATION_SCOPE_REJECTED")
        val guidance = client.request(migration, selected, session).json()
        check(guidance.string("profile") == "synthetic-ts10-migration-v1")
        check(guidance.fields.getValue("privateKeyTransfer") == JsonValue.BooleanValue(false))
        check(guidance.stringList("steps").first() == "SELECT_ELIGIBLE_CREDENTIAL_FOR_FULL_TRANSFER")
        val metadata = client.request(migration,
            mapOf("scope" to "DEVICE_BOUND_CREDENTIAL", "transferMode" to "METADATA_FOR_REISSUANCE"), session).json()
        check(metadata.stringList("steps").first() == "SELECT_METADATA_FOR_ISSUER_REISSUANCE")
        val log = client.request(migration,
            mapOf("scope" to "TRANSACTION_LOG", "transferMode" to "SELECTED_ENTRIES"), session).json()
        check(log.stringList("steps").first() == "SELECT_LOG_ENTRIES_IN_SOURCE")

        check(client.request("$api/lifecycle/start", action, session, csrf = "A".repeat(43)).statusCode() == 403)
        check(client.request("$api/lifecycle/start", action - "unitReference", session).statusCode() == 400)
        val revoke = client.request("$api/lifecycle/start", action, session).json().string("challenge")
        val assertion = fixture.assertion(revoke, 4)
        check(client.request("$api/lifecycle/complete", assertion, session, origin = "https://example.test").statusCode() == 403)
        val outcome = client.request("$api/lifecycle/complete", assertion, session).json()
        check(outcome.string("state") == "REVOKED")
        check(client.request("$api/lifecycle/complete", assertion, session).statusCode() == 400)
        check(inventory(session) == mapOf(first to "REVOKED", second to "OPERATIONAL"))
        val receipt = outcome.string("receipt")
        check(fixture.lifecycle.queuedNotificationCommandIds() == listOf(receipt))
        val notices = mutableListOf<String>()
        fixture.lifecycle.deliverNotification(receipt, object : SyntheticNotificationSink {
            override val endpoint = WalletLifecycleService.SYNTHETIC_MAILBOX_ENDPOINT
            override val boundary = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY
            override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
                notices += template
                return true
            }
        })
        check(notices == listOf("UNIT_REVOKED_BG_EN_V1"))
        check(fixture.lifecycle.queuedNotificationCommandIds().isEmpty())

        val previous = session
        session = login(current = previous, count = 5)
        check(session.cookie != previous.cookie && client.request(unitsPath, session = previous).statusCode() == 401)
        check(inventory(session)[second] == "OPERATIONAL")
        check(client.request("$auth/logout", emptyMap(), session, csrf = null).statusCode() == 403)
        val logout = client.request("$auth/logout", emptyMap(), session)
        check(logout.json().string("state") == "SIGNED_OUT")
        check("Max-Age=0" in logout.headers().firstValue("Set-Cookie").orElseThrow())
        check(client.request(unitsPath, session = session).statusCode() == 401)

        session = login(count = 6)
        fixture.context.testClock.advance(Duration.ofMinutes(15))
        check(client.request(unitsPath, session = session).json().string("error") == "SESSION_EXPIRED")
        check(client.request("/", origin = null).statusCode() == 404)
    }
}

private fun testSelfCareBffProxyAndProfile() {
    val other = TestContext(withLifecycle = true, executionOverlay = "SYNTHETIC_E2E_V1")
    SelfCareBffClient(other.service, other.lifecycle).use { client ->
        val reply = client.request("/api/selfcare/enrollment/start", emptyMap())
        check(reply.statusCode() == 404 && reply.json().string("error") == "PROFILE_DISABLED")
        check(client.request("/auth/selfcare/start", emptyMap()).statusCode() == 404)
    }
    val full = TestContext(withLifecycle = true, executionOverlay = FULL_EXECUTION_OVERLAY)
    SelfCareBffClient(full.service, full.lifecycle, emptyList()).use { client ->
        val spoof = client.request("/auth/selfcare/start", mapOf("accountReference" to SecureValues().id128()))
        check(spoof.statusCode() == 403 && spoof.json().string("error") == "HOST_REJECTED")
    }
}

private fun testConfiguredSelfCareHost() {
    val host = "selfcare.staging.wallet.egov.bg"
    val origin = "https://$host"
    check(configuredSelfCareHost(emptyMap()) == SELFCARE_RP_ID)
    check(runCatching { configuredSelfCareHost(mapOf("BGOW_ENVIRONMENT" to "production")) }.isFailure)
    check(configuredSelfCareHost(mapOf("BGOW_SELFCARE_HOST" to host)) == host)
    for (invalid in listOf("127.0.0.1", "localhost", "$host.", "$host:443", origin, "Selfcare.example.bg", "-bad.example.bg")) {
        check(runCatching { configuredSelfCareHost(mapOf("BGOW_SELFCARE_HOST" to invalid)) }.isFailure)
    }
    SelfCareFixture(selfCareHost = host).use { fixture ->
        SelfCareBffClient(fixture.context.service, fixture.lifecycle, host = host).use { client ->
            val config = client.request("/api/selfcare/config", origin = null)
            check(config.statusCode() == 200)
            check(config.json().string("rp_id") == host && config.json().string("rpId") == host)
            check(config.json().string("origin") == origin)
            check(client.request("/api/selfcare/config", origin = null, forwardedHost = SELFCARE_RP_ID).statusCode() == 403)
            val enrollment = fixture.binding + ("bindingSecret" to fixture.bootstrap.bindingSecret)
            check(client.request("/api/selfcare/enrollment/start", enrollment, origin = SELFCARE_ORIGIN).statusCode() == 403)
            fun beginEnrollment() = client.request("/api/selfcare/enrollment/start", enrollment).json()
            val wrong = beginEnrollment()
            val wrongOrigin = fixture.evidence(wrong, origin = SELFCARE_ORIGIN)
            check(client.request("/api/selfcare/enrollment/complete", wrongOrigin, csrf = wrong.string("csrfToken"))
                .statusCode() == 400)
            val right = beginEnrollment()
            check(client.request("/api/selfcare/enrollment/complete", fixture.evidence(right), csrf = right.string("csrfToken"))
                .statusCode() == 200)
            check(fixture.activate().status == 200)
            val account = mapOf("accountReference" to fixture.bootstrap.accountHandle)
            fun loginChallenge() = client.request("/auth/selfcare/start", account).json().string("challenge")
            val wrongLogin = fixture.assertion(loginChallenge(), 2, origin = SELFCARE_ORIGIN)
            check(client.request("/auth/selfcare/complete", wrongLogin).statusCode() == 400)
            client.session(client.request("/auth/selfcare/complete", fixture.assertion(loginChallenge(), 2)))
        }
    }
}

private fun testPublicSelfCareIntake() {
    val full = TestContext(withLifecycle = true, executionOverlay = FULL_EXECUTION_OVERLAY)
    val queues = checkNotNull(full.service.rightsIntakeQueues)
    val mailboxUrl = "http://127.0.0.1:49317/"
    SelfCareBffClient(full.service, full.lifecycle, mailboxUrl = mailboxUrl).use { client ->
        val rights = "/api/selfcare/rights"
        val request = mapOf("controller" to "wallet-provider")
        val controllers = listOf("wallet-provider", "pid-issuer", "egov-service")
        val expected = controllers.associateWith { emptyList<RightsIntake>() }.toMutableMap()
        for (controller in controllers) {
            val accepted = client.request(rights, mapOf("controller" to controller))
            check(accepted.statusCode() == 202 && accepted.headers().firstValue("Set-Cookie").isEmpty)
            val receipt = accepted.json()
            check(receipt.fields.keys == setOf("controller", "receipt", "state"))
            check(receipt.string("controller") == controller && receipt.string("state") == "intake")
            val receiptId = receipt.string("receipt")
            check(Regex("[A-Za-z0-9_-]{43}").matches(receiptId))
            val now = full.testClock.instant()
            expected[controller] = listOf(RightsIntake(controller, receiptId, now, now.plus(Duration.ofHours(24))))
            check(controllers.associateWith(queues::pending) == expected)
        }
        val spoofed = client.request(rights, request + ("state" to "completed"))
        check(spoofed.statusCode() == 400 && spoofed.json().string("error") == "REQUEST_REJECTED")
        val unknown = client.request(rights, mapOf("controller" to "unknown"))
        check(unknown.statusCode() == 400 && unknown.json().string("error") == "RIGHTS_CONTROLLER_REJECTED")
        check(client.request(rights, request, origin = null).statusCode() == 403)
        check(client.request("/api/selfcare/config", origin = null).json().string("mailboxUrl") == mailboxUrl)
        check(controllers.associateWith(queues::pending) == expected)
        full.testClock.advance(Duration.ofHours(24))
        check(controllers.all { queues.pending(it).isEmpty() })
    }
    check(runCatching {
        SelfCareBffServer(full.service.selfCare, emptyList(), "javascript:alert(1)")
    }.exceptionOrNull() is IllegalArgumentException)
}

internal fun testRightsIntakeSurvivesServiceRestart(database: EmbeddedPostgres) {
    val clock = MutableClock(Instant.parse("2026-08-24T12:00:00.123456Z"))
    fun provider(): Pair<WalletProviderService, WalletLifecycleService?> {
        val context = TestContext(withLifecycle = true, executionOverlay = FULL_EXECUTION_OVERLAY, clockOverride = clock)
        val repository = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, fullSelfCareEnabled = true)
        return context.newService(repository, context.keyOperations) to context.lifecycle
    }

    val controller = "pid-issuer"
    val receivedAt = clock.instant()
    val (first, lifecycle) = provider()
    val receipt = SelfCareBffClient(first, lifecycle).use { client ->
        val response = client.request("/api/selfcare/rights", mapOf("controller" to controller))
        check(response.statusCode() == 202 && response.headers().firstValue("Set-Cookie").isEmpty) { response.body() }
        val body = response.json()
        check(body.fields.keys == setOf("controller", "receipt", "state"))
        check(body.string("controller") == controller && body.string("state") == "intake")
        body.string("receipt")
    }

    val restarted = checkNotNull(provider().first.rightsIntakeQueues)
    val expected = RightsIntake(controller, receipt, receivedAt, receivedAt.plus(Duration.ofHours(24)))
    check(restarted.pending(controller) == listOf(expected))
    check(restarted.pending("wallet-provider").isEmpty() && restarted.pending("egov-service").isEmpty())
    clock.advance(Duration.ofHours(24))
    check(restarted.pending(controller).isEmpty())
    println("PASS postgres-selfcare-rights-intake-survives-service-restart")
}

private fun fullSelfCareTests(): Map<String, () -> Unit> = linkedMapOf(
    "selfcare-kotlin-bff-enrollment-session-activation-revocation-migration" to ::testSelfCareBffFullWorkflow,
    "selfcare-kotlin-bff-forwarded-header-and-profile-refusal" to ::testSelfCareBffProxyAndProfile,
    "selfcare-kotlin-bff-static-assets" to ::selfCareBffStaticAssets,
    "selfcare-signed-out-rights-intake-and-mailbox-config" to ::testPublicSelfCareIntake,
    "selfcare-configured-host" to ::testConfiguredSelfCareHost,
    "selfcare-full-enroll-assert-revoke-notify-and-recover" to ::testFullSelfCareLifecycle,
    "selfcare-non-full-routes-absent" to ::testFullSelfCareProfileIsolation,
    "selfcare-full-two-independent-units-and-recovery" to ::testFullSimultaneousUnits,
    "full-verifier-wallet-signed-run-status-and-provisioning" to ::testVerifierWalletProvisioningAndStatus,
    "full-verifier-wallet-provisioning-sliding-quotas" to ::testVerifierProvisioningWindows,
    "selfcare-full-authentication-anti-enumeration-and-lockout" to {
        SelfCareFixture().use { fixture ->
            fixture.enroll()
            check(fixture.activate().status == 200)
            val existing = fixture.bootstrap.accountHandle
            val missing = SecureValues().id128()
            val sample = fixture.post("auth/start", mapOf("accountReference" to existing))
            val unknown = fixture.post("auth/start", mapOf("accountReference" to missing))
            check(sample.status == unknown.status && sample.json().fields.keys == unknown.json().fields.keys)
            val failure = fixture.post("auth/complete", fixture.assertion(unknown.json().string("challenge"), 2))
            check(failure.json().string("error") == "ASSERTION_REJECTED")
            repeat(5) {
                val issued = fixture.post("auth/start", mapOf("accountReference" to existing)).json()
                val invalid = fixture.post("auth/complete", fixture.assertion(issued.string("challenge"), 2, ecKeyPair()))
                check(invalid.status == failure.status && invalid.body == failure.body)
            }
            val locked = fixture.login()
            check(locked.status == failure.status && locked.body == failure.body)
            fixture.context.testClock.advance(Duration.ofMinutes(30))
            check(fixture.login().status == 200)
        }
    },
    "selfcare-full-activation-refuses-inline-registration" to {
        SelfCareFixture().use { fixture ->
            val legacy = activationBody(fixture.context, fixture.bootstrap)
            val response = fixture.routes.post("/v1/bootstrap/activate", legacy)
            check(response.status != 200)
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-wrong-http-origin" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            val response = fixture.post("enrollment/complete", fixture.evidence(issued), issued.string("csrfToken"),
                origin = "https://other.bg-open-wallet.test")
            check(response.status == 400 && response.json().string("error") == "ORIGIN_REJECTED")
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-csrf" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            for (token in listOf(null, SecureValues().sessionToken())) {
                val response = fixture.post("enrollment/complete", fixture.evidence(issued), token)
                check(response.status == 400 && response.json().string("error") == "ENROLLMENT_REFUSED")
                fixture.requireNonOperational()
            }
        }
    },
    "selfcare-enrollment-wrong-bootstrap-secret" to {
        SelfCareFixture().use { fixture ->
            val unknown = fixture.binding + ("attemptId" to SecureValues().id128())
            val invalid = fixture.begin(secret = SecureValues().sessionToken())
            val absent = fixture.begin(unknown)
            check(invalid.status == 400 && invalid.body == absent.body)
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-start-recovers-completed-enrollment" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().requireStatus(200).json()
            fixture.post("enrollment/complete", fixture.evidence(issued), csrf = issued.string("csrfToken"))
            check(fixture.context.repository.findRecoveryEnrollment(fixture.bootstrap.attemptId)?.credentialId == fixture.credentialId)

            check(fixture.begin().requireStatus(200).json().fields == mapOf("state" to JsonValue.StringValue("ENROLLED")))
            val refused = fixture.begin(secret = SecureValues().sessionToken()).requireStatus(400)
            check(refused.json().string("error") == "ENROLLMENT_REFUSED")
        }
    },
    "selfcare-enrollment-wrong-account" to {
        SelfCareFixture().use { fixture ->
            val other = fixture.context.service.startBootstrap(StartBootstrapCommand())
            val binding = fixture.binding + ("accountReference" to other.accountHandle)
            check(fixture.begin(binding).json().string("error") == "ENROLLMENT_REFUSED")
            val issued = fixture.begin().json()
            val response = fixture.post("enrollment/complete", fixture.evidence(issued) + binding, issued.string("csrfToken"))
            check(response.status == 400 && response.json().string("error") == "ENROLLMENT_REFUSED")
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-cancelled" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            val token = issued.string("csrfToken")
            val cancelled = fixture.post("enrollment/cancel", fixture.binding + ("challenge" to issued.string("challenge")), token)
            check(cancelled.status == 200 && cancelled.json().string("state") == "CANCELLED")
            val response = fixture.post("enrollment/complete", fixture.evidence(issued), token)
            check(response.status == 400 && response.json().string("error") == "ENROLLMENT_REFUSED")
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-consumed-challenge-replay" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            val token = issued.string("csrfToken")
            val initial = fixture.post("enrollment/complete", fixture.evidence(issued, flags = 0x41), token)
            check(initial.status == 400 && initial.json().string("error") == "ENROLLMENT_REFUSED")
            val replay = fixture.post("enrollment/complete", fixture.evidence(issued), token)
            check(replay.status == 400 && replay.json().string("error") == "ENROLLMENT_REFUSED")
            fixture.requireNonOperational()
        }
    },
    "selfcare-enrollment-expired" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            fixture.context.testClock.advance(Duration.ofMinutes(5))
            val response = fixture.post("enrollment/complete", fixture.evidence(issued), issued.string("csrfToken"))
            check(response.status == 400 && response.json().string("error") == "ENROLLMENT_EXPIRED")
            check(fixture.context.repository.findRecoveryEnrollment(fixture.bootstrap.attemptId) == null)
            check(fixture.context.repository.findUnit(fixture.bootstrap.unitHandle) == null)
        }
    },
    "selfcare-enrollment-recovery-key-rejected-as-device-key" to {
        SelfCareFixture().use { fixture ->
            val issued = fixture.begin().json()
            val shared = ecKeyPair()
            val proof = fixture.evidence(issued, signingKey = shared, registeredKey = shared)
            check(fixture.post("enrollment/complete", proof, issued.string("csrfToken")).status == 200)
            val denied = fixture.activate(shared)
            check(denied.status != 200 && denied.json().string("code") == "WUA_RECOVERY_ENROLLMENT_REQUIRED")
            check(fixture.context.repository.findUnit(fixture.bootstrap.unitHandle) == null)
        }
    },
).apply {
    val invalid: Map<String, (SelfCareFixture, JsonValue.Object) -> Map<String, String>> = mapOf(
        "wrong-client-origin" to { fixture, issued -> fixture.evidence(issued, origin = "https://example.test") },
        "wrong-rp-id" to { fixture, issued -> fixture.evidence(issued, rpId = "bg-open-wallet.test") },
        "missing-registration-uv" to { fixture, issued -> fixture.evidence(issued, flags = 0x41) },
        "missing-confirmation-uv" to { fixture, issued -> fixture.evidence(issued, confirmationFlags = 0x01) },
        "wrong-confirmation-key" to { fixture, issued -> fixture.evidence(issued, signingKey = ecKeyPair()) },
    )
    invalid.forEach { (name, payload) ->
        put("selfcare-enrollment-$name") {
            SelfCareFixture().use { fixture ->
                val issued = fixture.begin().json()
                val response = fixture.post("enrollment/complete", payload(fixture, issued), issued.string("csrfToken"))
                check(response.status == 400 && response.json().string("error") == "ENROLLMENT_REFUSED")
                fixture.requireNonOperational()
            }
        }
    }
    put("selfcare-synthetic-rejects-android-origin-enrollment") {
        SelfCareFixture().use { fixture ->
            val androidOrigin = "android:apk-key-hash:${Encoding.base64Url(ByteArray(32) { 7 })}"
            val credential = WebAuthnCredential("android-cred-1", ecKeyPair().public.toJwk(), 1L, androidOrigin)
            check(fixture.context.repository.saveRecoveryEnrollment(fixture.bootstrap.attemptId, credential, fixture.context.testClock.instant()))
            check(fixture.context.repository.findRecoveryEnrollment(fixture.bootstrap.attemptId)?.origin == androidOrigin)
            val response = fixture.activate()
            check(response.status == 401 && response.json().string("code") == "WUA_BINDING_FAILED")
            check(fixture.context.repository.findUnit(fixture.bootstrap.unitHandle) == null)
        }
    }
    put("selfcare-legacy-snapshot-serialization-compatibility") {
        // Real populated LifecycleSnapshot byte streams produced by commits 8381c270 (3-field UID 8194527951664622817L)
        // and ecae2fc1 (4-field UID 2006805292913767092L).
        val snap8381Bytes = Base64.getDecoder().decode(
            "rO0ABXNyAC5iZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkxpZmVjeWNsZVNuYXBzaG90LqLdiLmTMWoCABBKAAhyZXZpc2lvbkwAD2FjY291bnRGYWlsdXJlc3QAD0xqYXZhL3V0aWwvTWFwO0wAEmFjY291bnRMb2NrZWRVbnRpbHEAfgABTAASY2VydGlmaWNhdGVIYW5kbGVzcQB+AAFMAApjaGFsbGVuZ2VzcQB+AAFMABJkb3duc3RyZWFtUmVjZWlwdHNxAH4AAUwAD3BlbmRpbmdUZXJtaW5hbHEAfgABTAAPcG9hQXNzb2NpYXRpb25zcQB+AAFMABNyZXBsYWNlbWVudEV2aWRlbmNlcQB+AAFMAAxyZXBsYWNlbWVudHNxAH4AAUwACXJpc2tIb2xkc3EAfgABTAAOc291cmNlQXR0ZW1wdHNxAH4AAUwADXN0YXR1c1NvdXJjZXNxAH4AAUwACHRlcm1pbmFscQB+AAFMAAV1bml0c3EAfgABTAAJdXNlckhvbGRzcQB+AAF4cAAAAAAAAAAAc3IAG2tvdGxpbi5jb2xsZWN0aW9ucy5FbXB0eU1hcHJyN3HLBEzSAgAAeHBxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARzcgAiamF2YS51dGlsLkNvbGxlY3Rpb25zJFNpbmdsZXRvbk1hcJ8jCZFxf2uRAgACTAABa3QAEkxqYXZhL2xhbmcvT2JqZWN0O0wAAXZxAH4ABnhwdAANdW5pdC04MzgxYzI3MHNyACpiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkxpZmVjeWNsZVVuaXRNkuX3IYUIEwIAB0wADWFjY291bnRIYW5kbGV0ABJMamF2YS9sYW5nL1N0cmluZztMAAxhdHRlc3RhdGlvbnN0AA9MamF2YS91dGlsL1NldDtMAAxkZXZpY2VIYW5kbGVxAH4ACkwABGtleXNxAH4AC0wAEnJlY292ZXJ5Q3JlZGVudGlhbHQAMUxiZy9vcGVud2FsbGV0L3dhbGxldHByb3ZpZGVyL1dlYkF1dGhuQ3JlZGVudGlhbDtMAAVzdGF0ZXQAKExiZy9vcGVud2FsbGV0L3dhbGxldHByb3ZpZGVyL1VuaXRTdGF0ZTtMAAp1bml0SGFuZGxlcQB+AAp4cHQADGFjYy04MzgxYzI3MHNyACJqYXZhLnV0aWwuQ29sbGVjdGlvbnMkU2luZ2xldG9uU2V0LFJBmCnAsb8CAAFMAAdlbGVtZW50cQB+AAZ4cHNyADdiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkFjY291bnRBcHByb3ZlZEF0dGVzdGF0aW9uu1CPvKacIEwCAAJMAAlrZXlIYW5kbGVxAH4ACkwACXJlZmVyZW5jZXEAfgAKeHB0ABN3YWxsZXQtaW5zdGFuY2UtcG9wdAAjZGV2aWNlLWV2aWRlbmNlOndhbGxldC1pbnN0YW5jZS1wb3BxAH4ACHNxAH4AEHNyADViZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkFjY291bnRBcHByb3ZlZFB1YmxpY0tleV+E0uRxrzjPAgACTAAGaGFuZGxlcQB+AApMAAlwdWJsaWNKd2txAH4ACnhwcQB+ABR0AH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4IjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsInkiOiJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCIn1zcgAvYmcub3BlbndhbGxldC53YWxsZXRwcm92aWRlci5XZWJBdXRobkNyZWRlbnRpYWxxuM/BbPqs4QIAA0oACXNpZ25Db3VudEwADGNyZWRlbnRpYWxJZHEAfgAKTAAJcHVibGljS2V5dAAsTGJnL29wZW53YWxsZXQvd2FsbGV0cHJvdmlkZXIvUDI1NlB1YmxpY0p3azt4cAAAAAAAAAAHdAAJY3JlZC04Mzgxc3IAKmJnLm9wZW53YWxsZXQud2FsbGV0cHJvdmlkZXIuUDI1NlB1YmxpY0p3a0OUkLhjtJrTAgACTAABeHEAfgAKTAABeXEAfgAKeHB0ACtBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBdAArQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQn5yACZiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLlVuaXRTdGF0ZQAAAAAAAAAAEgAAeHIADmphdmEubGFuZy5FbnVtAAAAAAAAAAASAAB4cHQAC09QRVJBVElPTkFMcQB+AAhxAH4ABA==",
        )
        val snapEcaeBytes = Base64.getDecoder().decode(
            "rO0ABXNyAC5iZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkxpZmVjeWNsZVNuYXBzaG90LqLdiLmTMWoCABBKAAhyZXZpc2lvbkwAD2FjY291bnRGYWlsdXJlc3QAD0xqYXZhL3V0aWwvTWFwO0wAEmFjY291bnRMb2NrZWRVbnRpbHEAfgABTAASY2VydGlmaWNhdGVIYW5kbGVzcQB+AAFMAApjaGFsbGVuZ2VzcQB+AAFMABJkb3duc3RyZWFtUmVjZWlwdHNxAH4AAUwAD3BlbmRpbmdUZXJtaW5hbHEAfgABTAAPcG9hQXNzb2NpYXRpb25zcQB+AAFMABNyZXBsYWNlbWVudEV2aWRlbmNlcQB+AAFMAAxyZXBsYWNlbWVudHNxAH4AAUwACXJpc2tIb2xkc3EAfgABTAAOc291cmNlQXR0ZW1wdHNxAH4AAUwADXN0YXR1c1NvdXJjZXNxAH4AAUwACHRlcm1pbmFscQB+AAFMAAV1bml0c3EAfgABTAAJdXNlckhvbGRzcQB+AAF4cAAAAAAAAAAAc3IAG2tvdGxpbi5jb2xsZWN0aW9ucy5FbXB0eU1hcHJyN3HLBEzSAgAAeHBxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARxAH4ABHEAfgAEcQB+AARzcgAiamF2YS51dGlsLkNvbGxlY3Rpb25zJFNpbmdsZXRvbk1hcJ8jCZFxf2uRAgACTAABa3QAEkxqYXZhL2xhbmcvT2JqZWN0O0wAAXZxAH4ABnhwdAANdW5pdC1lY2FlMmZjMXNyACpiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkxpZmVjeWNsZVVuaXRNkuX3IYUIEwIAB0wADWFjY291bnRIYW5kbGV0ABJMamF2YS9sYW5nL1N0cmluZztMAAxhdHRlc3RhdGlvbnN0AA9MamF2YS91dGlsL1NldDtMAAxkZXZpY2VIYW5kbGVxAH4ACkwABGtleXNxAH4AC0wAEnJlY292ZXJ5Q3JlZGVudGlhbHQAMUxiZy9vcGVud2FsbGV0L3dhbGxldHByb3ZpZGVyL1dlYkF1dGhuQ3JlZGVudGlhbDtMAAVzdGF0ZXQAKExiZy9vcGVud2FsbGV0L3dhbGxldHByb3ZpZGVyL1VuaXRTdGF0ZTtMAAp1bml0SGFuZGxlcQB+AAp4cHQADGFjYy1lY2FlMmZjMXNyACJqYXZhLnV0aWwuQ29sbGVjdGlvbnMkU2luZ2xldG9uU2V0LFJBmCnAsb8CAAFMAAdlbGVtZW50cQB+AAZ4cHNyADdiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkFjY291bnRBcHByb3ZlZEF0dGVzdGF0aW9uu1CPvKacIEwCAAJMAAlrZXlIYW5kbGVxAH4ACkwACXJlZmVyZW5jZXEAfgAKeHB0ABN3YWxsZXQtaW5zdGFuY2UtcG9wdAAjZGV2aWNlLWV2aWRlbmNlOndhbGxldC1pbnN0YW5jZS1wb3BxAH4ACHNxAH4AEHNyADViZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLkFjY291bnRBcHByb3ZlZFB1YmxpY0tleV+E0uRxrzjPAgACTAAGaGFuZGxlcQB+AApMAAlwdWJsaWNKd2txAH4ACnhwcQB+ABR0AH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4IjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsInkiOiJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCIn1zcgAvYmcub3BlbndhbGxldC53YWxsZXRwcm92aWRlci5XZWJBdXRobkNyZWRlbnRpYWwb2ZrICX+ytAIABEoACXNpZ25Db3VudEwADGNyZWRlbnRpYWxJZHEAfgAKTAAGb3JpZ2lucQB+AApMAAlwdWJsaWNLZXl0ACxMYmcvb3BlbndhbGxldC93YWxsZXRwcm92aWRlci9QMjU2UHVibGljSndrO3hwAAAAAAAAAAl0AAljcmVkLWVjYWV0AEBhbmRyb2lkOmFway1rZXktaGFzaDpDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDc3IAKmJnLm9wZW53YWxsZXQud2FsbGV0cHJvdmlkZXIuUDI1NlB1YmxpY0p3a0OUkLhjtJrTAgACTAABeHEAfgAKTAABeXEAfgAKeHB0ACtBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBdAArQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQn5yACZiZy5vcGVud2FsbGV0LndhbGxldHByb3ZpZGVyLlVuaXRTdGF0ZQAAAAAAAAAAEgAAeHIADmphdmEubGFuZy5FbnVtAAAAAAAAAAASAAB4cHQAC09QRVJBVElPTkFMcQB+AAhxAH4ABA==",
        )
        val restored8381 = deserializeLifecycleSnapshot(snap8381Bytes)
        val cred8381 = checkNotNull(restored8381.units["unit-8381c270"]?.recoveryCredential)
        check(cred8381.credentialId == "cred-8381" && cred8381.signCount == 7L && cred8381.origin == null)
        val restoredEcae = deserializeLifecycleSnapshot(snapEcaeBytes)
        val credEcae = checkNotNull(restoredEcae.units["unit-ecae2fc1"]?.recoveryCredential)
        check(credEcae.credentialId == "cred-ecae" && credEcae.signCount == 9L &&
            credEcae.origin == "android:apk-key-hash:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")
        SelfCareFixture().use { fixture ->
            check(fixture.context.repository.saveRecoveryEnrollment(fixture.bootstrap.attemptId, cred8381, fixture.context.testClock.instant()))
            val response = fixture.activate()
            check(response.status == 401 && response.json().string("code") == "WUA_BINDING_FAILED")
            check(fixture.context.repository.findUnit(fixture.bootstrap.unitHandle) == null)
        }
    }
    put("selfcare-authentication-preserves-android-origin") {
        SelfCareFixture().use { fixture ->
            val androidOrigin = "android:apk-key-hash:${Encoding.base64Url(ByteArray(32) { 9 })}"
            val credential = WebAuthnCredential(
                fixture.credentialId, fixture.registrationKey.public.toJwk(), 1L, androidOrigin,
            )
            val now = fixture.context.testClock.instant()
            val unitRecord = UnitRecord(
                fixture.bootstrap.accountHandle, fixture.bootstrap.unitHandle, UnitState.OPERATIONAL,
                credential, mapOf(WalletProviderService.WIA_POP_HANDLE to DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk())),
                "sess-1", Encoding.sha256Hex("tok-1".toByteArray()), now, now.plusSeconds(900),
            )
            fixture.lifecycle.registerActivatedUnit(unitRecord)
            val loginResponse = fixture.login(count = 2)
            check(loginResponse.status == 200) { "expected login to succeed: ${loginResponse.body}" }
            val preserved = fixture.lifecycle.selfCareRecovery(fixture.bootstrap.accountHandle)
            check(preserved?.origin == androidOrigin && preserved.signCount == 2L) {
                "origin must survive lifecycle authentication: $preserved"
            }
            val second = fixture.context.service.startBootstrap(StartBootstrapCommand())
            check(fixture.context.repository.linkAdditionalBootstrap(
                second.attemptId, fixture.bootstrap.accountHandle, now,
            ))
            val activation = fixture.activate(bootstrap = second)
            check(activation.status == 401 && activation.json().string("code") == "WUA_BINDING_FAILED")
            check(fixture.context.repository.findUnit(second.unitHandle) == null)
        }
    }
    put("selfcare-enrollment-rejects-mixed-origin-confirmation") {
        SelfCareFixture().use { fixture ->
            val androidOrigin = "android:apk-key-hash:${Encoding.base64Url(ByteArray(32) { 11 })}"
            val androidPackage = "bg.openwallet.test"
            val selfCare = FullSelfCare(
                fixture.context.repository, fixture.lifecycle, fixture.context.testClock,
                SecureValues(), RightsIntakeQueues(fixture.context.testClock),
                additionalAndroidOrigins = setOf(androidOrigin),
                allowedAndroidPackages = setOf(androidPackage),
            )
            val startJson = Json.parse(
                selfCare.handle(
                    "enrollment/start",
                    Json.parse(Json.objectOf(
                        "attemptId" to Json.quote(fixture.bootstrap.attemptId),
                        "accountReference" to Json.quote(fixture.bootstrap.accountHandle),
                        "bindingSecret" to Json.quote(fixture.bootstrap.bindingSecret),
                    )) as JsonValue.Object,
                    "127.0.0.1", null, null,
                ),
            ) as JsonValue.Object
            val challenge = startJson.string("challenge")
            val confirmation = startJson.string("confirmation")
            val csrf = startJson.string("csrfToken")
            val browserClientData = Json.objectOf(
                "type" to Json.quote("webauthn.create"),
                "challenge" to Json.quote(challenge),
                "origin" to Json.quote(SELFCARE_ORIGIN),
                "crossOrigin" to "false",
            ).toByteArray(Charsets.UTF_8)
            val attestationObject = attestation(
                fixture.bootstrap, fixture.registrationKey, fixture.credentialId, SELFCARE_RP_ID, 0x45,
            )
            val androidConfirmClientData = Json.objectOf(
                "type" to Json.quote("webauthn.get"),
                "challenge" to Json.quote(confirmation),
                "origin" to Json.quote(androidOrigin),
                "androidPackageName" to Json.quote(androidPackage),
            ).toByteArray(Charsets.UTF_8)
            val authData = Encoding.sha256(SELFCARE_RP_ID.toByteArray(Charsets.UTF_8)) +
                byteArrayOf(0x05, 0, 0, 0, 1)
            val sig = sign(fixture.registrationKey.private, authData + Encoding.sha256(androidConfirmClientData))
            val completeReq = Json.parse(Json.objectOf(
                "attemptId" to Json.quote(fixture.bootstrap.attemptId),
                "accountReference" to Json.quote(fixture.bootstrap.accountHandle),
                "challenge" to Json.quote(challenge),
                "credentialId" to Json.quote(fixture.credentialId),
                "clientDataJSON" to Json.quote(Encoding.base64Url(browserClientData)),
                "attestationObject" to Json.quote(Encoding.base64Url(attestationObject)),
                "confirmationCredentialId" to Json.quote(fixture.credentialId),
                "confirmationClientDataJSON" to Json.quote(Encoding.base64Url(androidConfirmClientData)),
                "confirmationAuthenticatorData" to Json.quote(Encoding.base64Url(authData)),
                "confirmationSignature" to Json.quote(Encoding.base64Url(sig)),
            )) as JsonValue.Object
            val rejected = runCatching {
                selfCare.handle("enrollment/complete", completeReq, "127.0.0.1", null, csrf)
            }.exceptionOrNull()
            check(rejected is SelfCareRejected && rejected.code == "ENROLLMENT_REFUSED") {
                "mixed-origin confirmation must be rejected: $rejected"
            }
            check(fixture.context.repository.findRecoveryEnrollment(fixture.bootstrap.attemptId) == null)
        }
    }
    put("main-status-uris-use-canonical-list-1") {
        val runId = "AAAAAAAAAAAAAAAAAAAAAA"
        val wiaUri = defaultWiaStatusUri(runId)
        val kaUri = defaultKaStatusUri(runId)
        check(wiaUri == "https://status.bg-open-wallet.test/wia/v1/$runId/list-1") { "unexpected WIA URI: $wiaUri" }
        check(kaUri == "https://status.bg-open-wallet.test/ka/v1/$runId/list-1") { "unexpected KA URI: $kaUri" }
        check(walletStatusListUri(wiaUri, 1) == wiaUri)
        check(walletStatusListUri(wiaUri, 2) == "https://status.bg-open-wallet.test/wia/v1/$runId/list-2")
        check(walletStatusListUri(kaUri, 2) == "https://status.bg-open-wallet.test/ka/v1/$runId/list-2")
        // Verify compatibility with pid-provider's isWalletStatusListUri contract
        fun matchesPidStatusListUri(initial: String, candidate: String): Boolean {
            if (candidate == initial) return true
            if (!initial.endsWith("/list-1")) return false
            val prefix = initial.removeSuffix("1")
            if (!candidate.startsWith(prefix)) return false
            val gen = candidate.substring(prefix.length)
            return gen.isNotEmpty() && gen[0] in '1'..'9' && gen.all { it in '0'..'9' }
        }
        check(matchesPidStatusListUri(wiaUri, walletStatusListUri(wiaUri, 1)))
        check(matchesPidStatusListUri(wiaUri, walletStatusListUri(wiaUri, 2)))
        check(matchesPidStatusListUri(kaUri, walletStatusListUri(kaUri, 3)))
    }
    put("lifecycle-accepts-native-android-recovery-passkey") {
        val clock = MutableClock(Instant.parse("2026-08-29T12:00:00Z"))
        val androidPackage = "bg.openwallet.android.physical"
        val certDigest = ByteArray(32) { (it + 7).toByte() }
        val androidOrigin = "android:apk-key-hash:${Encoding.base64Url(certDigest)}"
        val rootCert = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(java.util.Base64.getDecoder().decode(TestSigningMaterial.wiaRoot).inputStream()) as java.security.cert.X509Certificate
        val hardwareVerifier = HardwareDeviceEvidenceVerifier(
            android = AndroidKeyAttestationVerifier(
                trustedRoots = listOf(rootCert),
                expectedPackageNames = setOf(androidPackage),
                expectedSignatureDigestsSha256 = setOf(certDigest),
                revokedSerialsProvider = { emptySet() },
            ),
        )
        val receiptSecret = ByteArray(32) { 9 }
        val lifecycle = walletLifecycleServiceForEnvironment(
            clock = clock,
            lifecycleStore = InMemoryLifecycleStore(clock),
            receiptAuthenticator = LifecycleReceiptAuthenticator(receiptSecret),
            workloadAuthorizations = emptySet(),
            hardwareVerifier = hardwareVerifier,
        )
        val recoveryKey = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val credentialId = Encoding.base64Url(ByteArray(16) { (it + 3).toByte() })
        val accountHandle = "acct-android-lifecycle"
        val unitHandle = "unit-android-lifecycle"
        fun register(target: WalletLifecycleService) {
            target.registerUnit(LifecycleUnit(
                accountHandle = accountHandle,
                unitHandle = unitHandle,
                deviceHandle = "device-android-physical",
                state = UnitState.OPERATIONAL,
                keys = setOf(AccountApprovedPublicKey("k1", "jwk1")),
                attestations = setOf(AccountApprovedAttestation("a1", "k1")),
                recoveryCredential = WebAuthnCredential(credentialId, recoveryKey.public.toJwk(), 0L, origin = androidOrigin),
            ))
        }
        fun androidAssertion(target: WalletLifecycleService, requestId: String, pkg: String = androidPackage): HolderAssertion {
            val challenge = target.issueChallenge(accountHandle, unitHandle, "127.0.0.1")
            val clientData = Json.objectOf(
                "type" to Json.quote("webauthn.get"),
                "challenge" to Json.quote(challenge.challenge),
                "origin" to Json.quote(androidOrigin),
                "androidPackageName" to Json.quote(pkg),
            ).toByteArray(Charsets.UTF_8)
            val authData = Encoding.sha256(SELFCARE_RP_ID.toByteArray(Charsets.UTF_8)) +
                byteArrayOf(0x05, 0, 0, 0, 1)
            val sig = sign(recoveryKey.private, authData + Encoding.sha256(clientData))
            return HolderAssertion(requestId, unitHandle, accountHandle, credentialId, challenge.challengeId, "127.0.0.1", clientData, authData, sig)
        }
        register(lifecycle)
        // Wrong Android package name must be rejected
        val wrongPkg = runCatching {
            lifecycle.applyUserRequestedHold(UserHoldCommand("req-wrong-pkg", androidAssertion(lifecycle, "req-wrong-pkg", "bg.openwallet.evil")))
        }.exceptionOrNull()
        check(wrongPkg is LifecycleRejected) { "wrong Android package must be rejected: $wrongPkg" }

        // Native Android physical-device recovery passkey succeeds when wired from HardwareDeviceEvidenceVerifier
        val held = lifecycle.applyUserRequestedHold(UserHoldCommand("req-android-ok", androidAssertion(lifecycle, "req-android-ok")))
        check(held.holdId == "req-android-ok")

        // Without Android origins configured, the same native Android passkey assertion is rejected
        val unconfigured = walletLifecycleServiceForEnvironment(
            clock = clock,
            lifecycleStore = InMemoryLifecycleStore(clock),
            receiptAuthenticator = LifecycleReceiptAuthenticator(receiptSecret),
            workloadAuthorizations = emptySet(),
            hardwareVerifier = null,
        )
        register(unconfigured)
        val rejected = runCatching {
            unconfigured.applyUserRequestedHold(UserHoldCommand("req-unconfigured", androidAssertion(unconfigured, "req-unconfigured")))
        }.exceptionOrNull()
        check(rejected is LifecycleRejected) { "unconfigured lifecycle must reject Android passkey origin: $rejected" }
    }
}

private fun serveSelfCareFixture(interactive: Boolean) = SelfCareFixture(
    now = Instant.now(), clock = Clock.systemUTC().takeIf { interactive },
).use { fixture ->
    SelfCareBffClient(fixture.context.service, fixture.lifecycle).use { client ->
        println("PORTAL_FIXTURE ${client.port} ${fixture.bootstrap.accountHandle} " +
            "${fixture.bootstrap.attemptId} ${fixture.bootstrap.bindingSecret} ${fixture.bootstrap.unitHandle}")
        // The test driver uses the same activation path as the simulated wallet.
        for (command in generateSequence(::readlnOrNull)) {
            when (command) {
                "activate" -> check(fixture.activate().status == 200)
                "expire" -> {
                    check(!interactive)
                    fixture.context.testClock.advance(Duration.ofMinutes(15))
                }
                else -> error("Unexpected fixture command")
            }
            println("PORTAL_FIXTURE_OK $command")
        }
    }
}

fun main(args: Array<String>) {
    if (args.firstOrNull() == "--serve-selfcare") {
        require(args.size == 1 || args.drop(1) == listOf("--interactive"))
        return serveSelfCareFixture(interactive = args.size == 2)
    }

    val tests = linkedMapOf<String, () -> Unit>(
        "activation-idempotency" to ::testActivationAndIdempotency,
        "activation-prerequisite-refusals" to ::testActivationPrerequisitesRefuseIndependently,
        "recovery-key-curve-validation" to ::testOffCurveRecoveryKeyNeverBecomesOperational,
        "cancel-abandon" to ::testCancelledAndAbandonedBootstrapRefuseActivation,
        "issuer-established-values" to ::testIssuerNonceAuthenticationAndServerEstablishedValues,
        "route-unknown-fields" to ::testEveryRouteBodyRejectsUnknownFields,
        "canonical-wallet-attestation-wire" to ::testCanonicalWalletAttestationWire,
        "round18-canonical-hardware-proof-once" to ::testCanonicalHardwareAttestationConsumesProofOnce,
        "round18-wallet-attestation-cover-teardown" to ::testWalletAttestationClosesAtCoverRelease,
        "round19-wallet-attestation-cover-expiry" to ::testWalletAttestationRecoveryExpiresDuringCover,
        "round20-wallet-attestation-legacy-recovery" to ::testLegacyWalletAttestationRefusesPaddedRecovery,
        "round19-wallet-attestation-slow-oversized-body" to ::testWalletAttestationSlowOversizedBody,
        "wallet-attestation-cover-exchange-r16" to ::testWalletAttestationCoverExchangeContract,
        "route-json-content-type" to ::testEveryPostRouteEnforcesJsonContentType,
        "health-unexpected-bodies" to ::testHealthRoutesRejectUnexpectedBodiesStably,
        "streamed-request-body-limit" to ::testOversizedRequestRejectedBeforeEndOfStream,
        "nonce-session-issuer-kind-bearer-bindings" to ::testNonceSessionIssuerKindAndBearerBindings,
        "exact-expiry-boundaries" to ::testExactExpiryBoundariesRefuse,
        "activation-atomic-retry" to ::testActivationCommitIsAtomicAndRetryable,
        "activation-cross-service-reconciliation" to ::testConcurrentIdenticalActivationReconcilesAcrossServices,
        "activation-canonical-request-digest" to ::testActivationReplayRequiresCanonicalRequestDigest,
        "authenticated-pid-issuance" to ::testAuthenticatedPidIssuanceAndExactBindings,
        "signer-chain-signature-guards" to ::testSignerChainAndSignatureGuards,
        "pid-order-poa-binding" to ::testPidOrderAndPoaThirtyKeyBinding,
        "target-key-global-freshness" to ::testRequestTimeEnrollmentAndGlobalTargetFreshness,
        "fresh-device-evidence-for-ka" to ::testFreshAdapterEvidenceRequiredForTargetKeys,
        "pid-peer-cleanup-route" to ::testPidPeerCompatibleCleanupRoute,
        "reconciliation-obligation-map" to ::testReconciliationObligationMap,
        "in-flight-status-collision" to ::testInFlightStatusCollisionRetries,
        "independent-status-rollover" to ::testIndependentStatusRollover,
        "persistent-wallet-status-layout" to ::testPersistentWalletStatusLayout,
        "status-horizon-refusals" to ::testStatusHorizonRefusals,
        "concurrent-nonce-replay-100-runs" to ::testConcurrentNonceReplayIsDeterministic,
        "readiness-dependencies" to ::testReadinessFailsClosedWhenDependenciesStop,
        "readiness-bounded-unresponsive-database" to ::testDatabaseReadinessTimeoutIsBounded,
        "readiness-total-deadline-route" to ::testReadinessTotalDeadlineAtRoute,
        "readiness-five-dependency-states" to ::testReadinessFiveDependencyStatesStayWithinDeadline,
        "readiness-abandoned-probe-isolation" to ::testAbandonedReadinessProbesDoNotExhaustLaterEvaluations,
        "readiness-in-flight-bound-128-evaluations" to ::testReadinessInFlightProbeCountIsBoundedAcross128Evaluations,
        "readiness-concurrent-healthy-coalescing" to ::testConcurrentHealthyReadinessProbesCoalesceWithoutSpuriousFailure,
        "wus-no-route" to ::testWusRouteHasNoStatefulFallback,
        "api-defensive-copies" to ::testEveryByteArrayBoundaryDefensivelyCopies,
        "post-terminal-issuance-gate" to ::testTerminalLifecycleRefusesIssuanceBeforeAnyIssuanceMutation,
        "production-entrypoint" to ::productionEntrypointStartability,
        "condition-ledger-four-step" to {
            val counts = ConditionVerification.run(PathHolder.componentRoot())
            check(counts == LedgerCounts(19, 42))
        },
    ).apply {
        putAll(hardwareAttestationTests())
        put("hardware-physical-activation-and-assertion-http", ::testPhysicalActivationAndAppleAssertionRoutes)
        put("public-mobile-routes-accept-language", ::testPublicMobileRoutesAcceptLanguage)
        put("hardware-activation-platform-credential-id", ::testStandardPhysicalActivationAcceptsPlatformCredentialId)
        put("hardware-activation-replay-without-verifier", ::testPhysicalActivationReplayWithoutHardwareVerifier)
        put("unit-session-recovery-http", ::testUnitSessionRecovery)
        put("fallback-pop-holder-key-refusal", ::testFallbackPopCannotBeAttestedAsHolder)
        put("secondary-pop-holder-key-refusal", ::testSecondaryPopCannotBeAttestedAsHolder)
        put("mobile-unit-credential-routes", ::testMobileUnitCredentialRoutes)
        put("mobile-holder-hardware-attestation", ::testMobileHolderHardwareAttestation)
        put("unit-session-recovery-designated-pop-key", ::testUnitSessionRecoveryRequiresDesignatedPopKey)
        put("security-lifecycle-receipt-domain-and-control-char-guards") {
            val secret = ByteArray(32) { (it + 13).toByte() }
            val auth = LifecycleReceiptAuthenticator(secret)
            val now = Instant.parse("2026-08-24T12:00:00Z")
            val expiry = now.plusSeconds(3600)
            fun signBytes(bytes: ByteArray): ByteArray = javax.crypto.Mac.getInstance("HmacSHA256").run {
                init(javax.crypto.spec.SecretKeySpec(secret, "HmacSHA256"))
                doFinal(bytes)
            }
            val unsignedDownstream = AuthenticatedDownstreamReceipt(
                "rcpt-1", "cmd-1", DownstreamReceiptKind.SOURCE_INVALIDATED, "WIA_CLIENT_STATUS:u#1", now, ByteArray(0),
            )
            val downstreamMac = signBytes(unsignedDownstream.authenticatedBytes())
            val signedDownstream = AuthenticatedDownstreamReceipt(
                "rcpt-1", "cmd-1", DownstreamReceiptKind.SOURCE_INVALIDATED, "WIA_CLIENT_STATUS:u#1", now, downstreamMac,
            )
            check(auth.verify(signedDownstream))
            val wia = StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia/1", 1, expiry)
            val ka = StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka/1", 2, expiry)
            val key = AccountApprovedPublicKey("k1", ecKeyPair().public.toJwk().canonicalJson())
            val att = AccountApprovedAttestation("a1", "k1")
            val crossTypeReplacement = AuthenticatedReplacementReceipt(
                "rcpt-1", "acc-1", "unit-1", "unit-2", WalletLifecycleService.PID_ISSUER, "pid-1",
                wia, listOf(ka), setOf(key), setOf(att), now, downstreamMac, "0".repeat(64),
            )
            check(!auth.verify(crossTypeReplacement))
            val replacementMac = signBytes(crossTypeReplacement.authenticatedBytes())
            check(auth.verify(AuthenticatedReplacementReceipt(
                "rcpt-1", "acc-1", "unit-1", "unit-2", WalletLifecycleService.PID_ISSUER, "pid-1",
                wia, listOf(ka), setOf(key), setOf(att), now, replacementMac, "0".repeat(64),
            )))
            check(!auth.verify(AuthenticatedDownstreamReceipt(
                "rcpt-1", "cmd-1", DownstreamReceiptKind.SOURCE_INVALIDATED, "WIA_CLIENT_STATUS:u#1", now, replacementMac,
            )))
            val shiftA = AuthenticatedDownstreamReceipt("a:b", "c", DownstreamReceiptKind.SOURCE_INVALIDATED, "s", now, ByteArray(0))
            val shiftB = AuthenticatedDownstreamReceipt("a", "b:c", DownstreamReceiptKind.SOURCE_INVALIDATED, "s", now, ByteArray(0))
            check(!shiftA.authenticatedBytes().contentEquals(shiftB.authenticatedBytes()))
            for (bad in listOf("bad\nid", "bad\rid", "bad\u0000id")) {
                check(runCatching {
                    AuthenticatedDownstreamReceipt(bad, "cmd", DownstreamReceiptKind.SOURCE_INVALIDATED, "sub", now, ByteArray(0))
                }.exceptionOrNull() is IllegalArgumentException)
                check(runCatching {
                    AuthenticatedDownstreamReceipt("id", bad, DownstreamReceiptKind.SOURCE_INVALIDATED, "sub", now, ByteArray(0))
                }.exceptionOrNull() is IllegalArgumentException)
                check(runCatching {
                    AuthenticatedReplacementReceipt(
                        bad, "acc", "u1", "u2", WalletLifecycleService.PID_ISSUER, "pid",
                        wia, listOf(ka), setOf(key), setOf(att), now, ByteArray(0), "0".repeat(64),
                    )
                }.exceptionOrNull() is IllegalArgumentException)
            }
        }
        put("security-lifecycle-snapshot-strict-deserialization-allowlist") {
            fun serializeAny(value: Any): ByteArray = ByteArrayOutputStream().use { out ->
                java.io.ObjectOutputStream(out).use { it.writeObject(value) }
                out.toByteArray()
            }
            val disallowed = listOf<Any>(
                java.util.PriorityQueue<String>().apply { add("x") },
                java.net.URI.create("https://example.test").toURL(),
                arrayOf(java.net.URI.create("https://example.test").toURL()),
                arrayOf<Any>("x"),
            )
            disallowed.forEach { gadget ->
                val error = runCatching { deserializeLifecycleSnapshot(serializeAny(gadget)) }.exceptionOrNull()
                check(error is java.io.InvalidClassException) { "expected InvalidClassException for ${gadget::class.java}, got $error" }
            }
            val now = Instant.parse("2026-08-24T12:00:00Z")
            val populated = LifecycleSnapshot(
                revision = 3L,
                challenges = mapOf("c1" to LifecycleChallenge("c1", "val", "acc", "unit", "src", now.plusSeconds(300))),
                accountFailures = mapOf("acc" to listOf(now, now.plusSeconds(1))),
                downstreamReceipts = mapOf("r1" to "d1"),
            )
            check(deserializeLifecycleSnapshot(serializeAny(populated)) == populated)
        }
        put("security-bootstrap-and-unit-session-challenge-bounds") {
            val repo = InMemoryWalletRepository(
                maxActiveBootstraps = 2,
                maxActiveUnitSessionChallenges = 3,
                maxActiveUnitSessionChallengesPerUnit = 2,
            )
            val now = Instant.parse("2026-08-24T12:00:00Z")
            fun bootstrap(n: Int, at: Instant) = Bootstrap(
                "attempt-$n", "digest-$n", "account-$n", "unit-$n", "w-$n", "d-$n", at, at.plusSeconds(300),
            )
            check(repo.insertBootstrap(bootstrap(1, now)))
            check(repo.insertBootstrap(bootstrap(2, now)))
            refusedWith("WUA_RATE_LIMITED") { repo.insertBootstrap(bootstrap(3, now)) }
            check(repo.insertBootstrap(bootstrap(3, now.plusSeconds(300))))

            fun challenge(unit: String, id: String, at: Instant) = UnitSessionChallenge(unit, id, "v-$id", at.plusSeconds(300))
            check(repo.saveUnitSessionChallenge(challenge("unit-a", "c1", now), now))
            check(repo.saveUnitSessionChallenge(challenge("unit-a", "c2", now), now))
            refusedWith("WUA_RATE_LIMITED") { repo.saveUnitSessionChallenge(challenge("unit-a", "c3", now), now) }
            check(repo.saveUnitSessionChallenge(challenge("unit-a", "c4", now).copy(sourcePrefix = "other-prefix"), now))
            refusedWith("WUA_RATE_LIMITED") { repo.saveUnitSessionChallenge(challenge("unit-c", "c5", now), now) }
            val later = now.plusSeconds(300)
            check(repo.saveUnitSessionChallenge(challenge("unit-c", "c5", later), later))
        }
        put("security-session-challenge-multiprefix-bounds") {
            val context = TestContext()
            val active = context.activate()
            val unit = active.activation.unitHandle
            val admitted = (0 until 256).count { source ->
                val result = runCatching { context.service.issueUnitSessionChallenge(unit, "2001:db8:1:${source.toString(16)}::1") }
                if (result.isFailure) check((result.exceptionOrNull() as WalletProviderException).code == "WUA_RATE_LIMITED")
                result.isSuccess
            }
            check(admitted == MAX_ACTIVE_UNIT_SESSION_CHALLENGES_ACROSS_PREFIXES)
            val another = TestContext()
            val otherUnit = another.activate().activation.unitHandle
            repeat(LifecycleSourceTier.SITE_56.attemptLimit) { source ->
                runCatching { another.service.issueUnitSessionChallenge(otherUnit, "2001:db8:2:${source.toString(16)}::1") }
            }
            // A fresh unit still hits the exhausted source tier.
            val freshUnit = another.activate().activation.unitHandle
            refusedWith("WUA_RATE_LIMITED") {
                another.service.issueUnitSessionChallenge(freshUnit, "2001:db8:2:ff::1")
            }
            another.service.issueUnitSessionChallenge(freshUnit, "2001:db8:2:100::1")
            check(context.repository.saveUnitSessionChallenge(
                UnitSessionChallenge("another-unit", "free-global-slot", "challenge", context.clock.instant().plusSeconds(300)),
                context.clock.instant(),
            ))
        }
        put("security-apple-app-attest-challenge-bounds") {
            check(DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES == 4096)
            check(DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES_PER_UNIT == 16)
            val repo = InMemoryWalletRepository(
                maxActiveAppAttestChallenges = 3,
                maxActiveAppAttestChallengesPerUnit = 2,
            )
            val now = Instant.parse("2026-08-24T12:00:00Z")
            fun appChallenge(unit: String, id: String, at: Instant) =
                AppleAppAttestChallenge(unit, id, "v-$id", at.plusSeconds(300))

            // Per-unit cap enforcement
            check(repo.saveAppleAppAttestChallenge(appChallenge("unit-a", "a1", now), now))
            check(repo.saveAppleAppAttestChallenge(appChallenge("unit-a", "a2", now), now))
            refusedWith("WUA_RATE_LIMITED") {
                repo.saveAppleAppAttestChallenge(appChallenge("unit-a", "a3", now), now)
            }
            // Global cap enforcement across units
            check(repo.saveAppleAppAttestChallenge(appChallenge("unit-b", "b1", now), now))
            refusedWith("WUA_RATE_LIMITED") {
                repo.saveAppleAppAttestChallenge(appChallenge("unit-c", "c1", now), now)
            }
            // Global expired-row pruning across other units frees capacity for a third unit
            val later = now.plusSeconds(300)
            check(repo.saveAppleAppAttestChallenge(appChallenge("unit-c", "c1", later), later))
            check(repo.consumeAppleAppAttestChallenge("unit-a", "a1", later) == null)
            check(repo.consumeAppleAppAttestChallenge("unit-b", "b1", later) == null)
            check(repo.consumeAppleAppAttestChallenge("unit-c", "c1", later) != null)

            // Service + HTTP route enforcement with default per-unit cap (16)
            val fixture = PhysicalActivationFixture()
            val context = TestContext(hardwareVerifier = fixture.verifier)
            RunningRoutes(context.service).use { routes ->
                val start = routes.startPhysicalBootstrap()
                val activated = routes.post("/v1/bootstrap/activate", physicalActivationBody(start, fixture.apple(start)))
                    .requireStatus(200).json()
                val authHeaders = noStoreRequest + ("Authorization" to "Bearer ${activated.string("session_token")}")
                repeat(DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES_PER_UNIT) {
                    routes.post("/v1/device-evidence/apple-assertion/challenge", "{}", headers = authHeaders)
                        .requireStatus(200)
                }
                val rateLimited = routes.post("/v1/device-evidence/apple-assertion/challenge", "{}", headers = authHeaders)
                    .requireStatus(429)
                check(rateLimited.json().string("code") == "WUA_RATE_LIMITED")
                context.testClock.advance(Duration.ofMinutes(5))
                routes.post("/v1/device-evidence/apple-assertion/challenge", "{}", headers = authHeaders)
                    .requireStatus(200)
            }
        }
        put("security-kot01-hold-bypass-in-register-issued-and-commit-issuance") {
            val now = Instant.parse("2026-08-24T12:00:00Z")
            val lifecycleStore = InMemoryLifecycleStore()
            val repo = InMemoryWalletRepository(lifecycleStore = lifecycleStore)
            val deviceKey = DeviceKey("dev-1", ecKeyPair().public.toJwk())
            val recovery = WebAuthnCredential("cred-kot01", ecKeyPair().public.toJwk(), 1)
            val bootstrap = Bootstrap("att-kot01", "dig", "acc-kot01", "unit-kot01", "wc", "dc", now, now.plusSeconds(300))
            check(repo.insertBootstrap(bootstrap))
            val unit = UnitRecord(
                "acc-kot01", "unit-kot01", UnitState.OPERATIONAL, recovery, mapOf(deviceKey.handle to deviceKey),
                "sess-kot01", "tokhash", now, now.plusSeconds(900),
            )
            check(repo.commitActivation("att-kot01", "act-dig", unit).newlyCommitted)
            val wia = IssuedWia("wia.jwt", "d1", now, now.plusSeconds(600), StatusReference("https://status.test/wia", 1, now.plusSeconds(900)))
            val ka = IssuedKa("ka.jwt", "d2", now, now.plusSeconds(600), StatusReference("https://status.test/ka", 2, now.plusSeconds(900)), listOf(deviceKey))

            // 1. LifecycleSnapshot.registerIssued rejects active user hold
            val userHeldSnapshot = lifecycleStore.load().let { snap ->
                snap.copy(userHolds = snap.userHolds + ("uh-1" to UserRequestedHold("uh-1", unit.unitHandle, "req-1", "ch-1", now)))
            }
            val userErr = runCatching { userHeldSnapshot.registerIssued(unit.unitHandle, wia, ka) }.exceptionOrNull()
            check(userErr is LifecycleRejected && userErr.reason == LifecycleRejection.CONFLICTING_ACTION)

            // 2. LifecycleSnapshot.registerIssued rejects active risk hold
            val riskHeldSnapshot = lifecycleStore.load().let { snap ->
                snap.copy(riskHolds = snap.riskHolds + ("rh-1" to EvidenceBasedRiskHold("rh-1", unit.unitHandle, "ev-1", "auth-1", now)))
            }
            val riskErr = runCatching { riskHeldSnapshot.registerIssued(unit.unitHandle, wia, ka) }.exceptionOrNull()
            check(riskErr is LifecycleRejected && riskErr.reason == LifecycleRejection.CONFLICTING_ACTION)

            // 3. Released hold permits registerIssued
            val releasedSnapshot = riskHeldSnapshot.copy(
                riskHolds = mapOf("rh-1" to EvidenceBasedRiskHold("rh-1", unit.unitHandle, "ev-1", "auth-1", now, releasedAt = now.plusSeconds(10))),
            )
            check(releasedSnapshot.registerIssued(unit.unitHandle, wia, ka).statusSources[unit.unitHandle]?.size == 2)

            // 4. InMemoryWalletRepository.commitIssuance rejects held unit BEFORE build() runs
            lifecycleStore.save(userHeldSnapshot)
            val nonce = IssuerNonce("rcpt-kot01", unit.accountHandle, unit.unitHandle, unit.sessionHandle, IssuanceKind.PID_MDOC, "https://pid.test", "n1", now, now.plusSeconds(300), now.plusSeconds(600))
            check(repo.saveNonce(nonce))
            val prep = IssuancePreparation("req-dig", "proc-kot01", IssuanceKind.PID_MDOC, unit, nonce, listOf(DeviceKey("t-0", ecKeyPair().public.toJwk())))
            var buildCalled = false
            val commitErr = runCatching {
                repo.commitIssuance(prep) { _, _ ->
                    buildCalled = true
                    error("build must not run when unit is held")
                }
            }.exceptionOrNull()
            check(commitErr is LifecycleRejected && commitErr.reason == LifecycleRejection.CONFLICTING_ACTION)
            check(!buildCalled) { "build() must not be invoked when unit has an active hold" }
        }
        put("security-kot06-wallet-api-security-headers-and-cancellation") {
            val context = TestContext()
            RunningRoutes(context.service).use { routes ->
                val live = routes.get("/livez").requireStatus(200)
                check(live.cacheControl == "no-store" && live.contentTypeOptions == "nosniff") { "livez headers: $live" }
                val ready = routes.get("/readyz").requireStatus(200)
                check(ready.cacheControl == "no-store" && ready.contentTypeOptions == "nosniff") { "readyz headers: $ready" }
                val boot = routes.post("/v1/bootstrap", "{}").requireStatus(200)
                check(boot.cacheControl == "no-store" && boot.contentTypeOptions == "nosniff") { "bootstrap headers: $boot" }
                val badInternal = routes.post("/internal/v1/issuer-nonces", "{}")
                check(badInternal.cacheControl == "no-store" && badInternal.contentTypeOptions == "nosniff") { "internal headers: $badInternal" }
                val badCleanup = routes.post("/internal/v1/wia-ka-cleanups", "{}")
                check(badCleanup.cacheControl == "no-store" && badCleanup.contentTypeOptions == "nosniff") { "cleanup headers: $badCleanup" }
            }
            // Verify CancellationException is rethrown rather than converted to HTTP 400
            val cancellingRepo = object : WalletRepository by InMemoryWalletRepository() {
                override fun ping(): Boolean = throw kotlinx.coroutines.CancellationException("cancelled")
            }
            val cancellingService = context.newService(cancellingRepo, context.keyOperations)
            RunningRoutes(cancellingService).use { routes ->
                val result = runCatching { routes.get("/readyz") }
                check(result.isFailure || result.getOrNull()?.status != 400) {
                    "CancellationException must not be swallowed into HTTP 400, got $result"
                }
            }
        }
        put("security-kot10-json-unicode-escape-strict-hex") {
            val valid = Json.parse("\"\\u0041\\u0061\\u00e9\"") as JsonValue.StringValue
            check(valid.value == "Aa\u00e9")
            for (bad in listOf("\"\\u+004\"", "\"\\u-004\"", "\"\\u 004\"", "\"\\u004g\"", "\"\\u004\"", "\"\\u004Z\"")) {
                val err = runCatching { Json.parse(bad) }.exceptionOrNull()
                check(err is IllegalArgumentException) { "expected IllegalArgumentException for $bad, got $err" }
            }
        }
        put("attest-nonce-issuer-default-port-canonicalization") {
            val now = Instant.parse("2026-08-24T12:00:00Z")
            val attestKey = ecKeyPair()
            val encodedAttestKey = Base64.getEncoder().encodeToString(attestKey.public.encoded)
            val env = mapOf(
                "BGOW_WP_ATTEST_NONCE_ISSUER" to "https://attest.example.bg:443",
                "BGOW_WP_ATTEST_NONCE_PUBLIC_KEY_X509" to encodedAttestKey,
            )
            val pinned = configuredIssuerNonceVerificationKeys(env)
            check(pinned.keys == setOf("https://attest.example.bg")) { "expected canonical origin, got ${pinned.keys}" }

            fun signIssuerNonce(issuer: String, jti: String): String {
                val header = Encoding.base64Url(Json.objectOf("alg" to Json.quote("ES256"), "typ" to Json.quote("bgow-issuer-nonce+jwt")).toByteArray(StandardCharsets.UTF_8))
                val payload = Encoding.base64Url(Json.objectOf(
                    "iss" to Json.quote(issuer),
                    "jti" to Json.quote(jti),
                    "iat" to now.epochSecond.toString(),
                    "exp" to now.plusSeconds(120).epochSecond.toString(),
                ).toByteArray(StandardCharsets.UTF_8))
                val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                    initSign(attestKey.private)
                    update("$header.$payload".toByteArray(Charsets.US_ASCII))
                    Encoding.base64Url(sign())
                }
                return "$header.$payload.$signature"
            }

            val compact = signIssuerNonce("https://attest.example.bg", "jti_attest_default_port_001")
            val verifiedFromEnv = verifySignedIssuerNonce(compact, pinned, now)
            check(verifiedFromEnv.issuer == "https://attest.example.bg" && verifiedFromEnv.id == "jti_attest_default_port_001")

            // Direct lookup with uncanonicalized `:443` pin and WalletProviderConfig construction also canonicalize cleanly.
            val verifiedDirect = verifySignedIssuerNonce(compact, mapOf("https://attest.example.bg:443" to attestKey.public), now)
            check(verifiedDirect.issuer == "https://attest.example.bg" && verifiedDirect.replayId == verifiedFromEnv.replayId)

            val configWithDefaultPort = WalletProviderConfig(
                profileId = "onboarding-synthetic-v1",
                clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
                runId = "AAAAAAAAAAAAAAAAAAAAAA",
                plannedTeardown = now.plus(Duration.ofDays(1)),
                statusRootNotAfter = now.plus(Duration.ofDays(61)),
                wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
                kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
                certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
                walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
                walletVersion = "synthetic-test-v1",
                walletLink = "https://wallet.bg-open-wallet.test/info",
                wiaSigner = TestSigningMaterial.wiaSigner,
                kaSigner = TestSigningMaterial.kaSigner,
                cleanupSigner = TestSigningMaterial.cleanupSigner,
                expectedIssuers = mapOf(
                    IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
                    IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
                    IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
                ),
                issuerCallbackSecret = ByteArray(32) { (it + 1).toByte() },
                issuerNonceVerificationKeys = mapOf("https://attest.example.bg:443" to attestKey.public),
            )
            check(configWithDefaultPort.issuerNonceVerificationKeys.keys == setOf("https://attest.example.bg"))
            check(verifySignedIssuerNonce(compact, configWithDefaultPort.issuerNonceVerificationKeys, now).issuer == "https://attest.example.bg")

            // A still-live nonce already consumed under the pre-upgrade explicit `:443` replay ID must be rejected on replay.
            val replayContext = TestContext(withLifecycle = true)
            val replayActivated = replayContext.activate()
            val replayUnit = checkNotNull(replayContext.repository.findUnit(replayActivated.activation.unitHandle))
            val replayNow = replayContext.clock.instant()
            val legacyJti = "jti_legacy_443_consumed_001"
            val legacyConsumedNonce = VerifiedIssuerNonce(
                issuer = "https://attest.example.bg:443",
                id = legacyJti,
                issuedAt = replayNow,
                expiresAt = replayNow.plusSeconds(120),
            )
            replayContext.repository.commitMobileAttestation(
                unit = replayUnit,
                nonce = null,
                now = replayNow,
                signedNonce = legacyConsumedNonce,
                holderKeys = listOf(ecKeyPair().public.toJwk()),
            ) {
                MobileAttestation(
                    "legacy-compact-ka",
                    StatusIndexKind.KA_KEY_STORAGE_STATUS,
                    StatusReference(replayContext.config.kaStatusUri, 1, replayNow.plusSeconds(3600)),
                )
            }
            val upgradedNonce = verifySignedIssuerNonce(
                signIssuerNonce("https://attest.example.bg:443", legacyJti),
                pinned,
                replayNow,
            )
            check(upgradedNonce.issuer == "https://attest.example.bg" && upgradedNonce.replayId != legacyConsumedNonce.replayId)
            val replayErr = runCatching {
                replayContext.repository.commitMobileAttestation(
                    unit = replayUnit,
                    nonce = null,
                    now = replayNow,
                    signedNonce = upgradedNonce,
                    holderKeys = listOf(ecKeyPair().public.toJwk()),
                ) {
                    MobileAttestation(
                        "replayed-compact-ka",
                        StatusIndexKind.KA_KEY_STORAGE_STATUS,
                        StatusReference(replayContext.config.kaStatusUri, 2, replayNow.plusSeconds(3600)),
                    )
                }
            }.exceptionOrNull()
            check(replayErr is WalletProviderException && replayErr.code == "WUA_NONCE_BINDING_MISMATCH") {
                "expected WUA_NONCE_BINDING_MISMATCH for legacy :443 replay, got $replayErr"
            }
            // Verify registerSignedNonce also backfills the canonical consumed replay ID in-memory.
            val legacyCallbackJti = "jti_legacy_443_callback_002"
            val legacyCallbackConsumed = VerifiedIssuerNonce(
                issuer = "https://attest.example.bg:443",
                id = legacyCallbackJti,
                issuedAt = replayNow,
                expiresAt = replayNow.plusSeconds(120),
            )
            replayContext.repository.commitMobileAttestation(
                unit = replayUnit,
                nonce = null,
                now = replayNow,
                signedNonce = legacyCallbackConsumed,
                holderKeys = listOf(ecKeyPair().public.toJwk()),
            ) {
                MobileAttestation(
                    "legacy-callback-ka",
                    StatusIndexKind.KA_KEY_STORAGE_STATUS,
                    StatusReference(replayContext.config.kaStatusUri, 3, replayNow.plusSeconds(3600)),
                )
            }
            val upgradedCallbackNonce = verifySignedIssuerNonce(
                signIssuerNonce("https://attest.example.bg:443", legacyCallbackJti),
                pinned,
                replayNow,
            )
            replayContext.repository.registerSignedNonce(upgradedCallbackNonce, replayNow)
            val callbackReplayErr = runCatching {
                replayContext.repository.commitMobileAttestation(
                    unit = replayUnit,
                    nonce = null,
                    now = replayNow,
                    signedNonce = upgradedCallbackNonce,
                    holderKeys = listOf(ecKeyPair().public.toJwk()),
                ) {
                    MobileAttestation(
                        "replayed-callback-ka",
                        StatusIndexKind.KA_KEY_STORAGE_STATUS,
                        StatusReference(replayContext.config.kaStatusUri, 4, replayNow.plusSeconds(3600)),
                    )
                }
            }.exceptionOrNull()
            check(callbackReplayErr is WalletProviderException && callbackReplayErr.code == "WUA_NONCE_BINDING_MISMATCH")

            for (badIssuer in listOf(
                "http://attest.example.bg",
                "https://attest.example.bg:2147483648",
                "https://attest.example.bg:",
                "https://attest.example.bg:0",
                "https://attest.example.bg:65536",
                "https://user@attest.example.bg",
                "https://attest.example.bg?q=1",
                "https://attest.example.bg#frag",
            )) {
                val err = runCatching {
                    configuredIssuerNonceVerificationKeys(mapOf(
                        "BGOW_WP_ATTEST_NONCE_ISSUER" to badIssuer,
                        "BGOW_WP_ATTEST_NONCE_PUBLIC_KEY_X509" to encodedAttestKey,
                    ))
                }.exceptionOrNull()
                check(err is IllegalArgumentException) { "expected IllegalArgumentException for $badIssuer, got $err" }
            }
        }
        put("http-key-operations-rejects-overflow-and-malformed-ports") {
            for (badUri in listOf(
                "https://keys.example.bg:2147483648",
                "https://keys.example.bg:99999999999999",
                "https://keys.example.bg:",
                "https://keys.example.bg:0",
                "https://keys.example.bg:65536",
                "https://keys.example.bg:0443",
                "https://user@keys.example.bg:8443",
                "https://keys.example.bg?x=1",
                "https://keys.example.bg#f",
                "https:///v1/sign",
                "ftp://keys.example.bg",
            )) {
                val err = runCatching { HttpKeyOperations(URI(badUri), "token") }.exceptionOrNull()
                check(err is IllegalArgumentException) { "expected IllegalArgumentException for $badUri, got $err" }
            }
            // Valid HTTP(S) URIs including IPv4, IPv6, and explicit valid ports are accepted.
            HttpKeyOperations(URI("https://keys.example.bg"), "token")
            HttpKeyOperations(URI("https://keys.example.bg:8443"), "token")
            HttpKeyOperations(URI("http://127.0.0.1:8080"), "token")
            HttpKeyOperations(URI("http://[::1]:8080"), "token")
        }
        putAll(lifecycleTests())
        putAll(fullSelfCareTests())
        put("key-assurance-evaluator-and-remote-hsm-wscd", ::runKeyAssuranceEvaluatorTests)
        put("r24-eager-genesis-wallet-status-layout", ::testR24EagerGenesisWalletStatusLayout)
        put("r24-internal-mtls-nonce-callback", ::testR24InternalMtlsNonceCallback)
        put("r24-h2-pseudo-header-order", ::testR24WalletAttestationH2PseudoHeaderOrder)
    }
    check(tests.keys.containsAll(NORMAL_RECONCILIATION_PROPERTIES)) {
        "a reconciliation obligation points to an unregistered test"
    }
    val selected = if (args.isEmpty()) tests else mapOf(args.single() to (tests[args.single()] ?: error("unknown test")))
    selected.forEach { (name, test) ->
        try {
            test()
            println("PASS $name")
        } catch (error: Throwable) {
            throw AssertionError("FAIL $name", error)
        }
    }
}

private object PathHolder {
    fun componentRoot(): java.nio.file.Path = java.nio.file.Path.of("").toAbsolutePath().normalize()
}

private fun refused(block: () -> Unit) {
    try {
        block()
    } catch (_: WalletProviderException) {
        return
    }
    error("operation was accepted")
}

private fun refusedWith(code: String, block: () -> Unit) {
    try {
        block()
    } catch (error: WalletProviderException) {
        check(error.code == code) { "expected $code, got ${error.code}" }
        return
    }
    error("operation was accepted")
}

private fun jwtPart(compact: String, index: Int): JsonValue.Object = Json.parse(
    Encoding.decodeBase64Url(compact.split('.')[index]).toString(StandardCharsets.UTF_8),
) as JsonValue.Object

private fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun java.security.PublicKey.toJwk(): P256PublicJwk {
    val point = (this as ECPublicKey).w
    return P256PublicJwk(Encoding.base64Url(point.affineX.fixed32()), Encoding.base64Url(point.affineY.fixed32()))
}

private fun BigInteger.fixed32(): ByteArray {
    val raw = toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("P-256 coordinate overflow")
    }
}

private fun sign(privateKey: PrivateKey, value: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(privateKey)
    update(value)
    sign()
}

private fun attestation(
    start: StartBootstrapResult,
    keyPair: KeyPair,
    credentialId: String,
    rpId: String = "selfcare.bg-open-wallet.test",
    flags: Int = 0x45,
    recoveryJwk: P256PublicJwk? = null,
): ByteArray {
    val rpHash = Encoding.sha256(rpId.toByteArray(StandardCharsets.UTF_8))
    val credential = Encoding.decodeBase64Url(credentialId)
    val jwk = recoveryJwk ?: keyPair.public.toJwk()
    val cose = cborMap(
        cborInt(1) to cborInt(2),
        cborInt(3) to cborInt(-7),
        cborInt(-1) to cborInt(1),
        cborInt(-2) to cborBytes(Encoding.decodeBase64Url(jwk.x)),
        cborInt(-3) to cborBytes(Encoding.decodeBase64Url(jwk.y)),
    )
    val authData = rpHash + byteArrayOf(flags.toByte()) + ByteBuffer.allocate(4).putInt(0).array() +
        ByteArray(16) + ByteBuffer.allocate(2).putShort(credential.size.toShort()).array() + credential + cose
    return cborMap(
        cborText("fmt") to cborText("none"),
        cborText("attStmt") to cborMap(),
        cborText("authData") to cborBytes(authData),
    )
}

private fun cborMap(vararg entries: Pair<ByteArray, ByteArray>): ByteArray =
    cborHead(5, entries.size.toLong()) + entries.fold(ByteArray(0)) { result, entry -> result + entry.first + entry.second }

private fun cborText(value: String): ByteArray = value.toByteArray(StandardCharsets.UTF_8).let { cborHead(3, it.size.toLong()) + it }
private fun cborBytes(value: ByteArray): ByteArray = cborHead(2, value.size.toLong()) + value
private fun cborInt(value: Long): ByteArray = if (value >= 0) cborHead(0, value) else cborHead(1, -1 - value)

private fun cborHead(major: Int, value: Long): ByteArray = when {
    value < 24 -> byteArrayOf(((major shl 5) or value.toInt()).toByte())
    value <= 0xff -> byteArrayOf(((major shl 5) or 24).toByte(), value.toByte())
    value <= 0xffff -> byteArrayOf(((major shl 5) or 25).toByte(), (value shr 8).toByte(), value.toByte())
    else -> ByteArrayOutputStream().run {
        write((major shl 5) or 26)
        write(ByteBuffer.allocate(4).putInt(value.toInt()).array())
        toByteArray()
    }
}

private fun testR24EagerGenesisWalletStatusLayout() {
    val dir = Files.createTempDirectory("bgow-wp-r24-eager-layout-")
    try {
        val context = TestContext()
        val layout = WalletStatusLayout(dir) { _, _ -> emptySet() }
        val config = context.config
        WalletProviderService(
            context.repository,
            WebAuthnVerifier(context.clock),
            DeviceEvidenceVerifier(ecKeyPair().public),
            FakeKeyOperations(),
            config,
            context.clock,
            statusCandidates = layout,
        )
        // Before any issuance or allocation, both WIA and KA genesis list-1 decoy layout files must exist on disk!
        val wiaFile = dir.resolve(".wia-${Encoding.sha256Hex(config.wiaStatusUri.toByteArray(StandardCharsets.UTF_8))}-layout")
        val kaFile = dir.resolve(".ka-${Encoding.sha256Hex(config.kaStatusUri.toByteArray(StandardCharsets.UTF_8))}-layout")
        check(Files.isRegularFile(wiaFile)) { "WIA genesis layout must be eagerly materialized on startup" }
        check(Files.isRegularFile(kaFile)) { "KA genesis layout must be eagerly materialized on startup" }
        check(layout.values(WalletStatusKind.WIA, config.wiaStatusUri).count { it == 1 } == WALLET_STATUS_DECOY_COUNT)
        check(layout.values(WalletStatusKind.KA, config.kaStatusUri).count { it == 1 } == WALLET_STATUS_DECOY_COUNT)
        println("PROOF R24-#6 wp_eager_genesis_layouts_created_before_admission=true")
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun r24DerTag(tag: Int, body: ByteArray): ByteArray {
    val len = when {
        body.size < 128 -> byteArrayOf(body.size.toByte())
        body.size < 256 -> byteArrayOf(0x81.toByte(), body.size.toByte())
        else -> byteArrayOf(0x82.toByte(), (body.size ushr 8).toByte(), body.size.toByte())
    }
    return byteArrayOf(tag.toByte()) + len + body
}
private fun r24DerSeq(vararg parts: ByteArray): ByteArray = r24DerTag(0x30, parts.fold(ByteArray(0)) { a, b -> a + b })
private fun r24DerSet(vararg parts: ByteArray): ByteArray = r24DerTag(0x31, parts.fold(ByteArray(0)) { a, b -> a + b })
private fun r24DerInt(v: BigInteger): ByteArray = r24DerTag(0x02, v.toByteArray())
private fun r24DerBitString(bytes: ByteArray): ByteArray = r24DerTag(0x03, byteArrayOf(0) + bytes)
private fun r24DerOctetString(bytes: ByteArray): ByteArray = r24DerTag(0x04, bytes)
private fun r24DerOid(vararg bytes: Int): ByteArray = r24DerTag(0x06, bytes.map(Int::toByte).toByteArray())
private fun r24DerCn(cn: String): ByteArray = r24DerSeq(r24DerSet(r24DerSeq(r24DerOid(0x55, 0x04, 0x03), r24DerTag(0x0C, cn.toByteArray(StandardCharsets.UTF_8)))))

internal fun r24IssueCertDer(
    subjectCn: String,
    subjectPublicKey: PublicKey,
    issuerCn: String,
    issuerPrivateKey: PrivateKey,
    serial: Long,
    isCa: Boolean,
    dnsSan: String? = null,
    ipSan: ByteArray? = null,
    uriSan: String? = null,
): ByteArray {
    val algId = r24DerSeq(r24DerOid(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02)) // ecdsa-with-SHA256
    val validity = r24DerSeq(
        r24DerTag(0x17, "250101000000Z".toByteArray(StandardCharsets.US_ASCII)),
        r24DerTag(0x17, "350101000000Z".toByteArray(StandardCharsets.US_ASCII)),
    )
    val exts = mutableListOf<ByteArray>()
    if (isCa) {
        exts += r24DerSeq(
            r24DerOid(0x55, 0x1D, 0x13),
            r24DerTag(0x01, byteArrayOf(0xFF.toByte())),
            r24DerOctetString(r24DerSeq(r24DerTag(0x01, byteArrayOf(0xFF.toByte())))),
        )
    }
    if (dnsSan != null || ipSan != null || uriSan != null) {
        val names = mutableListOf<ByteArray>()
        if (dnsSan != null) names += r24DerTag(0x82, dnsSan.toByteArray(StandardCharsets.US_ASCII))
        if (uriSan != null) names += r24DerTag(0x86, uriSan.toByteArray(StandardCharsets.US_ASCII))
        if (ipSan != null) names += r24DerTag(0x87, ipSan)
        exts += r24DerSeq(r24DerOid(0x55, 0x1D, 0x11), r24DerOctetString(r24DerSeq(*names.toTypedArray())))
    }
    val tbs = r24DerSeq(
        r24DerTag(0xA0, r24DerInt(BigInteger.valueOf(2))),
        r24DerInt(BigInteger.valueOf(serial)),
        algId,
        r24DerCn(issuerCn),
        validity,
        r24DerCn(subjectCn),
        subjectPublicKey.encoded,
        r24DerTag(0xA3, r24DerSeq(*exts.toTypedArray())),
    )
    val sig = Signature.getInstance("SHA256withECDSA").run {
        initSign(issuerPrivateKey)
        update(tbs)
        sign()
    }
    return r24DerSeq(tbs, algId, r24DerBitString(sig))
}

internal fun r24ToPem(type: String, der: ByteArray): String =
    "-----BEGIN $type-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)}\n-----END $type-----\n"

private fun testR24InternalMtlsNonceCallback() {
    // 1. Fail closed when internal TLS or public H2 TLS is enabled without valid files.
    val missingErr = runCatching {
        internalTlsListenerConfigFromEnvironment(mapOf(ENV_WP_INTERNAL_TLS_ENABLED to "true"))
    }.exceptionOrNull()
    check(missingErr is IllegalArgumentException) { "Internal TLS enabled without files must fail closed, got $missingErr" }
    val conflictErr = runCatching {
        internalTlsListenerConfigFromEnvironment(mapOf(
            ENV_WP_INTERNAL_TLS_ENABLED to "false",
            ENV_WP_INTERNAL_TLS_CERT_FILE to "/tmp/cert.pem",
        ))
    }.exceptionOrNull()
    check(conflictErr is IllegalArgumentException) { "Conflicting internal TLS flags must fail closed" }
    check(runCatching {
        publicH2ListenerConfigFromEnvironment(mapOf(ENV_WP_PUBLIC_H2_ENABLED to "true"))
    }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching {
        publicH2ListenerConfigFromEnvironment(mapOf(
            ENV_WP_PUBLIC_H2_ENABLED to "false",
            ENV_WP_PUBLIC_H2_TLS_CERT_FILE to "/tmp/cert.pem",
        ))
    }.exceptionOrNull() is IllegalArgumentException)

    val dir = Files.createTempDirectory("bgow-wp-r24-mtls-")
    try {
        val caKey = ecKeyPair()
        val caDer = r24IssueCertDer("BGOW Internal Test CA", caKey.public, "BGOW Internal Test CA", caKey.private, 1, isCa = true)
        val serverKey = ecKeyPair()
        val serverDer = r24IssueCertDer(
            "wallet-provider-internal", serverKey.public, "BGOW Internal Test CA", caKey.private, 2,
            isCa = false, dnsSan = "localhost", ipSan = byteArrayOf(127, 0, 0, 1),
        )
        val pidClientKey = ecKeyPair()
        val pidClientDer = r24IssueCertDer(
            "pid-provider-client", pidClientKey.public, "BGOW Internal Test CA", caKey.private, 3,
            isCa = false, uriSan = DEFAULT_PID_ISSUER_SVID,
        )
        val poaClientKey = ecKeyPair()
        val poaClientDer = r24IssueCertDer(
            "attestation-provider-client", poaClientKey.public, "BGOW Internal Test CA", caKey.private, 4,
            isCa = false, uriSan = DEFAULT_POA_ISSUER_SVID,
        )
        val otherClientKey = ecKeyPair()
        val otherClientDer = r24IssueCertDer(
            "other-service-client", otherClientKey.public, "BGOW Internal Test CA", caKey.private, 5,
            isCa = false, uriSan = "spiffe://bg-open-wallet.test/other-service",
        )
        val rogueCaKey = ecKeyPair()
        val rogueClientKey = ecKeyPair()
        val rogueClientDer = r24IssueCertDer("rogue-client", rogueClientKey.public, "Rogue CA", rogueCaKey.private, 6, isCa = false)

        val caFile = dir.resolve("ca.pem").also { Files.writeString(it, r24ToPem("CERTIFICATE", caDer)) }
        val serverCertFile = dir.resolve("server.crt").also { Files.writeString(it, r24ToPem("CERTIFICATE", serverDer)) }
        val serverKeyFile = dir.resolve("server.key").also { Files.writeString(it, r24ToPem("PRIVATE KEY", serverKey.private.encoded)) }

        val config = internalTlsListenerConfigFromEnvironment(mapOf(
            ENV_WP_INTERNAL_TLS_ENABLED to "true",
            ENV_WP_INTERNAL_BIND_HOST to "127.0.0.1",
            ENV_WP_INTERNAL_PORT to "8444",
            ENV_WP_INTERNAL_TLS_CERT_FILE to serverCertFile.toString(),
            ENV_WP_INTERNAL_TLS_KEY_FILE to serverKeyFile.toString(),
            ENV_WP_INTERNAL_TLS_CLIENT_CA_FILE to caFile.toString(),
        ))!!
        check(config.port == 8444)

        val context = TestContext()
        val serverSsl = loadServerMtlsSslContext(config.certFile, config.keyFile, config.clientCaFile)
        WalletProviderInternalTlsServer.start(context.service, serverSsl, host = "127.0.0.1", port = 0).use { server ->
            val cf = java.security.cert.CertificateFactory.getInstance("X.509")
            val caCert = cf.generateCertificate(caDer.inputStream()) as java.security.cert.X509Certificate
            val trustStore = java.security.KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setCertificateEntry("ca", caCert)
            }
            val tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(trustStore)
            }

            fun buildClient(certDer: ByteArray?, privKey: PrivateKey?): java.net.http.HttpClient {
                val km = if (certDer != null && privKey != null) {
                    val ks = java.security.KeyStore.getInstance("PKCS12").apply {
                        load(null, CharArray(0))
                        setKeyEntry("client", privKey, CharArray(0), arrayOf(cf.generateCertificate(certDer.inputStream())))
                    }
                    javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply {
                        init(ks, CharArray(0))
                    }.keyManagers
                } else null
                val ssl = javax.net.ssl.SSLContext.getInstance("TLSv1.3").apply {
                    init(km, tmf.trustManagers, SecureRandom())
                }
                return java.net.http.HttpClient.newBuilder()
                    .version(java.net.http.HttpClient.Version.HTTP_1_1)
                    .sslContext(ssl)
                    .sslParameters(javax.net.ssl.SSLParameters().apply {
                        protocols = arrayOf("TLSv1.3")
                        endpointIdentificationAlgorithm = "HTTPS"
                    })
                    .build()
            }

            val now = context.clock.instant()
            fun nonceRequest(fieldName: String): java.net.http.HttpRequest {
                val body = Json.objectOf(
                    fieldName to Json.quote(SecureValues().challenge256()),
                    "run_id" to Json.quote(context.config.runId),
                    "issued_at" to Json.quote(now.toString()),
                    "expires_at" to Json.quote(now.plusSeconds(300).toString()),
                ).toByteArray(StandardCharsets.UTF_8)
                val ts = now.epochSecond.toString()
                val mac = javax.crypto.Mac.getInstance("HmacSHA256").run {
                    init(javax.crypto.spec.SecretKeySpec(context.config.issuerCallbackSecret, "HmacSHA256"))
                    Encoding.base64Url(doFinal("$ts.".toByteArray(Charsets.US_ASCII) + body))
                }
                return java.net.http.HttpRequest.newBuilder(URI("https://127.0.0.1:${server.port}/internal/v1/issuer-nonces"))
                    .header("Content-Type", "application/json")
                    .header("X-BGOW-Issuer-Timestamp", ts)
                    .header("X-BGOW-Issuer-Signature", mac)
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofByteArray(body))
                    .build()
            }

            val pidReq = nonceRequest("pid_nonce")
            val poaReq = nonceRequest("poa_nonce")

            // A. Client WITHOUT client cert is rejected at TLS 1.3 handshake!
            val noCertErr = runCatching {
                buildClient(null, null).send(pidReq, java.net.http.HttpResponse.BodyHandlers.ofString())
            }.exceptionOrNull()
            check(noCertErr != null) { "Missing client certificate must be rejected by mTLS listener" }

            // B. Client with UNTRUSTED client cert is rejected at TLS 1.3 handshake!
            val rogueErr = runCatching {
                buildClient(rogueClientDer, rogueClientKey.private).send(pidReq, java.net.http.HttpResponse.BodyHandlers.ofString())
            }.exceptionOrNull()
            check(rogueErr != null) { "Untrusted client certificate must be rejected by mTLS listener" }

            // C. Matching mTLS peer SVIDs succeed over TLS 1.3 mTLS!
            val pidClient = buildClient(pidClientDer, pidClientKey.private)
            val poaClient = buildClient(poaClientDer, poaClientKey.private)
            val otherClient = buildClient(otherClientDer, otherClientKey.private)

            val pidOk = pidClient.send(pidReq, java.net.http.HttpResponse.BodyHandlers.ofString())
            check(pidOk.statusCode() == 200) { "PID mTLS peer registering pid_nonce must succeed, got ${pidOk.statusCode()} ${pidOk.body()}" }
            val poaOk = poaClient.send(poaReq, java.net.http.HttpResponse.BodyHandlers.ofString())
            check(poaOk.statusCode() == 200) { "PoA mTLS peer registering poa_nonce must succeed, got ${poaOk.statusCode()} ${poaOk.body()}" }

            // D. Zone 2 #8: Cross-issuer and unauthorized peer attempts MUST fail closed with 403!
            val pidCross = pidClient.send(nonceRequest("poa_nonce"), java.net.http.HttpResponse.BodyHandlers.ofString())
            check(pidCross.statusCode() == 403 && "WUA_ISSUER_PEER_FORBIDDEN" in pidCross.body()) {
                "PID peer registering poa_nonce must fail closed with 403, got ${pidCross.statusCode()} ${pidCross.body()}"
            }
            val poaCross = poaClient.send(nonceRequest("pid_nonce"), java.net.http.HttpResponse.BodyHandlers.ofString())
            check(poaCross.statusCode() == 403 && "WUA_ISSUER_PEER_FORBIDDEN" in poaCross.body()) {
                "PoA peer registering pid_nonce must fail closed with 403, got ${poaCross.statusCode()} ${poaCross.body()}"
            }
            val otherRejected = otherClient.send(nonceRequest("pid_nonce"), java.net.http.HttpResponse.BodyHandlers.ofString())
            check(otherRejected.statusCode() == 403 && "WUA_ISSUER_PEER_FORBIDDEN" in otherRejected.body()) {
                "Unknown mTLS peer SVID must fail closed with 403, got ${otherRejected.statusCode()} ${otherRejected.body()}"
            }

            // E. Zone 2 #7: When internalMtlsEnabled = true & publicAttestationH2Enabled = true,
            //    the cleartext CIO listener MUST NOT expose internal routes or HTTP/1.1 cover route!
            val gatedServer = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
                walletProviderApi(
                    context.service,
                    internalMtlsEnabled = true,
                    publicAttestationH2Enabled = true,
                )
            }
            gatedServer.start(wait = false)
            try {
                val gatedPort = runBlocking { gatedServer.engine.resolvedConnectors().single().port }
                HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build().use { cleartext ->
                    for (path in listOf(
                        "/internal/v1/issuer-nonces",
                        "/internal/v1/wia-ka-cleanups",
                        "/internal/v1/poa/epoch-terminalization",
                        "/proof-of-age/v1/${context.config.runId}/wallet-attestations",
                    )) {
                        val resp = cleartext.send(
                            HttpRequest.newBuilder(URI("http://127.0.0.1:$gatedPort$path"))
                                .POST(HttpRequest.BodyPublishers.noBody()).build(),
                            HttpResponse.BodyHandlers.ofString(),
                        )
                        check(resp.statusCode() == 404) {
                            "cleartext listener must reject $path when TLS listeners are enabled, got ${resp.statusCode()}"
                        }
                    }
                }
            } finally {
                gatedServer.stop(50, 200)
            }
            println("PROOF R24-CZ#2+ZONE2-#7/#8 wp_mtls_peer_binding=verified cross_issuer=403 cleartext_internal_disabled=404")
        }
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun testR24WalletAttestationH2PseudoHeaderOrder() {
    val context = TestContext(withLifecycle = true)
    val active = context.activate()
    val caKey = ecKeyPair()
    val caDer = r24IssueCertDer("BGOW H2 Test CA", caKey.public, "BGOW H2 Test CA", caKey.private, 10, isCa = true)
    val serverKey = ecKeyPair()
    val serverDer = r24IssueCertDer(
        "wallet-provider.bg-open-wallet.test", serverKey.public, "BGOW H2 Test CA", caKey.private, 11,
        isCa = false, dnsSan = "wallet-provider.bg-open-wallet.test", ipSan = byteArrayOf(127, 0, 0, 1),
    )
    val cf = java.security.cert.CertificateFactory.getInstance("X.509")
    val caCert = cf.generateCertificate(caDer.inputStream())
    val serverCert = cf.generateCertificate(serverDer.inputStream())
    val ks = java.security.KeyStore.getInstance("PKCS12").apply {
        load(null, CharArray(0))
        setKeyEntry("server", serverKey.private, CharArray(0), arrayOf(serverCert, caCert))
    }
    val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(ks, CharArray(0))
    }
    val ts = java.security.KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setCertificateEntry("ca", caCert)
    }
    val tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(ts)
    }
    val serverSsl = javax.net.ssl.SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, null, SecureRandom()) }
    val clientSsl = javax.net.ssl.SSLContext.getInstance("TLSv1.3").apply { init(null, tmf.trustManagers, SecureRandom()) }

    WalletAttestationH2Server(
        service = context.service,
        sslContext = serverSsl,
        coverReleaseDelay = Duration.ZERO,
        coverReleaseWindowMax = Duration.ofSeconds(5),
    ).use { h2 ->
        fun encodeNeverIndexed(headers: List<Pair<String, String>>): ByteArray {
            val out = ByteArrayOutputStream()
            for ((name, value) in headers) {
                out.write(0x10)
                val nb = name.toByteArray(StandardCharsets.US_ASCII)
                val vb = value.toByteArray(StandardCharsets.US_ASCII)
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
        fun sendH2(headers: List<Pair<String, String>>, body: ByteArray): Pair<Int, ByteArray> {
            (clientSsl.socketFactory.createSocket("127.0.0.1", h2.localPort) as javax.net.ssl.SSLSocket).use { tls ->
                tls.enabledProtocols = arrayOf("TLSv1.3")
                tls.sslParameters = tls.sslParameters.apply { applicationProtocols = arrayOf("h2") }
                tls.soTimeout = 5_000
                tls.startHandshake()
                check(tls.applicationProtocol == "h2")
                val out = java.io.BufferedOutputStream(tls.getOutputStream())
                val inp = java.io.BufferedInputStream(tls.getInputStream())
                out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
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
                val respBody = ByteArrayOutputStream()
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
                            val txt = String(payload, StandardCharsets.US_ASCII)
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

        val path = "/proof-of-age/v1/${context.config.runId}/wallet-attestations"
        val endpoint = "https://wallet-provider.bg-open-wallet.test$path"
        val nonce = context.nonce(kind = IssuanceKind.PID_MDOC, activation = active)
        val innerJson = attestationInner(context, active, nonce)
        val innerBytes = innerJson.toByteArray(StandardCharsets.UTF_8)
        val padded = BgowPad.encode(innerBytes, WALLET_ATTESTATION_BODY_BYTES, SecureRandom())
        val signingKey = context.activationPopKeys.getValue(active.bootstrap.attemptId).private
        val auth = walletAttestationAuthorization(
            active.activation.sessionToken!!, endpoint, Encoding.sha256Hex(innerBytes), signingKey, context.clock.instant(),
        )
        val regularHeaders = listOf(
            "wallet-unit-authorization" to auth,
            "content-type" to "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            "content-encoding" to "bgow-pad-v1",
            "accept-encoding" to "bgow-pad-v1",
            "content-length" to WALLET_ATTESTATION_BODY_BYTES.toString(),
            "cache-control" to "no-store",
        )

        // 1. Swapped pseudo-header order (:path before :authority) MUST be rejected with padded 400!
        val swappedHeaders = listOf(
            ":method" to "POST",
            ":scheme" to "https",
            ":path" to path,
            ":authority" to "wallet-provider.bg-open-wallet.test",
        ) + regularHeaders
        val (swappedStatus, swappedBody) = sendH2(swappedHeaders, padded)
        check(swappedStatus == 400 && swappedBody.size == WALLET_ATTESTATION_BODY_BYTES) {
            "Swapped HTTP/2 pseudo-header order must return padded 400, got $swappedStatus (${swappedBody.size} bytes)"
        }
        val swappedJson = Json.parse(String(BgowPad.decode(swappedBody, WALLET_ATTESTATION_BODY_BYTES), StandardCharsets.UTF_8)) as JsonValue.Object
        check(swappedJson.string("code") == "WUA_WIA_WIRE_INVALID")

        // 2. Exact canonical HTTP/2 pseudo-header + regular header order MUST succeed with padded 200!
        val canonicalHeaders = listOf(
            ":method" to "POST",
            ":scheme" to "https",
            ":authority" to "wallet-provider.bg-open-wallet.test",
            ":path" to path,
        ) + regularHeaders
        val (okStatus, okBody) = sendH2(canonicalHeaders, padded)
        check(okStatus == 200 && okBody.size == WALLET_ATTESTATION_BODY_BYTES) {
            "Canonical HTTP/2 pseudo-header order must return padded 200, got $okStatus (${okBody.size} bytes)"
        }
        println("PROOF R24-#4 wp_h2_pseudo_header_order swapped=400 canonical=200")
    }
}
