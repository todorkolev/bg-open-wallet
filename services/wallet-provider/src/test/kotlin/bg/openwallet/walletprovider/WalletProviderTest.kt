package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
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

private class FakeKeyOperations : KeyOperations {
    @Volatile var available = true
    val signingInputs = mutableListOf<Pair<String, ByteArray>>()
    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        signingInputs += logicalKeyId to signingInput
        val first = Encoding.sha256(signingInput)
        val second = Encoding.sha256(first)
        return first + second
    }
    override fun ready(): Boolean = available
}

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
) {
    val clock = MutableClock(Instant.parse("2026-07-22T12:00:00Z"))
    val repository = InMemoryWalletRepository()
    val keyOperations = FakeKeyOperations()
    val adapterKeyPair = ecKeyPair()
    private val callbackSecret = ByteArray(32) { (it + 1).toByte() }
    private val candidates = AtomicInteger(17)
    private val statusAllocator = statusCandidate ?: { candidates.getAndIncrement() % 12_288 }
    val lifecycle: WalletLifecycleService? = if (withLifecycle) {
        WalletLifecycleService(clock, ByteArray(32) { (it + 41).toByte() })
    } else {
        null
    }
    private val activationRecoveryKeys = mutableMapOf<String, KeyPair>()
    val config = WalletProviderConfig(
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
        runId = "AAAAAAAAAAAAAAAAAAAAAA",
        plannedTeardown = clock.instant().plus(Duration.ofDays(teardownOffsetDays)),
        statusRootNotAfter = clock.instant().plus(Duration.ofDays(statusRootOffsetDays)),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/AAAAAAAAAAAAAAAAAAAAAA/list",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = "synthetic-test-v1",
        walletLink = "https://wallet.bg-open-wallet.test/info",
        x5c = listOf("leaf", "intermediate"),
        expectedIssuers = mapOf(
            IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = callbackSecret,
    )
    val service = newService(repository, keyOperations)

    fun newService(repository: WalletRepository, keys: KeyOperations): WalletProviderService = WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(adapterKeyPair.public),
        keys,
        config,
        clock,
        SecureValues(),
        statusAllocator,
        lifecycle,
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
        val clientData = Json.objectOf(
            "challenge" to Json.quote(start.webauthnChallenge),
            "crossOrigin" to "false",
            "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
            "type" to Json.quote("webauthn.create"),
        ).toByteArray(StandardCharsets.UTF_8)
        val targetKeys = buildList {
            add(DeviceKey(WalletProviderService.WIA_POP_HANDLE, ecKeyPair().public.toJwk()))
            repeat(keyCount) { index -> add(DeviceKey("target-$index", ecKeyPair().public.toJwk())) }
        }
        val evidence = deviceEvidence(start, targetKeys)
        return ActivateCommand(
            attemptId,
            start.bindingSecret,
            clientData,
            attestation(start, webAuthnKey, SecureValues().id128()),
            evidence,
            sign(adapterKeyPair.private, evidence),
        ) to targetKeys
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

private data class RouteResponse(val status: Int, val body: String, val contentType: String?)

private class RunningRoutes(service: WalletProviderService, lifecycle: WalletLifecycleService? = null) : AutoCloseable {
    private val port = ServerSocket(0).use { it.localPort }
    private val server = embeddedServer(CIO, port = port, host = "127.0.0.1") { walletProviderApi(service, lifecycle) }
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

    fun get(path: String, body: String? = null, contentType: String? = null): RouteResponse =
        request(path, body, listOfNotNull(contentType), emptyMap(), "GET")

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
        val response = client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        return RouteResponse(response.statusCode(), response.body(), response.headers().firstValue("Content-Type").orElse(null))
    }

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

private fun issuanceBody(nonce: IssuerNonce, target: String): String = Json.objectOf(
    "kind" to Json.quote(nonce.issuanceKind.name),
    "nonce_receipt_id" to Json.quote(nonce.receiptId),
    "target_key_handles" to "[${Json.quote(target)}]",
)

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
                400,
                "{\"code\":\"WUA_REQUEST_REJECTED\"}",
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
                400,
                "{\"code\":\"WUA_REQUEST_REJECTED\"}",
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
                "{\"code\":\"WUA_INTERNAL_REQUEST_REJECTED\"}",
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
        val allowed = setOf("kind", "nonce_receipt_id", "process_id", "target_key_handles")
        (unknownCandidates - allowed).forEachIndexed { index, unknown ->
            val nonce = issuance.nonce()
            val body = issuanceBody(nonce, "target-$index")
            val headers = mapOf("Authorization" to "Bearer ${activated.activation.sessionToken}")
            assertStable(
                routes.post("/v1/issuance", withUnknownMember(body, unknown), headers = headers),
                400,
                "{\"code\":\"WUA_REQUEST_REJECTED\"}",
            )
            check(routes.post("/v1/issuance", body, headers = headers).status == 200)
        }
    }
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
                    "{\"code\":\"WUA_UNSUPPORTED_MEDIA_TYPE\"}"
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

    val issuance = TestContext()
    val activated = issuance.activate()
    val headers = mapOf("Authorization" to "Bearer ${activated.activation.sessionToken}")
    var target = 0
    RunningRoutes(issuance.service).use { routes ->
        shapes.forEach { shape ->
            val receipt = issuance.nonce()
            record(
                shape,
                routes.postWithContentTypes(
                    "/v1/issuance",
                    issuanceBody(receipt, "target-${target.coerceAtMost(30)}"),
                    shape.declarations,
                    headers,
                ),
                200,
            )
            if (shape.accepted) target++
        }
    }

    val wus = TestContext()
    RunningRoutes(wus.service).use { routes ->
        shapes.forEach { shape ->
            record(shape, routes.postWithContentTypes("/v1/wus", "{}", shape.declarations), 400)
        }
    }

    shapes.forEach { shape ->
        val values = statuses.getValue(shape.name)
        check(values.size == 5)
        println(
            "CONTENT_TYPE ${shape.name} bootstrap=${values[0]} activation=${values[1]} " +
                "issuer_nonce=${values[2]} issuance=${values[3]} wus=${values[4]}",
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
                    "{\"code\":\"WUA_HEALTH_REQUEST_REJECTED\"}",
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
            IssueCommand(second.activation.sessionToken!!, null, IssuanceKind.PID_MDOC, firstNonce.receiptId, listOf("target-0")),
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
            IssueCommand(first.activation.sessionToken!!, null, IssuanceKind.PID_MDOC, issuerNonce.receiptId, listOf("target-0")),
        )
    }

    val firstPid = context.service.issue(
        IssueCommand(
            first.activation.sessionToken!!, null, IssuanceKind.PID_MDOC,
            context.nonce(activation = first).receiptId, listOf("target-0"),
        ),
    )
    val wrongKind = context.nonce(kind = IssuanceKind.PID_MDOC, activation = first)
    refused {
        context.service.issue(
            IssueCommand(
                first.activation.sessionToken, firstPid.processId, IssuanceKind.PID_SD_JWT_VC,
                wrongKind.receiptId, listOf("target-1"),
            ),
        )
    }
}

private fun testExactExpiryBoundariesRefuse() {
    val challengeContext = TestContext()
    val start = challengeContext.service.startBootstrap(StartBootstrapCommand())
    val (activation) = challengeContext.activationCommand(start.attemptId, start, 1)
    challengeContext.clock.advance(Duration.ofMinutes(5))
    refused { challengeContext.service.activate(activation) }

    val session = TestContext().activate(keyCount = 1)
    val nonceTemplate = session.context.nonce()
    session.context.clock.advance(Duration.ofMinutes(15))
    val nonce = nonceTemplate.copy(
        receiptId = SecureValues().id128(),
        nonce = SecureValues().challenge256(),
        issuedAt = session.context.clock.instant(),
        expiresAt = session.context.clock.instant().plus(Duration.ofMinutes(5)),
    )
    check(session.context.repository.saveNonce(nonce))
    refused {
        session.context.service.issue(
            IssueCommand(
                session.activation.sessionToken!!, null, IssuanceKind.PID_MDOC,
                nonce.receiptId, listOf("target-0"),
            ),
        )
    }

    val nonceBoundary = TestContext().activate(keyCount = 1)
    val expiringNonce = nonceBoundary.context.nonce()
    nonceBoundary.context.clock.advance(Duration.ofMinutes(5))
    refused {
        nonceBoundary.context.service.issue(
            IssueCommand(
                nonceBoundary.activation.sessionToken!!, null, IssuanceKind.PID_MDOC,
                expiringNonce.receiptId, listOf("target-0"),
            ),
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
                400,
                "{\"code\":\"WUA_REQUEST_REJECTED\"}",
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
            IssueCommand("wrong", null, IssuanceKind.PID_MDOC, firstNonce.receiptId, listOf("target-0")),
        )
    }
    val callerProcess = context.nonce()
    refused {
        context.service.issue(
            IssueCommand(
                activated.activation.sessionToken!!, SecureValues().id128(), IssuanceKind.PID_MDOC,
                callerProcess.receiptId, listOf("target-0"),
            ),
        )
    }
    val first = context.service.issue(
        IssueCommand(
            activated.activation.sessionToken!!, null, IssuanceKind.PID_MDOC,
            firstNonce.receiptId, listOf("target-0"),
        ),
    )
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
    check("kid" !in kaHeader.fields)
    check(kaPayload.string("nonce") == firstNonce.nonce)
    check((kaPayload.fields["attested_keys"] as JsonValue.Array).values.size == 1)
    check(first.wia.status.index != first.ka.status.index)
    check(first.wia.status.expiresAt == context.config.plannedTeardown.plus(Duration.ofDays(31)))
    check(first.ka.status.expiresAt.isAfter(firstNonce.maximumCredentialValidUntil))
    refused {
        context.service.issue(
            IssueCommand(
                activated.activation.sessionToken, null,
                IssuanceKind.PID_MDOC, firstNonce.receiptId, listOf("target-2"),
            ),
        )
    }

    val secondNonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
    val second = context.service.issue(
        IssueCommand(
            activated.activation.sessionToken, processId, IssuanceKind.PID_SD_JWT_VC,
            secondNonce.receiptId, listOf("target-1"),
        ),
    )
    check(second.wia.compactJwt == first.wia.compactJwt)
    check(second.ka.compactJwt != first.ka.compactJwt)
    check(second.ka.status.index != first.ka.status.index)
    refused {
        val nonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
        context.service.issue(
            IssueCommand(
                activated.activation.sessionToken, processId, IssuanceKind.PID_SD_JWT_VC,
                nonce.receiptId, listOf("target-2"),
            ),
        )
    }
}

private fun testPidOrderAndPoaThirtyKeyBinding() {
    val activated = TestContext().activate()
    val context = activated.context
    refused {
        val nonce = context.nonce(kind = IssuanceKind.PID_SD_JWT_VC)
        context.service.issue(
            IssueCommand(
                activated.activation.sessionToken!!, SecureValues().id128(),
                IssuanceKind.PID_SD_JWT_VC, nonce.receiptId, listOf("target-0"),
            ),
        )
    }
    val poaNonce = context.nonce("https://attest.bg-open-wallet.test")
    val result = context.service.issue(
        IssueCommand(
            activated.activation.sessionToken!!, null,
            IssuanceKind.PROOF_OF_AGE, poaNonce.receiptId, (0 until 30).map { "target-$it" },
        ),
    )
    val keys = (jwtPart(result.ka.compactJwt, 1).fields["attested_keys"] as JsonValue.Array).values
    check(keys.size == 30)
    check((keys.first() as JsonValue.Object).string("x") == activated.targetKeys[1].publicKey.x)
    refused {
        val nonce = context.nonce("https://attest.bg-open-wallet.test")
        context.service.issue(
            IssueCommand(
                activated.activation.sessionToken, null,
                IssuanceKind.PROOF_OF_AGE, nonce.receiptId, (0 until 29).map { "target-$it" },
            ),
        )
    }
}

private fun testInFlightStatusCollisionRefuses() {
    val activated = TestContext(statusCandidate = { 41 }).activate()
    val nonce = activated.context.nonce()
    refused {
        activated.context.service.issue(
            IssueCommand(
                activated.activation.sessionToken!!, null, IssuanceKind.PID_MDOC,
                nonce.receiptId, listOf("target-0"),
            ),
        )
    }
}

private fun testStatusHorizonRefusals() {
    val rootCap = TestContext(statusRootOffsetDays = 31).activate(keyCount = 1)
    refused {
        val nonce = rootCap.context.nonce()
        rootCap.context.service.issue(
            IssueCommand(
                rootCap.activation.sessionToken!!, null,
                IssuanceKind.PID_MDOC, nonce.receiptId, listOf("target-0"),
            ),
        )
    }
    val credentialEnd = TestContext().activate(keyCount = 1)
    refused {
        val nonce = credentialEnd.context.nonce(maximumValidityDays = 40)
        credentialEnd.context.service.issue(
            IssueCommand(
                credentialEnd.activation.sessionToken!!, null,
                IssuanceKind.PID_MDOC, nonce.receiptId, listOf("target-0"),
            ),
        )
    }
    val maintenance = TestContext().activate(keyCount = 1)
    maintenance.context.clock.advance(Duration.ofDays(3))
    refused {
        val nonce = maintenance.context.nonce()
        maintenance.context.service.issue(
            IssueCommand(
                maintenance.activation.sessionToken!!, null,
                IssuanceKind.PID_MDOC, nonce.receiptId, listOf("target-0"),
            ),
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
                        IssueCommand(
                            activated.activation.sessionToken!!, null,
                            IssuanceKind.PID_MDOC, nonce.receiptId, listOf("target-$target"),
                        ),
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
        config.clientId,
        config.runId,
        config.plannedTeardown,
        config.statusRootNotAfter,
        config.wiaStatusUri,
        config.kaStatusUri,
        config.certificationUri,
        config.walletCertificationUri,
        config.walletVersion,
        config.walletLink,
        config.x5c,
        config.expectedIssuers,
        secret,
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
        val issuanceResponse = routes.post(
            "/v1/issuance",
            issuanceBody(nonce, "target-0"),
            headers = mapOf("Authorization" to "Bearer ${activated.activation.sessionToken}"),
        )
        check(issuanceResponse.status == 409)
        check((Json.parse(issuanceResponse.body) as JsonValue.Object).string("code") == "WUA_LIFECYCLE_UNIT_TERMINAL")
        check(terminalContext.keyOperations.signingInputs.size == signingCallsBefore)
        check(terminalContext.repository.findNonce(nonce.receiptId)?.consumed == false)
        val unchanged = lifecycle.terminalStatus("post-terminal-issuance-terminal")
        check(unchanged.progress == TerminalProgress.COMPLETE && unchanged.pendingReasons.isEmpty())
        check(lifecycle.unit(activated.activation.unitHandle)?.state == UnitState.REVOKED)
        println(
            "POST_TERMINAL_ISSUANCE nonce_registered=true terminal=${terminalResult.state}/${terminalResult.progress} " +
                "issuance=${issuanceResponse.status} ${issuanceResponse.body} signing_calls_added=0 nonce_consumed=false " +
                "terminal_progress=${unchanged.progress} pending=${unchanged.pendingReasons.size}",
        )
    }

    val normalContext = TestContext(withLifecycle = true)
    val normalActivation = normalContext.activate()
    val normalNonce = normalContext.nonce(activation = normalActivation)
    RunningRoutes(normalContext.service, normalContext.lifecycle).use { routes ->
        val response = routes.post(
            "/v1/issuance",
            issuanceBody(normalNonce, "target-0"),
            headers = mapOf("Authorization" to "Bearer ${normalActivation.activation.sessionToken}"),
        )
        check(response.status == 200)
        val result = Json.parse(response.body) as JsonValue.Object
        check(result.string("wia").isNotBlank() && result.string("ka").isNotBlank())
        println("PRE_TERMINAL_ISSUANCE response=${response.status} wia=true ka=true process=${result.string("process_id")}")
    }
}

fun main(args: Array<String>) {
    val tests = linkedMapOf<String, () -> Unit>(
        "activation-idempotency" to ::testActivationAndIdempotency,
        "activation-prerequisite-refusals" to ::testActivationPrerequisitesRefuseIndependently,
        "cancel-abandon" to ::testCancelledAndAbandonedBootstrapRefuseActivation,
        "issuer-established-values" to ::testIssuerNonceAuthenticationAndServerEstablishedValues,
        "route-unknown-fields" to ::testEveryRouteBodyRejectsUnknownFields,
        "route-json-content-type" to ::testEveryPostRouteEnforcesJsonContentType,
        "health-unexpected-bodies" to ::testHealthRoutesRejectUnexpectedBodiesStably,
        "nonce-session-issuer-kind-bearer-bindings" to ::testNonceSessionIssuerKindAndBearerBindings,
        "exact-expiry-boundaries" to ::testExactExpiryBoundariesRefuse,
        "activation-atomic-retry" to ::testActivationCommitIsAtomicAndRetryable,
        "activation-cross-service-reconciliation" to ::testConcurrentIdenticalActivationReconcilesAcrossServices,
        "activation-canonical-request-digest" to ::testActivationReplayRequiresCanonicalRequestDigest,
        "authenticated-pid-issuance" to ::testAuthenticatedPidIssuanceAndExactBindings,
        "pid-order-poa-binding" to ::testPidOrderAndPoaThirtyKeyBinding,
        "in-flight-status-collision" to ::testInFlightStatusCollisionRefuses,
        "status-horizon-refusals" to ::testStatusHorizonRefusals,
        "concurrent-nonce-replay-100-runs" to ::testConcurrentNonceReplayIsDeterministic,
        "readiness-dependencies" to ::testReadinessFailsClosedWhenDependenciesStop,
        "readiness-bounded-unresponsive-database" to ::testDatabaseReadinessTimeoutIsBounded,
        "readiness-total-deadline-route" to ::testReadinessTotalDeadlineAtRoute,
        "readiness-five-dependency-states" to ::testReadinessFiveDependencyStatesStayWithinDeadline,
        "readiness-abandoned-probe-isolation" to ::testAbandonedReadinessProbesDoNotExhaustLaterEvaluations,
        "readiness-in-flight-bound-128-evaluations" to ::testReadinessInFlightProbeCountIsBoundedAcross128Evaluations,
        "wus-no-route" to ::testWusRouteHasNoStatefulFallback,
        "api-defensive-copies" to ::testEveryByteArrayBoundaryDefensivelyCopies,
        "post-terminal-issuance-gate" to ::testTerminalLifecycleRefusesIssuanceBeforeAnyIssuanceMutation,
        "production-entrypoint" to ::productionEntrypointStartability,
        "condition-ledger-four-step" to {
            val counts = ConditionVerification.run(PathHolder.componentRoot())
            check(counts == LedgerCounts(19, 42))
        },
    ).apply { putAll(lifecycleTests()) }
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
): ByteArray {
    val rpHash = Encoding.sha256(rpId.toByteArray(StandardCharsets.UTF_8))
    val credential = Encoding.decodeBase64Url(credentialId)
    val jwk = keyPair.public.toJwk()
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
