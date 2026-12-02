package bg.openwallet.verifier

import bg.openwallet.portal.PortalProxy
import bg.openwallet.validationservice.FullCredentialTrust
import bg.openwallet.validationservice.FullCredentialType
import bg.openwallet.validationservice.FullIssuerBinding
import bg.openwallet.validationservice.FullSdJwtVerifier
import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.validationservice.PidSdJwtIssuerTrust
import bg.openwallet.validationservice.ValidationService
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyPair
import java.security.KeyStore
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal const val LOOPBACK_RUN = "AAAAAAAAAAAAAAAAAAAAAA"
private const val RUN = LOOPBACK_RUN
private const val LIST_URI = "https://status.bg-open-wallet.test/pid-sd/loopback"
private const val CRL_SECONDS = 3_600L
private const val REFRESH_LEAD_SECONDS = 300L
private val START = Instant.parse("2026-08-22T22:40:00Z")
private val CLAIMS = mapOf("family_name" to "Synthetic", "given_name" to "Person", "personal_administrative_number" to "SYN-0001")

/** The wallet fixture signs a genuine issuer SD-JWT and holder KB-JWT, then encrypts direct_post.jwt. */
private class LoopbackFixture(
    val clock: Clock,
    private val progressing: Boolean = false,
    private val stateDirectory: Path? = null,
) {
    val entropy = SystemEntropy()
    val access = when {
        stateDirectory != null -> fixtureRpAccess(stateDirectory, clock.instant(), entropy)
        clock.instant() == START && !progressing -> verifierCredentials()
        else -> syntheticPidRpAccess(fixtureRpEntry(clock.instant(), entropy))
    }
    val issuerRoot = entropy.p256KeyPair()
    val issuer = entropy.p256KeyPair()
    val rootCert = certificate("PID test root", "PID test root", issuerRoot, issuerRoot, true, 1, clock.instant())
    val issuerCert = certificate("PID test root", "PID test issuer", issuer, issuerRoot, false, 2, clock.instant())
    val registry = LoopbackRegistry(clock, access.projection, entropy.p256KeyPair(), progressing)
    val validator = ValidatedPidPresentation(
        clock,
        rootCert.encoded,
        PidStatusProjection { uri, index, _ ->
            if (uri == LIST_URI && index == 9) LocalStatus.VALID else LocalStatus.UNKNOWN
        },
        ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(issuer.public.encoded))),
    )
    val token = b64Url(entropy.bytes(32))
    val address = InetSocketAddress("127.0.0.1", 0)
    val builder = OnlineRequestBuilder(clock, entropy, access, ByteArray(20) { 1 })
    private fun server(backend: PresentationBackend) =
        VerifierHttpServer(address, backend, token, listOf("127.0.0.1/32")).also { it.start() }

    fun runNodeSuite() {
        val directory = Files.createTempDirectory("bgow-verifier-portal")
        fun newBackend() = PresentationBackend(RUN, clock, builder, registry, validator, stateDirectory = directory)
        var backend = newBackend()
        check(runCatching { newBackend().close() }.isFailure)
        var portal = server(backend)
        val driver = HttpServer.create(address, 4)
        driver.createContext("/") { exchange ->
            exchange.use {
                try {
                    check(exchange.requestMethod == "POST")
                    val value = when (exchange.requestURI.path) {
                        "/wallet" -> {
                            val body = StrictJson.objectValue(exchange.requestBody.readNBytes(65_536))
                            walletResponse((body["jar"] as String).toByteArray(US_ASCII), body["mode"] as String,
                                clock.instant(), issuer, issuerCert)
                        }
                        "/advance" -> { (clock as MutableClock).advance(301); "{}".toByteArray(US_ASCII) }
                        "/suspend" -> { registry.suspend(); "{}".toByteArray(US_ASCII) }
                        "/restart" -> {
                            portal.close()
                            backend.close()
                            backend = newBackend()
                            portal = server(backend)
                            CanonicalJson.bytes(mapOf("port" to portal.port))
                        }
                        else -> error("unexpected test driver route")
                    }
                    exchange.sendResponseHeaders(200, value.size.toLong())
                    exchange.responseBody.write(value)
                } catch (_: Exception) {
                    exchange.sendResponseHeaders(500, -1)
                }
            }
        }
        driver.start()
        try {
            val local = Path.of("apps/verifier/test/backend.smoke.ts")
            val script = if (Files.isRegularFile(local)) local else Path.of("/workspace").resolve(local)
            val process = ProcessBuilder("node", "--test", script.toString()).inheritIO().apply {
                environment()["BGOW_VERIFIER_SMOKE_SERVICE"] = "http://127.0.0.1:${portal.port}"
                environment()["BGOW_VERIFIER_SMOKE_DRIVER"] = "http://127.0.0.1:${driver.address.port}"
                environment()["BGOW_VERIFIER_SMOKE_TOKEN"] = token
                environment()["BGOW_VERIFIER_SMOKE_NOW"] = clock.instant().toString()
            }.start()
            try {
                check(process.waitFor(30, TimeUnit.SECONDS)) { "portal smoke exceeded its test budget" }
                check(process.exitValue() == 0) { "portal smoke failed" }
            } finally {
                if (process.isAlive) process.destroyForcibly()
            }
        } finally {
            driver.stop(0)
            portal.close()
            backend.close()
            Files.list(directory).use { entries -> entries.forEach { Files.delete(it) } }
            Files.delete(directory)
        }
    }

    fun backend(): PresentationBackend {
        val optional = if (progressing) optionalInteractiveLanes() else null
        return PresentationBackend(
            RUN,
            clock,
            builder,
            optional?.first ?: registry,
            validator,
            fullLanes = optional?.second,
            stateDirectory = stateDirectory,
        )
    }

    private fun optionalInteractiveLanes(): Pair<RpRegistryProjection, FullPresentationLanes>? {
        val enabled = configuredPortalUseCases()
        val wantMdl = "RP-SYN-CAR-RENTAL-MDL" in enabled
        val wantEhic = "RP-SYN-EU-HEALTH-EHIC" in enabled
        if (!wantMdl && !wantEhic) return null
        val at = clock.instant()
        val rootKey = entropy.p256KeyPair()
        val root = certificate("Synthetic Demo RP CA", "Synthetic Demo RP CA", rootKey, rootKey, true, 50, at).encoded
        fun demoActor(
            rpId: String,
            namespace: String,
            purpose: String,
            origin: String,
            serial: Long,
            claims: Set<String>,
        ): Pair<ProjectionBinding, OnlineRequestBuilder> {
            val key = entropy.p256KeyPair()
            val leaf = certificate("Synthetic Demo RP CA", rpId, key, rootKey, false, serial, at).encoded
            val keyId = "$namespace-signer.${b64Url(sha256(key.public.encoded))}"
            val binding = ProjectionBinding(
                rpId,
                "urn:bgow:synthetic:service:$namespace",
                "$rpId-v1",
                purpose,
                "$rpId-policy-v1",
                claims,
                sha256Hex(leaf),
                sha256Hex(key.public.encoded),
                FullRpScope(origin, origin, keyId),
            )
            val credentials = OnlineRequestCredentials(
                leaf,
                listOf(leaf),
                root,
                LocalEs256Signer.fromPkcs8(key.private.encoded, key.public),
                binding,
            )
            val actorBuilder = OnlineRequestBuilder(clock, entropy, credentials, ByteArray(20) { 1 }) { id, nonce ->
                val pair = entropy.p256KeyPair()
                val public = requireP256(pair.public)
                object : OnlineResponseAgreement {
                    override val keyId = id
                    override val x = b64Url(fixedUnsigned(public.w.affineX))
                    override val y = b64Url(fixedUnsigned(public.w.affineY))
                    override fun decrypt(compact: ByteArray) = ResponseEncryption.decrypt(compact, keyId, nonce, pair.private.encoded)
                    override fun discard() { runCatching { pair.private.destroy() } }
                }
            }
            return binding to actorBuilder
        }
        val mdlActor = if (wantMdl) demoActor(
            "rp-syn-car-rental-mdl",
            "car-rental-mdl-request",
            "SYNTHETIC_MDL_CAR_RENTAL",
            "https://car-rental.rp.bg-open-wallet.test",
            51,
            setOf("driving_privileges", "document_number", "expiry_date"),
        ) else null
        val ehicActor = if (wantEhic) demoActor(
            "rp-syn-eu-health-ehic",
            "eu-health-ehic-request",
            "SYNTHETIC_EHIC_HEALTH",
            "https://eu-health.rp.bg-open-wallet.test",
            52,
            setOf("personal_administrative_number", "document_number", "authentic_source", "ending_date"),
        ) else null
        val bindings = listOfNotNull(mdlActor?.first, ehicActor?.first).associateBy { it.rpId }
        val combinedRegistry = RpRegistryProjection { runId, rpId ->
            bindings[rpId]?.takeIf { runId == RUN } ?: registry.registeredBinding(runId, rpId)
        }
        val fullVerifier = FullSdJwtVerifier(clock, object : FullCredentialTrust {
            override fun issuer(type: FullCredentialType, now: Instant): FullIssuerBinding? = null
            override fun status(type: FullCredentialType, referenceUri: String, index: Int, now: Instant) = LocalStatus.UNKNOWN
        })
        val failClosed = OnlinePresentationValidation { _, _ ->
            VerifiedPresentation(ValidationObservation.UNSUPPORTED_FORMAT, setOf("UNSUPPORTED_FORMAT"))
        }
        return combinedRegistry to FullPresentationLanes(
            combinedRegistry,
            fullVerifier,
            mdlSigner = mdlActor?.second,
            mdlValidator = if (wantMdl) failClosed else null,
            ehicSigner = ehicActor?.second,
            ehicValidator = if (wantEhic) failClosed else null,
        )
    }

    fun serve() {
        Executors.newSingleThreadScheduledExecutor().use { publisher ->
            if (progressing) publisher.scheduleWithFixedDelay(registry::refreshIfDue, 60, 60, TimeUnit.SECONDS)
            backend().use { backend ->
                server(backend).use { portal ->
                    val shutdown = Thread { try { portal.close() } finally { backend.close() } }
                    Runtime.getRuntime().addShutdownHook(shutdown)
                    try {
                        println("PORTAL_FIXTURE ${portal.port}")
                        for (command in generateSequence(::readlnOrNull)) {
                            val (operation, id, mode) = command.split(' ')
                            check(operation == "result")
                            val artifact = backend.fetch(id)
                            check(artifact.status == 200)
                            backend.submit(id, walletResponse(artifact.body, mode, clock.instant(), issuer, issuerCert))
                            println("PORTAL_FIXTURE_OK $command")
                        }
                    } finally {
                        runCatching { Runtime.getRuntime().removeShutdownHook(shutdown) }
                    }
                }
            }
            publisher.shutdownNow()
        }
    }
}

private class LoopbackRegistry(
    private val clock: Clock,
    private val binding: ProjectionBinding,
    private val signer: KeyPair,
    private val progressing: Boolean,
) : RpRegistryProjection {
    private val reader = SignedRpRegistryProjection(RUN, clock, signer.public)
    private var status = "REGISTERED"
    private var sequence = -1L
    private var digest = "0".repeat(64)
    private var nextRefresh = Instant.MIN
    private val genesis = publish(clock.instant())

    private fun publish(now: Instant): ByteArray {
        val projection = registryProjection(binding, signer, now, status, sequence + 1, digest)
        reader.accept(listOf(projection))
        sequence++
        digest = sha256Hex(projection)
        nextRefresh = now.plusSeconds(CRL_SECONDS - REFRESH_LEAD_SECONDS)
        return projection
    }

    @Synchronized
    fun refreshIfDue() {
        val now = clock.instant()
        if (progressing && !now.isBefore(nextRefresh)) publish(now)
    }

    @Synchronized
    override fun registeredBinding(runId: String, rpId: String): ProjectionBinding? {
        refreshIfDue()
        return reader.registeredBinding(runId, rpId)
    }

    @Synchronized
    fun suspend() {
        status = "SUSPENDED"
        publish(clock.instant())
        check(runCatching { reader.accept(listOf(genesis)) }.isFailure)
    }
}

internal fun portalLoopbackSmoke() = LoopbackFixture(MutableClock(START)).runNodeSuite()

internal fun portalLoopbackRefreshesRegistry() {
    val clock = MutableClock(START)
    val fixture = LoopbackFixture(clock, progressing = true)
    fixture.backend().use { backend ->
        withVerifierBff(backend) { client ->
            clock.advance(CRL_SECONDS + 1)
            val session = client.session()
            val started = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session)
            check(started.statusCode() == 201)
            val id = started.json().text("requestId")
            val jar = client.request("/oid4vp/request/$id", "GET")
            check(jar.statusCode() == 200)
            val response = walletResponse(jar.body(), "valid", clock.instant(), fixture.issuer, fixture.issuerCert)
            val posted = client.request("/oid4vp/response/$id", "POST", "response=${response.toString(US_ASCII)}",
                contentType = "application/x-www-form-urlencoded")
            check(posted.statusCode() == 200)
            val result = client.request("$PORTAL_REQUESTS/$id", "GET", session = session).json()
            check(result["state"] == "VALID" && result["claims"] == CLAIMS)
            fixture.registry.suspend()
            clock.advance(CRL_SECONDS + 1)
            val rejected = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, client.session())
            check(rejected.statusCode() == 403 && rejected.json()["state"] == "RP_REVOKED")
        }
    }
}

fun main(args: Array<String>) {
    if (args.size == 3) {
        val directory = Path.of(args[1])
        val now = Instant.parse(args[2])
        return when (args[0]) {
            "--restart-fixture" -> LoopbackFixture(MutableClock(now), stateDirectory = directory).serve()
            "--sweep-once" -> PortalStateFile.sweepExpired(directory, RUN, now)
            else -> error("Unexpected fixture operation")
        }
    }
    val progressing = args.contentEquals(arrayOf("--interactive"))
    require(args.isEmpty() || progressing)
    val clock = if (progressing) Clock.systemUTC() else MutableClock(Clock.systemUTC().instant())
    val directory = System.getenv("BGOW_VERIFIER_PORTAL_STATE_DIR")?.let(Path::of)
    LoopbackFixture(clock, progressing, directory).serve()
}

private fun fixtureRpEntry(at: Instant, entropy: Entropy): KeyStore.PrivateKeyEntry {
    val root = entropy.p256KeyPair()
    val leaf = entropy.p256KeyPair()
    val trustRoot = certificate("Synthetic RP CA", "Synthetic RP CA", root, root, true, 3, at)
    val accessLeaf = certificate("Synthetic RP CA", "Synthetic RP", leaf, root, false, 4, at)
    return KeyStore.PrivateKeyEntry(leaf.private, arrayOf(accessLeaf, trustRoot))
}

private fun fixtureRpAccess(directory: Path, at: Instant, entropy: Entropy): OnlineRequestCredentials {
    val permissions = PosixFilePermissions.fromString("rwx------")
    Files.createDirectories(directory, PosixFilePermissions.asFileAttribute(permissions))
    require(Files.isDirectory(directory, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(directory, NOFOLLOW_LINKS) == permissions)
    val file = directory.resolve("rp-access-$RUN.p12")
    val filePermissions = PosixFilePermissions.fromString("rw-------")
    if (Files.notExists(file, NOFOLLOW_LINKS)) {
        val password = charArrayOf()
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null, password)
            setEntry("rp-access", fixtureRpEntry(at, entropy), KeyStore.PasswordProtection(password))
        }
        val temp = Files.createTempFile(directory, "rp-access-", ".tmp", PosixFilePermissions.asFileAttribute(filePermissions))
        try {
            Files.newOutputStream(temp).use { store.store(it, password) }
            try {
                Files.createLink(file, temp)
            } catch (_: FileAlreadyExistsException) {
                // A concurrent startup already published the run credential.
            }
        } finally {
            Files.deleteIfExists(temp)
        }
    }
    require(Files.isRegularFile(file, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(file, NOFOLLOW_LINKS) == filePermissions)
    return loadSyntheticPidRpAccess(file)
}

internal fun resultExpiryGovernedByResultTtl() {
    val clock = MutableClock(START)
    val entropy = SystemEntropy()
    val access = verifierCredentials()
    val issuerRoot = entropy.p256KeyPair()
    val issuer = entropy.p256KeyPair()
    val rootCert = certificate("PID root", "PID root", issuerRoot, issuerRoot, true, 25)
    val issuerCert = certificate("PID root", "PID issuer", issuer, issuerRoot, false, 26)
    val registryKey = entropy.p256KeyPair()
    val registry = SignedRpRegistryProjection(RUN, clock, registryKey.public)
    registry.accept(listOf(registryProjection(access.projection, registryKey, START, "REGISTERED")))
    val backend = PresentationBackend(
        RUN,
        clock,
        OnlineRequestBuilder(clock, entropy, access, ByteArray(20) { 2 }),
        registry,
        ValidatedPidPresentation(
            clock,
            rootCert.encoded,
            PidStatusProjection { _, index, _ -> if (index == 9) LocalStatus.VALID else LocalStatus.UNKNOWN },
            ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(issuer.public.encoded))),
        ),
    )

    withVerifierBff(backend, listOf("127.0.0.0/24")) { client ->
        val session = client.session()
        fun start(): String {
            val reply = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session)
            check(reply.statusCode() == 201)
            return reply.json().getValue("requestId") as String
        }
        val unsubmittedId = start()
        val pollableResultId = start()
        val expiringResultId = start()

        // Submit responses for pollableResultId and expiringResultId at t=10s (result.expiresAt = t + 910s)
        clock.advance(10)
        for (id in listOf(pollableResultId, expiringResultId)) {
            val jar = backend.fetch(id).body
            backend.submit(id, walletResponse(jar, "valid", clock.instant(), issuer, issuerCert))
        }

        // Advance to t=350s (past 300s request.expiresAt, well before 900s session & 910s result.expiresAt)
        clock.advance(340)
        backend.purgeExpired()

        // 1. Unsubmitted request expired at 300s with REQUEST_EXPIRED (410)
        val expiredPending = client.request("$PORTAL_REQUESTS/$unsubmittedId", "GET", session = session)
        check(expiredPending.statusCode() == 410 && expiredPending.json()["state"] == "EXPIRED") {
            "expected 410 EXPIRED for unsubmitted request, got ${expiredPending.statusCode()} ${expiredPending.body().decodeToString()}"
        }

        // 2. Committed result survives 300s and is pollable via VerifierPortalBff at t=350s!
        val delivered = client.request("$PORTAL_REQUESTS/$pollableResultId", "GET", session = session)
        check(delivered.statusCode() == 200 && delivered.json()["state"] == "VALID") {
            "expected 200 VALID after 300s within 900s result TTL, got ${delivered.statusCode()} ${delivered.body().decodeToString()}"
        }
        // 2b. Subsequent takeResult on the delivered request preserves RESULT_ALREADY_DELIVERED (not REQUEST_NOT_FOUND)
        val duplicateTake = runCatching { backend.takeResult(pollableResultId) }.exceptionOrNull()
        check(duplicateTake is VerifierRefusal && duplicateTake.code == RefusalCode.RESULT_ALREADY_DELIVERED) {
            "expected RESULT_ALREADY_DELIVERED on second takeResult after 300s, got $duplicateTake"
        }

        // 3. Direct backend takeResult on expiringResultId after 910s fails with RESULT_EXPIRED (not REQUEST_EXPIRED)
        clock.advance(560) // now t=910s == result.expiresAt
        val failure = runCatching { backend.takeResult(expiringResultId) }.exceptionOrNull()
        check(failure is VerifierRefusal && failure.code == RefusalCode.RESULT_EXPIRED) {
            "expected RESULT_EXPIRED at 900s result TTL, got $failure"
        }

        // 4. Advance past request.expiresAt + REPLAY_TTL_SECONDS (300 + 86_400 = 86_700s), still before
        //    result.expiresAt + REPLAY_TTL_SECONDS (910 + 86_400 = 87_310s): deliveredResultExpiry keeps
        //    pollableResultId as RESULT_ALREADY_DELIVERED instead of falling back to REQUEST_NOT_FOUND.
        clock.advance(85_900) // now t=86_810s (in (86_700, 87_310))
        backend.purgeExpired()
        val postRequestWindowTake = runCatching { backend.takeResult(pollableResultId) }.exceptionOrNull()
        check(postRequestWindowTake is VerifierRefusal && postRequestWindowTake.code == RefusalCode.RESULT_ALREADY_DELIVERED) {
            "expected RESULT_ALREADY_DELIVERED past request.expiresAt + REPLAY_TTL_SECONDS, got $postRequestWindowTake"
        }
    }
}

internal fun verifierBffPid() {
    val clock = MutableClock(START)
    val entropy = SystemEntropy()
    val access = verifierCredentials()
    val issuerRoot = entropy.p256KeyPair()
    val issuer = entropy.p256KeyPair()
    val rootCert = certificate("PID root", "PID root", issuerRoot, issuerRoot, true, 15)
    val issuerCert = certificate("PID root", "PID issuer", issuer, issuerRoot, false, 16)
    val registryKey = entropy.p256KeyPair()
    val registry = SignedRpRegistryProjection(RUN, clock, registryKey.public)
    val genesis = registryProjection(access.projection, registryKey, START, "REGISTERED")
    registry.accept(listOf(genesis))
    val backend = PresentationBackend(
        RUN,
        clock,
        OnlineRequestBuilder(clock, entropy, access, ByteArray(20)),
        registry,
        ValidatedPidPresentation(
            clock,
            rootCert.encoded,
            PidStatusProjection { _, index, _ -> if (index == 9) LocalStatus.VALID else LocalStatus.UNKNOWN },
            ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(issuer.public.encoded))),
        ),
    )

    withVerifierBff(backend, listOf("127.0.0.0/24")) { client ->
        val session = client.session()
        val anonymous = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE)
        check(anonymous.statusCode() == 401)
        val noCsrf = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session, csrf = null)
        check(noCsrf.statusCode() == 403 && noCsrf.json()["error"] == "CSRF_REJECTED")
        val crossOrigin = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session,
            origin = "https://other.test", forwardedHost = "verifier.bg-open-wallet.test")
        check(crossOrigin.statusCode() == 403 && crossOrigin.json()["error"] == "ORIGIN_REJECTED")
        val duplicateForward = client.request(PORTAL_SESSION, "POST", forwardedAddress = "192.0.2.2, 127.0.0.1")
        check(duplicateForward.statusCode() == 400)
        check(client.request(PORTAL_SESSION, "POST", forwardedProto = "http").statusCode() == 400)
        for (injected in listOf(
            """{"useCaseId":"RP-SYN-EGOV-LOGIN","state":"VALID"}""",
            """{"useCaseId":"RP-SYN-EGOV-LOGIN","requestedClaims":["family_name"]}""",
            """{"useCaseId":"RP-SYN-EGOV-LOGIN","claims":{"member":true}}""",
        )) {
            check(client.request(PORTAL_REQUESTS, "POST", injected, session).statusCode() == 400)
        }
        check(client.request(PORTAL_REQUESTS, "POST", AGE_USE_CASE, session).json()["state"] == "UNSUPPORTED")

        fun start(): String {
            val reply = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session)
            check(reply.statusCode() == 201 && reply.json()["state"] == "PENDING")
            check((reply.json()["engagement"] as String).startsWith("openid4vp://?"))
            return reply.json().getValue("requestId") as String
        }

        val id = start()
        val other = client.session()
        check(client.request("$PORTAL_REQUESTS/$id", "GET", session = other).statusCode() == 404)
        check(client.request("$PORTAL_REQUESTS/$id", "GET", session = session, csrf = null).statusCode() == 403)
        check(client.request("$PORTAL_REQUESTS/$id/cancel", "POST", session = session, csrf = null).statusCode() == 403)
        check(client.request("$PORTAL_REQUESTS/$id", "GET", session = session).json()["state"] == "PENDING")
        check(client.request("$PORTAL_REQUESTS/$id/cancel", "POST", session = session).statusCode() == 204)
        check(backend.fetch(id).status == 410)

        for ((mode, expected) in mapOf("valid" to "VALID", "invalid" to "INVALID", "unknown" to "INDETERMINATE")) {
            val requestId = start()
            val fetched = client.request("/oid4vp/request/$requestId", "GET")
            check(fetched.statusCode() == 200)
            val encrypted = walletResponse(fetched.body(), mode, clock.instant(), issuer, issuerCert).toString(US_ASCII)
            val submitted = client.request("/oid4vp/response/$requestId", "POST", "response=$encrypted",
                contentType = "application/x-www-form-urlencoded")
            check(submitted.statusCode() == 200)
            val resultPath = "$PORTAL_REQUESTS/$requestId"
            val result = client.request(resultPath, "GET", session = session).json()
            check(result["state"] == expected)
            check(result["claims"] == if (expected == "VALID") CLAIMS else emptyMap<String, String>())
            check(client.request(resultPath, "GET", session = session).statusCode() == 409)
        }

        val expires = start()
        clock.advance(301)
        check(client.request("$PORTAL_REQUESTS/$expires", "GET", session = session).json()["state"] == "EXPIRED")
        val revoked = start()
        registry.accept(listOf(registryProjection(access.projection, registryKey, clock.instant(), "SUSPENDED", 1, sha256Hex(genesis))))
        check(client.request("$PORTAL_REQUESTS/$revoked", "GET", session = session).json()["state"] == "RP_REVOKED")
        check(client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session).json()["state"] == "RP_REVOKED")
        check(client.request("/", "GET").statusCode() == 404)
    }

    withVerifierBff(backend, emptyList()) { client ->
        val spoof = client.request(PORTAL_SESSION, "POST")
        check(spoof.statusCode() == 403 && spoof.json()["error"] == "HOST_REJECTED")
    }
    val sources = PortalSessions(ByteArray(32))
    val now = clock.instant()
    fun addSession(address: String, index: Int) {
        val (digest, aggregates) = checkNotNull(sources.admitSource(address, now))
        sources.sessions[index.toString()] = PortalSessions.Session("https://verifier.bg-open-wallet.test",
            digest, "unused", now.plusSeconds(900), aggregateSourceDigests = aggregates)
    }
    repeat(16) { addSession("2001:db8:de:100::${it + 1}", it) }
    check(sources.admitSource("2001:db8:de:100::ff", now) == null)
    repeat(16) { addSession("2001:db8:de:101::${it + 1}", it + 16) }
    check(sources.admitSource("2001:db8:de:102::1", now) == null)
    check(sources.admitSource("2001:db8:de:200::1", now) != null)
    check(sources.admitSource("2001:db8:de:100::ff", now.plusSeconds(61)) != null)
    val proxy = PortalProxy(listOf("2001:db8::/51", "192.0.2.0/25"))
    val fields = mapOf("Host" to listOf("internal"), "X-Forwarded-Host" to listOf("external"),
        "X-Forwarded-For" to listOf("203.0.113.7"))
    check(proxy.client(java.net.InetAddress.ofLiteral("2001:db8::1"), fields::get).address == "203.0.113.7")
    check(proxy.client(java.net.InetAddress.ofLiteral("192.0.2.127"), fields::get).host == "external")
    check(proxy.client(java.net.InetAddress.ofLiteral("192.0.2.128"), fields::get).host == "internal")
}

internal fun certificate(issuer: String, subject: String, public: KeyPair, signing: KeyPair, ca: Boolean, serial: Long, at: Instant = START): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(X500Name("CN=$issuer"), BigInteger.valueOf(serial),
        Date.from(at.minusSeconds(86_400)), Date.from(at.plusSeconds(86_400)), X500Name("CN=$subject"), public.public)
        .addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        .addExtension(Extension.keyUsage, true, org.bouncycastle.asn1.x509.KeyUsage(
            if (ca) org.bouncycastle.asn1.x509.KeyUsage.keyCertSign else org.bouncycastle.asn1.x509.KeyUsage.digitalSignature,
        ))
    return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signing.private)))
}

private fun walletResponse(jar: ByteArray, mode: String, now: Instant, issuer: KeyPair, cert: X509Certificate): ByteArray {
    val request = StrictJson.objectValue(Base64.getUrlDecoder().decode(jar.toString(US_ASCII).split('.')[1]))
    val holder = SystemEntropy().p256KeyPair()
    val public = requireP256(holder.public)
    val jwk = mapOf("kty" to "EC", "crv" to "P-256", "x" to b64Url(fixedUnsigned(public.w.affineX)),
        "y" to b64Url(fixedUnsigned(public.w.affineY)))
    val disclosures = CLAIMS.entries.map { (key, value) -> b64Url(CanonicalJson.bytes(listOf(
        b64Url(SystemEntropy().bytes(16)), key, value,
    ))) }
    val issued = signed(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "kid" to
        "pid-sd-jwt-signer.${b64Url(sha256(issuer.public.encoded))}", "x5c" to listOf(B64_STANDARD.encodeToString(cert.encoded))),
        mapOf("_sd" to disclosures.map { b64Url(sha256(it.toByteArray(US_ASCII))) }.sorted(), "_sd_alg" to "sha-256",
            "cnf" to mapOf("jwk" to jwk), "exp" to now.epochSecond + 3_600, "iat" to now.epochSecond,
            "iss" to "https://pid.bg-open-wallet.test", "nbf" to now.epochSecond,
            "status" to mapOf("status_list" to mapOf("idx" to if (mode == "unknown") 10 else 9, "uri" to LIST_URI)),
            "vct" to "urn:eudi:pid:1"), issuer)
    val disclosed = "$issued~${disclosures.joinToString("~")}~"
    val kb = signed(mapOf("alg" to "ES256", "typ" to "kb+jwt"), mapOf(
        "aud" to request["client_id"], "iat" to now.epochSecond,
        "nonce" to if (mode == "invalid") "nonce-from-a-different-request" else request["nonce"],
        "sd_hash" to b64Url(sha256(disclosed.toByteArray(US_ASCII))),
    ), holder)
    return encryptResponse(jar, CanonicalJson.bytes(mapOf("state" to request["state"],
        "vp_token" to mapOf("pid" to listOf(disclosed + kb)))))
}

internal fun registryProjection(
    binding: ProjectionBinding, signer: KeyPair, now: Instant, status: String, sequence: Long = 0,
    previousDigest: String = "0".repeat(64),
): ByteArray {
    val claims = binding.allowedClaims.sorted()
    val fields = mapOf("rp_id" to binding.rpId, "service_id" to binding.serviceId,
        "service_instance_id" to binding.serviceInstanceId, "intended_use" to binding.intendedUse,
        "policy_version" to binding.policyVersion)
    val accessRef = mapOf(
        "leaf_der_sha256" to binding.leafDerSha256, "leaf_spki_sha256" to binding.leafSpkiSha256,
        "leaf_key_id" to "verifier-request-signer", "issuer_key_id" to "rp-access-ca",
        "crl_distribution_point" to "https://trust.bg-open-wallet.test/rp-access/$RUN/crl.crl",
        "crl_sha256" to "a".repeat(64), "status" to "VALID", "not_before" to now.minusSeconds(60).toString(),
        "not_after" to now.plusSeconds(86_400).toString(), "crl_this_update" to now.toString(),
        "crl_next_update" to now.plusSeconds(CRL_SECONDS).toString(), "binding" to fields + ("allowed_attributes_sha256" to
            sha256Hex(CanonicalJson.bytes(mapOf("domain" to "BGOW_RP_ALLOWED_ATTRIBUTES_V1", "allowed_attributes" to claims)))),
    )
    val decision = mapOf("registry_profile" to "synthetic-rp-registry-v1", "registration_certificate" to "DISABLED",
        "records" to listOf(
            fields + mapOf("use_case_id" to "RP-SYN-EGOV-LOGIN", "status" to status,
                "channel" to "ONLINE_OPENID4VP", "allowed_attributes" to claims, "access_certificate_reference" to accessRef),
            mapOf("rp_id" to "rp-syn-age-check", "use_case_id" to "RP-SYN-AGE-CHECK", "status" to "SUSPENDED"),
        ))
    return signed(mapOf("alg" to "ES256", "kid" to "rp-projection-signer.${b64Url(sha256(signer.public.encoded))}",
        "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"), mapOf(
        "profile_id" to "onboarding-synthetic-v1", "run_id" to RUN, "sequence" to sequence,
        "previous_digest" to previousDigest, "issued_at" to now.toString(), "expires_at" to now.plusSeconds(86_400).toString(),
        "payload_digest" to sha256Hex(CanonicalJson.bytes(decision)), "payload" to decision,
    ), signer).toByteArray(US_ASCII)
}

internal fun signed(header: Map<String, Any?>, payload: Map<String, Any?>, signer: KeyPair): String {
    val input = "${b64Url(CanonicalJson.bytes(header))}.${b64Url(CanonicalJson.bytes(payload))}"
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(signer.private)
        update(input.toByteArray(US_ASCII))
        sign()
    }
    val s = BigInteger(1, signature.copyOfRange(32, 64))
    val order = requireP256(signer.public).params.order
    if (s > order.shiftRight(1)) fixedUnsigned(order - s).copyInto(signature, 32)
    return "$input.${b64Url(signature)}"
}
