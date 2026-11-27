package bg.openwallet.verifier

import bg.openwallet.portal.PortalProxy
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
import java.time.Clock
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.TimeUnit

private const val RUN = "AAAAAAAAAAAAAAAAAAAAAA"
private const val LIST_URI = "https://status.bg-open-wallet.test/pid-sd/loopback"
private val START = Instant.parse("2026-08-22T22:40:00Z")
private val CLAIMS = mapOf("family_name" to "Synthetic", "given_name" to "Person", "personal_administrative_number" to "SYN-0001")

/** The wallet fixture signs a genuine issuer SD-JWT and holder KB-JWT, then encrypts direct_post.jwt. */
private class LoopbackFixture(val clock: Clock) {
    val entropy = SystemEntropy()
    val access = if (clock.instant() == START) verifierCredentials() else demoVerifierCredentials(clock.instant(), entropy)
    val issuerRoot = entropy.p256KeyPair()
    val issuer = entropy.p256KeyPair()
    val rootCert = certificate("PID test root", "PID test root", issuerRoot, issuerRoot, true, 1, clock.instant())
    val issuerCert = certificate("PID test root", "PID test issuer", issuer, issuerRoot, false, 2, clock.instant())
    val registryKey = entropy.p256KeyPair()
    val registry = SignedRpRegistryProjection(RUN, clock, registryKey.public)
    val genesis = registryProjection(access.projection, registryKey, clock.instant(), "REGISTERED")
    init {
        registry.accept(listOf(genesis))
        check(registry.registeredBinding(RUN, access.projection.rpId) == access.projection)
    }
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
                        "/suspend" -> {
                            val suspended = registryProjection(access.projection, registryKey, clock.instant(),
                                "SUSPENDED", 1, sha256Hex(genesis))
                            registry.accept(listOf(suspended))
                            check(runCatching { registry.accept(listOf(genesis)) }.isFailure)
                            "{}".toByteArray(US_ASCII)
                        }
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

    fun serve() {
        PresentationBackend(RUN, clock, builder, registry, validator).use { backend ->
            server(backend).use { portal ->
                println("PORTAL_FIXTURE ${portal.port}")
                for (command in generateSequence(::readlnOrNull)) {
                    val (operation, id, mode) = command.split(' ')
                    check(operation == "result")
                    val artifact = backend.fetch(id)
                    check(artifact.status == 200)
                    backend.submit(id, walletResponse(artifact.body, mode, clock.instant(), issuer, issuerCert))
                    println("PORTAL_FIXTURE_OK $command")
                }
            }
        }
    }
}

internal fun portalLoopbackSmoke() = LoopbackFixture(MutableClock(START)).runNodeSuite()

fun main(args: Array<String>) {
    require(args.isEmpty() || args.contentEquals(arrayOf("--interactive")))
    val clock = if (args.isEmpty()) MutableClock(Clock.systemUTC().instant()) else Clock.systemUTC()
    LoopbackFixture(clock).serve()
}

private fun demoVerifierCredentials(at: Instant, entropy: Entropy): OnlineRequestCredentials {
    val root = entropy.p256KeyPair()
    val leaf = entropy.p256KeyPair()
    val trustRoot = certificate("Synthetic RP CA", "Synthetic RP CA", root, root, true, 3, at).encoded
    val accessLeaf = certificate("Synthetic RP CA", "Synthetic RP", leaf, root, false, 4, at).encoded
    val projection = verifierCredentials().projection.copy(
        leafDerSha256 = sha256Hex(accessLeaf), leafSpkiSha256 = sha256Hex(leaf.public.encoded),
    )
    return OnlineRequestCredentials(accessLeaf, listOf(accessLeaf), trustRoot,
        LocalEs256Signer.fromPkcs8(leaf.private.encoded, leaf.public), projection)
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

private fun registryProjection(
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
        "crl_next_update" to now.plusSeconds(3_600).toString(), "binding" to fields + ("allowed_attributes_sha256" to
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
