package bg.openwallet.integration.devicesigning

import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import tools.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Date

/** NON_LIVE_CONTRACT_ONLY. The broker double and private key exist exclusively in test code. */
internal fun testSigningAuthority(
    runId: String,
    start: Instant,
    teardown: Instant,
    earlyRenewalAt: Instant? = null,
): SyntheticSigningAuthority {
    val (binding, der, broker) = testRoot(runId, start, teardown)
    return SyntheticSigningAuthority(binding, der, broker, earlyRenewalAt)
}

internal data class TestSigningRoot(
    val binding: DeviceSigningRootBinding,
    val der: ByteArray,
    val broker: DeviceSigningBrokerHandle,
    val privateKey: java.security.PrivateKey,
)

internal fun testRoot(runId: String, start: Instant, teardown: Instant, pathLength: Int = 0): TestSigningRoot {
    val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val name = X500Name("CN=synthetic-signing-ca-v1")
    val der = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(start),
        Date.from(teardown.plus(Duration.ofDays(31))), name, key.public)
        .addExtension(Extension.basicConstraints, true, BasicConstraints(pathLength))
        .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private)).encoded
    val digest = sha256Hex(der)
    val broker = object : DeviceSigningBrokerHandle {
        override fun publicKeySpki(): ByteArray = key.public.encoded
        override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(tbsDer)
            sign()
        }
    }
    return TestSigningRoot(DeviceSigningRootBinding(runId, start, teardown, digest, digest), der, broker, key.private)
}

internal fun checkRootRefusals(runId: String, start: Instant, assertThat: (Boolean, String) -> Unit) {
    val end = start.plus(Duration.ofDays(2))
    val (binding, der, broker) = testRoot(runId, start, end)
    val (_, _, foreignBroker) = testRoot(runId, start, end)
    val (wrongPathBinding, wrongPathDer, wrongPathBroker) = testRoot(runId, start, end, pathLength = 1)
    for (test in listOf(
        Triple(binding.copy(projectionRootSha256 = "0".repeat(64)), der, broker),
        Triple(binding, der, foreignBroker),
        Triple(binding.copy(teardown = end.plusSeconds(1)), der, broker),
        Triple(binding, der + 0.toByte(), broker),
        Triple(wrongPathBinding, wrongPathDer, wrongPathBroker),
    )) {
        val failure = runCatching { SyntheticSigningAuthority(test.first, test.second, test.third) }.exceptionOrNull()
        assertThat(failure?.message == "SIGNING_CA_TEST_ROOT_ESCAPE", "rejects mismatched root binding or profile")
    }
}

internal fun exerciseSigningHttp(
    authority: SyntheticSigningAuthority,
    now: Instant,
    assertThat: (Boolean, String) -> Unit,
) {
    val json = ObjectMapper()
    val clock = object : Clock() {
        var time = now
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: java.time.ZoneId) = Clock.fixed(time, zone)
        override fun instant() = time
    }
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.createContext("/device-signing/", DeviceSigningHttpHandler(authority, clock))
    server.start()
    try {
        HttpClient.newHttpClient().use { client ->
            val base = "http://127.0.0.1:${server.address.port}/device-signing"
            fun call(operation: String, fields: Map<String, String>? = null, run: String = authority.runId): HttpResponse<ByteArray> {
                val request = HttpRequest.newBuilder(URI("$base/$run/$operation")).timeout(Duration.ofSeconds(4))
                if (fields != null) request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(
                    jcsObject(*fields.map { it.key to jcsString(it.value) }.toTypedArray()),
                ))
                return client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray())
            }
            fun error(response: HttpResponse<ByteArray>, status: Int, code: String) {
                assertThat(response.statusCode() == status && json.readTree(response.body())["code"].asString() == code, code)
            }
            val factory = CertificateFactory.getInstance("X.509")
            val run = mapOf("run_id" to authority.runId, "profile_id" to DeviceSigningCanon.SIGNING_PROFILE_ID)
            val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            fun csrFor(pair: KeyPair, signer: KeyPair = pair) = JcaPKCS10CertificationRequestBuilder(X500Name(""), pair.public)
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private)).encoded
            val csr = csrFor(key)
            fun requestId(label: String) = b64Url(sha256(label.toByteArray()).copyOf(16))
            val requestId = requestId("http-issuance")
            val challengeFields = run + mapOf("request_id" to requestId, "csr_sha256" to sha256Hex(csr))
            fun issueFields(csrDer: ByteArray, id: String, targetKey: KeyPair = key, proofKey: KeyPair = targetKey): Map<String, String> {
                val challenge = call("challenge", run + mapOf("request_id" to id, "csr_sha256" to sha256Hex(csrDer)))
                check(challenge.statusCode() == 200)
                val nonce = json.readTree(challenge.body())["challenge"].asString()
                return run + mapOf("request_id" to id, "csr_der" to b64Url(csrDer), "challenge" to nonce,
                    "target_spki_digest" to sha256Hex(targetKey.public.encoded),
                    "compact_target_key_jws" to challengeProof(targetKey, proofKey, authority.runId, id, nonce, csrDer))
            }
            error(call("challenge", challengeFields + ("run_id" to "foreign")), 404, "SIGNING_CA_BINDING_CONFLICT")
            error(call("challenge", challengeFields, "foreign"), 404, "SIGNING_CA_BINDING_CONFLICT")
            error(call("challenge", challengeFields + ("profile_id" to "foreign")), 400, "SIGNING_CA_BINDING_CONFLICT")
            error(call("challenge", challengeFields + ("qualified" to "true")), 400, "SIGNING_CA_QC_OR_PRODUCTION_CLAIM")
            clock.time = now.minusSeconds(1)
            error(call("challenge", challengeFields), 400, "SIGNING_CA_BINDING_CONFLICT")
            clock.time = now
            error(call("challenge", challengeFields + ("request_id" to "bad-length")), 400, "SIGNING_CA_BINDING_CONFLICT")
            val challengeResponse = call("challenge", challengeFields)
            assertThat(challengeResponse.statusCode() == 200, "challenge HTTP success")
            val challenge = json.readTree(challengeResponse.body())
            val value = challenge["challenge"].asString()
            assertThat(decodeB64Url(value, "challenge").size == 32 &&
                Duration.between(Instant.parse(challenge["issued_at"].asString()), Instant.parse(challenge["expires_at"].asString())) ==
                    Duration.ofMinutes(5), "256-bit challenge with five-minute TTL")
            val issue = issueFields(csr, requestId)
            assertThat(issue["challenge"] == value, "repeat challenge preserves its binding")
            val foreign = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            error(call("issue", issueFields(csr + 0.toByte(), requestId("bad-csr"))), 400, "SIGNING_CA_CSR_NONCANONICAL")
            error(call("issue", issueFields(csrFor(key, foreign), requestId("bad-csr-pop"))), 400, "SIGNING_CA_POP_FAILED")
            error(call("issue", issueFields(csr, requestId("bad-pop"), proofKey = foreign)), 400, "SIGNING_CA_POP_FAILED")
            error(call("issue", issue + ("target_spki_digest" to sha256Hex(foreign.public.encoded))), 400, "SIGNING_CA_SPKI_MISMATCH")
            val response = call("issue", issue)
            assertThat(response.statusCode() == 200 && response.body().contentEquals(call("issue", issue).body()),
                "HTTP same-binding idempotency")
            error(call("issue", issue + ("request_id" to requestId("another-request"))), 409, "SIGNING_CA_BINDING_CONFLICT")
            error(call("issue", issue + ("compact_target_key_jws" to "invalid")), 400, "SIGNING_CA_POP_FAILED")
            val issued = json.readTree(response.body())
            val leaf = factory.generateCertificate(decodeB64Url(issued["leaf_der"].asString(), "leaf").inputStream()) as X509Certificate
            val root = factory.generateCertificate(decodeB64Url(issued["chain"][0].asString(), "root").inputStream()) as X509Certificate
            val params = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
                isRevocationEnabled = false
                date = Date.from(now)
            }
            CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(listOf(leaf)), params)
            assertThat(root.encoded.contentEquals(authority.rootCertificate.encoded) && leaf.publicKey.encoded.contentEquals(key.public.encoded) &&
                leaf.serialNumber.signum() > 0 && leaf.serialNumber.bitLength() <= 128,
                "JDK PKIX oracle and pinned root")
            val crlPath = "https://trust.bg-open-wallet.test/device-signing/${authority.runId}/crl.crl"
            assertThat(leaf.getExtensionValue("2.5.29.31").toString(Charsets.ISO_8859_1).contains(crlPath), "canonical CRL DP")
            val firstCrl = call("crl.crl")
            assertThat(firstCrl.statusCode() == 200 && firstCrl.headers().firstValue("content-type").orElse("") == "application/pkix-crl",
                "HTTP publishes CRL v2")
            val revoke = run + ("revocation_handle" to issued["revocation_handle"].asString())
            val renewal = issueFields(csrFor(foreign), requestId("covered-renewal"), foreign) + revoke
            error(call("renew", renewal), 400, "SIGNING_CA_BINDING_CONFLICT")
            clock.time = now.plusSeconds(30)
            val renewalResponse = call("renew", renewal)
            assertThat(renewalResponse.statusCode() == 200 && renewalResponse.body().contentEquals(call("renew", renewal).body()),
                "explicit early renewal is byte-idempotent")
            val renewalBody = json.readTree(renewalResponse.body())
            val successor = factory.generateCertificate(decodeB64Url(renewalBody["leaf_der"].asString(), "leaf").inputStream()) as X509Certificate
            assertThat(successor.publicKey.encoded.contentEquals(foreign.public.encoded) &&
                successor.serialNumber != leaf.serialNumber &&
                successor.notAfter.toInstant() == now.plus(Duration.ofDays(2)), "renewal has a fresh key, fresh serial and teardown cap")
            val secondRenewal = issueFields(csrFor(foreign), requestId("second-renewal"), foreign) + revoke
            error(call("renew", secondRenewal), 400, "SIGNING_CA_BINDING_CONFLICT")
            assertThat(call("revoke", revoke).statusCode() == 200 && call("revoke", revoke).statusCode() == 200, "idempotent revocation")
            val crl = factory.generateCRL(call("crl.crl").body().inputStream()) as X509CRL
            crl.verify(root.publicKey)
            assertThat(crl.version == 2 && crl.getExtensionValue("2.5.29.20") != null &&
                crl.revokedCertificates.map { it.serialNumber } == listOf(leaf.serialNumber) &&
                Duration.between(crl.thisUpdate.toInstant(), crl.nextUpdate.toInstant()) == Duration.ofHours(1),
                "JDK CRL oracle confirms exact revoked serial and 60-minute window")
            val newFields = challengeFields + ("request_id" to requestId("expired-challenge"))
            val stale = json.readTree(call("challenge", newFields).body())["challenge"].asString()
            clock.time = clock.time.plusSeconds(300)
            error(call("issue", issue + mapOf("request_id" to requestId("expired-challenge"), "challenge" to stale)),
                400, "SIGNING_CA_CHALLENGE_REPLAY")
            clock.time = now.plus(Duration.ofDays(2))
            error(call("challenge", newFields), 400, "SIGNING_CA_BINDING_CONFLICT")
            error(call("crl.crl"), 400, "SIGNING_CA_STATUS_STALE")
        }
    } finally {
        server.stop(0)
    }
}

internal fun checkSigningRestart(runId: String, start: Instant, assertThat: (Boolean, String) -> Unit) {
    val directory = Files.createTempDirectory("signing-authority-restart-")
    val state = directory.resolve("authority.state")
    try {
        val (binding, rootDer, broker) = testRoot(runId, start, start.plus(Duration.ofDays(2)))
        fun reopen(at: Instant = start) =
            SyntheticSigningAuthority(binding, rootDer, broker, statePath = state, restoreClock = Clock.fixed(at, ZoneOffset.UTC))
        val original = reopen()
        val factory = CertificateFactory.getInstance("X.509")
        fun parse(bytes: ByteArray) = (factory.generateCRL(bytes.inputStream()) as X509CRL).also {
            it.verify(original.rootCertificate.publicKey)
        }
        fun number(bytes: ByteArray) = org.bouncycastle.asn1.ASN1Integer.getInstance(
            org.bouncycastle.cert.X509CRLHolder(bytes).getExtension(Extension.cRLNumber).parsedValue,
        ).longValueExact()
        fun enrol(): Pair<IssuedSyntheticLeaf, Map<String, String>> {
            val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val csr = JcaPKCS10CertificationRequestBuilder(X500Name(""), key.public)
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private)).encoded
            val id = b64Url(sha256(csr).copyOf(16))
            val challenge = original.challenge(id, sha256Hex(csr), start)
            val proof = challengeProof(key, key, runId, id, challenge.value, csr)
            return original.issue(csr, proof.toByteArray(), challenge, id, start) to
                mapOf("run_id" to runId, "profile_id" to DeviceSigningCanon.SIGNING_PROFILE_ID, "request_id" to id,
                    "challenge" to challenge.value, "csr_der" to b64Url(csr), "target_spki_digest" to sha256Hex(key.public.encoded),
                    "compact_target_key_jws" to proof)
        }

        val initial = original.crl(start)
        val (revoked, _) = enrol()
        val (enrolled, issueRequest) = enrol()
        original.revoke(revoked.revocationHandle, start.plusSeconds(1))
        val before = original.crl(start.plusSeconds(1))
        assertThat(number(before) == number(initial) + 1, "revocation advances the CRL number")
        assertThat(SyntheticSigningAuthority.persistedRoot(state, runId)?.contentEquals(rootDer) == true, "exact CA root restored")

        val recovered = reopen(start.plusSeconds(2))
        fun replay(authority: SyntheticSigningAuthority, at: Instant): HttpResponse<ByteArray> {
            val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
            server.createContext("/device-signing/", DeviceSigningHttpHandler(authority, Clock.fixed(at, ZoneOffset.UTC)))
            server.start()
            try {
                val request = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.address.port}/device-signing/$runId/issue"))
                    .timeout(Duration.ofSeconds(4)).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(jcsObject(*issueRequest.map { it.key to jcsString(it.value) }.toTypedArray())))
                    .build()
                return HttpClient.newHttpClient().use { it.send(request, HttpResponse.BodyHandlers.ofByteArray()) }
            } finally {
                server.stop(0)
            }
        }
        val retry = replay(recovered, start.plusSeconds(301))
        val replayed = ObjectMapper().readTree(retry.body())
        assertThat(retry.statusCode() == 200 &&
            replayed["leaf_der"].asString() == b64Url(enrolled.chain.leafDer) &&
            replayed["revocation_handle"].asString() == enrolled.revocationHandle,
            "lost HTTP issuance response replays its exact leaf DER and revocation handle after restart and challenge expiry")
        val first = recovered.crl(start.plusSeconds(2))
        assertThat(first.contentEquals(before) && parse(first).revokedCertificates.single().serialNumber == revoked.serial,
            "first post-restart CRL preserves its bytes, number and revocation")
        val cappedState = directory.resolve("capped.state")
        val existingSize = Files.size(state).toInt()
        Files.copy(state, cappedState)
        val capped = SyntheticSigningAuthority(
            binding, rootDer, broker, statePath = cappedState,
            restoreClock = Clock.fixed(start.plusSeconds(2), ZoneOffset.UTC),
            maxIssuanceSnapshotBytes = existingSize,
        )
        val overflowKey = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val overflowCsr = JcaPKCS10CertificationRequestBuilder(X500Name(""), overflowKey.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(overflowKey.private)).encoded
        val overflowId = b64Url(sha256(overflowCsr).copyOf(16))
        val overflowChallenge = capped.challenge(overflowId, sha256Hex(overflowCsr), start.plusSeconds(2))
        val overflowProof = challengeProof(overflowKey, overflowKey, runId, overflowId, overflowChallenge.value, overflowCsr)
        val overflowError = runCatching {
            capped.issue(overflowCsr, overflowProof.toByteArray(), overflowChallenge, overflowId, start.plusSeconds(2))
        }.exceptionOrNull()
        assertThat(overflowError is IllegalArgumentException && overflowError.message == "SIGNING_CA_CAPACITY_EXCEEDED",
            "snapshot capacity exhaustion is refused cleanly before replacing state")
        val cappedReplay = replay(capped, start.plusSeconds(301))
        assertThat(cappedReplay.statusCode() == 200, "existing replay remains available after capacity refusal")
        capped.revoke(enrolled.revocationHandle, start.plusSeconds(3))
        assertThat(parse(capped.crl(start.plusSeconds(3))).revokedCertificates.map { it.serialNumber }.toSet() == setOf(revoked.serial, enrolled.serial),
            "revocation and CRL updates still succeed using reserved headroom after issuance capacity refusal")
        Files.deleteIfExists(cappedState)
        recovered.revoke(enrolled.revocationHandle, start.plusSeconds(3))
        val next = recovered.crl(start.plusSeconds(3))
        assertThat(number(next) == number(before) + 1 &&
            parse(next).revokedCertificates.map { it.serialNumber }.toSet() == setOf(revoked.serial, enrolled.serial),
            "restored enrolments can be revoked and advance the signed CRL")
        assertThat(runCatching { SyntheticSigningAuthority.persistedRoot(state, "other-run") }.isFailure,
            "state from another run is refused")
        val expiredAt = start.plus(Duration.ofHours(24))
        val expired = replay(reopen(expiredAt), expiredAt)
        assertThat(expired.statusCode() == 400 && ObjectMapper().readTree(expired.body())["code"].asString() == "SIGNING_CA_CHALLENGE_REPLAY" &&
            DeviceSigningState.read(state)?.get("replays")?.isEmpty == true, "restart removes expired replay records without reviving consumed challenges")
        val corrupt = Files.readAllBytes(state).apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        Files.write(state, corrupt)
        assertThat(runCatching { reopen() }.isFailure, "corrupt state is refused before handler startup")
    } finally {
        Files.deleteIfExists(state)
        Files.deleteIfExists(directory)
    }
}

private fun challengeProof(
    target: KeyPair,
    signer: KeyPair,
    runId: String,
    requestId: String,
    challenge: String,
    csr: ByteArray,
): String {
    val header = jcsObject("alg" to jcsString("ES256"), "kid" to jcsString(b64Url(sha256(target.public.encoded))),
        "typ" to jcsString("application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws"))
    val payload = jcsObject("profile_id" to jcsString(DeviceSigningCanon.SIGNING_PROFILE_ID),
        "run_id" to jcsString(runId), "request_id" to jcsString(requestId), "certificate_challenge" to jcsString(challenge),
        "csr_sha256" to jcsString(sha256Hex(csr)), "domain" to jcsString("BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1"))
    val input = "${b64Url(header)}.${b64Url(payload)}"
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(signer.private)
        update(input.toByteArray(Charsets.US_ASCII))
        sign()
    }
    val s = BigInteger(1, signature.copyOfRange(32, 64))
    val order = (signer.public as ECPublicKey).params.order
    if (s > order.shiftRight(1)) {
        val low = (order - s).toByteArray()
        signature.fill(0, 32)
        low.copyInto(signature, 64 - low.size)
    }
    return "$input.${b64Url(signature)}"
}
