package bg.openwallet.verifier

import bg.openwallet.validationservice.LocalStatus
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
internal fun portalLoopbackSmoke() {
    val clock = MutableClock(START)
    val entropy = SystemEntropy()
    val access = verifierCredentials()
    val issuerRoot = entropy.p256KeyPair()
    val issuer = entropy.p256KeyPair()
    val rootCert = certificate("PID test root", "PID test root", issuerRoot, issuerRoot, true, 1)
    val issuerCert = certificate("PID test root", "PID test issuer", issuer, issuerRoot, false, 2)
    val registryKey = entropy.p256KeyPair()
    val registry = SignedRpRegistryProjection(RUN, clock, registryKey.public)
    val genesis = registryProjection(access.projection, registryKey, START, "REGISTERED")
    registry.accept(listOf(genesis))
    check(registry.registeredBinding(RUN, access.projection.rpId) == access.projection)
    val validator = ValidatedPidPresentation(clock, rootCert.encoded, PidStatusProjection { uri, index, _ ->
        if (uri == LIST_URI && index == 9) LocalStatus.VALID else LocalStatus.UNKNOWN
    })
    val token = b64Url(entropy.bytes(32))
    val address = InetSocketAddress("127.0.0.1", 0)
    val builder = OnlineRequestBuilder(clock, entropy, access, ByteArray(20) { 1 })
    val backend = PresentationBackend(RUN, clock, builder, registry, validator)
    VerifierHttpServer(address, backend, token).use { service ->
        val driver = HttpServer.create(address, 4)
        val suspended = registryProjection(access.projection, registryKey, START, "SUSPENDED", 1, sha256Hex(genesis))
        driver.createContext("/") { exchange ->
            exchange.use {
                try {
                    check(exchange.requestMethod == "POST")
                    val value = when (exchange.requestURI.path) {
                        "/wallet" -> {
                            val body = StrictJson.objectValue(exchange.requestBody.readNBytes(65_536))
                            val jar = (body["jar"] as String).toByteArray(US_ASCII)
                            val mode = body["mode"] as String
                            walletResponse(jar, mode, clock.instant(), issuer, issuerCert)
                        }
                        "/advance" -> { clock.advance(301); "{}".toByteArray(US_ASCII) }
                        "/suspend" -> {
                            registry.accept(listOf(suspended))
                            check(runCatching { registry.accept(listOf(genesis)) }.isFailure)
                            "{}".toByteArray(US_ASCII)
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
        service.start()
        driver.start()
        try {
            val local = Path.of("apps/verifier/test/backend.smoke.ts")
            val script = if (Files.isRegularFile(local)) local else Path.of("/workspace").resolve(local)
            val process = ProcessBuilder("node", "--test", script.toString()).inheritIO().apply {
                environment()["BGOW_VERIFIER_SMOKE_SERVICE"] = "http://127.0.0.1:${service.port}"
                environment()["BGOW_VERIFIER_SMOKE_DRIVER"] = "http://127.0.0.1:${driver.address.port}"
                environment()["BGOW_VERIFIER_SMOKE_TOKEN"] = token
                environment()["BGOW_VERIFIER_SMOKE_NOW"] = START.toString()
            }.start()
            try {
                check(process.waitFor(30, TimeUnit.SECONDS)) { "portal smoke exceeded its test budget" }
                check(process.exitValue() == 0) { "portal smoke failed" }
            } finally {
                if (process.isAlive) process.destroyForcibly()
            }
        } finally { driver.stop(0) }
    }
}

internal fun certificate(issuer: String, subject: String, public: KeyPair, signing: KeyPair, ca: Boolean, serial: Long): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(X500Name("CN=$issuer"), BigInteger.valueOf(serial),
        Date.from(START.minusSeconds(86_400)), Date.from(START.plusSeconds(86_400)), X500Name("CN=$subject"), public.public)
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
