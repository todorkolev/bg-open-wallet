package bg.openwallet.demostack

import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.validationservice.PidSdJwtIssuerTrust
import bg.openwallet.validationservice.ValidationService
import bg.openwallet.verifier.LocalEs256Signer
import bg.openwallet.verifier.OnlineRequestBuilder
import bg.openwallet.verifier.OnlineRequestCredentials
import bg.openwallet.verifier.PidStatusProjection
import bg.openwallet.verifier.PresentationBackend
import bg.openwallet.verifier.ProjectionBinding
import bg.openwallet.verifier.SignedRpRegistryProjection
import bg.openwallet.verifier.SystemEntropy
import bg.openwallet.verifier.ValidatedPidPresentation
import bg.openwallet.verifier.VerifierHttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal fun verifier() {
    val rootKey = keyPair("rp-root")
    val leafKey = p256()
    val root = certificate("Demo RP access CA", "Demo RP access CA", rootKey, rootKey, 10, true)
    val leaf = certificate("Demo e-government RP", "Demo RP access CA", leafKey, rootKey, 11, false)
    val issuerRoot = Files.newInputStream(Path.of("/run/material/pid-iaca.der")).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }
    val rpId = "rp-syn-egov-login"
    val claims = sortedSetOf("family_name", "given_name", "personal_administrative_number")
    val binding = ProjectionBinding(rpId, "urn:bgow:synthetic:service:egov-login", "$rpId-v1",
        "SYNTHETIC_EGOV_ACCOUNT_LOGIN", "$rpId-policy-v1", claims, digest(leaf.encoded), digest(leafKey.public.encoded))
    val credentials = OnlineRequestCredentials(leaf.encoded, listOf(leaf.encoded), root.encoded,
        LocalEs256Signer.fromPkcs8(leafKey.private.encoded, leafKey.public), binding)
    val registryKey = p256()
    val registry = SignedRpRegistryProjection(run, clock, registryKey.public)
    val fields = mapOf("rp_id" to binding.rpId, "service_id" to binding.serviceId, "service_instance_id" to binding.serviceInstanceId,
        "intended_use" to binding.intendedUse, "policy_version" to binding.policyVersion)
    val access = mapOf(
        "leaf_der_sha256" to binding.leafDerSha256, "leaf_spki_sha256" to binding.leafSpkiSha256,
        "leaf_key_id" to "verifier-request-signer", "issuer_key_id" to "rp-access-ca",
        "crl_distribution_point" to "https://trust.bg-open-wallet.test/rp-access/$run/crl.crl",
        "crl_sha256" to digest(root.encoded), "status" to "VALID", "not_before" to now.minusSeconds(60).toString(),
        "not_after" to teardown.toString(), "crl_this_update" to now.toString(), "crl_next_update" to teardown.toString(),
        "binding" to fields + ("allowed_attributes_sha256" to digest(canonical(
            mapOf("domain" to "BGOW_RP_ALLOWED_ATTRIBUTES_V1", "allowed_attributes" to claims),
        ))),
    )
    val decision = mapOf("registry_profile" to "synthetic-rp-registry-v1", "registration_certificate" to "DISABLED",
        "records" to listOf(fields + mapOf("use_case_id" to "RP-SYN-EGOV-LOGIN", "status" to "REGISTERED",
            "channel" to "ONLINE_OPENID4VP", "allowed_attributes" to claims, "access_certificate_reference" to access),
            mapOf("rp_id" to "rp-syn-age-check", "status" to "SUSPENDED")))
    val projection = jws(mapOf("alg" to "ES256", "kid" to kid("rp-projection-signer", registryKey.public),
        "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"),
        mapOf("profile_id" to "onboarding-synthetic-v1", "run_id" to run, "sequence" to 0,
            "previous_digest" to "0".repeat(64), "issued_at" to now.toString(), "expires_at" to teardown.toString(),
            "payload_digest" to digest(canonical(decision)), "payload" to decision), registryKey)
    registry.accept(listOf(projection.toByteArray(Charsets.US_ASCII)))
    val builder = OnlineRequestBuilder(clock, SystemEntropy(), credentials, hash(issuerRoot.publicKey.encoded).copyOf(20))
    val issuerSigner = Files.readAllBytes(Path.of("/run/material/pid-sd-jwt.pub"))
    val validation = ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(issuerSigner)))
    val backend = PresentationBackend(run, clock, builder, registry,
        ValidatedPidPresentation(clock, issuerRoot.encoded, PidStatusProjection { _, _, _ -> LocalStatus.UNKNOWN }, validation))
    val edge = InetAddress.ofLiteral(env("BGOW_VERIFIER_EDGE_ADDRESS"))
    val service = VerifierHttpServer(
        InetSocketAddress("127.0.0.1", 0), backend, env("BGOW_VERIFIER_BACKEND_TOKEN"),
        trustedProxyCidrs = listOf("127.0.0.1/32"),
    )
    service.start()
    val health = server(8082).apply { health(); start() }
    val ingress = ServerSocket(8080)
    Runtime.getRuntime().addShutdownHook(Thread {
        ingress.close()
        health.stop(0)
        service.close()
    })
    // Only the edge may forward client identity through the loopback bridge.
    while (!ingress.isClosed) {
        val inbound = ingress.accept()
        if (inbound.inetAddress != edge) {
            inbound.close()
            continue
        }
        Thread.startVirtualThread {
            inbound.use { client ->
                runCatching {
                    Socket("127.0.0.1", service.port).use { target ->
                        val upload = Thread.startVirtualThread {
                            runCatching { client.getInputStream().transferTo(target.getOutputStream()); target.shutdownOutput() }
                        }
                        try { target.getInputStream().transferTo(client.getOutputStream()) }
                        finally { client.close(); upload.join() }
                    }
                }
            }
        }
    }
}
