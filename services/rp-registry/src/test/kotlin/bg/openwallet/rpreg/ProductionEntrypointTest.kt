package bg.openwallet.rpreg

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

internal fun productionEntrypointWiring() {
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.rp-registry.test-scratch")))
        .resolve("production-entrypoint")
    deleteTree(scratch)
    Files.createDirectories(scratch)
    val projection = p256()
    val audit = p256()
    val keys = TestKeys()
    val projectionRequests = AtomicInteger()
    val auditAdmissions = AtomicInteger()
    val serverTls = serverTls(scratch)
    val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).also {
        it.httpsConfigurator = HttpsConfigurator(serverTls.context)
        it.createContext("/projection") { exchange -> projectionResponse(exchange, projection, projectionRequests) }
        it.createContext("/audit") { exchange -> auditAdmission(exchange, auditAdmissions) }
        it.start()
    }
    val childLog = scratch.resolve("main.log")
    try {
        val runStart = Instant.now().minus(Duration.ofMinutes(1)).truncatedTo(ChronoUnit.SECONDS)
        val teardown = runStart.plus(Duration.ofDays(2))
        val accessPath = scratch.resolve("access-artifacts.jcs")
        writeAccessArtifacts(
            accessPath, accessArtifacts(CanonOracle.load(), MutableClock(runStart), RUN_ID, runStart, teardown),
        )
        val statePath = scratch.resolve("registry-state.jcs")
        val auditPath = scratch.resolve("audit-state.jcs")
        val child = ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-Djavax.net.ssl.trustStore=${serverTls.trustStore}",
            "-Djavax.net.ssl.trustStorePassword=${serverTls.password}",
            "-Djavax.net.ssl.trustStoreType=PKCS12",
            "-cp", requireNotNull(System.getProperty("bgow.rp-registry.main-classpath")),
            "bg.openwallet.rpreg.MainKt",
            "--spring.main.web-application-type=none",
            "--spring.main.banner-mode=off",
            "--logging.level.root=INFO",
            "--server.ssl.enabled=true",
            "--server.ssl.enabled-protocols=TLSv1.3",
        ).redirectErrorStream(true).redirectOutput(childLog.toFile()).also { builder ->
            builder.environment().apply {
                clear()
                put("BGOW_RUN_ID", RUN_ID)
                put("BGOW_RUN_START", runStart.toString())
                put("BGOW_PLANNED_TEARDOWN", teardown.toString())
                put("BGOW_RPREG_PROJECTION_PUBLIC_KEY_X509", standardBase64(projection.public.encoded))
                put("BGOW_RPREG_PROJECTION_KEY_VERSION", keyVersion("rp-projection-signer", projection))
                put("BGOW_RPREG_PROJECTION_SIGN_URI", "https://127.0.0.1:${server.address.port}/projection")
                put("BGOW_RPREG_MAKER_KEY_ID", keys.authorities.maker.keyId)
                put("BGOW_RPREG_MAKER_PUBLIC_KEY_X509", standardBase64(keys.maker.public.encoded))
                put("BGOW_RPREG_CHECKER_KEY_ID", keys.authorities.checker.keyId)
                put("BGOW_RPREG_CHECKER_PUBLIC_KEY_X509", standardBase64(keys.checker.public.encoded))
                put("BGOW_RPREG_LOOKUP_KEY_ID", keys.authorities.lookup.keyId)
                put("BGOW_RPREG_LOOKUP_PUBLIC_KEY_X509", standardBase64(keys.lookup.public.encoded))
                put("BGOW_RPREG_AUDIT_DSSE_PUBLIC_KEY_X509", standardBase64(audit.public.encoded))
                put("BGOW_RPREG_AUDIT_DSSE_KEY_VERSION", keyVersion("audit-dsse-signer", audit))
                put("BGOW_RPREG_AUDIT_CLOSURE_URI", "https://127.0.0.1:${server.address.port}/audit")
                put("BGOW_RPREG_ACCESS_ARTIFACTS_PATH", accessPath.toString())
                put("BGOW_RPREG_REGISTRY_STATE_PATH", statePath.toString())
                put("BGOW_RPREG_AUDIT_STATE_PATH", auditPath.toString())
            }
        }.start()
        val deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos()
        fun started(): Boolean = Files.isRegularFile(statePath) && runCatching {
            "Started MainKt" in Files.readString(childLog)
        }.getOrDefault(false)
        while (!started() && child.isAlive && System.nanoTime() < deadline) Thread.sleep(25)
        val started = started()
        if (child.isAlive) {
            child.destroy()
            if (!child.waitFor(5, TimeUnit.SECONDS)) child.destroyForcibly().also { child.waitFor(5, TimeUnit.SECONDS) }
        }
        check(started) {
            "production MainKt did not persist its genesis projection; exit=${child.exitValue()} log=${Files.readString(childLog)}"
        }
        check(projectionRequests.get() == 1) { "production entrypoint did not use the external projection signer exactly once" }
        check(auditAdmissions.get() == 1) { "production entrypoint did not require the external audit route at startup" }
        val mainClasspath = System.getProperty("bgow.rp-registry.main-classpath")
        check(mainClasspath.split(java.io.File.pathSeparator).none { it.endsWith("/classes/test") }) {
            "production entrypoint probe accidentally included test classes"
        }
        println(
            "PROOF MainKt started with main-only classpath, persisted genesis via external projection signing, " +
                "and admitted exactly one canonical audit counterpart",
        )
    } finally {
        server.stop(0)
        deleteTree(scratch)
    }
}

private data class ServerTls(val context: SSLContext, val trustStore: Path, val password: String)

private fun serverTls(scratch: Path): ServerTls {
    val pair = p256()
    val name = X500Name("CN=127.0.0.1")
    val now = Instant.now()
    val holder = JcaX509v3CertificateBuilder(
        name, BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE), Date.from(now.minus(Duration.ofDays(1))),
        Date.from(now.plus(Duration.ofDays(1))), name, pair.public,
    ).addExtension(
        Extension.subjectAlternativeName, false,
        GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")),
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
    val certificate = JcaX509CertificateConverter().getCertificate(holder).also { it.verify(pair.public) }
    val password = "entrypoint-probe"
    val serverStore = KeyStore.getInstance("PKCS12").also {
        it.load(null)
        it.setKeyEntry("server", pair.private, password.toCharArray(), arrayOf(certificate))
    }
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).also {
        it.init(serverStore, password.toCharArray())
    }
    val context = SSLContext.getInstance("TLSv1.3").also { it.init(keyManagers.keyManagers, null, SecureRandom()) }
    val trustStore = scratch.resolve("trust.p12")
    KeyStore.getInstance("PKCS12").also {
        it.load(null)
        it.setCertificateEntry("entrypoint-probe", certificate)
        Files.newOutputStream(trustStore).use { output -> it.store(output, password.toCharArray()) }
    }
    return ServerTls(context, trustStore, password)
}

private fun projectionResponse(exchange: HttpExchange, pair: KeyPair, requests: AtomicInteger) {
    check(exchange.requestMethod == "POST")
    val requestBytes = exchange.requestBody.use { it.readAllBytes() }
    val request = parseExactObject(
        requestBytes, setOf("contract_id", "operation", "key_version_id", "purpose", "domain", "payload"),
    )
    check(requestBytes.contentEquals(Jcs.encode(request)) && request["contract_id"].asString() == "CTR-036")
    val payload = Base64.getDecoder().decode(request["payload"].asString())
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(pair.private)
    signer.update(payload)
    val response = JSON.createObjectNode()
        .put("key_version_id", keyVersion("rp-projection-signer", pair))
        .put("public_key_spki", standardBase64(pair.public.encoded))
        .put("signature", standardBase64(derEcdsaToLowP1363(signer.sign())))
    requests.incrementAndGet()
    respond(exchange, 200, Jcs.encode(response))
}

private fun auditAdmission(exchange: HttpExchange, admissions: AtomicInteger) {
    check(exchange.requestMethod == "HEAD")
    admissions.incrementAndGet()
    respond(exchange, 204, byteArrayOf())
}

private fun respond(exchange: HttpExchange, status: Int, body: ByteArray) {
    exchange.responseHeaders.add("Content-Type", "application/jcs+json")
    exchange.sendResponseHeaders(status, if (status == 204) -1 else body.size.toLong())
    exchange.responseBody.use { if (body.isNotEmpty()) it.write(body) }
}

private fun writeAccessArtifacts(path: Path, artifacts: List<AccessArtifact>) {
    val root = JSON.createArrayNode()
    artifacts.forEach { artifact ->
        val reference = artifact.reference
        val binding = reference.binding
        root.add(JSON.createObjectNode()
            .put("use_case_id", artifact.useCaseId)
            .put("leaf_der", standardBase64(artifact.leafDer()))
            .put("root_der", standardBase64(artifact.rootDer()))
            .put("crl_der", standardBase64(artifact.crlDer()))
            .set("reference", JSON.createObjectNode()
                .put("profile_id", reference.profileId)
                .put("run_id", reference.runId)
                .put("leaf_der_sha256", reference.leafDerSha256)
                .put("leaf_spki_sha256", reference.leafSpkiSha256)
                .put("leaf_key_id", reference.leafKeyId)
                .put("issuer_key_id", reference.issuerKeyId)
                .put("serial_hex", reference.serialHex)
                .put("subject_cn", reference.subjectCn)
                .put("not_before", reference.notBefore.toString())
                .put("not_after", reference.notAfter.toString())
                .put("crl_distribution_point", reference.crlDistributionPoint)
                .put("purpose", reference.purpose.name)
                .set("binding", JSON.createObjectNode()
                    .put("rp_id", binding.rpId)
                    .put("service_id", binding.serviceId)
                    .put("service_instance_id", binding.serviceInstanceId)
                    .put("intended_use", binding.intendedUse)
                    .put("policy_version", binding.policyVersion)
                    .put("allowed_attributes_sha256", binding.allowedAttributesSha256)))
            .put("crl_sha256", artifact.crlSha256)
            .put("crl_this_update", artifact.crlThisUpdate.toString())
            .put("crl_next_update", artifact.crlNextUpdate.toString())
            .put("status", artifact.status))
    }
    Files.write(path, Jcs.encode(root))
}

private fun keyVersion(prefix: String, pair: KeyPair): String = "$prefix.${B64.encodeToString(sha256(pair.public.encoded))}"

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
