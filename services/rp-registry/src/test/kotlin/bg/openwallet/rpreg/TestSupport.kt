package bg.openwallet.rpreg

import bg.openwallet.adapters.rpaccessca.AccessPurpose
import bg.openwallet.adapters.rpaccessca.CaKeyBroker
import bg.openwallet.adapters.rpaccessca.IssueRequest
import bg.openwallet.adapters.rpaccessca.OnlineLeafKeyBinding
import bg.openwallet.adapters.rpaccessca.ReaderAuthLeafKeyBinding
import bg.openwallet.adapters.rpaccessca.RpBinding
import bg.openwallet.adapters.rpaccessca.RunHorizon
import bg.openwallet.adapters.rpaccessca.SyntheticRpAccessCa
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import org.springframework.beans.factory.config.BeanDefinitionCustomizer
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.context.support.GenericApplicationContext
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.Date
import java.util.function.Supplier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
internal val RUN_START: Instant = Instant.parse("2026-08-16T12:00:00Z")
internal val TEARDOWN: Instant = RUN_START.plus(Duration.ofDays(2))
internal const val CANONICAL_RETRIEVAL_HOST = "trust.bg-open-wallet.test"

internal object TestTls {
    private val scratch = Path.of(requireNotNull(System.getProperty("bgow.rp-registry.test-scratch")) {
        "the sealed test task must provide an isolated writable synthetic-TLS directory"
    })
    val certificatePath: Path = scratch.resolve("rp-registry-test-tls.crt.pem")
    val privateKeyPath: Path = scratch.resolve("rp-registry-test-tls.key.pem")
    private val hostsPath: Path = scratch.resolve("rp-registry-test-hosts")
    val sslContext: SSLContext

    init {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host")
        Files.createDirectories(scratch)
        val pair = p256()
        val name = X500Name("CN=$CANONICAL_RETRIEVAL_HOST")
        val now = Instant.now()
        val holder = JcaX509v3CertificateBuilder(
            name, BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE), Date.from(now.minus(Duration.ofDays(1))),
            Date.from(now.plus(Duration.ofDays(7))), name, pair.public,
        ).addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(GeneralName(GeneralName.dNSName, CANONICAL_RETRIEVAL_HOST)),
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        val certificate = JcaX509CertificateConverter().getCertificate(holder).also { it.verify(pair.public) }
        JcaPEMWriter(Files.newBufferedWriter(certificatePath)).use { it.writeObject(certificate) }
        val privateKeyPem = Base64.getMimeEncoder(64, "\n".toByteArray(StandardCharsets.US_ASCII))
            .encodeToString(pair.private.encoded)
        Files.writeString(
            privateKeyPath,
            "-----BEGIN PRIVATE KEY-----\n$privateKeyPem\n-----END PRIVATE KEY-----\n",
            StandardCharsets.US_ASCII,
        )
        Files.writeString(hostsPath, "127.0.0.1 $CANONICAL_RETRIEVAL_HOST\n")
        System.setProperty("jdk.net.hosts.file", hostsPath.toString())
        sslContext = trustContext(certificate)
    }

    private fun trustContext(certificate: X509Certificate): SSLContext {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).also { store ->
            store.load(null)
            store.setCertificateEntry("rp-registry-test-edge", certificate)
        }
        val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(trustStore) }
        return SSLContext.getInstance("TLSv1.3").also { it.init(null, trustManagers.trustManagers, SecureRandom()) }
    }

    fun cleanup() {
        Files.deleteIfExists(hostsPath)
        Files.deleteIfExists(privateKeyPath)
        Files.deleteIfExists(certificatePath)
        runCatching { Files.delete(scratch) }
    }
}

internal class MutableClock(@Volatile var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneId.of("UTC")
    override fun withZone(zone: ZoneId): Clock = this
    override fun instant(): Instant = now
}

internal class TestProjectionSigner(private val pair: KeyPair = p256()) : ProjectionSigner {
    val failNext = AtomicBoolean(false)
    override val keyVersionId: String = "rp-projection-signer.${B64.encodeToString(sha256(pair.public.encoded))}"
    override fun publicKeySpki(): ByteArray = pair.public.encoded.copyOf()
    override fun signP1363(signingInput: ByteArray): ByteArray {
        if (failNext.compareAndSet(true, false)) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(signingInput.copyOf())
        return derEcdsaToLowP1363(signer.sign())
    }
    fun publicKey() = pair.public
}

internal data class TestKeys(
    val maker: KeyPair = p256(),
    val checker: KeyPair = p256(),
    val lookup: KeyPair = p256(),
) {
    val authorities = RegistryAuthorities(
        AuthorityKey("maker-authority", maker.public),
        AuthorityKey("checker-authority", checker.public),
        AuthorityKey("lookup-authority", lookup.public),
    )
}

/** Non-deployable external OPS-OBS/OPS-KEYS fixture; production never accepts this type. */
internal class TestAuditCounterpart(private val pair: KeyPair = p256()) : CanonicalAuditCounterpart {
    val keyVersionId: String = "audit-dsse-signer.${B64.encodeToString(sha256(pair.public.encoded))}"
    var available: Boolean = true
    var failNext: Boolean = false

    override fun requireAvailable() {
        check(available) { "test audit counterpart unavailable" }
    }

    override fun close(event: ByteArray, previousEventDigest: String): ExactBytes {
        if (!available || failNext.also { failNext = false }) error("test audit counterpart unavailable")
        val eventNode = JSON.readTree(event)
        check(event.contentEquals(Jcs.encode(eventNode)))
        val createdAt = Instant.parse(eventNode["effective_at"].asString())
        val payload = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("profile_id", eventNode["profile_id"].asString())
            .put("evidence_id", B64.encodeToString(sha256(event)).take(32))
            .put("run_id", eventNode["run_id"].asString())
            .put("created_at", createdAt.toString())
            .put("producer", "OPS-OBS")
            .put("evidence_type", "OPERATIONAL_AUDIT")
            .put("subject_media_type", AUDIT_EVENT_MEDIA_TYPE)
            .put("subject_digest_input", "EXACT_RAW_SUBJECT_OCTETS")
            .put("subject_digest", sha256Hex(event))
            .put("outcome", "RECORDED")
            .put("source_commit", "1".repeat(40))
            .put("supersedes_digest", previousEventDigest)
            .put("retention_until", createdAt.plus(Duration.ofDays(180)).toString())
            .put("privacy_classification", "D2_PROTECTED_SECURITY_AUDIT")
        val payloadBytes = Jcs.encode(payload)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(dssePae(AUDIT_DSSE_PAYLOAD_TYPE, payloadBytes))
        val signature = derEcdsaToLowP1363(signer.sign())
        val envelope = JSON.createObjectNode()
            .put("payloadType", AUDIT_DSSE_PAYLOAD_TYPE)
            .put("payload", standardBase64(payloadBytes))
            .set("signatures", JSON.createArrayNode().add(
                JSON.createObjectNode().put("keyid", keyVersionId).put("sig", standardBase64(signature)),
            ))
        return ExactBytes(Jcs.encode(envelope))
    }

    fun route(namespace: ProjectionNamespace): CanonicalAuditRoute =
        CanonicalAuditRoute(namespace, this, keyVersionId, pair.public)
}

internal data class TestEnvironment(
    val oracle: CanonOracle = CanonOracle.load(),
    val profile: CanonicalRpProfile = CanonicalRpProfile.load(),
    val clock: MutableClock = MutableClock(RUN_START),
    val signer: TestProjectionSigner = TestProjectionSigner(),
    val keys: TestKeys = TestKeys(),
    val registryPersistence: RegistryPersistence = InMemoryRegistryPersistence(),
    val auditStore: ProtectedSecurityAuditStore = InMemoryProtectedSecurityAuditStore(),
    val auditCounterpart: TestAuditCounterpart = TestAuditCounterpart(),
    val access: List<AccessArtifact> = accessArtifacts(oracle, clock),
    val commitJournal: RegistryCommitJournal = InMemoryRegistryCommitJournal(),
) {
    val context = RunContext(profile.profileId, RUN_ID, RUN_START, TEARDOWN)
    val namespace = ProjectionNamespace(profile.projectionArtifactId, profile.profileId, RUN_ID)
    fun inputs() = RegistryRuntimeInputs(
        context, signer, keys.authorities, access, registryPersistence, auditStore, auditCounterpart.route(namespace), clock,
        commitJournal,
    )
    fun persisted(): PersistedRegistry? = registryPersistence.loadRegistry(namespace)
    fun persistedAudit(): PersistedSecurityAudit? = auditStore.loadAudit(namespace)
}

internal class HttpHarness(
    private val environment: TestEnvironment,
    propertyOverrides: Map<String, String> = emptyMap(),
) : AutoCloseable {
    private val application: ConfigurableApplicationContext = SpringApplicationBuilder(RpRegistryApplication::class.java)
        .web(WebApplicationType.REACTIVE)
        .properties(mapOf(
            "server.port" to "0",
            "server.address" to "127.0.0.1",
            "server.ssl.enabled" to "true",
            "server.ssl.enabled-protocols" to "TLSv1.3",
            "server.ssl.certificate" to TestTls.certificatePath.toUri().toString(),
            "server.ssl.certificate-private-key" to TestTls.privateKeyPath.toUri().toString(),
            "spring.main.banner-mode" to "off",
            "logging.level.root" to "ERROR",
        ) + propertyOverrides)
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { context ->
            context.registerBean(
                "testCanonicalRpProfile",
                CanonicalRpProfile::class.java,
                Supplier { environment.profile },
                BeanDefinitionCustomizer { definition -> definition.isPrimary = true },
            )
            context.beanFactory.registerSingleton("registryRuntimeInputs", environment.inputs())
        })
        .run()
    private val port = (application as ReactiveWebServerApplicationContext).webServer!!.port
    private val base = URI("https://$CANONICAL_RETRIEVAL_HOST:$port")
    private val client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
        .sslContext(TestTls.sslContext).sslParameters(SSLParameters().also { parameters ->
            parameters.protocols = arrayOf("TLSv1.3")
            parameters.endpointIdentificationAlgorithm = "HTTPS"
        }).followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(3)).build()

    fun port(): Int = port
    fun sslContext(): SSLContext = TestTls.sslContext

    fun exchange(
        method: String,
        path: String,
        body: ByteArray? = null,
        headers: Map<String, String> = emptyMap(),
    ): HttpResponse<ByteArray> {
        val publisher = if (body == null) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body.copyOf())
        val builder = HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(5)).method(method, publisher)
        builder.header("Host", CANONICAL_RETRIEVAL_HOST)
        headers.forEach(builder::setHeader)
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
    }

    fun current(method: String = "GET"): HttpResponse<ByteArray> = exchange(
        method,
        environment.oracle.currentPathTemplate.replace("{run_id}", RUN_ID),
        headers = mapOf("Accept" to environment.oracle.currentResponseMediaType),
    )

    fun chain(first: Long, target: Long): HttpResponse<ByteArray> = exchange(
        "GET",
        environment.oracle.chainPagePathTemplate.replace("{run_id}", RUN_ID)
            .replace("{first_sequence}", first.toString()).replace("{target_head_sequence}", target.toString()),
    )

    fun prepareLifecycle(
        useCaseId: String,
        target: String,
        idempotency: String,
        at: Instant = environment.clock.now,
        requestId: String = "request-$idempotency",
        makerJti: String = "maker-$idempotency",
        checkerJti: String = "checker-$idempotency",
    ): PreparedLifecycle {
        val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", useCaseId).put("target_status", target).put("effective_at", at.toString()))
        val digest = sha256Hex(body)
        val maker = proof(environment.keys.maker, "maker-authority", "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
            JSON.createObjectNode().put("role", "MAKER").put("body_sha256", digest).put("request_id", requestId)
                .put("idempotency_key", idempotency)
                .put("iat", environment.clock.now.epochSecond).put("exp", environment.clock.now.plusSeconds(300).epochSecond)
                .put("jti", makerJti))
        val checker = proof(environment.keys.checker, "checker-authority", "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
            JSON.createObjectNode().put("role", "CHECKER").put("body_sha256", digest).put("request_id", requestId)
                .put("idempotency_key", idempotency)
                .put("iat", environment.clock.now.epochSecond).put("exp", environment.clock.now.plusSeconds(300).epochSecond)
                .put("jti", checkerJti))
        return PreparedLifecycle(useCaseId, body, mapOf(
            "Content-Type" to "application/json", "Accept" to "application/json", "X-Request-ID" to requestId,
            "Idempotency-Key" to idempotency, "X-BGOW-Maker-Approval" to maker, "X-BGOW-Checker-Approval" to checker,
        ))
    }

    fun sendLifecycle(prepared: PreparedLifecycle): HttpResponse<ByteArray> = exchange(
        "POST", "/v1/admin/lifecycle/${prepared.useCaseId}", prepared.body, prepared.headers,
    )

    fun lifecycle(useCaseId: String, target: String, idempotency: String, at: Instant = environment.clock.now): HttpResponse<ByteArray> =
        sendLifecycle(prepareLifecycle(useCaseId, target, idempotency, at))

    fun admit(node: ObjectNode): HttpResponse<ByteArray> = exchange(
        "POST", "/v1/admission", Jcs.encode(node), mapOf("Content-Type" to "application/json", "Accept" to "application/json"),
    )

    fun lookup(
        useCaseId: String,
        kind: String,
        jti: String,
        issuedAt: Instant = environment.clock.now,
        expiresAt: Instant = environment.clock.now.plusSeconds(PROOF_MAX_LIFETIME_SECONDS),
    ): HttpResponse<ByteArray> {
        val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", useCaseId).put("lookup_kind", kind))
        val authorization = proof(environment.keys.lookup, "lookup-authority",
            "application/vnd.bg-open-wallet.rp-contact-lookup-authorization.v1+jws",
            JSON.createObjectNode().put("body_sha256", sha256Hex(body)).put("iat", issuedAt.epochSecond)
                .put("exp", expiresAt.epochSecond).put("jti", jti))
        return exchange("POST", "/v1/lookups/contact", body, mapOf(
            "Content-Type" to "application/json", "Accept" to "application/json", "X-BGOW-Lookup-Authorization" to authorization,
        ))
    }

    fun service(): RpRegistryService = application.getBean(RpRegistryService::class.java)
    fun routeDescription(): String = application.getBean("rpRegistryRoutes").toString()
    override fun close() { application.close(); client.close() }
}

internal data class PreparedLifecycle(
    val useCaseId: String,
    val body: ByteArray,
    val headers: Map<String, String>,
)

/** Simulates the process dying after the protected-audit append and before the registry write. */
internal class CrashingRegistryPersistence(private val delegate: RegistryPersistence) : RegistryPersistence {
    @Volatile var crash: Boolean = false

    override fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry? = delegate.loadRegistry(namespace)
    override fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean {
        if (crash) error("simulated crash between protected-audit and registry writes")
        return delegate.compareAndSwapRegistry(namespace, expectedPriorDigest, expectedRegistry, nextRegistry)
    }
}

internal class FailNextPersistence : RegistryPersistence {
    private val delegate = InMemoryRegistryPersistence()
    var failNext: Boolean = false

    override fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry? = delegate.loadRegistry(namespace)
    override fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean {
        if (failNext) {
            failNext = false
            error("injected persistence failure")
        }
        return delegate.compareAndSwapRegistry(namespace, expectedPriorDigest, expectedRegistry, nextRegistry)
    }
}

internal data class CanonRecord(val fields: ObjectNode) {
    val useCaseId: String get() = fields["use_case_id"].asString()
}

/** Independent expected-value source: reviewed G1 compiled policy, never the producer parser/output. */
internal data class CanonOracle(
    val records: List<CanonRecord>,
    val profileId: String,
    val registryProfile: String,
    val registrationCertificate: String,
    val allowedAttributesDigestDomain: String,
    val jwsAlgorithm: String,
    val jwsHeaderFields: List<String>,
    val projectionTyp: String,
    val projectionPayloadFields: List<String>,
    val signedValidityHours: Long,
    val heartbeatMinutes: Long,
    val emptyChainValue: String,
    val currentPathTemplate: String,
    val chainPagePathTemplate: String,
    val currentResponseMediaType: String,
) {
    val byUseCase = records.associateBy(CanonRecord::useCaseId)
    companion object {
        fun load(): CanonOracle {
            val root = Path.of(System.getProperty("bgow.repository.root", "."))
            val bytes = Files.readAllBytes(root.resolve("packages/policy-model/onboarding/v1/compiled/rp-disclosure-policy.json"))
            val parsed = JSON.readTree(bytes)
            val recordNodes = parsed["relying_party_use_cases"] as ArrayNode
            val records = (0 until recordNodes.size()).map { index -> CanonRecord(recordNodes[index].deepCopy() as ObjectNode) }
            val order = parsed["use_case_order"] as ArrayNode
            check((0 until order.size()).map { index -> order[index].asString() } == records.map(CanonRecord::useCaseId))
            val canonicalLines = Files.readAllLines(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
            fun uniqueScalar(key: String): String {
                val matches = canonicalLines.map(String::trim).filter { it.startsWith("$key: ") }.map { it.substringAfter(": ").trim('"') }
                check(matches.toSet().size == 1) { "canonical scalar $key is missing or ambiguous" }
                return matches.single()
            }
            fun rootScalar(key: String): String {
                val matches = canonicalLines.filter { line ->
                    line.indexOfFirst { it != ' ' } == 0 && line.startsWith("$key: ")
                }.map { it.substringAfter(": ").trim('"') }
                check(matches.size == 1) { "canonical root scalar $key is missing or ambiguous" }
                return matches.single()
            }
            fun nestedScalar(anchor: String, key: String): String {
                val anchorIndex = canonicalLines.indexOfFirst { it.trim() == "$anchor:" }
                check(anchorIndex >= 0) { "canonical section $anchor is missing" }
                val anchorIndent = canonicalLines[anchorIndex].indexOfFirst { it != ' ' }
                val matches = canonicalLines.drop(anchorIndex + 1).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { it != ' ' }.let { it > anchorIndent }
                }.map(String::trim).filter { it.startsWith("$key: ") }.map { it.substringAfter(": ").trim('"') }
                check(matches.size == 1) { "canonical scalar $anchor.$key is missing or ambiguous" }
                return matches.single()
            }
            fun nestedList(anchor: String, key: String): List<String> {
                val anchorIndex = canonicalLines.indexOfFirst { it.trim() == "$anchor:" }
                check(anchorIndex >= 0) { "canonical section $anchor is missing" }
                val anchorIndent = canonicalLines[anchorIndex].indexOfFirst { it != ' ' }
                val sectionEnd = (anchorIndex + 1 until canonicalLines.size).firstOrNull { index ->
                    canonicalLines[index].isNotBlank() && canonicalLines[index].indexOfFirst { it != ' ' } <= anchorIndent
                } ?: canonicalLines.size
                val keyIndex = (anchorIndex + 1 until sectionEnd).single { index ->
                    canonicalLines[index].indexOfFirst { it != ' ' } == anchorIndent + 2 && canonicalLines[index].trim() == "$key:"
                }
                return canonicalLines.subList(keyIndex + 1, sectionEnd).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { it != ' ' } > anchorIndent + 2
                }.filter { it.indexOfFirst { char -> char != ' ' } == anchorIndent + 4 && it.trim().startsWith("- ") }
                    .map { it.trim().removePrefix("- ").trim('"') }
            }
            fun listItemScalar(markerKey: String, markerValue: String, key: String): String {
                val marker = "- $markerKey: $markerValue"
                val start = canonicalLines.indexOfFirst { it.trim() == marker }
                check(start >= 0) { "canonical list item $marker is missing" }
                val markerIndent = canonicalLines[start].indexOfFirst { it != ' ' }
                val body = canonicalLines.drop(start + 1).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { it != ' ' }.let { it > markerIndent }
                }
                val matches = body.filter { line ->
                    line.indexOfFirst { it != ' ' } == markerIndent + 2 && line.trim().startsWith("$key: ")
                }.map { it.trim().substringAfter(": ").trim('"') }
                check(matches.size == 1) { "canonical list scalar $marker.$key is missing or ambiguous" }
                return matches.single()
            }
            val emptyChainRule = nestedScalar("sha256", "empty_chain_value")
            return CanonOracle(
                records,
                rootScalar("profile_id"),
                uniqueScalar("registry_profile"),
                uniqueScalar("registration_certificate"),
                nestedScalar("allowed_attributes_digest_input", "domain"),
                nestedScalar("compact_jws", "alg"),
                nestedList("compact_jws", "protected_header_exact_fields"),
                nestedScalar("rp_registry_projection", "typ"),
                nestedList("rp_registry_projection", "payload_fields"),
                nestedScalar("signed_validity_hours_by_artifact_id", "PROJECTION_RP_REGISTRY").toLong(),
                nestedScalar("publisher_successor_max_interval_minutes_by_artifact_id", "PROJECTION_RP_REGISTRY").toLong(),
                when (emptyChainRule) {
                    "SIXTY_FOUR_ASCII_ZEROES" -> "0".repeat(64)
                    else -> error("independent oracle does not support canonical empty-chain rule $emptyChainRule")
                },
                listItemScalar("artifact_id", "PROJECTION_RP_REGISTRY", "current_path_template"),
                listItemScalar("artifact_id", "PROJECTION_RP_REGISTRY", "chain_page_path_template"),
                nestedScalar("retrieval", "current_response_media_type"),
            )
        }
    }
}

internal class FixtureCaBroker(private val pair: KeyPair = p256()) : CaKeyBroker {
    override val keyVersionId: String = "rp-access-ca.${B64.encodeToString(sha256(pair.public.encoded))}"
    override fun publicKeySpki(): ByteArray = pair.public.encoded.copyOf()
    override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(tbsDer.copyOf())
        return signer.sign().copyOf()
    }
}

internal fun accessArtifacts(
    oracle: CanonOracle,
    clock: MutableClock,
    runId: String = RUN_ID,
    runStart: Instant = RUN_START,
    teardown: Instant = TEARDOWN,
): List<AccessArtifact> {
    val ca = SyntheticRpAccessCa(
        RunHorizon("onboarding-synthetic-v1", runId, runStart, teardown), FixtureCaBroker(), clock::instant,
    )
    val issued = oracle.records.mapIndexed { index, expected ->
        val fields = expected.fields
        val attributeNodes = fields["allowed_attributes"] as ArrayNode
        val attributes = (0 until attributeNodes.size()).map { attributeNodes[it].asString() }
        val digestNode = JSON.createObjectNode().put("domain", oracle.allowedAttributesDigestDomain)
            .set("allowed_attributes", JSON.createArrayNode().also { array -> attributes.sorted().forEach { array.add(it) } })
        val binding = RpBinding(
            fields["rp_id"].asString(), fields["service_id"].asString(), fields["service_instance_id"].asString(),
            fields["intended_use"].asString(), fields["policy_version"].asString(), sha256Hex(Jcs.encode(digestNode)),
        )
        val channel = fields["channel"].asString()
        val leafPair = p256()
        val purpose: AccessPurpose
        val keyBinding = when (channel) {
            "ONLINE_OPENID4VP" -> {
                purpose = AccessPurpose.ONLINE_OPENID4VP
                OnlineLeafKeyBinding("verifier-request-signer.${B64.encodeToString(sha256(leafPair.public.encoded))}", leafPair.public.encoded)
            }
            "PROXIMITY_ISO_18013_5" -> {
                purpose = AccessPurpose.PROXIMITY_READER_AUTH
                ReaderAuthLeafKeyBinding("reader-device-local:rp-registry-$index", leafPair.public.encoded)
            }
            else -> error("oracle channel is unsupported")
        }
        ca.issue(IssueRequest(
            "rp-registry-$index", "onboarding-synthetic-v1", runId, binding, purpose, keyBinding, runStart, teardown,
        )) to fields["use_case_id"].asString()
    }
    val crl = ca.publishedCrl()
    return issued.map { (certificate, useCaseId) ->
        AccessArtifact(
            useCaseId, certificate.der(), ca.rootCertificate.der(), crl.der(), certificate.reference,
            sha256Hex(crl.der()), crl.thisUpdate, crl.nextUpdate, "VALID",
        )
    }
}

internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").also { generator ->
    generator.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), SecureRandom())
}.generateKeyPair()

internal fun proof(pair: KeyPair, kid: String, typ: String, payload: ObjectNode): String {
    val header = JSON.createObjectNode().put("alg", "ES256").put("kid", kid).put("typ", typ)
    val left = B64.encodeToString(Jcs.encode(header))
    val right = B64.encodeToString(Jcs.encode(payload))
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(pair.private)
    signer.update("$left.$right".toByteArray(StandardCharsets.US_ASCII))
    return "$left.$right.${B64.encodeToString(derEcdsaToLowP1363(signer.sign()))}"
}

internal fun decodeCompact(compactBytes: ByteArray): Pair<ObjectNode, ObjectNode> {
    val segments = compactBytes.toString(StandardCharsets.US_ASCII).split('.')
    check(segments.size == 3)
    return (JSON.readTree(decodeB64(segments[0])) as ObjectNode) to (JSON.readTree(decodeB64(segments[1])) as ObjectNode)
}

internal fun baseAdmission(expected: ObjectNode): ObjectNode {
    val derived = expected["derived_claim_only"]?.asBoolean() == true
    val allowedNodes = expected["allowed_attributes"] as ArrayNode
    val allowed = (0 until allowedNodes.size()).map { allowedNodes[it].asString() }
    return JSON.createObjectNode()
        .put("use_case_id", expected["use_case_id"].asString())
        .put("channel", expected["channel"].asString())
        .put("audience", expected["audience"].asString())
        .put("intended_use", expected["intended_use"].asString())
        .put("credential_format", expected["credential_format"].asString())
        .put("access_leaf_spki_sha256", "REPLACE")
        .set("requested_attributes", JSON.createArrayNode().also { array -> if (!derived) allowed.forEach { array.add(it) } })
        .set("requested_predicates", JSON.createArrayNode().also { array -> if (derived) allowed.forEach { array.add(it) } })
        .put("identity_requested", expected["identity_required"].asBoolean())
        .put("pseudonym_requested", false)
}

internal fun responseJson(response: HttpResponse<ByteArray>): ObjectNode = JSON.readTree(response.body()) as ObjectNode
internal fun requireCode(response: HttpResponse<ByteArray>, status: Int, code: RefusalCode) {
    check(response.statusCode() == status) { "expected HTTP $status, got ${response.statusCode()}: ${response.body().toString(StandardCharsets.UTF_8)}" }
    val body = responseJson(response)
    check(body["code"].asString() == code.name && body["attributed_to"].asString() == "SVC-RPREG" && !body["retryable"].asBoolean())
}
