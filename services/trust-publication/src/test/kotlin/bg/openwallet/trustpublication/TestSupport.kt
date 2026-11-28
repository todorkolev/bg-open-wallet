package bg.openwallet.trustpublication

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.context.support.GenericApplicationContext
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.util.Base64
import java.util.Date
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
internal val RUN_START: Instant = Instant.parse("2026-08-27T12:00:00Z")
internal val TEARDOWN: Instant = RUN_START.plus(Duration.ofDays(2))
internal const val HOST = "trust.bg-open-wallet.test"

internal class MutableClock(@Volatile var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneId.of("UTC")
    override fun withZone(zone: ZoneId): Clock = this
    override fun instant(): Instant = now
}

internal class TestSigner(
    override val logicalKeyId: String,
    val pair: KeyPair = p256(),
) : ProjectionSigner {
    private val signatures = mutableMapOf<String, ByteArray>()
    override val keyVersionId = "$logicalKeyId.${B64.encodeToString(sha256(pair.public.encoded))}"
    override fun publicKeySpki(): ByteArray = pair.public.encoded.copyOf()
    @Synchronized override fun signP1363(signingInput: ByteArray): ByteArray = signatures
        .getOrPut(B64.encodeToString(signingInput)) {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(signingInput.copyOf())
                derEcdsaToLowP1363(sign())
            }
        }.copyOf()
}

internal data class TestEnvironment(
    val profile: CanonicalTrustProfile,
    val clock: MutableClock,
    val bootstrapSigner: TestSigner,
    val currentTrustSigner: TestSigner,
    val successorTrustSigner: TestSigner,
    val timeSigner: TestSigner,
    val bootstrap: VerifiedBootstrap,
    val initialDecision: ObjectNode,
    val projectionPersistence: ChainPersistence,
    val timePersistence: ChainPersistence,
    val projections: TrustProjectionService,
    val anchors: TrustedTimeAnchorService,
    val refresh: TrustedTimeRefreshService,
) {
    val context: RunContext get() = bootstrap.context
    fun runtimeInputs() = TrustRuntimeInputs(bootstrap, currentTrustSigner, successorTrustSigner, timeSigner,
        initialDecision.deepCopy(), projectionPersistence, timePersistence, clock)

    companion object {
        fun create(
            profile: CanonicalTrustProfile = CanonicalTrustProfile.load(),
            clock: MutableClock = MutableClock(RUN_START),
            successorNotAfter: Instant = TEARDOWN,
            extraBootstrapKeyRows: List<ObjectNode> = emptyList(),
        ): TestEnvironment {
            val bootstrapSigner = TestSigner(profile.bootstrapLogicalKeyId)
            val current = TestSigner(profile.projection.logicalKeyId)
            val successor = TestSigner(profile.projection.logicalKeyId)
            val time = TestSigner(profile.trustedTime.logicalKeyId)
            val roots = trustRoots(profile)
            val bootstrapHistory = keyHistory(profile, listOf(
                keyRow(profile, bootstrapSigner, "CURRENT", 1, RUN_START.minusSeconds(600), TEARDOWN, RUN_START.minusSeconds(600), TEARDOWN,
                    listOf(profile.bootstrapArtifactId)),
                keyRow(profile, current, "CURRENT", 1, RUN_START, TEARDOWN, RUN_START, TEARDOWN, listOf(profile.projection.artifactId)),
                keyRow(profile, time, "CURRENT", 1, RUN_START, TEARDOWN.plus(Duration.ofDays(31)), RUN_START,
                    TEARDOWN.plus(Duration.ofDays(31)), listOf(profile.trustedTime.artifactId, profile.refreshArtifactId).sorted()),
            ) + extraBootstrapKeyRows)
            val timeGenesis = ProjectionCodec(profile, profile.trustedTime, listOf(time)).sign(
                JSON.createObjectNode().put("profile_id", profile.profileId).put("run_id", RUN_ID).put("sequence", 0)
                    .put("issued_at", RUN_START.toString()).put("expires_at", RUN_START.plus(Duration.ofHours(24)).toString())
                    .put("previous_digest", profile.emptyChainValue), time,
            )
            val genesis = JSON.createObjectNode().also { node -> profile.genesisDigestFields.forEachIndexed { index, field ->
                node.put(field, if (field == profile.trustedTime.artifactId) sha256Hex(timeGenesis.bytes())
                    else (index + 1).toString(16).repeat(64).take(64))
            } }
            val payload = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId)
                .put("execution_overlay", profile.executionOverlay).put("run_id", RUN_ID)
                .put("generated_at", RUN_START.minus(Duration.ofMinutes(5)).toString()).put("run_start", RUN_START.toString())
                .put("expires_at", TEARDOWN.toString()).put("bootstrap_signer_spki_sha256", sha256Hex(bootstrapSigner.publicKeySpki()))
                .put("initial_trust_projection_signer_key_version_id", current.keyVersionId)
                .set("trust_roots", roots).set("key_history", bootstrapHistory)
                .set("initial_monotonic_chain_genesis_digests", genesis)
            check(payload.propertyNames().toList() == profile.bootstrapPayloadFields)
            val compact = signCompact(profile, bootstrapSigner, profile.bootstrapTyp, payload)
            val verified = BootstrapVerifier(profile).verify(compact.bytes(), sha256Hex(bootstrapSigner.publicKeySpki()), bootstrapSigner.pair.public)
            val initialHistory = keyHistory(profile, listOf(
                keyRow(profile, bootstrapSigner, "RETIRED_VALIDATION_ONLY", 1, RUN_START.minusSeconds(600), TEARDOWN,
                    RUN_START.minusSeconds(600), RUN_START.minusSeconds(299), listOf(profile.bootstrapArtifactId)),
                keyRow(profile, current, "CURRENT", 1, RUN_START, TEARDOWN, RUN_START,
                    RUN_START.plus(Duration.ofHours(profile.rotationHours)), listOf(profile.projection.artifactId)),
                keyRow(profile, successor, "NEXT", 2, RUN_START, TEARDOWN,
                    RUN_START.plus(Duration.ofHours(profile.rotationHours)), successorNotAfter, listOf(profile.projection.artifactId)),
                keyRow(profile, time, "CURRENT", 1, RUN_START, TEARDOWN.plus(Duration.ofDays(31)), RUN_START,
                    TEARDOWN.plus(Duration.ofDays(31)), listOf(profile.trustedTime.artifactId, profile.refreshArtifactId).sorted()),
            ))
            val decision = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", RUN_ID)
                .put("bootstrap_digest", verified.compactDigest).set("trust_domains", roots.deepCopy())
                .set("key_history", initialHistory).put("final_teardown_publication", "NONE")
            check(decision.propertyNames().toList() == profile.projectionDecisionFields)
            val projectionPersistence = InMemoryChainPersistence()
            val timePersistence = InMemoryChainPersistence()
            val projections = TrustProjectionService(profile, verified, current, successor, decision, projectionPersistence, clock)
            val anchors = TrustedTimeAnchorService(profile, verified.context, time, timePersistence, clock)
            return TestEnvironment(profile, clock, bootstrapSigner, current, successor, time, verified, decision,
                projectionPersistence, timePersistence, projections, anchors,
                TrustedTimeRefreshService(profile, verified.context, anchors, time, clock))
        }
    }
}

private fun trustRoots(profile: CanonicalTrustProfile): ArrayNode = JSON.createArrayNode().also { roots ->
    profile.activeTrustDomainIds.forEachIndexed { index, domain ->
        roots.add(JSON.createObjectNode().put("trust_domain_id", domain).put("root_artifact_id", "ROOT_${domain}")
            .put("root_logical_key_id", "${domain.lowercase()}-root").put("root_key_version_id", "${domain.lowercase()}-root.v1")
            .put("root_der_sha256", "%064x".format(index + 1)).put("root_spki_sha256", "%064x".format(index + 101))
            .set("purposes", JSON.createArrayNode().add("VERIFY_$domain")).put("status", "CURRENT")
            .put("valid_from", RUN_START.toString()).put("valid_until", TEARDOWN.plus(Duration.ofDays(31)).toString()))
    }
}

private fun keyHistory(profile: CanonicalTrustProfile, rows: List<ObjectNode>): ArrayNode = JSON.createArrayNode().also { array ->
    rows.sortedWith(compareBy<ObjectNode>({ it.text("logical_key_id") }, { it["activation_sequence"].asLong() })).forEach(array::add)
}

/**
 * One additional verified bootstrap key-history row. The SYNTHETIC_FULL_V1
 * issuer and status signers are published through this history, which the
 * bootstrap signature already covers.
 */
internal fun bootstrapIssuerKeyRow(
    profile: CanonicalTrustProfile,
    signer: TestSigner,
    purpose: String,
    artifacts: List<String>,
): ObjectNode = keyRow(
    profile, signer, "CURRENT", 1, RUN_START, TEARDOWN, RUN_START, TEARDOWN, artifacts, purpose,
)

private fun keyRow(profile: CanonicalTrustProfile, signer: TestSigner, state: String, activation: Long,
    validFrom: Instant, validUntil: Instant, signingFrom: Instant, signingUntil: Instant, artifacts: List<String>,
    purpose: String = "TEST_${signer.logicalKeyId.uppercase().replace('-', '_')}"): ObjectNode {
    val ec = signer.pair.public as ECPublicKey
    fun coordinate(value: BigInteger): String {
        val raw = value.toByteArray()
        val fixed = when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32 - raw.size) + raw
            else -> error("bad coordinate")
        }
        return B64.encodeToString(fixed)
    }
    val row = JSON.createObjectNode().put("logical_key_id", signer.logicalKeyId).put("key_version_id", signer.keyVersionId)
        .set("artifact_ids", JSON.createArrayNode().also { array -> artifacts.forEach(array::add) })
        .put("purpose", purpose).put("algorithm", "ES256")
        .set("public_jwk", JSON.createObjectNode().put("kty", "EC").put("crv", "P-256")
            .put("x", coordinate(ec.w.affineX)).put("y", coordinate(ec.w.affineY)))
        .put("spki_sha256", sha256Hex(signer.publicKeySpki())).put("certificate_der_sha256", "NONE")
        .put("valid_from", validFrom.toString()).put("valid_until", validUntil.toString())
        .put("signing_not_before", signingFrom.toString()).put("signing_not_after", signingUntil.toString())
        .put("state", state).put("activation_sequence", activation)
    check(row.propertyNames().toList() == profile.keyHistoryFields)
    return row
}

internal fun signCompact(profile: CanonicalTrustProfile, signer: TestSigner, typ: String, payload: ObjectNode): ExactBytes {
    val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", signer.keyVersionId).put("typ", typ)
    val left = B64.encodeToString(Jcs.encode(header))
    val right = B64.encodeToString(Jcs.encode(payload))
    return ExactBytes(ascii("$left.$right.${B64.encodeToString(signer.signP1363(ascii("$left.$right")))}"))
}

internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal object TestTls {
    private val scratch = Path.of(requireNotNull(System.getProperty("bgow.trust-publication.test-scratch")))
    val certificatePath: Path = scratch.resolve("trust-test.crt.pem")
    val privateKeyPath: Path = scratch.resolve("trust-test.key.pem")
    private val hostsPath = scratch.resolve("hosts")
    val sslContext: SSLContext
    init {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host")
        Files.createDirectories(scratch)
        val pair = p256()
        val name = X500Name("CN=$HOST")
        val now = Instant.now()
        val holder = JcaX509v3CertificateBuilder(name, BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE),
            Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(7))), name, pair.public)
            .addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, HOST)))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        val certificate = JcaX509CertificateConverter().getCertificate(holder).also { it.verify(pair.public) }
        JcaPEMWriter(Files.newBufferedWriter(certificatePath)).use { it.writeObject(certificate) }
        val key = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.private.encoded)
        Files.writeString(privateKeyPath, "-----BEGIN PRIVATE KEY-----\n$key\n-----END PRIVATE KEY-----\n")
        Files.writeString(hostsPath, "127.0.0.1 $HOST\n")
        System.setProperty("jdk.net.hosts.file", hostsPath.toString())
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).also { it.load(null); it.setCertificateEntry("edge", certificate) }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(store) }
        sslContext = SSLContext.getInstance("TLSv1.3").also { it.init(null, managers.trustManagers, SecureRandom()) }
    }
    fun cleanup() {
        Files.deleteIfExists(hostsPath); Files.deleteIfExists(privateKeyPath); Files.deleteIfExists(certificatePath)
        runCatching { Files.delete(scratch) }
    }
}

internal class HttpHarness(inputs: TrustRuntimeInputs, readOnly: Boolean = false, trustedRefreshProxyIp: String? = null) : AutoCloseable {
    constructor(environment: TestEnvironment, trustedRefreshProxyIp: String? = null) :
        this(environment.runtimeInputs(), trustedRefreshProxyIp = trustedRefreshProxyIp)
    private val application: ConfigurableApplicationContext = SpringApplicationBuilder(TrustPublicationApplication::class.java)
        .web(WebApplicationType.REACTIVE).properties(mapOf(
            "server.port" to "0", "server.address" to "127.0.0.1", "server.ssl.enabled" to "true",
            "server.ssl.enabled-protocols" to "TLSv1.3", "server.ssl.certificate" to TestTls.certificatePath.toUri().toString(),
            "server.ssl.certificate-private-key" to TestTls.privateKeyPath.toUri().toString(), "spring.main.banner-mode" to "off",
            "logging.level.root" to "ERROR", "bgow.trust.read-only" to readOnly.toString(),
        ) + listOfNotNull(trustedRefreshProxyIp?.let { "bgow.trust.refresh.trusted-proxy-ip" to it }))
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { context ->
            context.beanFactory.registerSingleton("trustRuntimeInputs", inputs)
        }).run()
    private val port = (application as ReactiveWebServerApplicationContext).webServer!!.port
    private val base = URI("https://$HOST:$port")
    private val client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).sslContext(TestTls.sslContext)
        .sslParameters(SSLParameters().also { it.protocols = arrayOf("TLSv1.3"); it.endpointIdentificationAlgorithm = "HTTPS" })
        .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(3)).build()

    fun exchange(method: String, path: String, body: ByteArray? = null, headers: Map<String, String> = emptyMap()): HttpResponse<ByteArray> {
        val publisher = body?.let(HttpRequest.BodyPublishers::ofByteArray) ?: HttpRequest.BodyPublishers.noBody()
        val request = HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(5)).method(method, publisher)
            .header("Host", HOST).also { builder -> headers.forEach(builder::setHeader) }.build()
        return client.send(request, HttpResponse.BodyHandlers.ofByteArray())
    }
    fun port(): Int = port
    fun sslContext(): SSLContext = TestTls.sslContext
    override fun close() { client.close(); application.close() }
}
