package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.FrozenFinalListLayout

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

internal class DelegatingFinalStatusSource(@Volatile var delegate: FinalStatusPublicationSource) : FinalStatusPublicationSource {
    override fun expectedLists(): Map<String, String> = delegate.expectedLists()
    override fun fetchList(uri: String, digest: String): ByteArray? = delegate.fetchList(uri, digest)
    override fun fetchPidSnapshot(digest: String): ByteArray? = delegate.fetchPidSnapshot(digest)
    override fun discoverPreparedFinal(): PreparedFinalStatusPublication? = delegate.discoverPreparedFinal()
    override fun expectedListLayout(uri: String): FrozenFinalListLayout? = delegate.expectedListLayout(uri)
    override fun priorPidSnapshotHead(): PriorPidSnapshotHead? = delegate.priorPidSnapshotHead()
    override val requirePerIndexLayout: Boolean get() = delegate.requirePerIndexLayout
    override val requirePriorPidSnapshot: Boolean get() = delegate.requirePriorPidSnapshot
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
    val finalStatus: TestFinalStatus,
    val certificates: Map<String, Pair<TestSigner, ByteArray>> = emptyMap(),
    private val finalStatusHolder: DelegatingFinalStatusSource = DelegatingFinalStatusSource(finalStatus),
) {
    val context: RunContext get() = bootstrap.context
    fun bindFinalStatusSource(source: FinalStatusPublicationSource) {
        finalStatusHolder.delegate = source
    }
    fun preStagedTimePersistence(signer: TestSigner = timeSigner): InMemoryChainPersistence {
        val persistence = InMemoryChainPersistence()
        val ns = ProjectionNamespace(profile.trustedTime.artifactId, profile.profileId, context.runId)
        val genesis = if (signer === timeSigner) {
            requireNotNull(timePersistence.load(ns)).objects.first()
        } else {
            ProjectionCodec(profile, profile.trustedTime, listOf(signer)).sign(
                JSON.createObjectNode().put("profile_id", profile.profileId).put("run_id", context.runId).put("sequence", 0)
                    .put("issued_at", context.runStart.toString()).put("expires_at", context.runStart.plus(Duration.ofHours(24)).toString())
                    .put("previous_digest", profile.emptyChainValue), signer,
            )
        }
        check(persistence.compareAndSwap(ns, null, null, PersistedChain(listOf(genesis))))
        return persistence
    }
    fun runtimeInputs() = TrustRuntimeInputs(bootstrap, currentTrustSigner, successorTrustSigner, timeSigner,
        initialDecision.deepCopy(), projectionPersistence, timePersistence, clock, finalStatusHolder)

    companion object {
        fun create(
            profile: CanonicalTrustProfile = CanonicalTrustProfile.load(),
            clock: MutableClock = MutableClock(RUN_START),
            successorNotAfter: Instant = TEARDOWN,
            extraBootstrapKeyRows: List<ObjectNode> = emptyList(),
            pidGenesisDigest: String? = null,
        ): TestEnvironment {
            val bootstrapSigner = TestSigner(profile.bootstrapLogicalKeyId)
            val current = TestSigner(profile.projection.logicalKeyId)
            val successor = TestSigner(profile.projection.logicalKeyId)
            val time = TestSigner(profile.trustedTime.logicalKeyId)
            val (roots, rootKeyRows) = trustRootsAndRows(profile)
            val certificates = testLeafTemplates.values.flatten().associate { (_, keyId, _) ->
                val signer = TestSigner(keyId)
                val name = X500Name("CN=$keyId")
                val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(RUN_START),
                    Date.from(TEARDOWN.plus(Duration.ofDays(31))), name, signer.pair.public)
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.pair.private)).encoded
                keyId to (signer to certificate)
            }
            val extraKeysById = extraBootstrapKeyRows.associateBy { it.text("logical_key_id") }
            val leafRows = testLeafTemplates.values.flatten().map { (artifact, keyId, purpose) ->
                val (signer, cert) = certificates.getValue(keyId)
                val expectedArtifacts = profile.expectedKeyArtifactIds(keyId) ?: listOf(artifact)
                (extraKeysById[keyId]?.deepCopy() ?: keyRow(profile, signer, "CURRENT", 1, RUN_START,
                    TEARDOWN.plus(Duration.ofDays(31)), RUN_START, TEARDOWN.plus(Duration.ofDays(31)), expectedArtifacts, purpose))
                    .put("certificate_der_sha256", sha256Hex(cert))
            }
            val coveredIds = setOf(profile.bootstrapLogicalKeyId, profile.projection.logicalKeyId, profile.trustedTime.logicalKeyId) +
                rootKeyRows.map { it.text("logical_key_id") } +
                certificates.keys
            val requiredIds = if (profile.executionOverlay == bg.openwallet.infra.keys.KeySelection.SYNTHETIC_FULL_V1.executionOverlay) {
                profile.requiredKeyHistoryIds + bg.openwallet.infra.keys.KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS
            } else {
                profile.requiredKeyHistoryIds
            }
            val remainingCatalogueRows = requiredIds
                .filter { it !in coveredIds }
                .sorted()
                .map { keyId ->
                    val expectedArtifacts = requireNotNull(profile.expectedKeyArtifactIds(keyId)) { "missing canonical artifacts for $keyId" }
                    extraKeysById[keyId]?.deepCopy() ?: if (keyId in profile.ed25519KeyHistoryIds) {
                        ed25519KeyRow(profile, keyId, RUN_START, TEARDOWN.plus(Duration.ofDays(31)),
                            RUN_START, TEARDOWN.plus(Duration.ofDays(31)), expectedArtifacts)
                    } else {
                        keyRow(profile, TestSigner(keyId), "CURRENT", 1, RUN_START, TEARDOWN.plus(Duration.ofDays(31)),
                            RUN_START, TEARDOWN.plus(Duration.ofDays(31)), expectedArtifacts)
                    }
                }
            val coveredPlusRemaining = coveredIds + requiredIds
            val additional = rootKeyRows + leafRows + remainingCatalogueRows +
                extraBootstrapKeyRows.filter { it.text("logical_key_id") !in coveredPlusRemaining }
            val bootstrapHistory = keyHistory(profile, listOf(
                keyRow(profile, bootstrapSigner, "CURRENT", 1, RUN_START.minusSeconds(600), TEARDOWN, RUN_START.minusSeconds(600), TEARDOWN,
                    listOf(profile.bootstrapArtifactId)),
                keyRow(profile, current, "CURRENT", 1, RUN_START, TEARDOWN, RUN_START, TEARDOWN, listOf(profile.projection.artifactId)),
                keyRow(profile, time, "CURRENT", 1, RUN_START, TEARDOWN.plus(Duration.ofDays(31)), RUN_START,
                    TEARDOWN.plus(Duration.ofDays(31)), listOf(profile.trustedTime.artifactId, profile.refreshArtifactId).sorted()),
            ) + additional.map(ObjectNode::deepCopy))
            val timeGenesis = ProjectionCodec(profile, profile.trustedTime, listOf(time)).sign(
                JSON.createObjectNode().put("profile_id", profile.profileId).put("run_id", RUN_ID).put("sequence", 0)
                    .put("issued_at", RUN_START.toString()).put("expires_at", RUN_START.plus(Duration.ofHours(24)).toString())
                    .put("previous_digest", profile.emptyChainValue), time,
            )
            if (pidGenesisDigest != null) {
                require(pidGenesisDigest.matches(Regex("^[0-9a-f]{64}$")))
            }
            val genesis = JSON.createObjectNode().also { node -> profile.genesisDigestFields.forEachIndexed { index, field ->
                val value = when {
                    field == profile.trustedTime.artifactId -> sha256Hex(timeGenesis.bytes())
                    field == "STATUS_PID_PAIR_SNAPSHOT" && pidGenesisDigest != null -> pidGenesisDigest
                    else -> (index + 1).toString(16).repeat(64).take(64)
                }
                node.put(field, value)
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
                keyRow(profile, successor, "NEXT", 2, RUN_START, TEARDOWN.plus(Duration.ofDays(31)),
                    RUN_START.plus(Duration.ofHours(profile.rotationHours)), successorNotAfter, listOf(profile.projection.artifactId)),
                keyRow(profile, time, "CURRENT", 1, RUN_START, TEARDOWN.plus(Duration.ofDays(31)), RUN_START,
                    TEARDOWN.plus(Duration.ofDays(31)), listOf(profile.trustedTime.artifactId, profile.refreshArtifactId).sorted()),
            ) + additional.map(ObjectNode::deepCopy))
            val domainRows = roots.deepCopy()
            domainRows.filterIsInstance<ObjectNode>().forEach { root ->
                val leaves = root.putArray("leaf_records")
                testLeafTemplates.getValue(root.text("trust_domain_id")).forEach { (artifact, keyId, purpose) ->
                    val row = leafRows.single { it.text("logical_key_id") == keyId }
                    leaves.addObject().put("artifact_id", artifact).put("logical_key_id", keyId).put("purpose", purpose)
                        .put("key_version_id", row.text("key_version_id")).put("leaf_der_sha256", row.text("certificate_der_sha256"))
                        .put("leaf_spki_sha256", row.text("spki_sha256")).put("issuer_root_der_sha256", root.text("root_der_sha256"))
                        .put("not_before", row.text("valid_from")).put("not_after", row.text("valid_until")).put("status", "CURRENT")
                }
            }
            val decision = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile.profileId).put("run_id", RUN_ID)
                .put("bootstrap_digest", verified.compactDigest).set("trust_domains", domainRows)
                .set("key_history", initialHistory).put("final_teardown_publication", "NONE")
            check(decision.propertyNames().toList() == profile.projectionDecisionFields)
            val projectionPersistence = InMemoryChainPersistence()
            val timePersistence = InMemoryChainPersistence()
            val timeNamespace = ProjectionNamespace(profile.trustedTime.artifactId, profile.profileId, RUN_ID)
            check(timePersistence.compareAndSwap(timeNamespace, null, null, PersistedChain(listOf(timeGenesis))))
            val anchors = TrustedTimeAnchorService(profile, verified.context, time, timePersistence, clock,
                verified.genesisDigests.getValue(profile.trustedTime.artifactId))
            val finalStatus = TestFinalStatus(profile, certificates,
                verified.genesisDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"))
            val finalStatusHolder = DelegatingFinalStatusSource(finalStatus)
            val projections = TrustProjectionService(profile, verified, current, successor, decision, projectionPersistence,
                clock, finalStatusHolder, anchors)
            return TestEnvironment(profile, clock, bootstrapSigner, current, successor, time, verified, decision,
                projectionPersistence, timePersistence, projections, anchors,
                TrustedTimeRefreshService(profile, verified.context, anchors, time, clock), finalStatus, certificates, finalStatusHolder)
        }
    }
}

private val testLeafTemplates by lazy {
    val profile = requireNotNull(TestEnvironment::class.java.classLoader.getResourceAsStream("canonical/onboarding-synthetic-v1.yaml"))
    profile.bufferedReader().use { reader ->
        val domainPattern = Regex("      - trust_domain_id: (.+)")
        val leafPattern = Regex("          - artifact_id: (.+)\\n            logical_key_id: (.+)\\n            purpose: (.+)")
        val section = reader.readText().substringAfter("    active_trust_domain_templates:\n")
            .substringBefore("    missing_extra_duplicate_domain_or_leaf:")
        val domains = domainPattern.findAll(section).toList()
        domains.mapIndexed { index, match ->
            val end = domains.getOrNull(index + 1)?.range?.first ?: section.length
            match.groupValues[1] to leafPattern.findAll(section.substring(match.range.last + 1, end))
                .map { Triple(it.groupValues[1], it.groupValues[2], it.groupValues[3]) }.toList()
        }.toMap()
    }
}

internal class TestFinalStatus(
    profile: CanonicalTrustProfile,
    certificates: Map<String, Pair<TestSigner, ByteArray>>,
    private val priorPidDigest: String = "2".repeat(64),
    private val priorPidSequence: Long = 0L,
) : FinalStatusPublicationSource {
    private val objects = linkedMapOf<String, ByteArray>()
    private val layouts = linkedMapOf<String, FrozenFinalListLayout>()
    private val expiry = TEARDOWN.plus(Duration.ofDays(31))
    val rows = listOf(
        Triple("KA_KEY_STORAGE_STATUS", "ka", "ka-status-signer"),
        Triple("PID_MDOC", "pid-mdoc", "pid-status-signer"),
        Triple("PID_SD_JWT_VC", "pid-sd-jwt", "pid-status-signer"),
        Triple("PROOF_OF_AGE_MDOC", "poa", "poa-status-signer"),
        Triple("WIA_CLIENT_STATUS", "wia", "wia-status-signer"),
    ).map { (type, lane, logical) ->
        val uri = "https://status.bg-open-wallet.test/$lane/v1/$RUN_ID/list-1"
        val (signer, cert) = certificates.getValue(logical)
        val pid = logical == "pid-status-signer"
        val packed = ByteArray(if (pid) 4096 else 2048) { index ->
            when {
                pid && index < 512 -> 0xaa.toByte()
                pid && index < 1024 -> 0x55
                !pid && index < 512 -> 0xff.toByte()
                else -> 0
            }
        }
        layouts[uri] = if (pid) {
            FrozenFinalListLayout(
                assignedIndices = emptySet(),
                decoyInvalidIndices = (2_048 until 4_096).toSet(),
                decoySuspendedIndices = (0 until 2_048).toSet(),
            )
        } else {
            FrozenFinalListLayout(
                assignedIndices = emptySet(),
                decoyInvalidIndices = (0 until 4_096).toSet(),
            )
        }
        val zlib = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.DeflaterOutputStream(out).use { it.write(packed) }
        }.toByteArray()
        val payload = JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", uri)
            .put("iat", TEARDOWN.epochSecond).put("exp", expiry.epochSecond).put("ttl", 900)
            .put("profile_id", profile.profileId).put("run_id", RUN_ID)
            .set("status_list", JSON.createObjectNode().put("bits", if (pid) 2 else 1).put("lst", B64.encodeToString(zlib)))
        if (pid) payload.put("pid_status_epoch", priorPidSequence + 1L)
        val raw = signCompact(profile, signer, "statuslist+jwt", payload) {
            it.putArray("x5c").add(Base64.getEncoder().encodeToString(cert))
        }.bytes()
        objects[uri] = raw
        FinalStatusListDigest(type, uri, sha256Hex(raw))
    }
    private val snapshot = signCompact(profile, certificates.getValue("pid-status-signer").first,
        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
        JSON.createObjectNode().put("profile_id", profile.profileId).put("run_id", RUN_ID).put("sequence", priorPidSequence + 1L)
            .put("issued_at", TEARDOWN.toString()).put("expires_at", expiry.toString()).put("previous_digest", priorPidDigest)
            .also { payload ->
                for ((field, type) in mapOf("pid_mdoc_lists" to "PID_MDOC", "pid_sd_jwt_vc_lists" to "PID_SD_JWT_VC")) {
                    val row = rows.single { it.statusType == type }
                    payload.putArray(field).addObject().put("uri", row.listUri).put("compact_jws_sha256", row.compactJwtSha256)
                }
            }).bytes()
    val snapshotDigest = sha256Hex(snapshot)
    var unavailableUri: String? = null
    var snapshotAvailable = true
    var customPriorPidHead: PriorPidSnapshotHead? = PriorPidSnapshotHead(priorPidSequence, priorPidDigest)
    var customLayouts: MutableMap<String, FrozenFinalListLayout> = layouts

    override val requirePerIndexLayout: Boolean = true
    override val requirePriorPidSnapshot: Boolean = true
    override fun expectedLists() = rows.associate { it.listUri to it.statusType }
    override fun fetchList(uri: String, digest: String) = objects[uri]?.takeIf { uri != unavailableUri && sha256Hex(it) == digest }?.copyOf()
    override fun fetchPidSnapshot(digest: String) = snapshot.takeIf { snapshotAvailable && digest == snapshotDigest }?.copyOf()
    override fun expectedListLayout(uri: String): FrozenFinalListLayout? = customLayouts[uri]
    override fun priorPidSnapshotHead(): PriorPidSnapshotHead? = customPriorPidHead
    override fun discoverPreparedFinal(): PreparedFinalStatusPublication? =
        if (snapshotAvailable && unavailableUri == null) PreparedFinalStatusPublication(rows, snapshotDigest) else null
}

private fun trustRootsAndRows(profile: CanonicalTrustProfile): Pair<ArrayNode, List<ObjectNode>> {
    val roots = JSON.createArrayNode()
    val rows = mutableListOf<ObjectNode>()
    val validUntil = TEARDOWN.plus(Duration.ofDays(31))
    profile.activeTrustDomainIds.forEachIndexed { index, domain ->
        val template = profile.trustRootTemplates.getValue(domain)
        val rootLogicalKeyId = template.rootLogicalKeyId
        val signer = TestSigner(rootLogicalKeyId)
        val rootDerDigest = "%064x".format(index + 1)
        val rootSpkiDigest = sha256Hex(signer.publicKeySpki())
        val purposesNode = JSON.createArrayNode().also { arr -> template.purposes.forEach(arr::add) }
        roots.add(JSON.createObjectNode().put("trust_domain_id", domain).put("root_artifact_id", template.rootArtifactId)
            .put("root_logical_key_id", rootLogicalKeyId).put("root_key_version_id", signer.keyVersionId)
            .put("root_der_sha256", rootDerDigest).put("root_spki_sha256", rootSpkiDigest)
            .set("purposes", purposesNode).put("status", "CURRENT")
            .put("valid_from", RUN_START.toString()).put("valid_until", validUntil.toString()))
        rows += keyRow(profile, signer, "CURRENT", 1, RUN_START, validUntil, RUN_START, validUntil,
            profile.keyArtifactIds.getValue(rootLogicalKeyId), template.purposes.first())
            .put("certificate_der_sha256", rootDerDigest)
    }
    return roots to rows
}

private fun ed25519KeyRow(
    profile: CanonicalTrustProfile,
    logicalKeyId: String,
    validFrom: Instant,
    validUntil: Instant,
    signingFrom: Instant,
    signingUntil: Instant,
    artifacts: List<String>,
): ObjectNode {
    val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val spki = pair.public.encoded
    val rawX = spki.copyOfRange(spki.size - 32, spki.size)
    val versionId = "$logicalKeyId.${B64.encodeToString(sha256(spki))}"
    val row = JSON.createObjectNode()
        .put("logical_key_id", logicalKeyId)
        .put("key_version_id", versionId)
        .set("artifact_ids", JSON.createArrayNode().also { array -> artifacts.sorted().forEach(array::add) })
        .put("purpose", "TEST_${logicalKeyId.uppercase().replace('-', '_')}")
        .put("algorithm", "ED25519")
        .set("public_jwk", JSON.createObjectNode().put("kty", "OKP").put("crv", "Ed25519").put("x", B64.encodeToString(rawX)))
        .put("spki_sha256", sha256Hex(spki))
        .put("certificate_der_sha256", "NONE")
        .put("valid_from", validFrom.toString()).put("valid_until", validUntil.toString())
        .put("signing_not_before", signingFrom.toString()).put("signing_not_after", signingUntil.toString())
        .put("state", "CURRENT").put("activation_sequence", 1L)
    check(row.propertyNames().toList() == profile.keyHistoryFields)
    return row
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

internal fun signCompact(profile: CanonicalTrustProfile, signer: TestSigner, typ: String, payload: ObjectNode,
    headerFields: (ObjectNode) -> Unit = {}): ExactBytes {
    val header = JSON.createObjectNode().put("alg", profile.jwsAlgorithm).put("kid", signer.keyVersionId).put("typ", typ)
        .also(headerFields)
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
