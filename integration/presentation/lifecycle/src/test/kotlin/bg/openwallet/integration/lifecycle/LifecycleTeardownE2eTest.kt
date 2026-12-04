package bg.openwallet.integration.lifecycle

import bg.openwallet.integration.truststatus.AtomicTrustStatusCache
import bg.openwallet.integration.truststatus.CacheRejected
import bg.openwallet.integration.truststatus.CacheRejectionReason
import bg.openwallet.integration.truststatus.CandidateStatusList
import bg.openwallet.integration.truststatus.HarnessClock
import bg.openwallet.integration.truststatus.TrustStatusCandidate
import bg.openwallet.integration.truststatus.candidate
import bg.openwallet.integration.truststatus.statusPairFixture
import bg.openwallet.integration.truststatus.statusRequest
import bg.openwallet.integration.truststatus.strictFinalStatusSource
import bg.openwallet.integration.truststatus.trustedSeed
import bg.openwallet.infra.keys.Approval
import bg.openwallet.infra.keys.FinalJwsDigestTemplate
import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.approvalSigningPayload
import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.statusservice.ExactBytes as StatusBytes
import bg.openwallet.statusservice.FinalEpoch
import bg.openwallet.statusservice.FinalPidSnapshotBuilder
import bg.openwallet.statusservice.FinalPublicationPersistence
import bg.openwallet.statusservice.MappingDeletionDeadline
import bg.openwallet.statusservice.PairSnapshotChain
import bg.openwallet.statusservice.PairSnapshotHead
import bg.openwallet.statusservice.PrivateOperationSeal
import bg.openwallet.statusservice.ProjectionSigner
import bg.openwallet.statusservice.PublishedStatusList
import bg.openwallet.statusservice.R2dbcFinalPublicationPersistence
import bg.openwallet.statusservice.R2dbcFinalPublicationReader
import bg.openwallet.statusservice.R2dbcSnapshotPersistence
import bg.openwallet.statusservice.R2dbcStatusRepository
import bg.openwallet.statusservice.RandomIndexSource
import bg.openwallet.statusservice.RefusalCode as StatusRefusalCode
import bg.openwallet.statusservice.SignedSnapshotHeadVerifier
import bg.openwallet.statusservice.StatusHttpHandler
import bg.openwallet.statusservice.StatusList
import bg.openwallet.statusservice.StatusListSource
import bg.openwallet.statusservice.StatusListPublisher
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.statusservice.StatusRefusal
import bg.openwallet.statusservice.StatusServiceConfiguration
import bg.openwallet.statusservice.StatusStateStore
import bg.openwallet.statusservice.TeardownService
import bg.openwallet.statusservice.TestAuthority as StatusAuthority
import bg.openwallet.statusservice.TestSigner as StatusSigner
import bg.openwallet.statusservice.TombstoneCoverage
import bg.openwallet.trustpublication.ExactBytes as TrustBytes
import bg.openwallet.trustpublication.HttpFinalStatusPublicationSource
import bg.openwallet.trustpublication.PriorPidSnapshotHead
import bg.openwallet.trustpublication.RefusalCode as TrustRefusalCode
import bg.openwallet.trustpublication.TestEnvironment
import bg.openwallet.trustpublication.TrustRefusal
import bg.openwallet.trustpublication.TrustedTimeState
import io.r2dbc.spi.ConnectionFactories
import io.r2dbc.spi.R2dbcDataIntegrityViolationException
import io.r2dbc.spi.R2dbcException
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.dao.DuplicateKeyException
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RouterFunctions
import reactor.netty.http.Http11SslContextSpec
import reactor.netty.http.server.HttpServer
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Comparator
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

private val RUN_START = Instant.parse("2026-08-27T12:00:00Z")
private val TEARDOWN = Instant.parse("2026-08-29T12:00:00Z")
private const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
private const val SOURCE_COMMIT = "0a8287592074589a78f4bf0f0022d7a65cf7131b"
private val assertions = linkedMapOf<String, Int>()
private val observedReasons = linkedSetOf<String>()
private var currentTest = "<none>"

private data class DatabaseHarness(
    val database: DatabaseClient,
    val transactions: TransactionalOperator,
)

private data class FinalFixture(
    val service: TeardownService,
    val lists: List<StatusList>,
    val publisher: StatusListPublisher,
    val snapshotBuilder: FinalPidSnapshotBuilder,
    val persistence: FinalPublicationPersistence,
    val uris: Map<String, String>,
    val coverages: Map<String, TombstoneCoverage>,
)

private data class PreparedFinal(val lists: List<PublishedStatusList>, val snapshot: PairSnapshotHead)

fun main() {
    val filter = System.getenv("BGOW_LIFECYCLE_TEST_FILTER").orEmpty()
    val tests = linkedMapOf<String, (EmbeddedPostgres) -> Unit>(
        "exact-teardown-atomic-cutover" to ::exactTeardownAtomicCutover,
        "http-final-publication-discovery" to ::httpFinalPublicationDiscovery,
        "crash-matrix-real-postgres" to ::crashMatrixRealPostgres,
        "post-teardown-routing-and-horizon" to ::postTeardownRoutingAndHorizon,
        "immutable-controller-and-closure" to ::immutableControllerAndClosure,
        "evidence-generator-verifier" to ::evidenceGeneratorVerifier,
    )
    val selected = if (filter.isBlank()) tests else tests.filterKeys { it == filter }
    check(selected.isNotEmpty()) { "unknown BGOW_LIFECYCLE_TEST_FILTER=$filter" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.lifecycle.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        installTriggerStateSchema(databaseHarness(postgres).database)
        selected.forEach { (name, test) ->
            currentTest = name
            if (name == "post-teardown-routing-and-horizon") {
                EmbeddedPostgres.withStarted(scratch.resolveSibling("embedded-postgres-routing")) { routing ->
                    routing.migrate()
                    installTriggerStateSchema(databaseHarness(routing).database)
                    test(routing)
                }
            } else test(postgres)
            checkThat(assertions.getValue(name) > 0, "test has no assertions")
        }
    }
    if (filter.isBlank()) {
        verifyObligations(tests.keys)
        val requiredReasons = setOf(
            "SNAPSHOT_CAS_CONFLICT", "TEARDOWN_SEALED", "TOMBSTONE_COVERAGE", "FINALIZED", "RECOVERY_CHAIN_INVALID",
            "PARTIAL", "MIXED_EPOCH", "CROSS_RUN", "FORK", "ROLLBACK", "STALE", "INVALID_WIRE",
            "TRIGGER_IMMUTABLE", "WRONG_FIRE_TIME", "ALREADY_FIRED", "INVENTORY_ALREADY_SEALED",
            "CAPABILITY_DESTROYED", "NOT_CANONICAL", "CLOSURE_MISMATCH", "FIXED_GONE_MISMATCH",
            "CONTENT_ADDRESS_MISMATCH", "RETENTION_INVALID", "SCHEMA_INVALID",
        )
        checkThat(observedReasons.containsAll(requiredReasons), "reason completeness missing=${requiredReasons - observedReasons}")
        println("PROOF reason-completeness expected=${requiredReasons.size} observed=${observedReasons.size} complete=true")
    }
    println("PASS LIFECYCLE_TEARDOWN_E2E tests=${selected.size}")
    println("PROOF suite real_beans=SVC-STATUS+SVC-TRUST+SVC-TIME postgres=18.4 controller=immutable fixture_boundary=$FIXTURE_CLONE_MARKER")
}

private fun exactTeardownAtomicCutover(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    val clock = HarnessClock(RUN_START)
    val initialStatus = statusPairFixture(
        clock,
        seal = PrivateOperationSeal.durable(R2dbcFinalPublicationPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions)),
        snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions),
    )
    val initialPidDigest = sha256(initialStatus.head.compact.bytes())
    val seed = trustedSeed(TestEnvironment.create(pidGenesisDigest = initialPidDigest))
    val cache = AtomicTrustStatusCache(PROFILE_ID, RUN_ID, clock)
    val initialCandidate = initialStatus.candidate(seed)
    cache.commit(initialCandidate)

    seed.environment.clock.now = RUN_START.plus(Duration.ofHours(24))
    checkThat(seed.environment.projections.rotateIfDue() != null, "trust signer rotates at exact signed cutover")
    seed.environment.clock.now = TEARDOWN
    val finalTime = seed.environment.anchors.finalizeAtTeardown()
    val finalFixture = finalFixture(RUN_ID, database, trust = seed.environment)
    val tombstone = finalFixture.service.createFinal(TEARDOWN, finalFixture.uris, finalFixture.coverages)
    val reader = R2dbcFinalPublicationReader(PROFILE_ID, RUN_ID, database.database)
    val fetchedStatus = reader.statusObjects()
    val fetchedSnapshot = reader.pidSnapshot()
    checkThat(fetchedStatus == tombstone.statusObjects && fetchedSnapshot == tombstone.finalPidSnapshot, "every status byte durable and fetchable before trust head CAS")
    seed.environment.bindFinalStatusSource(
        strictFinalStatusSource(
            finalFixture.lists, finalFixture.uris, reader,
            PriorPidSnapshotHead(initialStatus.head.sequence, initialPidDigest),
        ),
    )
    val finalStatusRows = finalFixture.lists.map { list ->
        val uri = finalFixture.uris.getValue(list.id)
        FinalStatusListDigest(list.type.name, uri, sha256(fetchedStatus.getValue(uri).bytes()))
    }.sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))
    val finalTrust = seed.environment.projections.finalizeAtTeardown(
        finalStatusRows, sha256(fetchedSnapshot.bytes()), sha256(finalTime.compact.bytes()),
    )
    val snapshotHead = PairSnapshotHead(1, TEARDOWN, TEARDOWN.plus(Duration.ofDays(31)), sha256(initialStatus.head.compact.bytes()), fetchedSnapshot)
    val finalCandidate = TrustStatusCandidate(
        PROFILE_ID, RUN_ID, finalTrust, finalTime,
        TrustedTimeState(TEARDOWN, 0, finalTime.sequence, sha256(finalTime.compact.bytes())), snapshotHead,
        finalLists(fetchedStatus, StatusListType.PID_MDOC), finalLists(fetchedStatus, StatusListType.PID_SD_JWT_VC),
        listOf(StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PROOF_OF_AGE_MDOC)
            .flatMap { finalLists(fetchedStatus, it) },
    )
    clock.now = TEARDOWN
    val accepted = cache.commit(finalCandidate)
    checkThat(accepted.trustCompact().contentEquals(finalTrust.compact.bytes()), "current cache changes only after complete final bytes")
    checkThat(
        accepted.wiaStatusLists().keys == finalLists(fetchedStatus, StatusListType.WIA_CLIENT_STATUS).map { it.uri }.toSet() &&
            accepted.kaStatusLists().keys == finalLists(fetchedStatus, StatusListType.KA_KEY_STORAGE_STATUS).map { it.uri }.toSet() &&
            accepted.poaStatusLists().keys == finalLists(fetchedStatus, StatusListType.PROOF_OF_AGE_MDOC).map { it.uri }.toSet(),
        "accepted final snapshot retains verified WIA, KA, and PoA status lists alongside PID lists",
    )
    checkThat(finalFixture.service.replay() == tombstone && finalFixture.service.createFinal(TEARDOWN, finalFixture.uris, finalFixture.coverages) == tombstone, "idempotent replay is byte-identical")
    checkThat(outboxCount(database.database, RUN_ID) == 1L, "idempotent replay leaves exactly one outbox row")
    val priorDigest = sha256(cache.current()!!.trustCompact())
    expectCache(CacheRejectionReason.PARTIAL) { cache.commit(finalCandidate.copy(pidMdocLists = emptyList())) }
    expectCache(CacheRejectionReason.PARTIAL) {
        cache.commit(finalCandidate.copy(additionalFinalStatusLists = finalCandidate.additionalFinalStatusLists.drop(1)))
    }
    // Finding 15: Both final projection and candidate omitting one required status type (PoA) must reject.
    run {
        val parts = finalTrust.compact.bytes().toString(Charsets.US_ASCII).split('.').toMutableList()
        val payload = tools.jackson.databind.ObjectMapper().readTree(Base64.getUrlDecoder().decode(parts[1]))
        val finalNode = payload["payload"]["final_teardown_publication"] as tools.jackson.databind.node.ObjectNode
        val filteredRows = tools.jackson.databind.ObjectMapper().createArrayNode()
        finalNode["final_status_list_digests"].forEach { row ->
            if (row["status_type"].asString() != StatusListType.PROOF_OF_AGE_MDOC.name) filteredRows.add(row)
        }
        finalNode.set("final_status_list_digests", filteredRows)
        parts[1] = Base64.getUrlEncoder().withoutPadding().encodeToString(payload.toString().toByteArray(Charsets.UTF_8))
        val incompleteProjection = finalTrust.copy(compact = TrustBytes(parts.joinToString(".").toByteArray(Charsets.US_ASCII)))
        val incompleteCandidate = finalCandidate.copy(
            trustHead = incompleteProjection,
            additionalFinalStatusLists = finalCandidate.additionalFinalStatusLists.filter { it.type != StatusListType.PROOF_OF_AGE_MDOC },
        )
        expectCache(CacheRejectionReason.INVALID_WIRE) {
            AtomicTrustStatusCache(PROFILE_ID, RUN_ID, clock).commit(incompleteCandidate)
        }
    }
    // Finding 17: Non-canonical PID lane URLs on ordinary snapshot acceptance must reject.
    run {
        val badMdocUri = "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$RUN_ID/wrong-lane"
        val badCandidate = initialCandidate.copy(
            pidMdocLists = initialCandidate.pidMdocLists.map { it.copy(uri = badMdocUri) },
        )
        val freshClock = HarnessClock(RUN_START)
        expectCache(CacheRejectionReason.INVALID_WIRE) {
            AtomicTrustStatusCache(PROFILE_ID, RUN_ID, freshClock).commit(badCandidate)
        }
        val badPathCandidate = initialCandidate.copy(
            pidSdJwtVcLists = initialCandidate.pidSdJwtVcLists.map { it.copy(uri = "https://status.bg-open-wallet.test/pid-sd-jwt/$RUN_ID/a") },
        )
        expectCache(CacheRejectionReason.INVALID_WIRE) {
            AtomicTrustStatusCache(PROFILE_ID, RUN_ID, freshClock).commit(badPathCandidate)
        }
    }
    for (field in listOf("final_pid_status_snapshot_digest", "final_trusted_time_anchor_digest")) {
        val parts = finalTrust.compact.bytes().toString(Charsets.US_ASCII).split('.').toMutableList()
        val payload = tools.jackson.databind.ObjectMapper().readTree(Base64.getUrlDecoder().decode(parts[1]))
        val final = payload["payload"]["final_teardown_publication"] as tools.jackson.databind.node.ObjectNode
        final.put(field, "0".repeat(64))
        parts[1] = Base64.getUrlEncoder().withoutPadding().encodeToString(payload.toString().toByteArray(Charsets.UTF_8))
        val mismatched = finalTrust.copy(compact = TrustBytes(parts.joinToString(".").toByteArray(Charsets.US_ASCII)))
        expectCache(CacheRejectionReason.PARTIAL) {
            AtomicTrustStatusCache(PROFILE_ID, RUN_ID, clock).commit(finalCandidate.copy(trustHead = mismatched))
        }
    }

    expectCache(CacheRejectionReason.MIXED_EPOCH) { cache.commit(finalCandidate.copy(pidMdocLists = finalCandidate.pidSdJwtVcLists)) }
    expectCache(CacheRejectionReason.CROSS_RUN) { cache.commit(finalCandidate.copy(runId = "BBBBBBBBBBBBBBBBBBBBBB")) }
    val forkBytes = finalTrust.compact.bytes().copyOf().also { it[it.lastIndex] = if (it.last() == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte() }
    expectCache(CacheRejectionReason.FORK) { cache.commit(finalCandidate.copy(trustHead = finalTrust.copy(compact = TrustBytes(forkBytes)))) }
    clock.now = RUN_START
    expectCache(CacheRejectionReason.ROLLBACK) { cache.commit(initialCandidate) }
    clock.now = TEARDOWN
    expectCache(CacheRejectionReason.INVALID_WIRE) {
        cache.commit(finalCandidate.copy(trustHead = finalTrust.copy(compact = TrustBytes("bad".toByteArray()))))
    }
    checkThat(sha256(cache.current()!!.trustCompact()) == priorDigest, "every rejected public path retains prior complete bytes")
    clock.now = TEARDOWN.plus(Duration.ofDays(31))
    expectCache(CacheRejectionReason.STALE) { cache.commit(finalCandidate) }
    checkThat(cache.current() == null, "expired cache snapshot is refused by current() at expiry")

    val wrongRun = "wrong-predecessor-run"
    val real = R2dbcFinalPublicationPersistence(PROFILE_ID, wrongRun, database.database, database.transactions)
    val wrongEpoch = object : FinalPublicationPersistence {
        override fun currentEpoch() = FinalEpoch(1, "f".repeat(64))
        override fun commit(statusLists: List<PublishedStatusList>, snapshot: PairSnapshotHead) = real.commit(statusLists, snapshot)
    }
    val wrong = finalFixture(wrongRun, database, wrongEpoch)
    expectStatus(StatusRefusalCode.SNAPSHOT_CAS_CONFLICT) { wrong.service.createFinal(TEARDOWN, wrong.uris, wrong.coverages) }
    val unrotated = TestEnvironment.create()
    unrotated.clock.now = TEARDOWN
    expectTrust(TrustRefusalCode.RECOVERY_CHAIN_INVALID) {
        unrotated.projections.finalizeAtTeardown(
            listOf(FinalStatusListDigest("WIA_CLIENT_STATUS", "https://status.bg-open-wallet.test/wia/v1/${unrotated.context.runId}/list-1", "1".repeat(64))),
            "2".repeat(64), "3".repeat(64),
        )
    }
    println("PASS AC1_EXACT_TEARDOWN_ATOMIC_CUTOVER")
    println("PROOF AC#1 attack=wrong-predecessor+partial+mixed-epoch+cross-run+fork+rollback+stale+invalid-wire+missing-rotation red=SNAPSHOT_CAS_CONFLICT+PARTIAL+MIXED_EPOCH+CROSS_RUN+FORK+ROLLBACK+STALE+INVALID_WIRE+RECOVERY_CHAIN_INVALID durable_fetchable_before_current=true prior_complete_retained=true")
}

private fun httpFinalPublicationDiscovery(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    listOf("final_status_publication", "final_pid_snapshot", "pair_snapshot_head", "status_run_publication").forEach { table ->
        database.database.sql("DELETE FROM $table WHERE profile_id=:profile AND run_id=:run")
            .bind("profile", PROFILE_ID).bind("run", RUN_ID).fetch().rowsUpdated().block()
    }
    database.database.sql("DELETE FROM status_outbox WHERE aggregate_id=:run AND event_type='FINAL_STATUS_PUBLICATION'")
        .bind("run", RUN_ID).fetch().rowsUpdated().block()

    val clock = HarnessClock(RUN_START)
    val snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions)
    val finalPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions)
    val seal = PrivateOperationSeal.durable(finalPersistence)
    val initialStatus = statusPairFixture(clock, seal = seal, snapshotPersistence = snapshotPersistence)
    val initialPidDigest = sha256(initialStatus.head.compact.bytes())
    val trust = TestEnvironment.create(pidGenesisDigest = initialPidDigest)
    trust.clock.now = RUN_START.plus(Duration.ofHours(24))
    checkThat(trust.projections.rotateIfDue() != null, "trust signer rotates before teardown")

    val finalReader = R2dbcFinalPublicationReader(PROFILE_ID, RUN_ID, database.database)
    val (trustPidSignerPair, trustPidCert) = trust.certificates.getValue("pid-status-signer")
    val trustPidSigner = StatusSigner("pid-status-signer", trustPidSignerPair.pair, trustPidCert)
    val chain = PairSnapshotChain(
        PROFILE_ID, RUN_ID, snapshotPersistence, clock,
        SignedSnapshotHeadVerifier(PROFILE_ID, RUN_ID, listOf(initialStatus.signer, trustPidSigner)),
    )
    var trustCommitted = false
    val handler = StatusHttpHandler(
        chain = chain,
        runId = RUN_ID,
        objectStore = initialStatus.objectStore,
        issuer = "https://status.bg-open-wallet.test",
        clock = clock,
        plannedTeardown = TEARDOWN,
        finalReader = finalReader,
        seal = seal,
        finalTrustCommitted = { _, _ -> trustCommitted },
    )
    val tlsKey = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val nowDate = Date.from(Instant.now().minusSeconds(60))
    val endDate = Date.from(Instant.now().plus(Duration.ofDays(7)))
    val dn = X500Name("CN=localhost")
    val cert = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(dn, BigInteger.ONE, nowDate, endDate, dn, tlsKey.public)
            .addExtension(
                Extension.subjectAlternativeName, false,
                GeneralNames(arrayOf(GeneralName(GeneralName.dNSName, "localhost"), GeneralName(GeneralName.iPAddress, "127.0.0.1"))),
            )
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(tlsKey.private)),
    )
    val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setCertificateEntry("status-edge", cert)
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
    val clientSsl = SSLContext.getInstance("TLSv1.3").apply { init(null, tmf.trustManagers, null) }
    val httpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(2))
        .sslContext(clientSsl)
        .sslParameters(SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
            endpointIdentificationAlgorithm = "HTTPS"
        })
        .build()
    val server = HttpServer.create()
        .host("127.0.0.1")
        .port(0)
        .secure { spec -> spec.sslContext(Http11SslContextSpec.forServer(tlsKey.private, cert).sslContext()) }
        .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(StatusServiceConfiguration().statusRoutes(handler))))
        .bindNow()
    try {
        val baseUri = URI("https://localhost:${server.port()}")
        val preTeardownSource = HttpFinalStatusPublicationSource(baseUri, RUN_ID, trust.profile, httpClient = httpClient)
        checkThat(preTeardownSource.discoverPreparedFinal() == null, "before teardown final publication discovery must return null (HTTP 404)")

        trust.clock.now = TEARDOWN
        clock.now = TEARDOWN
        val finalTime = trust.anchors.finalizeAtTeardown()
        val finalFixture = finalFixture(RUN_ID, database, trust = trust)
        val tombstone = finalFixture.service.createFinal(TEARDOWN, finalFixture.uris, finalFixture.coverages)

        // Public current heads have NOT advanced yet (trustCommitted == false), yet HttpFinalStatusPublicationSource
        // discovers manifest, all 5 status list JWTs, exact layouts, and final PID snapshot over real HTTPS!
        val httpSource = HttpFinalStatusPublicationSource(baseUri, RUN_ID, trust.profile, httpClient = httpClient)
        val discovered = checkNotNull(httpSource.discoverPreparedFinal()) {
            "HttpFinalStatusPublicationSource must discover prepared final artifacts over live status-service HTTPS routes before trust CAS"
        }
        checkThat(discovered.pidSnapshotDigest == sha256(tombstone.finalPidSnapshot.bytes()), "HTTP-discovered PID snapshot digest matches")
        checkThat(discovered.statusDigests.size == 5, "HTTP-discovered final status list count is 5")
        checkThat(httpSource.priorPidSnapshotHead() == PriorPidSnapshotHead(0L, initialPidDigest), "HTTP-discovered prior PID head matches genesis")
        for (row in discovered.statusDigests) {
            val layout = checkNotNull(httpSource.expectedListLayout(row.listUri))
            checkThat(layout.decoyValidIndices.isEmpty(), "HTTP-discovered layout has empty decoyValidIndices")
        }

        trust.bindFinalStatusSource(httpSource)
        val finalTrust = trust.projections.finalizeAtTeardown(
            discovered.statusDigests, discovered.pidSnapshotDigest, sha256(finalTime.compact.bytes()),
        )
        trustCommitted = true
        checkThat(finalTrust.issuedAt == TEARDOWN && finalTrust.expiresAt == TEARDOWN.plus(Duration.ofDays(31)),
            "SVC-TRUST finalizes atomically using real HTTP final-publication discovery from SVC-STATUS")
        println("PROOF R23-#1/#4/#15 http_final_discovery=live_tls13 lists=5 decoy_valid=0 prior_pid_head=verified trust_cas=committed")
    } finally {
        server.disposeNow()
    }
}

private fun crashMatrixRealPostgres(postgres: EmbeddedPostgres) {
    val points = listOf(
        Triple("before-snapshot-insert", "final_pid_snapshot", "BEFORE"),
        Triple("between-snapshot-and-lists", "final_pid_snapshot", "AFTER"),
        Triple("between-lists-and-outbox", "status_outbox", "BEFORE"),
        Triple("at-outbox-commit", "status_outbox", "AFTER"),
    )
    checkThat(points.size == 4, "all four named crash edges are present")
    points.forEachIndexed { index, (name, table, timing) ->
        val runId = "crash-${index.toString().padStart(2, '0')}"
        var database = databaseHarness(postgres)
        val persistence = R2dbcFinalPublicationPersistence(PROFILE_ID, runId, database.database, database.transactions)
        val fixture = finalFixture(runId, database, persistence)
        val prepared = prepareFinal(fixture, persistence)
        installCrashTrigger(database.database, runId, table, timing, index)
        val failure = runCatching { persistence.commit(prepared.lists, prepared.snapshot) }.exceptionOrNull()
        checkThat(failure != null, "$name injection interrupts the real transaction")
        postgres.restart()
        database = databaseHarness(postgres)
        dropCrashTrigger(database.database, table, index)
        checkThat(finalRowCount(database.database, runId) == 0L && outboxCount(database.database, runId) == 0L, "$name exposes no partial row after restart")
        val recovered = R2dbcFinalPublicationPersistence(PROFILE_ID, runId, database.database, database.transactions)
        recovered.commit(prepared.lists, prepared.snapshot)
        val reader = R2dbcFinalPublicationReader(PROFILE_ID, runId, database.database)
        checkThat(reader.statusObjects() == prepared.lists.associate { it.uri to it.compact } && reader.pidSnapshot() == prepared.snapshot.compact, "$name recovers exact prepared candidate")
        checkThat(outboxCount(database.database, runId) == 1L, "$name recovery has one outbox")
    }

    val headCasRun = "head-cas-conflict"
    var database = databaseHarness(postgres)
    val snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, headCasRun, database.database, database.transactions)
    val priorHead = PairSnapshotHead(
        0, RUN_START, RUN_START.plus(Duration.ofHours(24)), "0".repeat(64), StatusBytes("prior-head".toByteArray()),
    )
    checkThat(snapshotPersistence.compareAndSwap(null, priorHead), "valid prior pair head is durably seeded")
    val headCasPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, headCasRun, database.database, database.transactions)
    val headCasFixture = finalFixture(headCasRun, database, headCasPersistence)
    val headCasPrepared = prepareFinal(headCasFixture, headCasPersistence)
    expectStatus(StatusRefusalCode.SNAPSHOT_CAS_CONFLICT) {
        headCasPersistence.commit(headCasPrepared.lists, headCasPrepared.snapshot.copy(previousDigest = "f".repeat(64)))
    }
    checkThat(finalRowCount(database.database, headCasRun) == 0L, "head-CAS conflict leaves no final rows")

    val retainedRun = "prior-complete-retained"
    val retainedPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, retainedRun, database.database, database.transactions)
    val retainedFixture = finalFixture(retainedRun, database, retainedPersistence)
    val retainedPrepared = prepareFinal(retainedFixture, retainedPersistence)
    retainedPersistence.commit(retainedPrepared.lists, retainedPrepared.snapshot)
    val retainedReader = R2dbcFinalPublicationReader(PROFILE_ID, retainedRun, database.database)
    checkThat(retainedReader.statusObjects() == retainedPrepared.lists.associate { it.uri to it.compact }, "prior complete status rows are fetchable")
    checkThat(retainedReader.pidSnapshot() == retainedPrepared.snapshot.compact, "prior complete PID snapshot is fetchable")

    val abortedRun = "subsequent-aborted"
    val abortedPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, abortedRun, database.database, database.transactions)
    val abortedFixture = finalFixture(abortedRun, database, abortedPersistence)
    val abortedPrepared = prepareFinal(abortedFixture, abortedPersistence)
    installCrashTrigger(database.database, abortedRun, "status_outbox", "BEFORE", 50)
    checkThat(runCatching { abortedPersistence.commit(abortedPrepared.lists, abortedPrepared.snapshot) }.isFailure, "subsequent commit aborts between real writes")
    postgres.restart()
    database = databaseHarness(postgres)
    dropCrashTrigger(database.database, "status_outbox", 50)
    val retainedAfterRestart = R2dbcFinalPublicationReader(PROFILE_ID, retainedRun, database.database)
    checkThat(
        retainedAfterRestart.statusObjects() == retainedPrepared.lists.associate { it.uri to it.compact } &&
            retainedAfterRestart.pidSnapshot() == retainedPrepared.snapshot.compact,
        "prior complete snapshot remains fully fetchable after subsequent crash and restart",
    )
    val abortedReader = R2dbcFinalPublicationReader(PROFILE_ID, abortedRun, database.database)
    checkThat(abortedReader.statusObjects().isEmpty() && finalRowCount(database.database, abortedRun) == 0L, "aborted candidate has no partial status rows")
    expectStatus(StatusRefusalCode.SNAPSHOT_INCOMPLETE) { abortedReader.pidSnapshot() }

    val forkRun = "fork-cas-race"
    val primaryKey = database.database.sql(
        """SELECT c.contype::text AS kind,pg_get_constraintdef(c.oid) AS definition
           FROM pg_constraint c WHERE c.conrelid='final_pid_snapshot'::regclass AND c.conname='final_pid_snapshot_pkey'""",
    ).map { row, _ -> row.get("kind", String::class.java)!! to row.get("definition", String::class.java)!! }.one().block()
    checkThat(
        primaryKey == "p" to "PRIMARY KEY (profile_id, run_id)",
        "live Postgres primary key genuinely blocks a second final snapshot for one profile/run",
    )
    val forkPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, forkRun, database.database, database.transactions)
    val forkFixture = finalFixture(forkRun, database, forkPersistence)
    val forkPrepared = prepareFinal(forkFixture, forkPersistence)
    val start = CountDownLatch(1)
    val pool = Executors.newFixedThreadPool(2)
    val futures = (0..1).map {
        pool.submit<Throwable?> {
            start.await()
            runCatching { forkPersistence.commit(forkPrepared.lists, forkPrepared.snapshot) }.exceptionOrNull()
        }
    }
    start.countDown()
    val forkResults = futures.map { it.get() }
    pool.shutdown()
    val loser = forkResults.singleOrNull { it != null }
    val loserCauses = loser?.causeChain().orEmpty()
    val domainConflict = loser is StatusRefusal && loser.code == StatusRefusalCode.SNAPSHOT_CAS_CONFLICT
    val databaseConflict = loser is DuplicateKeyException && loserCauses.any {
        it is R2dbcDataIntegrityViolationException && it.sqlState == "23505"
    }
    val r2dbcConflict = loserCauses.filterIsInstance<R2dbcException>().firstOrNull { it.sqlState == "23505" }
    checkThat(forkResults.count { it == null } == 1 && loser != null, "exactly one concurrent real commit wins and one throws")
    checkThat(
        domainConflict || databaseConflict,
        "fork loser is rejected by domain CAS or SQLSTATE 23505 uniqueness results=${forkResults.map { it?.javaClass?.name + ":" + it?.message }}",
    )
    val forkSnapshotRows = tableRunCount(database.database, "final_pid_snapshot", forkRun)
    val forkStatusRows = tableRunCount(database.database, "final_status_publication", forkRun)
    val forkReader = R2dbcFinalPublicationReader(PROFILE_ID, forkRun, database.database)
    checkThat(
        forkSnapshotRows == 1L && forkStatusRows == forkPrepared.lists.size.toLong() && outboxCount(database.database, forkRun) == 1L,
        "fork uniqueness rejection leaves exactly one complete publication and no partial rows",
    )
    checkThat(
        forkReader.pidSnapshot() == forkPrepared.snapshot.compact && forkReader.statusObjects() == forkPrepared.lists.associate { it.uri to it.compact },
        "the single fork winner is fully fetchable and byte-complete",
    )
    println(
        "PROOF fork-cas rejection=${if (domainConflict) "SNAPSHOT_CAS_CONFLICT" else "RAW_DB_UNIQUENESS"} " +
            "outer_exception=${loser?.javaClass?.name} r2dbc_exception=${r2dbcConflict?.javaClass?.name} sqlstate=${r2dbcConflict?.sqlState} " +
            "constraint=final_pid_snapshot_pkey definition=${primaryKey?.second?.replace(' ', '_')} snapshot_rows=$forkSnapshotRows status_rows=$forkStatusRows outbox_rows=${outboxCount(database.database, forkRun)}",
    )
    println("PASS AC2_REAL_POSTGRES_CRASH_MATRIX")
    println("PROOF AC#2 attack=before-snapshot+between-snapshot-lists+between-lists-outbox+at-outbox-commit+wrong-head-digest+subsequent-mid-transaction-crash+concurrent-fork red=transaction-abort+SNAPSHOT_CAS_CONFLICT+prior-complete-retained+fork-loser-rejected recovered=same-exact-candidate fork_visible=one-complete-publication outbox_rows=1-each")
}

private fun postTeardownRoutingAndHorizon(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    val routingRun = RUN_ID
    listOf("final_status_publication", "final_pid_snapshot", "pair_snapshot_head", "status_run_publication").forEach { table ->
        database.database.sql("DELETE FROM $table WHERE profile_id=:profile AND run_id=:run")
            .bind("profile", PROFILE_ID).bind("run", routingRun).fetch().rowsUpdated().block()
    }
    database.database.sql("DELETE FROM status_outbox WHERE aggregate_id=:run AND event_type='FINAL_STATUS_PUBLICATION'")
        .bind("run", routingRun).fetch().rowsUpdated().block()
    val initialStatus = statusPairFixture(
        HarnessClock(RUN_START),
        runId = routingRun,
        snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, routingRun, database.database, database.transactions),
    )
    val initialPidDigest = sha256(initialStatus.head.compact.bytes())
    val trust = TestEnvironment.create(pidGenesisDigest = initialPidDigest)
    trust.clock.now = RUN_START.plus(Duration.ofHours(24))
    trust.projections.rotateIfDue()
    val early = RUN_START.plus(Duration.ofHours(24)).plusSeconds(321)
    trust.clock.now = early
    val fixture = finalFixture(routingRun, database, trust = trust)
    val routeClock = HarnessClock(RUN_START)
    val liveRoute = statusPairFixture(routeClock, runId = "routing-handler-run")
    val routeRequest = statusRequest(mapOf("run_id" to "routing-handler-run"))
    routeClock.now = liveRoute.head.expiresAt.minusSeconds(1)
    val beforeExpiry = liveRoute.handler.current(routeRequest).block()
    val beforeExpiryBody = responseBodyBytes(beforeExpiry)
    checkThat(
        beforeExpiry?.statusCode()?.value() == 200 && beforeExpiryBody.contentEquals(liveRoute.head.compact.bytes()),
        "real status handler serves HTTP 200 with byte-identical current-head bytes before signed expiry",
    )
    val firstStaticFetch = liveRoute.chain.current().compact.bytes()
    val secondStaticFetch = liveRoute.chain.current().compact.bytes()
    checkThat(firstStaticFetch.contentEquals(secondStaticFetch), "real current head is byte-identical when re-fetched")

    val allocationListId = "routing-sealed-write-list"
    database.database.sql(
        """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,created_at)
           VALUES(:list,:profile,:run,'WIA_CLIENT_STATUS','https://status.bg-open-wallet.test/private/allocation',1,:at)""",
    ).bind("list", allocationListId).bind("profile", PROFILE_ID).bind("run", routingRun).bind("at", RUN_START)
        .fetch().rowsUpdated().block()
    database.database.sql(
        """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value,assigned_at)
           SELECT :list,i,'UNUSED_ALLOCATABLE',0,NULL FROM generate_series(0,16383) i""",
    ).bind("list", allocationListId).fetch().rowsUpdated().block()
    val stateStore = StatusStateStore(
        R2dbcStatusRepository(database.database, database.transactions), fixture.publisher.privateOperationSeal(),
    )
    checkThat(stateStore.allocate(allocationListId, SecureRandom(), early) in 0 until 16_384, "real Postgres allocation succeeds while private operations are open")
    checkThat(
        fixture.publisher.publish(fixture.lists.first(), fixture.uris.getValue(fixture.lists.first().id), early).compact.bytes().isNotEmpty(),
        "real status publication succeeds while private operations are open",
    )
    fixture.service.earlyOperationalShutdown(early)
    expectTrust(TrustRefusalCode.FINALIZED) { trust.projections.earlyOperationalShutdown(early.minusSeconds(1)) }
    trust.projections.earlyOperationalShutdown(early)
    trust.anchors.earlyOperationalShutdown(early)
    val sealedButUnexpired = liveRoute.handler.current(routeRequest).block()
    checkThat(
        sealedButUnexpired?.statusCode()?.value() == 200 && responseBodyBytes(sealedButUnexpired).contentEquals(liveRoute.head.compact.bytes()),
        "engaging the write seal leaves the unexpired read route HTTP 200 and byte-identical",
    )
    routeClock.now = liveRoute.head.expiresAt
    expectStatus(StatusRefusalCode.CHAIN_INVALID) { liveRoute.chain.current() }
    checkThat(liveRoute.handler.current(routeRequest).block()?.statusCode()?.value() == 503, "same real status handler refuses HTTP 503 at signed-head expiry")

    database.database.sql(
        """INSERT INTO poa_association(profile_id,run_id,association_id,wia_status_uri,wia_status_index,wia_status_exp,
           ka_status_uri,ka_status_index,ka_status_exp,created_at,expires_at,last_upstream_check_at)
           VALUES(:profile,:run,:id,'wia:test',7,:expiry,'ka:test',8,:expiry,:created,:expiry,:created)""",
    ).bind("profile", PROFILE_ID).bind("run", routingRun).bind("id", "real-identity-mapping")
        .bind("created", RUN_START).bind("expiry", TEARDOWN).fetch().rowsUpdated().block()
    database.database.sql(
        """INSERT INTO poa_status_reference(association_id,credential_ordinal,list_uri,status_index,credential_valid_until,status_value)
           VALUES('real-identity-mapping',0,'poa:test',9,:expiry,0)""",
    ).bind("expiry", TEARDOWN).fetch().rowsUpdated().block()
    val deleted = database.database.sql("DELETE FROM poa_association WHERE association_id='real-identity-mapping'")
        .fetch().rowsUpdated().block() ?: 0L
    val remainingIdentityRows = database.database.sql(
        """SELECT (SELECT count(*) FROM poa_association WHERE association_id='real-identity-mapping') +
           (SELECT count(*) FROM poa_status_reference WHERE association_id='real-identity-mapping') AS n""",
    ).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: -1L
    checkThat(deleted == 1L && remainingIdentityRows == 0L, "real Postgres identity/index DELETE cascades row-count to zero")
    MappingDeletionDeadline(early).requireDeleted(early.plus(Duration.ofHours(24)))
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) { fixture.service.requirePrivateOperationAllowed() }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) { stateStore.allocate(allocationListId, SecureRandom(), early) }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        fixture.publisher.publish(fixture.lists.first(), fixture.uris.getValue(fixture.lists.first().id), early)
    }
    expectTrust(TrustRefusalCode.FINALIZED) { trust.projections.publishDecisionChange(early, trust.initialDecision.deepCopy()) }
    expectStatus(StatusRefusalCode.TOMBSTONE_COVERAGE) { fixture.service.createFinal(early, fixture.uris, fixture.coverages) }
    val short = fixture.coverages.toMutableMap().also { values ->
        val key = values.keys.first()
        values[key] = values.getValue(key).copy(exp = TEARDOWN.plus(Duration.ofDays(31)).minusSeconds(1))
    }
    expectStatus(StatusRefusalCode.TOMBSTONE_COVERAGE) { fixture.service.createFinal(TEARDOWN, fixture.uris, short) }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        MappingDeletionDeadline(early).requireDeleted(early.plus(Duration.ofHours(24)).plusSeconds(1))
    }
    trust.clock.now = TEARDOWN
    val finalTime = trust.anchors.finalizeAtTeardown()
    val tombstone = fixture.service.createFinal(TEARDOWN, fixture.uris, fixture.coverages)
    val durableReader = R2dbcFinalPublicationReader(PROFILE_ID, routingRun, database.database)
    trust.bindFinalStatusSource(
        strictFinalStatusSource(
            fixture.lists, fixture.uris, durableReader,
            PriorPidSnapshotHead(initialStatus.head.sequence, initialPidDigest),
        ),
    )
    val routingStatusRows = fixture.lists.map { list ->
        val uri = fixture.uris.getValue(list.id)
        FinalStatusListDigest(list.type.name, uri, sha256(tombstone.statusObjects.getValue(uri).bytes()))
    }.sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))
    val finalTrust = trust.projections.finalizeAtTeardown(
        routingStatusRows, sha256(tombstone.finalPidSnapshot.bytes()), sha256(finalTime.compact.bytes()),
    )
    checkThat(finalTrust.issuedAt == TEARDOWN && finalTime.issuedAt == TEARDOWN, "final trust and time heads retain exact signed teardown")
    checkThat(
        durableReader.pidSnapshot().bytes().contentEquals(durableReader.pidSnapshot().bytes()),
        "durable final static head is byte-identical on repeated reads",
    )

    val catalogue = KeyCatalogue.load(Path.of("infra/key-management/catalogue.json"))
    val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val custodianKey = ecGen.generateKeyPair()
    val checkerKey = ecGen.generateKeyPair()
    val broker = TypedKeyBroker(
        "disposable-clone-plus-31d",
        catalogue,
        operatorApprovalKeys = mapOf("custodian-1" to custodianKey.public, "checker-1" to checkerKey.public),
    )
    val issuer = broker.provisionStaticCatalogue()
    val signer = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val signerSvid = issuer.issue("spiffe://bg-open-wallet.test/${signer.serviceOwner.lowercase()}")
    val signedBeforeExpiry = broker.sign(signerSvid, signer.keyId, signer.purpose, signer.domain, "before-expiry".toByteArray())
    val destroyExp = Instant.now().epochSecond + 600L
    fun signDestroyApproval(role: String, subject: String, pair: KeyPair, jti: String): Approval {
        val payload = approvalSigningPayload(
            action = "DESTROY",
            domain = signer.domain,
            keyId = signer.keyId,
            role = role,
            subject = subject,
            runId = "disposable-clone-plus-31d",
            keyVersionId = signedBeforeExpiry.keyVersionId,
            jti = jti,
            expiresAtEpochSecond = destroyExp,
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, destroyExp)
    }
    val approvals = setOf(
        signDestroyApproval("KEY_CUSTODIAN", "custodian-1", custodianKey, "clone-destroy-custodian-1"),
        signDestroyApproval("CHECKER", "checker-1", checkerKey, "clone-destroy-checker-1"),
    )
    checkThat(broker.destroy(signerSvid, signer.keyId, signer.domain, approvals), "real signer key is destroyed at accelerated +31d")
    checkThat(broker.status(signer.keyId) == KeyStatus.DESTROYED, "real key broker reports DESTROYED")
    expectBroker(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        broker.sign(signerSvid, signer.keyId, signer.purpose, signer.domain, "after-expiry".toByteArray())
    }
    val plaintext = "fixture clone encrypted object".toByteArray()
    val objectDigest = sha256(plaintext)
    val objectKeyId = "syn-evidence-object-$objectDigest"
    val objectDefinition = requireNotNull(catalogue.pattern(objectKeyId))
    val objectSvid = issuer.issue("spiffe://bg-open-wallet.test/ops-evidence")
    val aad = "$objectDigest\u0000$RUN_ID\u0000FIXTURE_CLONE".toByteArray()
    broker.wrap(objectSvid, objectKeyId, objectDefinition.purpose, "evidence", aad, ByteArrayInputStream(plaintext), objectDigest, 1024)
    checkThat(broker.destroyForCryptoErasure(objectSvid, objectKeyId, objectDefinition.purpose, "evidence"), "real per-object key is crypto-erased")
    checkThat(broker.status(objectKeyId) == KeyStatus.DESTROYED, "crypto-erasure tombstone is DESTROYED")
    expectBroker(KeyBrokerRefusalReason.KEY_REUSE) {
        broker.wrap(objectSvid, objectKeyId, objectDefinition.purpose, "evidence", aad, ByteArrayInputStream(plaintext), objectDigest, 1024)
    }
    checkThat(tombstone.teardown == TEARDOWN && tombstone.expiresAt == TEARDOWN.plus(Duration.ofDays(31)) && fixture.service.replay() == tombstone, "tombstone timestamps and bytes are never rewritten")
    println("PASS AC3_AC4_STATIC_GONE_PURGE_AND_ORIGINAL_HORIZON")
    println("PROOF AC#3 real_handler=HTTP_200_BEFORE_EXPIRY+HTTP_200_SEALED_BUT_UNEXPIRED+HTTP_503_AT_SIGNED_HEAD_EXPIRY chain_refusal=CHAIN_INVALID real_postgres_delete_rows=1 remaining_identity_rows=0 static_refetch_byte_identical=true fixed_410_head_and_edge_routing=FIXTURE_ONLY_DELEGATED_TO_BGOW_001_47")
    println("PROOF AC#4 attack=sealed-write-allocation+sealed-write-publish+backdate+resign+early-final+horizon-rewrite+late-mapping+retained-key red=TEARDOWN_SEALED+FINALIZED+TOMBSTONE_COVERAGE+NON_CURRENT_KEY_STATUS+KEY_REUSE pre_seal_allocation_and_publish=SUCCEED key_status=DESTROYED listener_surface=NO_DISTINCT_REAL_DESTRUCTION_SURFACE_CLONE_ONLY")
}

private fun immutableControllerAndClosure(postgres: EmbeddedPostgres) {
    var database = databaseHarness(postgres)
    val repository = Path.of("").toAbsolutePath().normalize()
    val closureBytes = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
    val closureDigest = TeardownArtifactTooling.verifyClosure(repository, closureBytes)
    val inventory = FixtureInventory.create(closureDigest)
    checkThat(OPERATIONS == listOf("DELETE", "INSPECT_ABSENCE", "RESTART_PROBE", "RESTORE_PROBE"), "adapter operations equal the independent exact order")
    val inventoryBytes = Files.readAllBytes(repository.resolve("integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json"))
    val inventoryDigest = TeardownArtifactTooling.verifyFixtureInventory(inventoryBytes, inventory, closureDigest)
    val trigger = trigger(closureDigest, database.database, 'A')
    CanonicalJson.parseExact(trigger.installationBytes())
    trigger.sealInventory(inventoryBytes)
    expectController(ControllerRefusalReason.INVENTORY_ALREADY_SEALED) { trigger.sealInventory(inventoryBytes) }
    expectController(ControllerRefusalReason.TRIGGER_IMMUTABLE) { trigger.postpone(TEARDOWN.plusSeconds(1)) }
    expectController(ControllerRefusalReason.TRIGGER_IMMUTABLE) { trigger.backdate(TEARDOWN.minusSeconds(1)) }
    expectController(ControllerRefusalReason.TRIGGER_IMMUTABLE) { trigger.disable() }
    expectController(ControllerRefusalReason.TRIGGER_IMMUTABLE) { trigger.replace("f".repeat(64)) }
    expectController(ControllerRefusalReason.WRONG_FIRE_TIME) {
        trigger(closureDigest, database.database, 'A').fire(TEARDOWN.plusSeconds(1), fixtureClone(inventory), inventory, evidenceContext(inventoryDigest), entrypointDigest(closureBytes), ContentAddressedEvidenceStore(TEARDOWN))
    }
    val clone = fixtureClone(inventory)
    val result = trigger.fire(TEARDOWN, clone, inventory, evidenceContext(inventoryDigest), entrypointDigest(closureBytes), ContentAddressedEvidenceStore(TEARDOWN))
    checkThat(result.sealed && !result.failSafeInvoked && result.purgeReceiptBytes != null, "sealed exact-time controller exports purge receipt")
    inventory.purgeSurfaces.forEach { checkThat(clone.operations(it.surfaceId) == OPERATIONS, "every adapter executes exact ordered operation set") }
    checkThat(clone.isEmpty() && result.internalAccessDestroyed && result.uploadCapabilityDestroyed, "all surfaces and capabilities destroyed")
    expectController(ControllerRefusalReason.CAPABILITY_DESTROYED) { clone.delete(inventory.purgeSurfaces.first()) }
    expectController(ControllerRefusalReason.ALREADY_FIRED) {
        trigger.fire(TEARDOWN, clone, inventory, evidenceContext(inventoryDigest), entrypointDigest(closureBytes), ContentAddressedEvidenceStore(TEARDOWN))
    }
    postgres.restart()
    database = databaseHarness(postgres)
    val reconstructed = trigger(closureDigest, database.database, 'A')
    expectController(ControllerRefusalReason.INVENTORY_ALREADY_SEALED) { reconstructed.sealInventory(inventoryBytes) }
    expectController(ControllerRefusalReason.ALREADY_FIRED) {
        reconstructed.fire(TEARDOWN, fixtureClone(inventory), inventory, evidenceContext(inventoryDigest), entrypointDigest(closureBytes), ContentAddressedEvidenceStore(TEARDOWN))
    }
    val failSafeClone = fixtureClone(inventory)
    val failSafe = trigger(closureDigest, database.database, 'B').fire(
        TEARDOWN, failSafeClone, inventory, evidenceContext(inventoryDigest), entrypointDigest(closureBytes), ContentAddressedEvidenceStore(TEARDOWN),
    )
    checkThat(!failSafe.sealed && failSafe.failSafeInvoked && failSafe.purgeReceiptBytes == null && failSafeClone.failSafeInvoked(), "unsealed exact-project fail-safe deletes without acceptable receipt")
    closureMutationProof(repository, closureBytes, closureDigest)
    val nonCanonical = closureBytes + byteArrayOf('\n'.code.toByte())
    expectArtifact(ArtifactRefusalReason.NOT_CANONICAL) { TeardownArtifactTooling.verifyClosure(repository, nonCanonical) }
    println("PASS AC5_IMMUTABLE_AUTOMATIC_CONTROLLER_CLOSURE")
    println("PROOF AC#5 attack=postpone+backdate+disable+replace+second-seal+late-fire+second-fire+restart-reconstruct-reseal+restart-reconstruct-refire+runtime-byte-mutation+noncanonical red=TRIGGER_IMMUTABLE+INVENTORY_ALREADY_SEALED+WRONG_FIRE_TIME+ALREADY_FIRED+CLOSURE_MISMATCH+NOT_CANONICAL durable_store=Postgres-row unsealed=exact-project-stop-delete-no-receipt")
}

private fun evidenceGeneratorVerifier(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    val repository = Path.of("").toAbsolutePath().normalize()
    val closureBytes = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
    val closureDigest = TeardownArtifactTooling.verifyClosure(repository, closureBytes)
    val inventory = FixtureInventory.create(closureDigest)
    val inventoryBytes = TeardownArtifactTooling.generateInventory(inventory)
    val inventoryDigest = TeardownArtifactTooling.verifyFixtureInventory(inventoryBytes, inventory, closureDigest)
    val context = evidenceContext(inventoryDigest)
    checkThat(
        GONE_BODY.contentEquals("{\"code\":\"GONE\",\"schema_version\":1}".toByteArray(StandardCharsets.UTF_8)),
        "GONE body equals independent exact literal",
    )
    val purgeStore = ContentAddressedEvidenceStore(context.observedAt)
    val controller = trigger(closureDigest, database.database, 'C')
    controller.sealInventory(inventoryBytes)
    val purge = requireNotNull(controller.fire(TEARDOWN, fixtureClone(inventory), inventory, context, entrypointDigest(closureBytes), purgeStore).purgeReceiptBytes)
    val purgeDigest = sha256(purge)
    assertControllerClosedSchema("purge", purge, "surface_id") { attacked ->
        PurgeReceiptTool.verify(attacked, context, inventory, closureDigest, entrypointDigest(closureBytes))
    }
    val staticObservations = mapOf(
        "final-status" to StaticObservation(200, "fixture-final-status".toByteArray(), fixedHeaders("application/jose", "fixture-final-status".length)),
        "release-history" to StaticObservation(200, "fixture-history".toByteArray(), fixedHeaders("application/json", "fixture-history".length)),
    )
    val static = TeardownArtifactTooling.generateStaticProbeSet(context, inventory, staticObservations)
    TeardownArtifactTooling.verifyStaticProbeSet(static, context, inventory)
    assertArtifactClosedSchema("static", static, "route_id") { attacked ->
        TeardownArtifactTooling.verifyStaticProbeSet(attacked, context, inventory)
    }
    val dynamic = TeardownArtifactTooling.generateDynamicGoneProbeSet(context, inventory, purgeDigest, 7, 7)
    TeardownArtifactTooling.verifyDynamicGoneProbeSet(dynamic, context, inventory, purgeDigest)
    assertArtifactClosedSchema("dynamic-gone", dynamic, "case_id") { attacked ->
        TeardownArtifactTooling.verifyDynamicGoneProbeSet(attacked, context, inventory, purgeDigest)
    }
    expectArtifact(ArtifactRefusalReason.FIXED_GONE_MISMATCH) {
        TeardownArtifactTooling.generateDynamicGoneProbeSet(context, inventory, purgeDigest, 7, 8)
    }
    val archiveObjects = listOf("anchor".toByteArray(), "index".toByteArray(), "object".toByteArray())
    val fullRead = archiveObjects.fold(ByteArray(0)) { acc, bytes -> acc + bytes }
    val history = TeardownArtifactTooling.generateHistoryReverification(
        context, sha256(archiveObjects[0]), sha256(archiveObjects[1]), archiveObjects, fullRead, fullRead.copyOf(),
    )
    TeardownArtifactTooling.verifyHistoryReverification(history, context)
    assertArtifactClosedSchema("history", history, null) { attacked ->
        TeardownArtifactTooling.verifyHistoryReverification(attacked, context)
    }
    expectArtifact(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH) {
        TeardownArtifactTooling.generateHistoryReverification(context, sha256(archiveObjects[0]), sha256(archiveObjects[1]), archiveObjects, fullRead, fullRead + 1)
    }
    expectArtifact(ArtifactRefusalReason.RETENTION_INVALID) { ContentAddressedEvidenceStore(context.observedAt, RETENTION_DAYS - 1) }
    val finalStore = ContentAddressedEvidenceStore(context.observedAt)
    val upload = FinalObserverUploadCapability(finalStore)
    val staticPath = upload.create("application/vnd.bg-open-wallet.release-static-route-probe-set.v1+jcs", static)
    val dynamicPath = upload.create("application/vnd.bg-open-wallet.release-dynamic-gone-probe-set.v1+jcs", dynamic)
    val historyPath = upload.create("application/vnd.bg-open-wallet.release-history-archive-reverification.v1+jcs", history)
    upload.destroy()
    checkThat(upload.destroyed() && finalStore.size() == 3 && purgeStore.size() == 1, "separate exact-type and purge upload capabilities are destroyed")
    listOf(staticPath to static, dynamicPath to dynamic, historyPath to history).forEach { (path, bytes) ->
        checkThat(path.endsWith(sha256(bytes)) && finalStore.get(path).contentEquals(bytes), "path digest equals exact stored JCS octets")
    }
    checkThat(finalStore.retainedUntil() == context.observedAt.plus(Duration.ofDays(180)), "evidence retention is at least 180 days")
    expectArtifact(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH) {
        finalStore.createIfAbsent("application/test", static)
    }
    val reordered = inventory.copy(staticRoutes = inventory.staticRoutes.reversed())
    expectArtifact(ArtifactRefusalReason.ORDER_OR_CARDINALITY) {
        TeardownArtifactTooling.verifyFixtureInventory(TeardownArtifactTooling.generateInventory(reordered), reordered, closureDigest)
    }
    println("PASS AC6_INVENTORY_AND_FOUR_EVIDENCE_TOOLING")
    println("PROOF AC#6 attack=reordered-inventory+state-mutation+archive-byte-change+short-retention+content-overwrite+unknown-member+outcome-FAIL+missing-required red=ORDER_OR_CARDINALITY+FIXED_GONE_MISMATCH+CONTENT_ADDRESS_MISMATCH+RETENTION_INVALID+SCHEMA_INVALID schemas=static+gone+purge+archive closed=true jcs=true retention_days=180")
}

private fun finalFixture(
    runId: String,
    database: DatabaseHarness,
    persistence: FinalPublicationPersistence = R2dbcFinalPublicationPersistence(PROFILE_ID, runId, database.database, database.transactions),
    trust: TestEnvironment? = null,
): FinalFixture {
    fun signerFor(id: String): StatusSigner = trust?.certificates?.get(id)?.let { (signer, cert) ->
        StatusSigner(id, signer.pair, cert)
    } ?: StatusSigner(id)
    val localPid = signerFor("pid-status-signer")
    val setOnlyPid = object : ProjectionSigner by localPid {
        override fun signFinalP1363(signingInput: ByteArray): ByteArray =
            error("The PID broker requires the complete final set")

        override fun signFinalSetP1363(inputs: List<ByteArray>, snapshot: FinalJwsDigestTemplate?): List<ByteArray> {
            check(inputs.size == 2 && snapshot != null)
            return localPid.signFinalSetP1363(inputs, snapshot)
        }
    }
    val signers = listOf(signerFor("wia-status-signer"), signerFor("ka-status-signer"),
        setOnlyPid, signerFor("poa-status-signer"))
    val authority = StatusAuthority()
    val seal = PrivateOperationSeal.durable(
        R2dbcFinalPublicationPersistence(PROFILE_ID, runId, database.database, database.transactions),
    )
    val publisher = StatusListPublisher(PROFILE_ID, runId, "https://status.bg-open-wallet.test", signers, authority, seal)
    val onboardingTypes = listOf(
        StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PID_MDOC,
        StatusListType.PID_SD_JWT_VC, StatusListType.PROOF_OF_AGE_MDOC,
    )
    val lists = onboardingTypes.mapIndexed { index, type ->
        StatusList.create("$runId-$index", type, SecureRandom()).also { list ->
            val allocatable = (0 until 16_384).first { list.stateAt(it) == bg.openwallet.statusservice.IndexState.UNUSED_ALLOCATABLE }
            list.allocate(RandomIndexSource { allocatable })
        }
    }
    val uris = lists.associate { it.id to "https://status.bg-open-wallet.test/${statusNamespace(it.type)}/v1/$runId/${it.id}" }
    val horizon = TEARDOWN.plus(Duration.ofDays(31))
    val coverage = TombstoneCoverage(RUN_START, horizon, RUN_START, horizon, RUN_START, horizon, TEARDOWN, horizon)
    val coverages = signers.associate { it.logicalKeyId to coverage }
    val snapshotBuilder = FinalPidSnapshotBuilder(PROFILE_ID, runId, signers.single { it.logicalKeyId == "pid-status-signer" }, authority)
    val service = TeardownService(
        RUN_START, TEARDOWN, lists, publisher,
        snapshotBuilder,
        persistence, seal,
    )
    return FinalFixture(service, lists, publisher, snapshotBuilder, persistence, uris, coverages)
}

private fun prepareFinal(fixture: FinalFixture, persistence: FinalPublicationPersistence): PreparedFinal {
    val epoch = persistence.currentEpoch()
    val horizon = TEARDOWN.plus(Duration.ofDays(31))
    val sources = fixture.lists.map { StatusListSource(it, fixture.uris.getValue(it.id)) }
    val (published, snapshot) = fixture.publisher.publishFinalSet(sources, fixture.snapshotBuilder, epoch, TEARDOWN, horizon)
    return PreparedFinal(published, snapshot)
}

private fun statusNamespace(type: StatusListType): String = when (type) {
    StatusListType.WIA_CLIENT_STATUS -> "wia"
    StatusListType.KA_KEY_STORAGE_STATUS -> "ka"
    StatusListType.PROOF_OF_AGE_MDOC -> "poa"
    StatusListType.PID_MDOC -> "pid-mdoc"
    StatusListType.PID_SD_JWT_VC -> "pid-sd-jwt"
    StatusListType.GENERIC_MEMBERSHIP_SD_JWT_VC -> error("unexpected membership list in teardown")
}

private fun finalLists(objects: Map<String, StatusBytes>, type: StatusListType): List<CandidateStatusList> =
    objects.filterKeys { it.startsWith("https://status.bg-open-wallet.test/${statusNamespace(type)}/v1/") }
        .map { (uri, bytes) -> CandidateStatusList(type, uri, bytes.bytes()) }

private fun databaseHarness(postgres: EmbeddedPostgres): DatabaseHarness {
    val factory = ConnectionFactories.get(postgres.r2dbcUrl)
    return DatabaseHarness(DatabaseClient.create(factory), TransactionalOperator.create(R2dbcTransactionManager(factory)))
}

private fun installCrashTrigger(database: DatabaseClient, runId: String, table: String, timing: String, index: Int) {
    database.sql(
        """CREATE OR REPLACE FUNCTION bgow_lifecycle_crash_$index() RETURNS trigger AS ${'$'}${'$'}
           BEGIN IF NEW.run_id='$runId' THEN RAISE EXCEPTION 'BGOW_CRASH_$index'; END IF; RETURN NEW; END;
           ${'$'}${'$'} LANGUAGE plpgsql""",
    ).fetch().rowsUpdated().block()
    database.sql(
        "CREATE TRIGGER bgow_lifecycle_crash_$index $timing INSERT ON $table FOR EACH ROW EXECUTE FUNCTION bgow_lifecycle_crash_$index()",
    ).fetch().rowsUpdated().block()
}

private fun dropCrashTrigger(database: DatabaseClient, table: String, index: Int) {
    database.sql("DROP TRIGGER bgow_lifecycle_crash_$index ON $table").fetch().rowsUpdated().block()
    database.sql("DROP FUNCTION bgow_lifecycle_crash_$index()").fetch().rowsUpdated().block()
}

private fun finalRowCount(database: DatabaseClient, runId: String): Long = database.sql(
    "SELECT (SELECT count(*) FROM final_pid_snapshot WHERE run_id=:run)+(SELECT count(*) FROM final_status_publication WHERE run_id=:run) AS n",
).bind("run", runId).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

private fun tableRunCount(database: DatabaseClient, table: String, runId: String): Long {
    check(table in setOf("final_pid_snapshot", "final_status_publication"))
    return database.sql("SELECT count(*) AS n FROM $table WHERE profile_id=:profile AND run_id=:run")
        .bind("profile", PROFILE_ID).bind("run", runId)
        .map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L
}

private fun outboxCount(database: DatabaseClient, runId: String): Long = database.sql(
    "SELECT count(*) AS n FROM status_outbox WHERE aggregate_id=:run AND event_type='FINAL_STATUS_PUBLICATION'",
).bind("run", runId).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

private fun installTriggerStateSchema(database: DatabaseClient) {
    database.sql(
        """CREATE TABLE teardown_trigger_state(
           profile_id text NOT NULL,run_id text NOT NULL,trigger_id text NOT NULL,controller_digest text NOT NULL,
           inventory_bytes bytea,fired boolean NOT NULL DEFAULT false,
           PRIMARY KEY(profile_id,run_id,trigger_id,controller_digest))""",
    ).fetch().rowsUpdated().block()
}

private fun trigger(closureDigest: String, database: DatabaseClient, triggerByte: Char): ImmutableTeardownTrigger = ImmutableTeardownTrigger.install(
    TriggerInstallation(
        RUN_ID, RUN_START, TEARDOWN, closureDigest, triggerByte.toString().repeat(43), sha256("fixture-project-scope".toByteArray()),
        RUN_START.minusSeconds(600),
    ),
    R2dbcTeardownTriggerStateStore(database),
)

private fun assertArtifactClosedSchema(
    verifier: String,
    bytes: ByteArray,
    rowRequiredField: String?,
    verify: (ByteArray) -> Unit,
) {
    closedSchemaAttacks(bytes, rowRequiredField).forEach { (attack, attacked) ->
        val failure = runCatching { verify(attacked) }.exceptionOrNull()
        checkThat(failure is ArtifactRefused && failure.reason == ArtifactRefusalReason.SCHEMA_INVALID, "$verifier $attack rejected by closed schema")
        observedReasons += ArtifactRefusalReason.SCHEMA_INVALID.name
    }
    println("PROOF closed-schema verifier=$verifier attacks=unknown-member+outcome-FAIL+missing-required red=SCHEMA_INVALID")
}

private fun assertControllerClosedSchema(
    verifier: String,
    bytes: ByteArray,
    rowRequiredField: String,
    verify: (ByteArray) -> Unit,
) {
    closedSchemaAttacks(bytes, rowRequiredField).forEach { (attack, attacked) ->
        val failure = runCatching { verify(attacked) }.exceptionOrNull()
        checkThat(
            failure is ControllerRefused && failure.reason == ControllerRefusalReason.INVENTORY_BINDING_INVALID,
            "$verifier $attack rejected by closed schema",
        )
    }
    println("PROOF closed-schema verifier=$verifier attacks=unknown-member+outcome-FAIL+missing-required red=INVENTORY_BINDING_INVALID")
}

private fun closedSchemaAttacks(bytes: ByteArray, rowRequiredField: String?): List<Pair<String, ByteArray>> {
    val attacks = mutableListOf<Pair<String, (ObjectNode) -> Unit>>()
    attacks += "unknown-root-member" to { it.put("unknown_member", true) }
    attacks += "root-outcome-FAIL" to { it.put("outcome", "FAIL") }
    attacks += "missing-root-required" to { it.remove("source_commit") }
    if (rowRequiredField != null) {
        attacks += "unknown-row-member" to { (it["rows"][0] as ObjectNode).put("unknown_member", true) }
        attacks += "row-outcome-FAIL" to { (it["rows"][0] as ObjectNode).put("outcome", "FAIL") }
        attacks += "missing-row-required" to { (it["rows"][0] as ObjectNode).remove(rowRequiredField) }
    }
    return attacks.map { (name, mutate) ->
        val node = CanonicalJson.parseExact(bytes)
        mutate(node)
        name to CanonicalJson.encode(node)
    }
}

private fun fixtureClone(inventory: TeardownInventory) = DisposableFixtureClone(
    FIXTURE_CLONE_MARKER, inventory.purgeSurfaces.map(PurgeSurface::surfaceId), sha256("fixture-project-scope".toByteArray()),
)

private fun evidenceContext(inventoryDigest: String) = EvidenceContext(
    RUN_ID, SOURCE_COMMIT, TEARDOWN, TEARDOWN.plusSeconds(900), inventoryDigest,
)

private fun entrypointDigest(closure: ByteArray): String = CanonicalJson.parseExact(closure)["controller_adapters"][0]["entrypoint_sha256"].asString()

private fun closureMutationProof(repository: Path, closureBytes: ByteArray, closureDigest: String) {
    val scratchRoot = Path.of(requireNotNull(System.getProperty("bgow.lifecycle.postgres-scratch"))).parent
        .resolve("DISPOSABLE_FIXTURE_CLONE_CLOSURE_MUTATION")
    if (Files.exists(scratchRoot)) Files.walk(scratchRoot).sorted(Comparator.reverseOrder()).forEach(Files::delete)
    TeardownArtifactTooling.runtimePaths.forEach { relative ->
        val source = repository.resolve(relative)
        val target = scratchRoot.resolve(relative)
        Files.createDirectories(target.parent)
        Files.copy(source, target, StandardCopyOption.COPY_ATTRIBUTES)
    }
    val entrypoint = scratchRoot.resolve(TeardownArtifactTooling.runtimePaths.first())
    Files.write(entrypoint, Files.readAllBytes(entrypoint) + "# attacked\n".toByteArray(StandardCharsets.UTF_8))
    Files.setPosixFilePermissions(entrypoint, setOf(
        PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE,
        PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_EXECUTE,
    ))
    val attackedDigest = sha256(TeardownArtifactTooling.generateClosure(scratchRoot))
    checkThat(attackedDigest != closureDigest, "one runtime byte changes closure digest")
    expectArtifact(ArtifactRefusalReason.CLOSURE_MISMATCH) { TeardownArtifactTooling.verifyClosure(scratchRoot, closureBytes) }
    Files.walk(scratchRoot).sorted(Comparator.reverseOrder()).forEach(Files::delete)
}

private fun verifyObligations(tests: Set<String>) {
    val rows = Files.readAllLines(Path.of("integration/presentation/lifecycle/lifecycle-teardown-obligations.tsv")).drop(1)
    checkThat(rows.isNotEmpty(), "obligation map nonempty")
    rows.forEach { row ->
        val fields = row.split('\t')
        checkThat(fields.size == 2 && fields[1] in tests && (assertions[fields[1]] ?: 0) > 0, "mapped exercised obligation $row")
    }
    checkThat(rows.map { it.substringBefore('\t') }.distinct().size == rows.size, "obligations unique")
    val repository = Path.of("").toAbsolutePath().normalize()
    LifecycleComposition.verify(
        repository, Files.readAllBytes(repository.resolve(LifecycleComposition.compositionPath)),
        Files.readAllBytes(repository.resolve(LifecycleComposition.expectedResultsPath)),
    )
    println("PROOF obligations=${rows.size} mapped=true discard_failure_guard=true composition_digest_bound=true")
}

private fun checkThat(value: Boolean, message: String) {
    assertions[currentTest] = (assertions[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

private fun responseBodyBytes(response: org.springframework.web.reactive.function.server.ServerResponse?): ByteArray {
    val resolved = requireNotNull(response)
    val inserterField = resolved.javaClass.getDeclaredField("inserter")
    check(inserterField.trySetAccessible())
    val inserter = requireNotNull(inserterField.get(resolved))
    return inserter.javaClass.declaredFields.mapNotNull { field ->
        check(field.trySetAccessible())
        (field.get(inserter) as? ByteArray)?.copyOf()
    }.single()
}

private fun expectStatus(reason: StatusRefusalCode, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is StatusRefusal && failure.code == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun expectTrust(reason: TrustRefusalCode, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is TrustRefusal && failure.code == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun expectCache(reason: CacheRejectionReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is CacheRejected && failure.reason == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun expectController(reason: ControllerRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is ControllerRefused && failure.reason == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun expectArtifact(reason: ArtifactRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is ArtifactRefused && failure.reason == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun expectBroker(reason: KeyBrokerRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is KeyBrokerRefusalException && failure.reason == reason, "$reason got ${failure?.javaClass?.simpleName}:${failure?.message}")
    observedReasons += reason.name
}

private fun Throwable.causeChain(): List<Throwable> = generateSequence(this) { current ->
    current.cause?.takeUnless { it === current }
}.toList()
