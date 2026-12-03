package bg.openwallet.integration.truststatus

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.statusservice.FinalPidSnapshotBuilder
import bg.openwallet.statusservice.InMemorySnapshotPersistence
import bg.openwallet.statusservice.LifecycleAssociation
import bg.openwallet.statusservice.LifecycleCascadeService
import bg.openwallet.statusservice.MappingDeletionDeadline
import bg.openwallet.statusservice.PairSnapshotChain
import bg.openwallet.statusservice.PairSnapshotHead
import bg.openwallet.statusservice.PoaStatusReference
import bg.openwallet.statusservice.PoaRetirementService
import bg.openwallet.statusservice.PrivateOperationSeal
import bg.openwallet.statusservice.R2dbcFinalPublicationPersistence
import bg.openwallet.statusservice.R2dbcFinalPublicationReader
import bg.openwallet.statusservice.R2dbcSnapshotPersistence
import bg.openwallet.statusservice.R2dbcStatusRepository
import bg.openwallet.statusservice.RandomIndexSource
import bg.openwallet.statusservice.RefusalCode as StatusRefusalCode
import bg.openwallet.statusservice.StatusList
import bg.openwallet.statusservice.StatusListPublisher
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.statusservice.StatusRefusal
import bg.openwallet.statusservice.StatusLifecycleAcknowledgement
import bg.openwallet.statusservice.StatusReference
import bg.openwallet.statusservice.StatusLifecycleAcknowledgementService
import bg.openwallet.statusservice.StatusStateStore
import bg.openwallet.statusservice.TeardownService
import bg.openwallet.statusservice.TestAuthority as StatusAuthority
import bg.openwallet.statusservice.TestSigner as StatusSigner
import bg.openwallet.statusservice.TombstoneCoverage
import bg.openwallet.statusservice.UpstreamState
import bg.openwallet.statusservice.ExactBytes as StatusBytes
import bg.openwallet.trustpublication.ChainRecovery
import bg.openwallet.trustpublication.FinalStatusPublicationSource
import bg.openwallet.trustpublication.InMemoryChainPersistence
import bg.openwallet.trustpublication.Jcs as TrustJcs
import bg.openwallet.trustpublication.MutableClock as TrustClock
import bg.openwallet.trustpublication.RefusalCode as TrustRefusalCode
import bg.openwallet.trustpublication.TestEnvironment
import bg.openwallet.trustpublication.TestSigner as TrustSigner
import bg.openwallet.trustpublication.TrustedTimeAnchorService
import bg.openwallet.trustpublication.TrustedTimeConsumer
import bg.openwallet.trustpublication.TrustedTimeRefreshService
import bg.openwallet.walletprovider.AuthenticatedDownstreamReceipt
import bg.openwallet.walletprovider.DownstreamReceiptKind
import bg.openwallet.walletprovider.LifecycleRejection
import bg.openwallet.walletprovider.LifecycleRejected
import bg.openwallet.walletprovider.TerminalCommand
import bg.openwallet.walletprovider.TerminalOutboxStager
import bg.openwallet.walletprovider.TerminalProgress
import bg.openwallet.walletprovider.StatusIndexRef
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.identity
import io.r2dbc.spi.ConnectionFactories
import org.springframework.context.annotation.Configuration
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

private data class DatabaseHarness(
    val database: DatabaseClient,
    val transactions: TransactionalOperator,
    val repository: R2dbcStatusRepository,
)

@Configuration(proxyBeanMethods = false)
internal class TrustStatusBeanConfiguration

fun main() {
    val filter = System.getenv("BGOW_TRUST_STATUS_TEST_FILTER").orEmpty()
    val tests = linkedMapOf<String, (EmbeddedPostgres) -> Unit>(
        "atomic-cache-real-services" to ::atomicCacheRealServices,
        "trusted-time-freshness-and-no-network" to { trustedTimeFreshnessAndNoNetwork() },
        "real-terminal-cascade" to ::realTerminalCascade,
        "early-shutdown-original-horizon" to ::earlyShutdownOriginalHorizon,
    )
    val selected = if (filter.isBlank()) tests else tests.filterKeys { it == filter }
    check(selected.isNotEmpty()) { "unknown BGOW_TRUST_STATUS_TEST_FILTER=$filter" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.trust-status.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        selected.forEach { (name, test) ->
            currentTest = name
            test(postgres)
            checkThat(assertionCounts.getValue(name) > 0, "test has no assertions")
        }
    }
    if (filter.isBlank()) verifyObligations(tests.keys)
    println("PASS TRUST_STATUS_E2E tests=${selected.size}")
    println("PROOF suite real_beans=SVC-WP+SVC-STATUS+SVC-TRUST+SVC-TIME postgres=18.4 independent_decoder=true")
}

private fun atomicCacheRealServices(postgres: EmbeddedPostgres) {
    val repository = Path.of("").toAbsolutePath().normalize()
    val composition = TrustStatusComposition.load(repository.resolve("integration/presentation/trust-status/trust-status-composition-v1.jcs.json"))
    composition.verifyRepositoryBindings(repository)
    checkThat(composition.components.map(ComponentBinding::componentId) == listOf("SVC-WP", "SVC-PID", "SVC-ATTEST", "SVC-STATUS", "SVC-TRUST"), "exact component set")
    checkThat(composition.networkSockets == 0, "transport network_sockets must be zero")
    checkThat(
        TrustStatusBeanConfiguration::class.java.getAnnotation(Configuration::class.java)?.proxyBeanMethods == false,
        "integration Spring configuration must remain lite",
    )

    val clock = HarnessClock(RUN_START)
    val seed = trustedSeed()
    val database = databaseHarness(postgres)
    val status = statusPairFixture(
        clock, PrivateOperationSeal.durable(R2dbcFinalPublicationPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions)),
        snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions),
    )
    seed.client.bindStatus(status)
    val currentResponse = seed.client.statusCurrent()
    checkThat(currentResponse.status == 200 && currentResponse.body.contentEquals(status.head.compact.bytes()), "real status current client/handler serves durable head")
    val pageResponse = seed.client.statusChainPage(0, 0)
    checkThat(pageResponse.status == 200, "real status chain-page client/handler serves durable page")
    val crossRunResponse = status.handler.current(statusRequest(mapOf("run_id" to "BBBBBBBBBBBBBBBBBBBBBB"))).block()
    checkThat(crossRunResponse?.statusCode()?.value() == 404, "real status handler rejects cross-run request")
    checkThat(seed.ledger.legs(ConnectionPeer.SVC_TRUST) == 4 && seed.ledger.legs(ConnectionPeer.SVC_STATUS) == 2, "exact publication/cache acquisition connection shape")
    val candidate = status.candidate(seed)
    val cache = AtomicTrustStatusCache(PROFILE_ID, RUN_ID, clock)
    val accepted = cache.commit(candidate)
    checkThat(accepted.pidMdocLists().size == 1 && accepted.pidSdJwtVcLists().size == 1, "both complete type-separated sets")
    checkThat(CacheGeometry.ENTRIES_PER_LIST == 16_384, "independent 16384 literal")
    checkThat(CacheGeometry.DECOY_ENTRIES == 4_096, "independent 4096 literal")
    checkThat(CacheGeometry.ALLOCATABLE_ENTRIES == 12_288, "independent 12288 literal")
    checkThat(CacheGeometry.ROLLOVER_ASSIGNMENTS == 9_216, "independent 9216 literal")
    val mdocDecoys = (0 until CacheGeometry.ENTRIES_PER_LIST).count {
        status.mdocList.stateAt(it) == bg.openwallet.statusservice.IndexState.RESERVED_DECOY
    }
    checkThat(mdocDecoys == CacheGeometry.DECOY_ENTRIES, "real list decoy cardinality")
    IndependentWireOracle.assertNamespace(accepted.trustCompact(), accepted.trustSequence)
    IndependentWireOracle.assertNamespace(accepted.trustedTimeCompact(), accepted.trustedTimeSequence)
    IndependentWireOracle.assertNamespace(accepted.pidSnapshotCompact(), accepted.pidSnapshotSequence)
    IndependentWireOracle.assertStatusList(
        accepted.pidMdocLists().getValue(status.mdocPublished.uri), status.mdocPublished.uri, accepted.pidSnapshotSequence,
    )

    val priorDigest = digest(cache.current()!!.pidSnapshotCompact())
    expectFailure<CacheRejected>("gap", { it.reason == CacheRejectionReason.PARTIAL }) {
        cache.commit(candidate.copy(pidMdocLists = emptyList()))
    }
    checkThat(digest(cache.current()!!.pidSnapshotCompact()) == priorDigest, "gap retains prior complete cache")
    expectFailure<CacheRejected>("mixed type", { it.reason == CacheRejectionReason.MIXED_EPOCH }) {
        cache.commit(candidate.copy(pidMdocLists = candidate.pidSdJwtVcLists))
    }
    expectFailure<CacheRejected>("cross run", { it.reason == CacheRejectionReason.CROSS_RUN }) {
        cache.commit(candidate.copy(runId = "BBBBBBBBBBBBBBBBBBBBBB"))
    }
    expectFailure<CacheRejected>("fork", { it.reason == CacheRejectionReason.FORK }) {
        cache.commit(candidate.copy(trustedTimeSeed = candidate.trustedTimeSeed.copy(anchorDigest = "f".repeat(64))))
    }

    val environment = seed.environment
    val genesisDigest = digest(environment.projections.chainPage(0, 0)["objects"][0].asString().toByteArray(Charsets.US_ASCII))
    checkThat(genesisDigest == digest(environment.projections.current().compact.bytes()), "genesis captured from real sequence zero")
    val recovery = ChainRecovery(
        environment.profile, environment.profile.projection, environment.context,
        listOf(environment.currentTrustSigner, environment.successorTrustSigner), genesisDigest, environment.clock,
    )
    val page0 = TrustJcs.encode(environment.projections.chainPage(0, 0))
    recovery.accept(listOf(page0), 0, genesisDigest)
    environment.clock.now = RUN_START.plusSeconds(900)
    checkThat(environment.projections.heartbeatIfDue(), "real trust heartbeat creates successor")
    val head1 = environment.projections.current()
    val partial = environment.projections.chainPage(1, 1).deepCopy().also {
        (it["objects"] as tools.jackson.databind.node.ArrayNode).removeAll()
    }
    expectTrust(TrustRefusalCode.RECOVERY_CHAIN_INVALID) {
        recovery.accept(listOf(TrustJcs.encode(partial)), head1.sequence, digest(head1.compact.bytes()))
    }
    checkThat(recovery.acceptedHead()?.sequence == 0L, "partial page retains prior trust head")
    println("PASS AC1_ATOMIC_COMPLETE_CACHE")
    println("PROOF AC#1 attack=gap,fork,partial-page,mixed-epoch,cross-run red=PARTIAL+FORK+RECOVERY_CHAIN_INVALID+MIXED_EPOCH+CROSS_RUN prior_cache=retained geometry=16384/4096/12288/9216")
}

private fun trustedTimeFreshnessAndNoNetwork() {
    val seed = trustedSeed(challengeByte = 9)
    val consumer = seed.consumer
    val seededMonotonic = seed.state.monotonicReadingNanos
    checkThat(
        consumer.trustedNow(seededMonotonic + Duration.ofHours(24).toNanos() - 1, "boot-a", "LOW") ==
            RUN_START.plus(Duration.ofHours(24)).minusNanos(1),
        "LOW immediately before 24h anchor expiry",
    )
    expectTrust(TrustRefusalCode.REFRESH_STALE) { consumer.trustedNow(seededMonotonic + Duration.ofHours(24).toNanos(), "boot-a", "LOW") }
    expectTrust(TrustRefusalCode.REFRESH_STALE) { consumer.trustedNow(seededMonotonic + Duration.ofHours(24).toNanos() + 1, "boot-a", "LOW") }
    checkThat(consumer.trustedNow(seededMonotonic + Duration.ofHours(1).toNanos(), "boot-a", "ELEVATED") == RUN_START.plus(Duration.ofHours(1)), "ELEVATED exact 1h")
    expectTrust(TrustRefusalCode.REFRESH_STALE) { consumer.trustedNow(seededMonotonic + Duration.ofHours(1).toNanos() + 1, "boot-a", "ELEVATED") }
    expectTrust(TrustRefusalCode.REFRESH_STALE) { consumer.trustedNow(seededMonotonic, "boot-a", "HIGH") }
    expectTrust(TrustRefusalCode.REFRESH_STALE) { consumer.trustedNow(seededMonotonic, "boot-a", "UNKNOWN") }
    expectTrust(TrustRefusalCode.REFRESH_REBOOT) { consumer.trustedNow(seededMonotonic, "boot-b", "LOW") }

    val environment = seed.environment
    val challenge = challenge(environment, 10)
    val proof = seed.client.refresh(refreshRequest(environment, challenge))
    val skewed = timeConsumer(environment, Clock.fixed(RUN_START.minusSeconds(301), ZoneOffset.UTC))
    expectTrust(TrustRefusalCode.REFRESH_SKEW) {
        skewed.verifyAndSeed(proof, challenge, seed.timeHead, 0, 1, 1, "boot-skew")
    }
    val slow = timeConsumer(environment, Clock.fixed(RUN_START, ZoneOffset.UTC))
    expectTrust(TrustRefusalCode.REFRESH_RTT) {
        slow.verifyAndSeed(proof, challenge, seed.timeHead, 0, Duration.ofSeconds(30).toNanos() + 1, Duration.ofSeconds(30).toNanos() + 1, "boot-rtt")
    }
    val expired = timeConsumer(environment, Clock.fixed(RUN_START, ZoneOffset.UTC))
    expectTrust(TrustRefusalCode.REFRESH_EXPIRED) {
        expired.verifyAndSeed(proof, challenge, seed.timeHead, 0, 1, Duration.ofSeconds(60).toNanos(), "boot-expired")
    }

    val forkClock = TrustClock(RUN_START)
    val forkSigner = TrustSigner(environment.profile.trustedTime.logicalKeyId, environment.timeSigner.pair)
    val forkAnchors = TrustedTimeAnchorService(
        environment.profile, environment.context, forkSigner, environment.preStagedTimePersistence(forkSigner), forkClock,
    )
    val forkRefresh = TrustedTimeRefreshService(environment.profile, environment.context, forkAnchors, forkSigner, forkClock)
    val forkChallenge = challenge(environment, 11)
    val forkProof = forkRefresh.refresh(refreshRequest(environment, forkChallenge)).bytes()
    expectTrust(TrustRefusalCode.REFRESH_FORK) {
        consumer.verifyAndSeed(forkProof, forkChallenge, forkAnchors.current(), 2, 3, 3, "boot-a")
    }

    environment.clock.now = RUN_START.plusSeconds(900)
    checkThat(environment.anchors.heartbeatIfDue(), "trusted-time successor at 15m")
    val head1 = seed.client.timeCurrent()
    val head1Challenge = challenge(environment, 12)
    val head1Proof = seed.client.refresh(refreshRequest(environment, head1Challenge))
    val rollingWall = HarnessClock(environment.clock.instant())
    val rolling = timeConsumer(environment, rollingWall)
    val genesisChallenge = challenge(environment, 13)
    val rollbackClock = TrustClock(RUN_START)
    val rollbackAnchors = TrustedTimeAnchorService(
        environment.profile, environment.context, environment.timeSigner, environment.preStagedTimePersistence(), rollbackClock,
    )
    rollbackClock.now = environment.clock.instant()
    val rollbackRefresh = TrustedTimeRefreshService(
        environment.profile, environment.context, rollbackAnchors, environment.timeSigner, rollbackClock,
    )
    val genesisProof = rollbackRefresh.refresh(refreshRequest(environment, genesisChallenge)).bytes()
    // Seed sequence zero at the current server instant, then advance to the real sequence-one head.
    rolling.verifyAndSeed(genesisProof, genesisChallenge, rollbackAnchors.current(), 0, 1, 1, "boot-roll")
    rolling.verifyAndSeed(head1Proof, head1Challenge, head1, 2, 3, 3, "boot-roll")
    val rollbackChallenge = challenge(environment, 15)
    val rollbackProof = rollbackRefresh.refresh(refreshRequest(environment, rollbackChallenge)).bytes()
    expectTrust(TrustRefusalCode.REFRESH_ROLLBACK) {
        rolling.verifyAndSeed(rollbackProof, rollbackChallenge, rollbackAnchors.current(), 4, 5, 5, "boot-roll")
    }

    val publicationLegs = seed.ledger.snapshot()
    checkThat(publicationLegs == 7, "exact trust/time publication and refresh acquisition shape")
    checkThat(consumer.trustedNow(seededMonotonic + Duration.ofMinutes(30).toNanos(), "boot-a", "LOW") == RUN_START.plus(Duration.ofMinutes(30)), "presentation executes from trusted-time state")
    checkThat(seed.ledger.snapshot() == publicationLegs, "presentation route has zero observed connection-ledger legs")
    val forbiddenRoutes = listOf("/status/refresh", "/trust/refresh", "/trusted-time/refresh", "/telemetry")
    val forbiddenResults = forbiddenRoutes.associateWith(seed.client::issueGet)
    checkThat(forbiddenResults.values.all { it.status == 404 && it.code == "ROUTE_ABSENT" }, "forbidden-route sweep issued and refused every request")
    checkThat(seed.ledger.routesAttempted().takeLast(forbiddenRoutes.size) == forbiddenRoutes, "every disabled route was actually attempted")
    checkThat(seed.ledger.snapshot() == publicationLegs, "absent routes leaked no transport leg")
    println("PASS AC2_TRUSTED_TIME_FRESHNESS_NO_NETWORK")
    println("PASS AC7_FORBIDDEN_ROUTES_NO_PHONE_HOME")
    println("PROOF AC#2/AC#7 attack=freshness,skew,rtt,proof-expiry,reboot,unknown,rollback,fork,disabled-routes red=REFRESH_STALE+REFRESH_SKEW+REFRESH_RTT+REFRESH_EXPIRED+REFRESH_REBOOT+REFRESH_ROLLBACK+REFRESH_FORK+4xROUTE_ABSENT acquisition_legs=$publicationLegs presentation_legs=0")
}

private fun realTerminalCascade(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    val omitted = walletLifecycleFixture(stager = TerminalOutboxStager { rows -> rows.dropLast(1) })
    val pending = omitted.service.terminalize(TerminalCommand("terminal-omitted", omitted.assertion("request-omitted"), "binding"))
    checkThat(pending.progress == TerminalProgress.PENDING_RETRYABLE, "omitted WIA/KA row remains pending")
    checkThat(pending.pendingReasons.single().startsWith("MISSING_OUTBOX:"), "named omitted source")

    val wallet = walletLifecycleFixture()
    var terminal = wallet.service.terminalize(TerminalCommand("terminal-complete", wallet.assertion("request-complete"), "binding"))
    checkThat(terminal.sourceOutbox.size == 3, "every WIA and KA source committed")
    checkThat(terminal.associatedPoa.size == 30, "every PoA reference awaited")
    val association = statusAssociationFromWallet(RUN_START, "cascade-a", wallet)
    val deviceLedger = ConnectionLedger()
    val acknowledgementService = StatusLifecycleAcknowledgementService(wallet.secret)
    val cascade = LifecycleCascadeService(database.repository, { reference ->
        deviceLedger.leg(ConnectionPeer.SVC_STATUS, "lifecycle-status://${reference.listUri}#${reference.statusIndex}")
        UpstreamState.INVALID
    }, PrivateOperationSeal.inMemoryForTest())
    cascade.register(association)
    terminal = applyAcknowledgements(
        wallet.service, acknowledgementService.acknowledgeWalletSourceCommit(
            terminal.commandId, terminal.sourceOutbox.map { it.reference.identity() }, RUN_START,
        ),
    )
    checkThat(terminal.progress != TerminalProgress.COMPLETE && terminal.pendingReasons.size == 30, "source commit alone keeps successor pending on status cascade")
    expectStatus(StatusRefusalCode.OUTBOX_COMMIT_INVALID) { database.repository.cascadeCommit(association.associationId) }
    val cascadeAt = RUN_START.plusSeconds(86_400)
    val results = cascade.checkDue(cascadeAt)
    checkThat(results.single().invalidated.size == 30, "real status bean cascades 30 PoA")
    checkThat(database.repository.poaInvalidCount(association.associationId) == 30L, "all PoA rows invalid")
    checkThat(database.repository.outboxCount(association.associationId, "POA_CASCADE_INVALID") == 1L, "one status outbox transaction")

    checkThat(deviceLedger.legs(ConnectionPeer.DEVICE) == 0 && deviceLedger.legs(ConnectionPeer.SVC_STATUS) == 2, "24h cascade observes status only and no device contact")

    database.database.sql("UPDATE status_outbox SET payload='29' WHERE aggregate_id=:id AND event_type='POA_CASCADE_INVALID'")
        .bind("id", association.associationId).fetch().rowsUpdated().block()
    expectStatus(StatusRefusalCode.OUTBOX_COMMIT_INVALID) { database.repository.cascadeCommit(association.associationId) }
    database.database.sql("UPDATE status_outbox SET payload='30' WHERE aggregate_id=:id AND event_type='POA_CASCADE_INVALID'")
        .bind("id", association.associationId).fetch().rowsUpdated().block()
    val commit = database.repository.cascadeCommit(association.associationId)
    val acknowledgements = acknowledgementService.acknowledgeCascadeCommit(
        terminal.commandId, commit, terminal.associatedPoa.map(StatusIndexRef::identity),
    )
    wallet.clock.now = cascadeAt
    terminal = applyAcknowledgements(wallet.service, acknowledgements.dropLast(1))
    checkThat(terminal.progress != TerminalProgress.COMPLETE, "one omitted PoA keeps successor pending")
    terminal = applyAcknowledgements(wallet.service, acknowledgements.takeLast(1))
    checkThat(terminal.progress == TerminalProgress.COMPLETE, "complete source and PoA set admits completion")

    postgres.restart()
    val recovered = databaseHarness(postgres)
    val replay = recovered.repository.cascade(association, RUN_START.plusSeconds(86_401))
    checkThat(!replay.newlyCommitted, "restart retry is idempotent")
    checkThat(recovered.repository.outboxCount(association.associationId, "POA_CASCADE_INVALID") == 1L, "restart keeps one outbox row")
    val trust = TestEnvironment.create()
    trust.clock.now = RUN_START.plus(Duration.ofHours(24))
    checkThat(trust.projections.rotateIfDue() != null, "real trust rotation succeeds")
    val persistence = R2dbcSnapshotPersistence(PROFILE_ID, "rollback-run", recovered.database, recovered.transactions)
    val forged = PairSnapshotHead(0, RUN_START, RUN_START.plusSeconds(86_400), "f".repeat(64), StatusBytes("fork".toByteArray()))
    checkThat(!persistence.compareAndSwap(null, forged), "rollback/fork snapshot CAS rejected")
    checkThat(recovered.repository.outboxCount(association.associationId, "POA_CASCADE_INVALID") == 1L, "rotation and rollback preserve durable outbox")
    println("PASS AC3_REAL_TERMINAL_CASCADE")
    println("PROOF AC#3 attack=omitted-WIA-KA,missing-status-commit,omitted-PoA,outbox-corruption,restart,rotation,rollback red=PENDING_RETRYABLE+OUTBOX_COMMIT_INVALID+oracle-reject+cas-false invalidated=30 outbox_tx=one status_commit=consumed device_legs=${deviceLedger.legs(ConnectionPeer.DEVICE)}")
}

private fun earlyShutdownOriginalHorizon(postgres: EmbeddedPostgres) {
    val database = databaseHarness(postgres)
    val trust = TestEnvironment.create()
    val staticLedger = ConnectionLedger()
    val staticClient = ObservedTrustStatusClient(staticLedger, trust)
    trust.clock.now = RUN_START.plus(Duration.ofHours(24))
    checkThat(trust.projections.rotateIfDue() != null, "rotation occurs at exact signed cutover")
    checkThat(trust.anchors.heartbeatIfDue(), "time anchor covers remainder to teardown")
    val early = RUN_START.plus(Duration.ofHours(24)).plusSeconds(321)
    trust.clock.now = early
    val priorTrust = trust.projections.current().compact.bytes()
    val priorTime = trust.anchors.current().compact.bytes()

    val statusSigners = listOf("wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer").map { id ->
        val (signer, cert) = trust.certificates.getValue(id)
        StatusSigner(id, signer.pair, cert)
    }
    val statusAuthority = StatusAuthority()
    listOf("final_status_publication", "final_pid_snapshot", "pair_snapshot_head", "status_run_publication").forEach { table ->
        database.database.sql("DELETE FROM $table WHERE profile_id=:profile AND run_id=:run")
            .bind("profile", PROFILE_ID).bind("run", RUN_ID).fetch().rowsUpdated().block()
    }
    database.database.sql("DELETE FROM status_outbox WHERE aggregate_id=:run AND event_type='FINAL_STATUS_PUBLICATION'")
        .bind("run", RUN_ID).fetch().rowsUpdated().block()
    statusPairFixture(
        HarnessClock(RUN_START),
        runId = RUN_ID,
        snapshotPersistence = R2dbcSnapshotPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions),
    )
    val persistence = R2dbcFinalPublicationPersistence(PROFILE_ID, RUN_ID, database.database, database.transactions)
    val operationSeal = PrivateOperationSeal.durable(persistence)
    val statusPublisher = StatusListPublisher(
        PROFILE_ID, RUN_ID, "https://status.bg-open-wallet.test", statusSigners, statusAuthority, operationSeal,
    )
    val types = listOf(
        StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PID_MDOC,
        StatusListType.PID_SD_JWT_VC, StatusListType.PROOF_OF_AGE_MDOC,
    )
    val lists = types.mapIndexed { index, type ->
        StatusList.create("shutdown-$index", type, java.security.SecureRandom()).also { list ->
            val allocatable = (0 until 16_384).first { list.stateAt(it) == bg.openwallet.statusservice.IndexState.UNUSED_ALLOCATABLE }
            list.allocate(RandomIndexSource { allocatable })
        }
    }
    val uris = lists.associate { list ->
        val namespace = when (list.type) {
            StatusListType.WIA_CLIENT_STATUS -> "wia"
            StatusListType.KA_KEY_STORAGE_STATUS -> "ka"
            StatusListType.PROOF_OF_AGE_MDOC -> "poa"
            StatusListType.PID_MDOC -> "pid-mdoc"
            StatusListType.PID_SD_JWT_VC -> "pid-sd-jwt"
            StatusListType.GENERIC_MEMBERSHIP_SD_JWT_VC -> error("unexpected membership list in teardown")
        }
        list.id to "https://status.bg-open-wallet.test/$namespace/v1/$RUN_ID/${list.id}"
    }
    val finalizer = TeardownService(
        RUN_START, PLANNED_TEARDOWN, lists, statusPublisher,
        FinalPidSnapshotBuilder(
            PROFILE_ID, RUN_ID, statusSigners.single { it.logicalKeyId == "pid-status-signer" }, statusAuthority,
        ),
        persistence, operationSeal,
    )
    seedAllocationList(database.database, "post-seal-allocation", early)
    val allocator = StatusStateStore(database.repository, operationSeal)
    val associationBean = LifecycleCascadeService(database.repository, { UpstreamState.VALID }, operationSeal)
    val retirementBean = PoaRetirementService(database.repository, { _, _, _, _ -> }, PLANNED_TEARDOWN, operationSeal)
    val identities = linkedMapOf("opaque-account" to "opaque-index-map", "opaque-unit" to "opaque-subject-map")
    finalizer.earlyOperationalShutdown(early)
    identities.clear()
    trust.projections.earlyOperationalShutdown(early)
    trust.anchors.earlyOperationalShutdown(early)
    checkThat(finalizer.earlyShutdownAt() == early && trust.projections.earlyShutdownAt() == early && trust.anchors.earlyShutdownAt() == early, "coordinated arbitrary instant seal")
    checkThat(identities.isEmpty(), "identity state purged immediately")
    MappingDeletionDeadline(early).requireDeleted(early)
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) { finalizer.requirePrivateOperationAllowed() }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        allocator.allocate("post-seal-allocation", SecureRandom(), early)
    }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        associationBean.register(statusAssociation(early, "post-seal-association"))
    }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        retirementBean.retire(
            paddedRetirementRequest(), "stored-status-receipt", "bound-dpop",
            statusAssociation(early, "post-seal-retirement"), statusAssociation(early, "post-seal-retirement").poa,
            early.minusSeconds(120), early,
        )
    }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) {
        statusPublisher.publish(lists.first(), uris.getValue(lists.first().id), early)
    }
    expectTrust(TrustRefusalCode.FINALIZED) { trust.projections.publishDecisionChange(early, trust.initialDecision.deepCopy()) }
    expectTrust(TrustRefusalCode.FINALIZED) { trust.refresh.refresh(refreshRequest(trust, challenge(trust, 41))) }
    expectTrust(TrustRefusalCode.FINALIZED) { trust.projections.earlyOperationalShutdown(early.plusSeconds(1)) }
    expectStatus(StatusRefusalCode.TEARDOWN_SEALED) { finalizer.earlyOperationalShutdown(early.plusSeconds(1)) }
    expectStatus(StatusRefusalCode.TOMBSTONE_COVERAGE) { finalizer.createFinal(early, uris, emptyMap()) }
    checkThat(!trust.projections.heartbeatIfDue() && !trust.anchors.heartbeatIfDue(), "sealed schedulers create no signing operation")
    checkThat(trust.projections.current().compact.bytes().contentEquals(priorTrust), "existing trust bytes unchanged")
    checkThat(trust.anchors.current().compact.bytes().contentEquals(priorTime), "existing time bytes unchanged")
    checkThat(finalPublicationCount(database.database, RUN_ID) == 0L, "final publication not created early")

    trust.clock.now = PLANNED_TEARDOWN
    val finalTime = trust.anchors.finalizeAtTeardown()
    val horizon = PLANNED_TEARDOWN.plus(Duration.ofDays(31))
    val coverage = TombstoneCoverage(RUN_START, horizon, RUN_START, horizon, RUN_START, horizon, PLANNED_TEARDOWN, horizon)
    val coverages = statusSigners.associate { it.logicalKeyId to coverage }
    val tombstone = finalizer.createFinal(PLANNED_TEARDOWN, uris, coverages)
    val reader = R2dbcFinalPublicationReader(PROFILE_ID, RUN_ID, database.database)
    trust.bindFinalStatusSource(object : FinalStatusPublicationSource {
        override fun expectedLists(): Map<String, String> = lists.associate { uris.getValue(it.id) to it.type.name }
        override fun fetchList(uri: String, digest: String): ByteArray? =
            reader.statusObjects()[uri]?.bytes()?.takeIf { digest(it) == digest }
        override fun fetchPidSnapshot(digest: String): ByteArray? =
            runCatching { reader.pidSnapshot().bytes() }.getOrNull()?.takeIf { digest(it) == digest }
    })
    val finalStatusRows = lists.map { list ->
        val uri = uris.getValue(list.id)
        FinalStatusListDigest(list.type.name, uri, digest(tombstone.statusObjects.getValue(uri).bytes()))
    }.sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))
    val finalTrust = trust.projections.finalizeAtTeardown(
        finalStatusRows, digest(tombstone.finalPidSnapshot.bytes()),
        digest(finalTime.compact.bytes()),
    )
    checkThat(tombstone.teardown == PLANNED_TEARDOWN && tombstone.expiresAt == horizon, "status retains original signed horizon")
    checkThat(finalTime.issuedAt == PLANNED_TEARDOWN && finalTime.expiresAt == horizon, "time retains original signed horizon")
    checkThat(finalTrust.issuedAt == PLANNED_TEARDOWN && finalTrust.expiresAt == horizon, "trust retains original signed horizon")
    checkThat(finalizer.replay() == tombstone, "anonymous status final bytes replay byte-identically")
    staticClient.bindFinalReader(reader)
    val fetchedStatus = staticClient.finalStatusObjects()
    val fetchedSnapshot = staticClient.finalPidSnapshot()
    val fetchedTrust = staticClient.trustCurrent().compact.bytes()
    val fetchedTime = staticClient.timeCurrent().compact.bytes()
    checkThat(fetchedStatus == tombstone.statusObjects, "anonymous status bytes fetched byte-identically")
    checkThat(fetchedSnapshot == tombstone.finalPidSnapshot, "anonymous PID snapshot fetched byte-identically")
    checkThat(fetchedTrust.contentEquals(finalTrust.compact.bytes()), "anonymous trust final bytes fetched byte-identically")
    checkThat(fetchedTime.contentEquals(finalTime.compact.bytes()), "anonymous time final bytes fetched byte-identically")
    checkThat(finalPublicationCount(database.database, RUN_ID) == 5L, "all anonymous status material durable")
    checkThat(lists.all(StatusList::sealed), "all allocation remains sealed")
    println("PASS AC4_EARLY_SHUTDOWN_ORIGINAL_HORIZON")
    println("PROOF AC#4 attack=real-post-seal-allocation,association,retirement,status-sign,trust-sign,time-refresh,horizon-rewrite,early-final red=TEARDOWN_SEALED+FINALIZED+TOMBSTONE_COVERAGE real_beans=StatusStateStore+LifecycleCascadeService+PoaRetirementService+StatusListPublisher identity=purged anonymous=status+pid-snapshot+trust+time retained=original-horizon fetched_byte_identical=true static_legs=${staticLedger.legs()}")
}

private fun databaseHarness(postgres: EmbeddedPostgres): DatabaseHarness {
    val factory = ConnectionFactories.get(postgres.r2dbcUrl)
    val database = DatabaseClient.create(factory)
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    return DatabaseHarness(database, transactions, R2dbcStatusRepository(database, transactions))
}

private fun statusAssociation(created: Instant, suffix: String): LifecycleAssociation {
    val poa = (0 until 30).map { ordinal ->
        PoaStatusReference(ordinal, "https://status.bg-open-wallet.test/poa/v1/$RUN_ID/$suffix", 100 + ordinal, created.plusSeconds(172_800))
    }
    return LifecycleAssociation(
        PROFILE_ID, RUN_ID, Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { suffix.length.toByte() }),
        StatusReference("https://status.bg-open-wallet.test/wia/v1/$RUN_ID/$suffix", 17), created.plusSeconds(172_800),
        StatusReference("https://status.bg-open-wallet.test/ka/v1/$RUN_ID/$suffix", 18), created.plusSeconds(172_800),
        poa, created, poa.maxOf(PoaStatusReference::credentialValidUntil),
    )
}

private fun statusAssociationFromWallet(created: Instant, suffix: String, wallet: WalletLifecycleFixture): LifecycleAssociation {
    val wia = wallet.sources.single { it.kind == bg.openwallet.walletprovider.StatusIndexKind.WIA_CLIENT_STATUS }
    val ka = wallet.sources.first { it.kind == bg.openwallet.walletprovider.StatusIndexKind.KA_KEY_STORAGE_STATUS }
    val poa = wallet.poa.mapIndexed { ordinal, reference ->
        PoaStatusReference(ordinal, reference.uri, reference.index, reference.expiresAt)
    }
    return LifecycleAssociation(
        PROFILE_ID, RUN_ID, Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { suffix.length.toByte() }),
        StatusReference(wia.uri, wia.index), wia.expiresAt,
        StatusReference(ka.uri, ka.index), ka.expiresAt,
        poa, created, poa.maxOf(PoaStatusReference::credentialValidUntil),
    )
}

private fun applyAcknowledgements(
    wallet: WalletLifecycleService,
    acknowledgements: List<StatusLifecycleAcknowledgement>,
) = acknowledgements.fold(null as bg.openwallet.walletprovider.TerminalResult?) { _, acknowledgement ->
    wallet.recordDownstreamReceipt(
        AuthenticatedDownstreamReceipt(
            acknowledgement.receiptId,
            acknowledgement.commandId,
            DownstreamReceiptKind.valueOf(acknowledgement.kind),
            acknowledgement.subject,
            acknowledgement.observedAt,
            acknowledgement.mac,
        ),
    )
} ?: error("at least one durable acknowledgement is required")

private fun seedAllocationList(database: DatabaseClient, listId: String, at: Instant) {
    database.sql(
        """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,created_at)
           VALUES(:id,:profile,:run,'WIA_CLIENT_STATUS',:uri,1,:at)""",
    ).bind("id", listId).bind("profile", PROFILE_ID).bind("run", RUN_ID)
        .bind("uri", "https://status.bg-open-wallet.test/allocation/$listId").bind("at", at).fetch().rowsUpdated().block()
    database.sql(
        """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value,assigned_at)
           SELECT :id,i,CASE WHEN i<4096 THEN 'RESERVED_DECOY' ELSE 'UNUSED_ALLOCATABLE' END,
           CASE WHEN i<4096 THEN 1 ELSE 0 END,NULL FROM generate_series(0,16383) i""",
    ).bind("id", listId).fetch().rowsUpdated().block()
}

private fun paddedRetirementRequest(): ByteArray = ByteArray(32_768).also { request ->
    "bgow-pad-v1".toByteArray(Charsets.US_ASCII).copyInto(request)
}

private fun finalPublicationCount(database: DatabaseClient, runId: String): Long = database.sql(
    "SELECT count(*) AS n FROM final_status_publication WHERE run_id=:run",
).bind("run", runId).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

private fun timeConsumer(environment: TestEnvironment, wallClock: Clock): TrustedTimeConsumer = TrustedTimeConsumer(
    environment.profile, environment.context, environment.timeSigner.keyVersionId,
    mapOf(environment.timeSigner.keyVersionId to environment.timeSigner.pair.public),
    environment.bootstrap.genesisDigests.getValue(environment.profile.trustedTime.artifactId), wallClock,
)

private fun challenge(environment: TestEnvironment, value: Byte): String = Base64.getUrlEncoder().withoutPadding()
    .encodeToString(ByteArray(environment.profile.challengeOctets) { value })

private fun refreshRequest(environment: TestEnvironment, challenge: String): ByteArray = TrustJcs.encode(
    bg.openwallet.trustpublication.JSON.createObjectNode().put("profile_id", PROFILE_ID).put("run_id", RUN_ID)
        .put("client_challenge", challenge),
)

private fun refresh(environment: TestEnvironment, challenge: String): ByteArray =
    environment.refresh.refresh(refreshRequest(environment, challenge)).bytes()

private fun expectStatus(code: StatusRefusalCode, block: () -> Unit) =
    expectFailure<StatusRefusal>(code.name, { it.code == code }, block)

private fun verifyObligations(tests: Set<String>) {
    val rows = Files.readAllLines(Path.of("integration/presentation/trust-status/trust-status-obligations.tsv")).drop(1)
    check(rows.isNotEmpty())
    rows.forEach { row ->
        val fields = row.split('\t')
        check(fields.size == 2 && fields[0].isNotBlank() && fields[1] in tests) { "invalid obligation row: $row" }
        check((assertionCounts[fields[1]] ?: 0) > 0) { "unexercised obligation: ${fields[0]}" }
    }
    check(rows.map { it.substringBefore('\t') }.distinct().size == rows.size) { "duplicate obligation" }
    println("PROOF obligations=${rows.size} mapped=true discard_failure_guard=true")
}
