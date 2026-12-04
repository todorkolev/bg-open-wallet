package bg.openwallet.statusservice

import io.r2dbc.spi.ConnectionFactories
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.context.annotation.Bean
import org.springframework.scheduling.annotation.Scheduled
import tools.jackson.databind.node.ObjectNode
import java.security.SecureRandom
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

fun main() {
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.status-service.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        val factory = ConnectionFactories.get(postgres.r2dbcUrl)
        val database = DatabaseClient.create(factory)
        val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
        val repository = R2dbcStatusRepository(database, transactions)
        val startup = ProductionStatusRuntime.REQUIRED_ENVIRONMENT.associateWith { "configured" } +
            ("BGOW_STATUS_WIA_SIGNER_PURPOSE" to "WIA_CLIENT_STATUS_SIGNING")
        val badPurpose = runCatching {
            ProductionStatusRuntime.load(database, transactions, PidStatusListReader(database), startup)
        }.exceptionOrNull()
        check(badPurpose is IllegalArgumentException && badPurpose.message!!.contains("BGOW_STATUS_WIA_SIGNER_PURPOSE"))
        poaLifecycleHttpProof(database, transactions, repository)
        allocationProof(database, repository)
        finalAllocationRace(database, repository, postgres)
        associationCascadeProof(repository)
        scheduledAssociationCascadeProof(repository)
        snapshotCasProof(database, factory)
        concurrentFinalAndHeartbeatProof(database, factory)
        ordinaryPublicationSigningLockProof(database, factory, postgres)
        durableTeardownProof(database, factory)
        realBrokerFinalPidSetProof(database, factory)
        round19TrustArchiveProof(database, factory)
        pidSnapshotCrashBeforeCasRecoveryProof(database, factory)
        oneBitPublicationHeadProof(database)
        pidRestartRolloverAndPostTeardownProof(database, factory, postgres)
        r16StatusServicePostgresProof(postgres)
        r23FinalDiscoveryAndZeroPoaTeardownProof(postgres)
        r24ZeroAllocRunOpeningReadOnlyTeardownAndV11UpgradeProof(postgres)
        productionCompositionProbe(postgres)
    }
}

private fun snapshotCasProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val persistence = R2dbcSnapshotPersistence("onboarding-synthetic-v1", "run", database, transactions)
    val chain = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock, UNSIGNED_TEST_HEADS)
    val first = PairSnapshotHead(0, at, at.plusSeconds(86_400), "0".repeat(64), ExactBytes(ascii("head-zero")))
    check(chain.compareAndSwap(null, first))
    check(!R2dbcSnapshotPersistence("onboarding-synthetic-v1", "run", database, transactions).compareAndSwap(null, first))
    val recovered = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock, UNSIGNED_TEST_HEADS)
    check(recovered.current().compact == first.compact)
    val prior = sha256Hex(first.compact.bytes())
    val second = PairSnapshotHead(1, at.plusSeconds(900), at.plusSeconds(87_300), prior, ExactBytes(ascii("head-one")))
    val staleReplica = PairSnapshotChain("onboarding-synthetic-v1", "run", R2dbcSnapshotPersistence("onboarding-synthetic-v1", "run", database, transactions), clock, UNSIGNED_TEST_HEADS)
    check(recovered.compareAndSwap(prior, second))
    // The losing replica's CAS fails in PostgreSQL; it immediately reloads the winning head.
    val losing = PairSnapshotHead(1, at.plusSeconds(901), at.plusSeconds(87_301), prior, ExactBytes(ascii("head-one-loser")))
    check(staleReplica.current().compact == first.compact)
    check(!staleReplica.compareAndSwap(prior, losing))
    check(staleReplica.current().compact == second.compact && staleReplica.nextSequence() == 2L)
    val wrongPrior = PairSnapshotHead(2, at.plusSeconds(1_800), at.plusSeconds(88_200), "f".repeat(64), ExactBytes(ascii("head-two")))
    check(!persistence.compareAndSwap("f".repeat(64), wrongPrior))
    check(persistence.load().map(PairSnapshotHead::sequence) == listOf(0L, 1L))
    println("PASS POSTGRES_AC2_MONOTONIC_SNAPSHOT_CAS")
    println("PROOF AC#2-postgres attack=duplicate-sequence,wrong-prior red=cas-false recovery=byte-identical sequence=0,1")
}

private fun concurrentFinalAndHeartbeatProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val profile = "onboarding-synthetic-v1"
    val run = "run-publication-race"
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val tx = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val heartbeat = R2dbcSnapshotPersistence(profile, run, database, tx)
    val final = R2dbcFinalPublicationPersistence(profile, run, database, tx)
    val zero = "0".repeat(64)
    fun snapshot(sequence: Long, prior: String, value: String) =
        PairSnapshotHead(sequence, at, at.plusSeconds(100), prior, ExactBytes(ascii(value)))
    fun lists(sequence: Long) = listOf(
        PublishedStatusList(StatusListType.PID_MDOC, "https://status/race", sequence, at,
            at.plusSeconds(100), ExactBytes(ascii("final list"))),
    )

    val ordinary = snapshot(0, zero, "ordinary zero")
    val go = CountDownLatch(1)
    Executors.newFixedThreadPool(2).use { workers ->
        val heartbeatWon = workers.submit<Boolean> { go.await(); heartbeat.compareAndSwap(null, ordinary) }
        val finalWon = workers.submit<Boolean> {
            go.await()
            try {
                final.commit(lists(0), snapshot(0, zero, "final zero"))
                true
            } catch (failure: StatusRefusal) {
                check(failure.code == RefusalCode.SNAPSHOT_CAS_CONFLICT)
                false
            }
        }
        go.countDown()
        val ordinaryCommitted = heartbeatWon.get(10, TimeUnit.SECONDS)
        check(ordinaryCommitted != finalWon.get(10, TimeUnit.SECONDS))
        if (ordinaryCommitted) {
            val latest = final.currentEpoch()
            check(latest == FinalEpoch(1, sha256Hex(ordinary.compact.bytes())))
            expectRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT) {
                final.commit(lists(0), snapshot(0, zero, "stale final"))
            }
            final.commit(lists(latest.sequence), snapshot(latest.sequence, latest.previousDigest, "final one"))
        }
    }
    val latest = final.currentEpoch()
    check(!heartbeat.compareAndSwap(latest.previousDigest.takeIf { latest.sequence > 0 },
        snapshot(latest.sequence, latest.previousDigest, "late ordinary")))
    check(final.isSealed() && repositoryCount(database, run, "FINAL_STATUS_PUBLICATION") == 1L)
    println("PASS POSTGRES_HEARTBEAT_FINALIZATION_SERIALIZATION")
}

private fun ordinaryPublicationSigningLockProof(
    database: DatabaseClient,
    factory: io.r2dbc.spi.ConnectionFactory,
    postgres: EmbeddedPostgres,
) {
    val profile = "onboarding-synthetic-v1"
    val run = "publication-signing-race"
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val tx = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val snapshots = R2dbcSnapshotPersistence(profile, run, database, tx)
    val final = R2dbcFinalPublicationPersistence(profile, run, database, tx)
    val signCalls = AtomicInteger()
    val signingDelegate = TestSigner("pid-status-signer")
    val chain = PairSnapshotChain(profile, run, snapshots, clock, SignedSnapshotHeadVerifier(profile, run, listOf(signingDelegate)))
    val signer = object : ProjectionSigner by signingDelegate {
        override fun signP1363(signingInput: ByteArray): ByteArray {
            signCalls.incrementAndGet()
            return signingDelegate.signP1363(signingInput)
        }
    }
    val storeDelegate = InMemoryPublishedObjectStore()
    val objectWrites = AtomicInteger()
    val freezeNextWrite = AtomicReference<(() -> Unit)?>(null)
    val store = object : PublishedObjectStore by storeDelegate {
        override fun putIfAbsent(digest: String, compact: ExactBytes): Boolean {
            objectWrites.incrementAndGet()
            freezeNextWrite.getAndSet(null)?.invoke()
            return storeDelegate.putIfAbsent(digest, compact)
        }
    }
    val authority = TestAuthority()
    val seal = StatusServiceConfiguration().privateOperationSeal(final)
    val list = StatusListPublisher(profile, run, "https://status.bg-open-wallet.test", listOf(signer), authority, seal)
    val pair = PairSnapshotPublisher(profile, run, signer, authority, store, chain, seal)
    val mdoc = StatusListSource(StatusList.create("mdoc", StatusListType.PID_MDOC, SecureRandom()), "https://status/mdoc")
    val sdJwt = StatusListSource(StatusList.create("sd", StatusListType.PID_SD_JWT_VC, SecureRandom()), "https://status/sd")
    val publisher = RepublishingPairSnapshotHeartbeat(list, pair, store, chain, listOf(mdoc), listOf(sdJwt))
    val heartbeat = StatusHeartbeat(chain, publisher, clock, seal)
    publisher.publish(at)
    check(signCalls.get() == 3 && objectWrites.get() == 2 && snapshots.load().size == 1)

    fun jdbc() = DriverManager.getConnection(postgres.jdbcUrl, postgres.user, postgres.password).also { it.autoCommit = false }
    fun lockRun(connection: Connection, nowait: Boolean = false) {
        connection.prepareStatement(
            "SELECT run_id FROM status_run_publication WHERE profile_id=? AND run_id=? FOR UPDATE" + if (nowait) " NOWAIT" else "",
        ).use { statement ->
            statement.setString(1, profile)
            statement.setString(2, run)
            statement.executeQuery().use { check(it.next()) }
        }
    }

    Executors.newFixedThreadPool(2).use { workers ->
        clock.advanceSeconds(900)
        val writing = CountDownLatch(1)
        val continueWriting = CountDownLatch(1)
        freezeNextWrite.set {
            writing.countDown()
            check(continueWriting.await(10, TimeUnit.SECONDS))
        }
        val ordinary = workers.submit { publisher.publish(clock.instant()) }
        try {
            check(writing.await(10, TimeUnit.SECONDS))
            jdbc().use { independent ->
                val conflict = runCatching { lockRun(independent, nowait = true) }.exceptionOrNull() as? SQLException
                check(conflict?.sqlState == "55P03") { "run row must be locked during the ordinary object write" }
            }
        } finally {
            continueWriting.countDown()
        }
        ordinary.get(10, TimeUnit.SECONDS)
        check(signCalls.get() == 6 && objectWrites.get() == 4 && snapshots.load().size == 2)

        clock.advanceSeconds(900)
        // Use a separate connection to exercise a finalizer outside the JVM lock.
        jdbc().use { finalizing ->
            lockRun(finalizing)
            val finalizingPid = finalizing.createStatement().use { statement ->
                statement.executeQuery("SELECT pg_backend_pid()").use { it.next(); it.getInt(1) }
            }
            val pending = workers.submit { heartbeat.observeDue() }
            DriverManager.getConnection(postgres.jdbcUrl, postgres.user, postgres.password).use { monitor ->
                monitor.prepareStatement("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND ? = ANY(pg_blocking_pids(pid)))")
                    .use { statement ->
                        statement.setInt(1, finalizingPid)
                        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
                        var blocked = false
                        while (!blocked && System.nanoTime() < deadline && !pending.isDone) {
                            blocked = statement.executeQuery().use { it.next(); it.getBoolean(1) }
                            if (!blocked) Thread.sleep(10)
                        }
                        check(blocked) { "heartbeat never waited for the finalizer's row lock" }
                    }
            }
            check(signCalls.get() == 6 && objectWrites.get() == 4)
            val epoch = final.currentEpoch()
            finalizing.prepareStatement(
                """INSERT INTO final_pid_snapshot(profile_id,run_id,epoch,previous_digest,exact_compact_jws,issued_at,expires_at)
                   VALUES(?,?,?,?,?,?,?)""",
            ).use { statement ->
                statement.setString(1, profile)
                statement.setString(2, run)
                statement.setLong(3, epoch.sequence)
                statement.setString(4, epoch.previousDigest)
                statement.setBytes(5, ascii("finalized by independent transaction"))
                statement.setObject(6, OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC))
                statement.setObject(7, OffsetDateTime.ofInstant(clock.instant().plusSeconds(86_400), ZoneOffset.UTC))
                check(statement.executeUpdate() == 1)
            }
            finalizing.commit()
            pending.get(10, TimeUnit.SECONDS)
        }
        check(final.isSealed() && !seal.isOpen())
        val restarted = R2dbcFinalPublicationPersistence(profile, run, DatabaseClient.create(factory), tx)
        val restartedSeal = PrivateOperationSeal.durable(restarted)
        check(restartedSeal.isOpen())
        val restartedList = StatusListPublisher(profile, run, "https://status.bg-open-wallet.test", listOf(signer), authority, restartedSeal)
        val restartedPair = PairSnapshotPublisher(profile, run, signer, authority, store, chain, restartedSeal)
        val restartedHeartbeat = RepublishingPairSnapshotHeartbeat(restartedList, restartedPair, store, chain, listOf(mdoc), listOf(sdJwt))
        expectRefusal(RefusalCode.TEARDOWN_SEALED) { restartedList.publish(mdoc.list, mdoc.uri, clock.instant(), 2) }
        expectRefusal(RefusalCode.TEARDOWN_SEALED) { restartedPair.publish(clock.instant(), emptyList(), emptyList(), null) }
        expectRefusal(RefusalCode.TEARDOWN_SEALED) { restartedHeartbeat.publish(clock.instant()) }
        check(signCalls.get() == 6 && objectWrites.get() == 4 && snapshots.load().size == 2)
    }
    println("PASS POSTGRES_ORDINARY_PUBLICATION_SIGNING_LOCK")
}

private fun allocationProof(database: DatabaseClient, repository: R2dbcStatusRepository) {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    database.sql(
        """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,created_at)
           VALUES('list','onboarding-synthetic-v1','run','WIA_CLIENT_STATUS','https://status/list',1,:at)""",
    ).bind("at", at).fetch().rowsUpdated().block()
    database.sql(
        """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value,assigned_at)
           SELECT 'list',i,CASE WHEN i<4096 THEN 'RESERVED_DECOY' ELSE 'UNUSED_ALLOCATABLE' END,
           CASE WHEN i<4096 THEN 1 ELSE 0 END,NULL FROM generate_series(0,16383) i""",
    ).fetch().rowsUpdated().block()
    val pool = Executors.newFixedThreadPool(2)
    val results = try {
        pool.invokeAll(listOf(
            Callable { repository.allocate("list", listOf(4096, 4097), at) },
            Callable { repository.allocate("list", listOf(4096, 4097), at) },
        )).map { it.get() }
    } finally { pool.shutdownNow() }
    check(results.toSet() == setOf(4096, 4097))
    check(runCatching { repository.allocate("list", listOf(0, 1, 2), at) }.exceptionOrNull() is StatusRefusal)
    println("PASS POSTGRES_AC1_CSPRNG_CAS")
    println("PROOF AC#1-postgres attack=same-candidate-race,decoy-only red=unique-4096-4097+ALLOCATION_EXHAUSTED")
}

private fun finalAllocationRace(database: DatabaseClient, repository: R2dbcStatusRepository, postgres: EmbeddedPostgres) {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val firstCandidate = 4096 + STATUS_ROLLOVER_ASSIGNMENTS - 1
    val candidates = listOf(firstCandidate, firstCandidate + 1)
    database.sql(
        """UPDATE status_index_allocation SET index_state='ASSIGNED', assigned_at=:at
           WHERE list_id='list' AND status_index>=4096 AND status_index<:candidate""",
    ).bind("at", at).bind("candidate", firstCandidate).fetch().rowsUpdated().block()
    database.sql("UPDATE status_list SET assigned_count=9215 WHERE list_id='list'").fetch().rowsUpdated().block()

    Executors.newFixedThreadPool(2).use { pool ->
        val attempts = DriverManager.getConnection(postgres.jdbcUrl, postgres.user, postgres.password).use { lock ->
            lock.autoCommit = false
            lock.createStatement().use { it.executeQuery("SELECT list_id FROM status_list WHERE list_id='list' FOR UPDATE").close() }
            val pending = candidates.map { candidate ->
                pool.submit(Callable { runCatching { repository.allocate("list", listOf(candidate), at) } })
            }
            val waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            do {
                val waiting = database.sql(
                    """SELECT count(*) AS n FROM pg_stat_activity WHERE wait_event_type='Lock'
                       AND (query LIKE 'SELECT list_id FROM status_list%' OR query LIKE 'UPDATE status_list SET assigned_count%')""",
                ).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block()
                if (waiting == 2L) break
                check(System.nanoTime() < waitDeadline) { "both final allocations must contend for the list row" }
                Thread.sleep(10)
            } while (true)
            lock.commit()
            pending
        }
        val results = attempts.map { it.get(10, TimeUnit.SECONDS) }
        val winner = results.single { it.isSuccess }.getOrThrow()
        val loser = results.single { it.isFailure }.exceptionOrNull() as? StatusRefusal
        check(winner in candidates && loser?.code == RefusalCode.ALLOCATION_EXHAUSTED)
        check(database.sql("SELECT assigned_count, allocation_frozen FROM status_list WHERE list_id='list'")
            .map { row, _ -> row.get("assigned_count", Int::class.javaObjectType) to row.get("allocation_frozen", Boolean::class.javaObjectType) }
            .one().block() == (STATUS_ROLLOVER_ASSIGNMENTS to true))
        check(database.sql("SELECT count(*) AS n FROM status_index_allocation WHERE list_id='list' AND index_state='ASSIGNED'")
            .map { row, _ -> row.get("n", Long::class.javaObjectType) }.one().block() == STATUS_ROLLOVER_ASSIGNMENTS.toLong())
        check(database.sql("SELECT index_state, assigned_at FROM status_index_allocation WHERE list_id='list' AND status_index=:idx")
            .bind("idx", candidates.single { it != winner })
            .map { row, _ -> row.get("index_state", String::class.java) to row.get("assigned_at", Instant::class.java) }
            .one().block() == ("UNUSED_ALLOCATABLE" to null))
    }
    println("PASS POSTGRES_FINAL_ALLOCATION_RACE")
}

private fun associationCascadeProof(repository: R2dbcStatusRepository) {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    val item = association(created)
    repository.register(item)
    val result = repository.cascade(item, created.plusSeconds(86_400))
    check(result.newlyCommitted && repository.poaInvalidCount(item.associationId) == 30L)
    check(repository.outboxCount(item.associationId, "POA_CASCADE_INVALID") == 1L)
    val retry = repository.cascade(item, created.plusSeconds(86_401))
    check(!retry.newlyCommitted && repository.outboxCount(item.associationId, "POA_CASCADE_INVALID") == 1L)
    println("PASS POSTGRES_AC3_ATOMIC_CASCADE")
    println("PROOF AC#3-postgres attack=duplicate-cascade red=one-outbox-transaction invalidated=30 device_contact=absent")
}

private fun scheduledAssociationCascadeProof(repository: R2dbcStatusRepository) {
    val created = Instant.parse("2026-08-03T00:00:00Z")
    val item = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 9 }))
    repository.register(item)
    val clock = MutableClock(created)
    val scheduler = LifecycleCascadeScheduler(
        LifecycleCascadeService(repository, UpstreamStatusReader { UpstreamState.INVALID }, PrivateOperationSeal.inMemoryForTest()), clock,
    )
    val scheduled = LifecycleCascadeScheduler::class.java.getDeclaredMethod("observeDue").getAnnotation(Scheduled::class.java)
    check(scheduled != null && scheduled.fixedDelay == 250L)
    val beanMethod = StatusServiceConfiguration::class.java.getDeclaredMethod(
        "lifecycleCascadeScheduler", LifecycleCascadeService::class.java, StatusRuntimeInputs::class.java,
    )
    check(beanMethod.getAnnotation(Bean::class.java) != null)
    // Proactive check well before 24h SLA (with realistic non-exact wall-clock offset) cascades immediately
    clock.advanceSeconds(DEFAULT_CASCADE_CHECK_INTERVAL.seconds + 1)
    // Verify bounded LIMIT and batch-loaded 30 references on R2dbcStatusRepository.due()
    val extra = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 11 }))
    repository.register(extra)
    val limited = repository.due(clock.instant(), limit = 1)
    check(limited.size == 1 && limited.single().association.poa.size == 30)
    val both = repository.due(clock.instant(), limit = 10)
    check(both.size == 2 && both.all { it.association.poa.size == 30 })
    // M3: a deferred association sorts by next_check_at (behind fresh ones) and counts its failures durably.
    val retryAt = clock.instant().plusSeconds(60)
    repository.deferUnverifiable(item.associationId, retryAt)
    check(repository.due(clock.instant(), limit = 10).single().association.associationId == extra.associationId)
    val ordered = repository.due(retryAt, limit = 10)
    check(ordered.map { it.association.associationId } == listOf(extra.associationId, item.associationId))
    check(ordered.map { it.consecutiveFailures } == listOf(0, 1))
    repository.deferUnverifiable(item.associationId, clock.instant())
    check(repository.due(retryAt, limit = 10).last().consecutiveFailures == 2)
    scheduler.observeDue()
    check(repository.poaInvalidCount(item.associationId) == 30L)
    check(repository.outboxCount(item.associationId, "POA_CASCADE_INVALID") == 1L)
    check(repository.poaInvalidCount(extra.associationId) == 30L)

    // Late check past the 24h SLA still cascades all 30 credentials AND reports LIFECYCLE_DEADLINE_MISSED
    val late = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 10 }))
    repository.register(late)
    clock.advanceSeconds(86_400)
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { scheduler.observeDue() }
    check(repository.poaInvalidCount(late.associationId) == 30L)
    check(repository.outboxCount(late.associationId, "POA_CASCADE_INVALID") == 1L)

    // R15 #4 (Postgres): Late check past the 24h SLA with upstream returning VALID MUST still invalidate all 30 + emit outbox!
    val lateValid = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 14 }))
    repository.register(lateValid)
    val validScheduler = LifecycleCascadeScheduler(
        LifecycleCascadeService(repository, UpstreamStatusReader { UpstreamState.VALID }, PrivateOperationSeal.inMemoryForTest()), clock,
    )
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { validScheduler.observeDue() }
    check(repository.poaInvalidCount(lateValid.associationId) == 30L) {
        "missed 24h deadline with VALID upstream must still invalidate all 30 PoA credentials in Postgres"
    }
    check(repository.outboxCount(lateValid.associationId, "POA_CASCADE_INVALID") == 1L) {
        "missed 24h deadline with VALID upstream must write POA_CASCADE_INVALID outbox row"
    }
    println("PASS POSTGRES_AC3_PRODUCTION_SCHEDULED_CASCADE")
    println("PROOF AC#3-scheduler bean=production-@Scheduled repository=PostgreSQL device_contact=absent invalidated=30 outbox=one attack=late-first-completion red=LIFECYCLE_DEADLINE_MISSED")
}

private fun durableTeardownProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val profileId = "onboarding-synthetic-v1"
    val runId = "teardown-run"
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plus(Duration.ofDays(30))
    val horizon = teardown.plus(Duration.ofDays(31))
    val priorBytes = ascii("durable-prior-head")
    database.sql(
        """INSERT INTO pair_snapshot_head(profile_id,run_id,sequence,previous_digest,compact_jws_sha256,
           exact_compact_jws,issued_at,expires_at) VALUES(:profile,:run,6,:zero,:digest,:compact,:issued,:expires)""",
    ).bind("profile", profileId).bind("run", runId).bind("zero", "0".repeat(64))
        .bind("digest", sha256Hex(priorBytes)).bind("compact", priorBytes).bind("issued", start)
        .bind("expires", teardown).fetch().rowsUpdated().block()
    val authority = TestAuthority()
    val signers = listOf("wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer").map(::TestSigner)
    val pidSigner = signers.single { it.logicalKeyId == "pid-status-signer" }
    val types = listOf(
        StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PID_MDOC,
        StatusListType.PID_SD_JWT_VC, StatusListType.PROOF_OF_AGE_MDOC,
    )
    val lists = types.mapIndexed { index, type ->
        StatusList.create("final-$index", type, SecureRandom()).also { list ->
            val allocatable = (0 until 16_384).first { list.stateAt(it) == IndexState.UNUSED_ALLOCATABLE }
            list.allocate(RandomIndexSource { allocatable })
        }
    }
    val uris = lists.associate { it.id to "https://status.bg-open-wallet.test/final/$runId/${it.id}" }
    val coverage = TombstoneCoverage(start, horizon, start, horizon, start, horizon, teardown, horizon)
    val coverages = signers.associate { it.logicalKeyId to coverage }
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val persistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
    fun listPublisher(store: R2dbcFinalPublicationPersistence) = StatusListPublisher(
        profileId, runId, "https://status.bg-open-wallet.test", signers, authority, PrivateOperationSeal.durable(store),
    )
    val publisher = listPublisher(persistence)
    val epoch = persistence.currentEpoch()
    check(epoch == FinalEpoch(7, sha256Hex(priorBytes)))
    val builder = FinalPidSnapshotBuilder(profileId, runId, pidSigner, authority)
    val stagedMdoc = publisher.publish(lists[2].stagedFinalization(), uris.getValue(lists[2].id), teardown, 7, horizon)
    val stagedSd = publisher.publish(lists[3].stagedFinalization(), uris.getValue(lists[3].id), teardown, 7, horizon)
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) {
        builder.build(teardown, horizon, epoch, listOf(stagedMdoc), emptyList())
    }
    val unequalSd = publisher.publish(lists[3].stagedFinalization(), uris.getValue(lists[3].id), teardown, 8, horizon)
    expectRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH) {
        builder.build(teardown, horizon, epoch, listOf(stagedMdoc), listOf(unequalSd))
    }
    val service = TeardownService(start, teardown, lists, publisher, builder, persistence)
    val early = teardown.minusSeconds(60)
    service.earlyOperationalShutdown(early)
    fun restart() = R2dbcFinalPublicationPersistence(profileId, runId, database,
        TransactionalOperator.create(R2dbcTransactionManager(factory)))
    fun restoredFinalizer(repository: R2dbcFinalPublicationPersistence) = TeardownService(
        start, teardown, lists, listPublisher(repository),
        builder, repository,
    )
    val afterEarlyRestart = restart()
    expectRefusal(RefusalCode.TEARDOWN_SEALED) {
        StatusServiceConfiguration().privateOperationSeal(afterEarlyRestart).requireOpen()
    }
    val resumed = restoredFinalizer(afterEarlyRestart)
    check(resumed.earlyShutdownAt() == early)
    expectRefusal(RefusalCode.TEARDOWN_SEALED) { resumed.requirePrivateOperationAllowed() }
    expectRefusal(RefusalCode.TEARDOWN_SEALED) { resumed.earlyOperationalShutdown(early.plusSeconds(1)) }
    val tombstone = resumed.createFinal(teardown, uris, coverages)
    val afterFinalRestart = restoredFinalizer(restart())
    expectRefusal(RefusalCode.TEARDOWN_SEALED) { afterFinalRestart.requirePrivateOperationAllowed() }
    check(afterFinalRestart.replay() == tombstone)
    check(afterFinalRestart.createFinal(teardown, emptyMap(), emptyMap()) == tombstone)
    println("PASS POSTGRES_EARLY_SHUTDOWN_AND_FINAL_RESTART")

    val durableLists = database.sql(
        """SELECT list_uri,pid_status_epoch,exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run ORDER BY list_uri""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        Triple(
            row.get("list_uri", String::class.java)!!,
            row.get("pid_status_epoch", Long::class.javaObjectType),
            row.get("exact_compact_jws", ByteArray::class.java)!!,
        )
    }.all().collectList().block().orEmpty()
    check(durableLists.size == 5)
    check(durableLists.associate { it.first to ExactBytes(it.third) } == tombstone.statusObjects)
    check(durableLists.mapNotNull { it.second } == listOf(7L, 7L))
    val durableSnapshot = database.sql(
        """SELECT epoch,previous_digest,exact_compact_jws,issued_at,expires_at FROM final_pid_snapshot
           WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        PairSnapshotHead(
            row.get("epoch", Long::class.javaObjectType)!!, row.get("issued_at", Instant::class.java)!!,
            row.get("expires_at", Instant::class.java)!!, row.get("previous_digest", String::class.java)!!,
            ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!),
        )
    }.one().block()!!
    check(durableSnapshot.sequence == 7L && durableSnapshot.previousDigest == sha256Hex(priorBytes))
    check(durableSnapshot.compact == tombstone.finalPidSnapshot && durableSnapshot.expiresAt == horizon)
    val payload = CompactJwsCodec(pidSigner).verify(
        durableSnapshot.compact.bytes(), "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
        setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
        statusHeader = false,
    )
    check(payload["sequence"].asLong() == 7L && payload["pid_mdoc_lists"].size() == 1 && payload["pid_sd_jwt_vc_lists"].size() == 1)
    check(repositoryCount(database, runId, "FINAL_STATUS_PUBLICATION") == 1L)
    println("PASS POSTGRES_AC4_DURABLE_FINAL_PUBLICATION")
    println("PROOF AC#4-postgres final-lists=5 pid-epoch=7 equal-epoch=true snapshot=signed durable-transaction=status+snapshot+one-outbox attack=missing-list,unequal-epoch red=SNAPSHOT_INCOMPLETE+SNAPSHOT_EPOCH_MISMATCH")
}

private fun oneBitPublicationHeadProof(database: DatabaseClient) {
    val profile = "onboarding-synthetic-v1"
    val run = "round18-one-bit"
    val issuer = "https://status.bg-open-wallet.test"
    val now = Instant.parse("2026-08-01T14:00:00Z")
    val teardown = now.plusSeconds(60)
    fun insertList(type: StatusListType, lane: String, decoys: Int): String {
        val uri = "$issuer/$lane/v1/$run/list-1"
        database.sql(
            """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,assigned_count,created_at)
               VALUES(:uri,:profile,:run,:type,:uri,1,1,:now)""",
        ).bind("uri", uri).bind("profile", profile).bind("run", run).bind("type", type.name).bind("now", now)
            .fetch().rowsUpdated().block()
        database.sql(
            """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value,assigned_at)
               SELECT :uri, n, CASE WHEN n=0 THEN 'ASSIGNED' WHEN n<=:decoys THEN 'RESERVED_DECOY' ELSE 'UNUSED_ALLOCATABLE' END,
                   CASE WHEN n BETWEEN 1 AND :decoys THEN 1 ELSE 0 END, CASE WHEN n=0 THEN :now ELSE NULL END
               FROM generate_series(0,16383) n""",
        ).bind("uri", uri).bind("decoys", decoys).bind("now", now).fetch().rowsUpdated().block()
        return uri
    }
    val poa = insertList(StatusListType.PROOF_OF_AGE_MDOC, "poa", STATUS_DECOY_COUNT)
    val wia = insertList(StatusListType.WIA_CLIENT_STATUS, "wia", 0)
    val authority = TestAuthority()
    val poaSigner = TestSigner("poa-status-signer")
    fun publisher() = PoaStatusListService(profile, run, issuer, teardown, poaSigner, authority,
        database, PrivateOperationSeal.inMemoryForTest())
    val first = checkNotNull(publisher().publish(poa, now.plusMillis(100)))
    database.sql("UPDATE status_index_allocation SET status_value=1 WHERE list_id=:uri AND status_index=0")
        .bind("uri", poa).fetch().rowsUpdated().block()
    val replica = publisher()
    check(replica.publishAll(now.plusMillis(500)).single().compact == first.compact)
    val next = checkNotNull(replica.publish(poa, now.plusSeconds(1)))
    check(next.issuedAt.epochSecond == first.issuedAt.epochSecond + 1 && next.compact != first.compact)
    check(publisher().publish(poa, now.plusSeconds(1))?.compact == next.compact)
    val claims = CompactJwsCodec(poaSigner).verify(next.compact.bytes(), "statuslist+jwt",
        setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"), statusHeader = true)
    check(decodeStatusList(1, claims["status_list"]["lst"].asString())[0] == 1)

    val wallet = WalletStatusListService(profile, run, issuer, teardown, listOf(TestSigner("wia-status-signer")), authority,
        R2dbcPublishedObjectStore(database), statusDatabase = database, seal = PrivateOperationSeal.inMemoryForTest())
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) { wallet.publish(StatusListType.WIA_CLIENT_STATUS, wia, "list-1", now) }
    println("PASS POSTGRES_ROUND18_POA_HEAD_AND_WIA_DECOYS")
}

private fun realBrokerFinalPidSetProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val root = Path.of(requireNotNull(System.getProperty("bgow.repository.root")))
    val catalogue = bg.openwallet.infra.keys.KeyCatalogue.load(root.resolve("infra/key-management/catalogue.json"))
    val scratch = java.nio.file.Files.createTempDirectory("status-final-broker-")
    try {
        val broker = bg.openwallet.infra.keys.FinalStatusBrokerFixture(catalogue, scratch)
        val horizon = broker.horizon
        val run = horizon.runId
        val profile = horizon.profileId
        val teardown = horizon.expiresAt
        val expiry = teardown.plus(Duration.ofDays(31))
        val issuer = "https://status.bg-open-wallet.test"
        val leafDer = broker.leafCertificateDer()
        val genesisSigner = TestSigner("pid-status-signer", broker.pidKey, leafDer)
        val genesisPayload = JSON.createObjectNode().put("profile_id", profile).put("run_id", run).put("sequence", 0L)
            .put("issued_at", horizon.runStart.toString())
            .put("expires_at", horizon.runStart.plus(Duration.ofHours(24)).toString())
            .put("previous_digest", "0".repeat(64))
            .set("pid_mdoc_lists", JSON.createArrayNode())
            .set("pid_sd_jwt_vc_lists", JSON.createArrayNode())
        val genesisCompact = CompactJwsCodec(genesisSigner).sign(
            genesisPayload, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false,
        )
        broker.customPidGenesisDigest = sha256Hex(genesisCompact.bytes())
        check(R2dbcSnapshotPersistence(profile, run, database, TransactionalOperator.create(R2dbcTransactionManager(factory)))
            .compareAndSwap(null, PairSnapshotHead(0L, horizon.runStart, horizon.runStart.plus(Duration.ofHours(24)), "0".repeat(64), genesisCompact)))
        val otherSigners = listOf("wia-status-signer", "ka-status-signer", "poa-status-signer").map(::TestSigner)
        val authority = TestAuthority()
        val sources = listOf(
            StatusListType.WIA_CLIENT_STATUS to "wia",
            StatusListType.KA_KEY_STORAGE_STATUS to "ka",
            StatusListType.PROOF_OF_AGE_MDOC to "poa",
        ).map { (type, lane) ->
            val uri = "$issuer/$lane/v1/$run/list-1"
            StatusListSource(StatusList.create(uri, type, SecureRandom()), uri)
        } + listOf(StatusListType.PID_MDOC, StatusListType.PID_SD_JWT_VC).flatMap { type ->
            (1..2).map { number ->
                val lane = if (type == StatusListType.PID_MDOC) "pid-mdoc" else "pid-sd-jwt"
                val uri = "$issuer/$lane/v1/$run/list-$number"
                val decoys = ByteArray(STATUS_ENTRY_COUNT) { if (it < 2048) 1 else if (it < 4096) 2 else 0 }
                StatusListSource(StatusList.restorePid(uri, type, decoys, mapOf(5000 to StatusCode.VALID)), uri)
            }
        }
        fun signer(client: bg.openwallet.infra.keys.RemoteKeyBrokerClient) = OpsKeysProjectionSigner(
            client, broker.svid, "pid-status-signer", "PID_PAIR_STATUS_LIST_SIGNING", "pid-status", leafDer,
        )
        fun persistence() = R2dbcFinalPublicationPersistence(profile, run, database,
            TransactionalOperator.create(R2dbcTransactionManager(factory)))
        val saved = broker.serve { client ->
            val pidSigner = signer(client)
            val store = persistence()
            val seal = PrivateOperationSeal.durable(store)
            val signers = otherSigners + pidSigner
            val publisher = StatusListPublisher(profile, run, issuer, signers, authority, seal)
            val coverage = TombstoneCoverage(horizon.runStart, expiry, horizon.runStart, expiry,
                horizon.runStart, expiry, teardown, expiry)
            val finalizer = TeardownService(horizon.runStart, teardown, sources.map { it.list }, publisher,
                FinalPidSnapshotBuilder(profile, run, pidSigner, authority), store, seal)
            val result = finalizer.createFinal(teardown, sources.associate { it.list.id to it.uri },
                signers.associate { it.logicalKeyId to coverage })
            check(broker.calls.get() == 5 && result.statusObjects.size == 7)
            check(runCatching { pidSigner.signFinalP1363(ascii("another set")) }.isFailure)
            check(runCatching { pidSigner.signP1363(ascii("ordinary")) }.isFailure)
            result
        }
        broker.serve(restart = true) { client ->
            val pidSigner = signer(client)
            val coldStore = persistence()
            check(coldStore.loadFinal() == saved)
            check(coldStore.isSealed())
            check(runCatching { pidSigner.signFinalSetP1363(listOf(ascii("another set"))) }.isFailure)
            val clock = MutableClock(teardown.plus(Duration.ofHours(48)))
            val chain = PairSnapshotChain(profile, run,
                R2dbcSnapshotPersistence(profile, run, database, TransactionalOperator.create(R2dbcTransactionManager(factory))),
                clock, SignedSnapshotHeadVerifier(profile, run, listOf(pidSigner)))
            val expectedStatusDigests = R2dbcFinalPublicationReader(profile, run, database).statusDigests()
            val handler = StatusHttpHandler(chain, run, issuer = issuer, clock = clock, plannedTeardown = teardown,
                finalReader = R2dbcFinalPublicationReader(profile, run, database),
                finalTrustCommitted = { digest, statuses ->
                    digest == sha256Hex(saved.finalPidSnapshot.bytes()) && statuses == expectedStatusDigests
                })
            val router = StatusServiceConfiguration().statusRoutes(handler)
            val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0).handle(
                org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                    org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(router),
                ),
            ).bindNow()
            try {
                java.net.http.HttpClient.newHttpClient().use { http ->
                    fun get(path: String): ByteArray = http.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path")).GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    ).also { check(it.statusCode() == 200) { "Final publication GET $path returned ${it.statusCode()}" } }.body()
                    val exactHead = get("/pid-pair-snapshot/v1/$run/current.jws")
                    check(exactHead.contentEquals(saved.finalPidSnapshot.bytes()))
                    val claims = CompactJwsCodec(pidSigner).verify(exactHead,
                        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
                        setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest",
                            "pid_mdoc_lists", "pid_sd_jwt_vc_lists"), statusHeader = false)
                    listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists").forEach { field ->
                        check(claims[field].size() == 2)
                        for (member in claims[field]) {
                            val uri = member["uri"].asString()
                            val exact = get(java.net.URI(uri).rawPath)
                            check(exact.contentEquals(saved.statusObjects.getValue(uri).bytes()) &&
                                sha256Hex(exact) == member["compact_jws_sha256"].asString())
                        }
                    }
                }
            } finally {
                server.disposeNow()
            }
            check(broker.calls.get() == 5)
        }
        val interrupted = bg.openwallet.infra.keys.FinalStatusBrokerFixture(catalogue, scratch.resolve("interrupted"), failSigningAt = 2)
        fun attempt(client: bg.openwallet.infra.keys.RemoteKeyBrokerClient): Throwable? = runCatching {
            val interruptedRun = interrupted.horizon.runId
            val interruptedTeardown = interrupted.horizon.expiresAt
            val interruptedExpiry = interruptedTeardown.plus(Duration.ofDays(31))
            val interruptedLeafDer = interrupted.leafCertificateDer()
            val interruptedSigner = OpsKeysProjectionSigner(client, interrupted.svid, "pid-status-signer",
                "PID_PAIR_STATUS_LIST_SIGNING", "pid-status", interruptedLeafDer)
            val publisher = StatusListPublisher(profile, interruptedRun, issuer, listOf(interruptedSigner),
                authority, PrivateOperationSeal.inMemoryForTest())
            val epoch = FinalEpoch(1, interrupted.pidGenesisDigest)
            val lists = listOf(StatusListType.PID_MDOC, StatusListType.PID_SD_JWT_VC).map { type ->
                val lane = if (type == StatusListType.PID_MDOC) "pid-mdoc" else "pid-sd-jwt"
                val uri = "$issuer/$lane/v1/$interruptedRun/list-1"
                val decoys = ByteArray(STATUS_ENTRY_COUNT) { if (it < 2048) 1 else if (it < 4096) 2 else 0 }
                val list = StatusList.restorePid(uri, type, decoys, emptyMap())
                publisher.prepare(list, uri, interruptedTeardown, epoch.sequence, interruptedExpiry)
            }
            val template = FinalPidSnapshotBuilder(profile, interruptedRun, interruptedSigner, authority)
                .prepare(interruptedTeardown, interruptedExpiry, epoch, lists)
            client.finalSignPidSet(interrupted.svid, "pid-status-signer", interruptedSigner.keyVersionId,
                "PID_PAIR_STATUS_LIST_SIGNING", "pid-status", lists.map { it.signingInput }, template)
        }.exceptionOrNull()
        interrupted.serve { client ->
            check((attempt(client) as? bg.openwallet.infra.keys.KeyBrokerRefusalException)?.reason ==
                bg.openwallet.infra.keys.KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
        }
        interrupted.serve(restart = true) { client ->
            check((attempt(client) as? bg.openwallet.infra.keys.KeyBrokerRefusalException)?.reason ==
                bg.openwallet.infra.keys.KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        check(interrupted.calls.get() == 2)
        println("PASS POSTGRES_ROUND18_BROKER_FINAL_PID_SET")
    } finally {
        scratch.toFile().deleteRecursively()
    }
}

private class TrustArchiveFixture(
    private val path: Path,
    val start: Instant,
    val teardown: Instant,
    val run: String = newAssociationId(),
    private val density: Int = 0,
) {
    val profile = "onboarding-synthetic-v1"
    private val bootstrapSigner = TestSigner("synthetic-run-bootstrap-signer")
    private val initial = TestSigner("trust-projection-signer")
    private val next = TestSigner("trust-projection-signer")
    val wia = TestSigner("wia-status-signer")
    val cutover = start.plusSeconds(86_400)
    private val root = JSON.createObjectNode().put("trust_domain_id", "TOKEN_STATUS_LISTS")
        .put("root_der_sha256", "d".repeat(64))

    private fun projectionKey(signer: TestSigner, state: String, from: Instant, until: Instant): tools.jackson.databind.node.ObjectNode {
        val key = signer.keyPair.public as java.security.interfaces.ECPublicKey
        fun coordinate(value: java.math.BigInteger): String {
            val encoded = value.toByteArray()
            val fixed = ByteArray(32)
            val length = minOf(fixed.size, encoded.size)
            encoded.copyInto(fixed, fixed.size - length, encoded.size - length)
            return B64.encodeToString(fixed)
        }
        return JSON.createObjectNode()
            .put("logical_key_id", signer.logicalKeyId).put("key_version_id", signer.keyVersionId)
            .put("spki_sha256", sha256Hex(signer.publicKeySpki())).put("state", state)
            .put("signing_not_before", from.toString()).put("signing_not_after", until.toString())
            .set("public_jwk", JSON.createObjectNode().put("kty", "EC").put("crv", "P-256")
                .put("x", coordinate(key.w.affineX)).put("y", coordinate(key.w.affineY)))
    }

    private val oldKey = projectionKey(initial, "CURRENT", start, cutover)
    private val nextKey = projectionKey(next, "NEXT", cutover, teardown)
    private val wiaSpki = sha256Hex(wia.publicKeySpki())
    private val wiaCert = sha256Hex(wia.leafCertificateDer())
    private val wiaKey = JSON.createObjectNode().put("logical_key_id", wia.logicalKeyId).put("key_version_id", wia.keyVersionId)
        .put("spki_sha256", wiaSpki).put("certificate_der_sha256", wiaCert).put("state", "CURRENT")
        .put("purpose", "WIA_CLIENT_STATUS_LIST_SIGNING").put("algorithm", "ES256")
        .put("signing_not_before", start.toString()).put("signing_not_after", teardown.toString())
        .put("valid_from", start.toString()).put("valid_until", teardown.toString())
        .set("artifact_ids", JSON.createArrayNode().add("STATUS_WIA_TOKEN_STATUS_LIST_JWT"))
    private val domain = root.deepCopy().put("archive_density", "a".repeat(density))
        .set("leaf_records", JSON.createArrayNode().add(JSON.createObjectNode()
            .put("artifact_id", "STATUS_WIA_TOKEN_STATUS_LIST_JWT").put("logical_key_id", wia.logicalKeyId)
            .put("key_version_id", wia.keyVersionId).put("status", "CURRENT").put("purpose", "VERIFY_WIA_STATUS_LIST_JWT")
            .put("leaf_der_sha256", wiaCert).put("leaf_spki_sha256", wiaSpki)
            .put("issuer_root_der_sha256", "d".repeat(64)).put("not_before", start.toString()).put("not_after", teardown.toString())))

    private val pin = sha256Hex(bootstrapSigner.publicKeySpki())
    private val bootstrap = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile).put("run_id", run)
        .put("execution_overlay", "SYNTHETIC_E2E_V1").put("generated_at", start.minusSeconds(60).toString())
        .put("run_start", start.toString()).put("expires_at", teardown.toString())
        .put("bootstrap_signer_spki_sha256", pin).put("initial_trust_projection_signer_key_version_id", initial.keyVersionId)
        .set("trust_roots", JSON.createArrayNode().add(root))
        .set("key_history", JSON.createArrayNode().add(oldKey).add(JSON.createObjectNode()
            .put("logical_key_id", bootstrapSigner.logicalKeyId).put("key_version_id", bootstrapSigner.keyVersionId)
            .put("spki_sha256", pin).put("state", "CURRENT")))
        .set("initial_monotonic_chain_genesis_digests", JSON.createObjectNode().put("STATUS_PID_PAIR_SNAPSHOT", "a".repeat(64)))
        .let { CompactJwsCodec(bootstrapSigner).sign(it, "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws", false) }

    fun feed(database: DatabaseClient, clock: MutableClock) = StatusTrustProjectionFeed(
        VerifiedStatusBootstrap.verify(bootstrap.bytes(), bootstrapSigner.publicKeySpki(), pin, profile, run, start, teardown),
        path, database, clock,
    )

    fun write(
        times: Sequence<Instant>, omitNextAt: Set<Int> = emptySet(),
        final: tools.jackson.databind.node.ObjectNode? = null,
        alterNext: ((Int, ObjectNode) -> List<ObjectNode>)? = null,
    ) {
        java.nio.file.Files.newOutputStream(path).buffered().use { out ->
            out.write(ascii("{\"finalized\":${final != null},\"namespace\":"))
            out.write(Jcs.encode(JSON.createObjectNode().put("artifact_id", "PROJECTION_TRUST").put("profile_id", profile).put("run_id", run)))
            out.write(ascii(",\"objects\":["))
            var previous = "0".repeat(64)
            times.forEachIndexed { index, at ->
                if (index != 0) out.write(','.code)
                val history = JSON.createArrayNode().add(wiaKey)
                if (at < cutover) {
                    history.add(oldKey)
                    if (index !in omitNextAt) {
                        (alterNext?.invoke(index, nextKey.deepCopy()) ?: listOf(nextKey)).forEach(history::add)
                    }
                } else {
                    history.add(oldKey.deepCopy().put("state", "RETIRED_VALIDATION_ONLY"))
                        .add(nextKey.deepCopy().put("state", "CURRENT"))
                }
                val decision = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile).put("run_id", run)
                    .put("bootstrap_digest", sha256Hex(bootstrap.bytes())).set("trust_domains", JSON.createArrayNode().add(domain))
                    .set("key_history", history).put("final_teardown_publication", "NONE")
                if (at == teardown) decision.set("final_teardown_publication", checkNotNull(final))
                val expiresAt = at.plusSeconds(if (at == teardown) 31L * 86_400 else 86_400)
                val envelope = JSON.createObjectNode().put("profile_id", profile).put("run_id", run)
                    .put("issued_at", at.toString()).put("expires_at", expiresAt.toString()).put("sequence", index)
                    .put("previous_digest", previous).put("payload_digest", sha256Hex(Jcs.encode(decision))).set("payload", decision)
                val signer = if (at < cutover) initial else next
                val exact = CompactJwsCodec(signer).sign(envelope, "application/vnd.bg-open-wallet.trust-projection.v1+jws", false).bytes()
                previous = sha256Hex(exact)
                out.write('"'.code)
                out.write(java.util.Base64.getEncoder().encode(exact))
                out.write('"'.code)
            }
            out.write(ascii("]}"))
        }
    }
}

private fun round19TrustArchiveProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plus(Duration.ofDays(30))
    val clock = MutableClock(teardown.minusSeconds(1))
    val scratch = java.nio.file.Files.createTempDirectory("status-trust-archive-")
    try {
        val largePath = scratch.resolve("large.json")
        val large = TrustArchiveFixture(largePath, start, teardown, density = 18 * 1024)
        large.write((0 until 2880).asSequence().map { start.plusSeconds(it * 900L) })
        check(java.nio.file.Files.size(largePath) > 64L * 1024 * 1024)
        val largeFeed = large.feed(database, clock)
        repeat(2) { check(largeFeed.permits(StatusListType.WIA_CLIENT_STATUS, large.wia, clock.instant())) }
        java.nio.file.Files.delete(largePath)

        for (omitted in listOf(0, 1)) {
            val late = TrustArchiveFixture(scratch.resolve("late-$omitted.json"), start, teardown)
            late.write(sequenceOf(start, start.plusSeconds(900), late.cutover), omitNextAt = setOf(omitted))
            val atCutover = MutableClock(late.cutover)
            check(!late.feed(database, atCutover).permits(StatusListType.WIA_CLIENT_STATUS, late.wia, start))
        }

        val many = TrustArchiveFixture(scratch.resolve("many.json"), start, teardown)
        val times = sequenceOf(start, many.cutover) + (1..8698).asSequence().map { many.cutover.plusSeconds(it.toLong()) }
        many.write(times)
        val manyClock = MutableClock(many.cutover.plusSeconds(8698))
        val manyFeed = many.feed(database, manyClock)
        repeat(2) { check(manyFeed.permits(StatusListType.WIA_CLIENT_STATUS, many.wia, start)) }
        check(database.sql("SELECT sequence FROM status_upstream_trust_head WHERE run_id=:run")
            .bind("run", many.run).map { row, _ -> row.get("sequence", Int::class.javaObjectType)!! }.one().block() == 8699)

        for ((name, alterNext) in listOf<Pair<String, (Int, ObjectNode) -> List<ObjectNode>>>(
            "missing" to { index, row -> if (index == 1) emptyList() else listOf(row) },
            "changed" to { index, row -> listOf(if (index == 1) row.put("signing_not_after", teardown.minusSeconds(1).toString()) else row) },
            "duplicated" to { index, row -> if (index == 1) listOf(row, row.deepCopy().put("key_version_id", "another-next")) else listOf(row) },
        )) {
            val invalid = TrustArchiveFixture(scratch.resolve("$name-next.json"), start, teardown)
            invalid.write(sequenceOf(start, start.plusSeconds(900)), alterNext = alterNext)
            val beforeCutover = MutableClock(start.plusSeconds(900))
            check(!invalid.feed(database, beforeCutover).permits(StatusListType.WIA_CLIENT_STATUS, invalid.wia, start))
            check(database.sql("SELECT count(*) AS n FROM status_upstream_trust_head WHERE run_id=:run")
                .bind("run", invalid.run).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() == 0L)
        }

        val finalPath = scratch.resolve("final.json")
        val archive = TrustArchiveFixture(finalPath, start, teardown)
        val profile = archive.profile
        val run = archive.run
        val statusSigner = TestSigner("pid-status-signer")
        val authority = TestAuthority()
        val issuer = "https://status.bg-open-wallet.test"
        val tx = TransactionalOperator.create(R2dbcTransactionManager(factory))
        val persistence = R2dbcSnapshotPersistence(profile, run, database, tx)
        val reader = R2dbcFinalPublicationReader(profile, run, database)
        val finalStore = R2dbcFinalPublicationPersistence(profile, run, database, tx)
        val objectStore = R2dbcPublishedObjectStore(database)
        val headVerifier = SignedSnapshotHeadVerifier(profile, run, listOf(statusSigner))
        val chain = PairSnapshotChain(profile, run, persistence, clock, headVerifier)
        fun snapshot(seq: Long, at: Instant, expires: Instant, previous: String, lists: List<PublishedStatusList>): PairSnapshotHead {
            val payload = JSON.createObjectNode().put("profile_id", profile).put("run_id", run).put("sequence", seq)
                .put("issued_at", at.toString()).put("expires_at", expires.toString()).put("previous_digest", previous)
            for ((type, field) in mapOf(StatusListType.PID_MDOC to "pid_mdoc_lists", StatusListType.PID_SD_JWT_VC to "pid_sd_jwt_vc_lists")) {
                payload.set(field, JSON.createArrayNode().also { rows ->
                    lists.filter { it.type == type }.forEach { list ->
                        rows.add(JSON.createObjectNode().put("uri", list.uri).put("compact_jws_sha256", sha256Hex(list.compact.bytes())))
                    }
                })
            }
            return PairSnapshotHead(seq, at, expires, previous, CompactJwsCodec(statusSigner).sign(
                payload, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", false,
            ))
        }

        val ordinary = snapshot(0, teardown.minusSeconds(900), teardown.plusSeconds(85_500), "0".repeat(64), emptyList())
        check(chain.compareAndSwap(null, ordinary))
        val finalExpiry = teardown.plus(Duration.ofDays(31))
        val wiaSigner = TestSigner("wia-status-signer")
        val kaSigner = TestSigner("ka-status-signer")
        val poaSigner = TestSigner("poa-status-signer")
        val publisher = StatusListPublisher(
            profile, run, issuer, listOf(statusSigner, wiaSigner, kaSigner, poaSigner), authority,
            PrivateOperationSeal.inMemoryForTest(),
        )
        val pidLists = listOf(StatusListType.PID_MDOC, StatusListType.PID_SD_JWT_VC).map { type ->
            val lane = if (type == StatusListType.PID_MDOC) "pid-mdoc" else "pid-sd-jwt"
            val uri = "$issuer/$lane/v1/$run/list-1"
            val decoys = ByteArray(STATUS_ENTRY_COUNT) { if (it < 2048) 1 else if (it < 4096) 2 else 0 }
            publisher.publish(StatusList.restorePid(uri, type, decoys, emptyMap()), uri, teardown, 1, finalExpiry)
        }
        val otherLists = listOf(
            StatusListType.WIA_CLIENT_STATUS to "wia",
            StatusListType.KA_KEY_STORAGE_STATUS to "ka",
            StatusListType.PROOF_OF_AGE_MDOC to "poa",
        ).map { (type, lane) ->
            val uri = "$issuer/$lane/v1/$run/list-1"
            publisher.publish(StatusList.create(uri, type, SecureRandom()), uri, teardown, null, finalExpiry)
        }
        val lists = pidLists + otherLists
        val final = snapshot(1, teardown, finalExpiry, sha256Hex(ordinary.compact.bytes()), pidLists)
        finalStore.commit(lists, final)
        val finalDigest = sha256Hex(final.compact.bytes())
        val statusDigests = reader.statusDigests()
        val orderedStatusRows = lists.sortedWith(compareBy({ it.type.name }, { it.uri }))
        // Finding 15: A final trust projection omitting one of the 5 required status types must reject even if digests match.
        run {
            val incompletePath = scratch.resolve("final-missing-type.json")
            val incompleteArchive = TrustArchiveFixture(incompletePath, start, teardown)
            val incompleteRows = orderedStatusRows.filter { it.type != StatusListType.PROOF_OF_AGE_MDOC }
            val incompleteDecision = JSON.createObjectNode().put("teardown_at", teardown.toString())
                .put("final_pid_status_snapshot_digest", finalDigest)
                .put("final_trusted_time_anchor_digest", "e".repeat(64))
                .set("final_status_list_digests", JSON.createArrayNode().also { rows ->
                    incompleteRows.forEach { list ->
                        rows.add(JSON.createObjectNode()
                            .put("compact_jwt_sha256", sha256Hex(list.compact.bytes()))
                            .put("list_uri", list.uri.replace("/$run/", "/${incompleteArchive.run}/"))
                            .put("status_type", list.type.name))
                    }
                })
            incompleteArchive.write(sequenceOf(start, incompleteArchive.cutover, teardown), final = incompleteDecision)
            val incompleteFeed = incompleteArchive.feed(database, MutableClock(teardown.plusSeconds(1)))
            val matchingIncompleteDigests = incompleteRows.map { list ->
                bg.openwallet.infra.keys.FinalStatusListDigest(
                    list.type.name, list.uri.replace("/$run/", "/${incompleteArchive.run}/"), sha256Hex(list.compact.bytes()),
                )
            }
            check(!incompleteFeed.finalPidCommitted(finalDigest, matchingIncompleteDigests))
        }
        val decision = JSON.createObjectNode().put("teardown_at", teardown.toString())
            .put("final_pid_status_snapshot_digest", finalDigest)
            .put("final_trusted_time_anchor_digest", "e".repeat(64))
            .set("final_status_list_digests", JSON.createArrayNode().also { rows ->
                orderedStatusRows.forEach { list ->
                    rows.add(JSON.createObjectNode()
                        .put("compact_jwt_sha256", sha256Hex(list.compact.bytes()))
                        .put("list_uri", list.uri)
                        .put("status_type", list.type.name))
                }
            })
        clock.advanceSeconds(1)
        val feed = archive.feed(database, clock)
        val handler = StatusHttpHandler(chain, run, objectStore, issuer, clock, teardown, reader,
            finalTrustCommitted = feed::finalPidCommitted)
        val router = StatusServiceConfiguration().statusRoutes(handler)
        val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
            .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(router),
            )).bindNow()
        try {
            java.net.http.HttpClient.newHttpClient().use { http ->
                fun get(path: String): ByteArray = http.send(
                    java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path")).GET().build(),
                    java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                ).also { check(it.statusCode() == 200) { "$path returned ${it.statusCode()}" } }.body()
                val path = "/pid-pair-snapshot/v1/$run"
                check(get("$path/current.jws").contentEquals(ordinary.compact.bytes()))
                check(get("$path/objects/$finalDigest.jws").contentEquals(final.compact.bytes()))
                // R24 Finding #1: Before trust commit, prepared final objects are fetchable via /final-publication/v1/{run}/objects/{digest}.jwt,
                // while ordinary public list URLs MUST NOT expose final tombstones!
                for (list in pidLists) {
                    val digest = sha256Hex(list.compact.bytes())
                    check(get("/final-publication/v1/$run/objects/$digest.jwt").contentEquals(list.compact.bytes()))
                    val preCommitPublic = http.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}${java.net.URI(list.uri).rawPath}")).GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    )
                    check(preCommitPublic.statusCode() != 200 || !preCommitPublic.body().contentEquals(list.compact.bytes())) {
                        "ordinary public URL ${list.uri} must not expose final tombstone before trust commit"
                    }
                }
                archive.write(sequenceOf(start, archive.cutover, teardown), final = decision)
                check((runCatching { feed.finalPidCommitted(finalDigest, statusDigests.mapIndexed { index, row ->
                    row.copy(compactJwtSha256 = statusDigests[statusDigests.lastIndex - index].compactJwtSha256)
                }) }
                    .exceptionOrNull() as? StatusRefusal)?.code == RefusalCode.SNAPSHOT_INCOMPLETE)
                check(get("$path/current.jws").contentEquals(final.compact.bytes()))
                for (list in pidLists) check(get(java.net.URI(list.uri).rawPath).contentEquals(list.compact.bytes()))
                // Finding 14: On warm cache hit, loss or corruption of ANY of the 5 final domains (e.g., WIA) must fail closed (503).
                val wiaRow = lists.single { it.type == StatusListType.WIA_CLIENT_STATUS }
                database.sql("DELETE FROM final_status_publication WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri")
                    .bind("profile", profile).bind("run", run).bind("uri", wiaRow.uri).fetch().rowsUpdated().block()
                try {
                    val warmMissing = http.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path/current.jws")).GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    )
                    check(warmMissing.statusCode() == 503 && warmMissing.body().isEmpty()) {
                        "warm final current.jws must fail closed when WIA final object is missing, got ${warmMissing.statusCode()}"
                    }
                } finally {
                    database.sql(
                        """INSERT INTO final_status_publication(profile_id,run_id,list_uri,list_type,exact_compact_jws,issued_at,expires_at)
                           VALUES(:profile,:run,:uri,:type,:bytes,:issued,:expires)""",
                    ).bind("profile", profile).bind("run", run).bind("uri", wiaRow.uri).bind("type", wiaRow.type.name)
                        .bind("bytes", wiaRow.compact.bytes()).bind("issued", teardown).bind("expires", finalExpiry)
                        .fetch().rowsUpdated().block()
                }
                check(get("$path/current.jws").contentEquals(final.compact.bytes()))
                check(database.sql("SELECT finalized FROM status_upstream_trust_head WHERE run_id=:run")
                    .bind("run", run).map { row, _ -> row.get("finalized", Boolean::class.javaObjectType)!! }.one().block() == true)

                val restarted = archive.feed(database, clock)
                val missingFinal = object : SnapshotPersistence by persistence {
                    override fun loadFinal(): PairSnapshotHead? = null
                }
                val coldChain = PairSnapshotChain(profile, run, missingFinal, clock, headVerifier)
                val coldHandler = StatusHttpHandler(coldChain, run, objectStore, issuer, clock, teardown, reader,
                    finalTrustCommitted = restarted::finalPidCommitted)
                val coldRouter = StatusServiceConfiguration().statusRoutes(coldHandler)
                val coldServer = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
                    .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                        org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(coldRouter),
                    )).bindNow()
                try {
                    check(coldChain.ordinaryHeadOrNull()?.expiresAt?.isAfter(clock.instant()) == true)
                    val refused = http.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${coldServer.port()}$path/current.jws")).GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    )
                    check(refused.statusCode() == 503 && refused.body().isEmpty())
                } finally {
                    coldServer.disposeNow()
                }
                val coldFeed = archive.feed(database, clock)
                database.sql("ALTER TABLE status_upstream_trust_head RENAME TO status_upstream_trust_head_unavailable")
                    .fetch().rowsUpdated().block()
                try {
                    check(feed.finalPidCommitted(finalDigest, statusDigests))
                    check(runCatching { coldFeed.finalPidCommitted(finalDigest, statusDigests) }.isFailure)
                    check(get("$path/current.jws").contentEquals(final.compact.bytes()))
                } finally {
                    database.sql("ALTER TABLE status_upstream_trust_head_unavailable RENAME TO status_upstream_trust_head")
                        .fetch().rowsUpdated().block()
                }
                java.nio.file.Files.delete(finalPath)
                check(runCatching { coldFeed.finalPidCommitted(finalDigest, statusDigests) }.isFailure)
                check(get("$path/current.jws").contentEquals(final.compact.bytes()))
                database.sql("UPDATE status_upstream_trust_head SET finalized=NULL WHERE run_id=:run")
                    .bind("run", run).fetch().rowsUpdated().block()
                val upgraded = archive.feed(database, clock)
                check(runCatching { upgraded.finalPidCommitted(finalDigest, statusDigests) }.isFailure)
            }
        } finally {
            server.disposeNow()
        }
        println("PROOF round19-status-trust streaming=8700-projections next=continuous final-pid=verified-trust-commit")
    } finally {
        scratch.toFile().deleteRecursively()
    }
}

private fun pidSnapshotCrashBeforeCasRecoveryProof(database: DatabaseClient, factory: io.r2dbc.spi.ConnectionFactory) {
    val profile = "onboarding-synthetic-v1"
    val run = "crash-before-cas-run-1"
    val issuer = "https://status.bg-open-wallet.test"
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plus(Duration.ofDays(10))
    val clock = MutableClock(start)
    val tx = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val baseSigner = TestSigner("pid-status-signer")
    // Faithful double of Zone 1's TemporalRunState confirmed-vs-pending PID snapshot state machine.
    val statefulSigner = object : ProjectionSigner {
        override val logicalKeyId = baseSigner.logicalKeyId
        override val keyVersionId = baseSigner.keyVersionId
        override fun publicKeySpki() = baseSigner.publicKeySpki()
        override fun leafCertificateDer() = baseSigner.leafCertificateDer()
        var confirmedDigest: String? = null
        var pendingDigest: String? = null
        var confirmedCalls = 0

        @Synchronized
        override fun signP1363(signingInput: ByteArray): ByteArray {
            val header = JSON.readTree(decodeB64(signingInput.toString(Charsets.US_ASCII).substringBefore('.')))
            val isSnapshot = header["typ"]?.asString() == "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"
            if (isSnapshot && pendingDigest != null) {
                throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
            }
            val sig = baseSigner.signP1363(signingInput)
            if (isSnapshot) {
                val compact = assembleCompactJws(signingInput, sig).bytes()
                pendingDigest = sha256Hex(compact)
            }
            return sig
        }

        @Synchronized
        override fun recordPublishedPidSnapshot(compactJws: String) {
            confirmedCalls++
            val digest = sha256Hex(ascii(compactJws))
            when (digest) {
                pendingDigest -> {
                    confirmedDigest = digest
                    pendingDigest = null
                }
                confirmedDigest -> {
                    // Confirming the still-public predecessor clears the unconfirmed pending snapshot.
                    pendingDigest = null
                }
                else -> throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
            }
        }
    }
    val authority = TestAuthority()
    val objectStore = R2dbcPublishedObjectStore(database)
    val realPersistence = R2dbcSnapshotPersistence(profile, run, database, tx)
    val headVerifier = SignedSnapshotHeadVerifier(profile, run, listOf(statefulSigner))
    val mdocUri = "$issuer/pid-mdoc/v1/$run/list-1"
    val sdJwtUri = "$issuer/pid-sd-jwt/v1/$run/list-1"
    val mdocList = StatusList.create(mdocUri, StatusListType.PID_MDOC, SecureRandom())
    val sdJwtList = StatusList.create(sdJwtUri, StatusListType.PID_SD_JWT_VC, SecureRandom())
    database.sql(
        """CREATE TABLE IF NOT EXISTS pid_status_list_layout (
               list_id text PRIMARY KEY,
               run_id text NOT NULL,
               configuration text NOT NULL,
               decoys bytea NOT NULL
           )""",
    ).fetch().rowsUpdated().block()
    database.sql(
        """CREATE TABLE IF NOT EXISTS pid_status_publication_slot (
               list_id text NOT NULL REFERENCES pid_status_list_layout(list_id) ON DELETE CASCADE,
               status_index integer NOT NULL,
               status_value integer NOT NULL,
               PRIMARY KEY (list_id, status_index)
           )""",
    ).fetch().rowsUpdated().block()
    database.sql(
        """CREATE OR REPLACE VIEW pid_status_publication_input AS
           SELECT layout.list_id, layout.configuration, layout.decoys,
                  COALESCE(slots.assigned, ARRAY[]::integer[]) AS assigned,
                  COALESCE(slots.assigned_status, ARRAY[]::integer[]) AS assigned_status
           FROM pid_status_list_layout layout
           LEFT JOIN LATERAL (
               SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
                      array_agg(slot.status_value ORDER BY slot.status_index) AS assigned_status
               FROM pid_status_publication_slot slot
               WHERE slot.list_id = layout.list_id
           ) slots ON true""",
    ).fetch().rowsUpdated().block()
    database.sql("DELETE FROM pid_status_list_layout WHERE list_id IN (:m, :s)")
        .bind("m", mdocUri).bind("s", sdJwtUri).fetch().rowsUpdated().block()
    fun seedPidList(uri: String, cfg: String, list: StatusList) {
        val decoys = ByteArray(STATUS_ENTRY_COUNT)
        list.decoySnapshot().forEach { (idx, code) -> decoys[idx] = code.toByte() }
        val freeSlot = (0 until STATUS_ENTRY_COUNT).first { decoys[it].toInt() == 0 }
        database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES (:id, :run, :cfg, :decoys)")
            .bind("id", uri).bind("run", run).bind("cfg", cfg).bind("decoys", decoys).fetch().rowsUpdated().block()
        database.sql("INSERT INTO pid_status_publication_slot(list_id, status_index, status_value) VALUES (:id, :idx, 0)")
            .bind("id", uri).bind("idx", freeSlot).fetch().rowsUpdated().block()
    }
    seedPidList(mdocUri, "MDOC", mdocList)
    seedPidList(sdJwtUri, "SD_JWT", sdJwtList)

    // 1. Publish genesis N=0 and confirm it cleanly.
    val initialChain = PairSnapshotChain(profile, run, realPersistence, clock, headVerifier)
    val initialSeal = PrivateOperationSeal.inMemoryForTest()
    val initialHeartbeat = ProductionPairSnapshotHeartbeat(
        profile, run, issuer, statefulSigner, authority, objectStore, PidStatusListReader(database),
        listOf(mdocUri), listOf(sdJwtUri), plannedTeardown = teardown,
    )
    initialHeartbeat.bind(initialChain, initialSeal)
    initialHeartbeat.publishGenesisIfAbsent(clock.instant())
    val headN = initialChain.current()
    val headNDigest = sha256Hex(headN.compact.bytes())
    check(headN.sequence == 0L && statefulSigner.confirmedDigest == headNDigest && statefulSigner.pendingDigest == null)

    // 2. Inject a hard crash right between signing N+1 (seq=1) and DB CAS so DB still holds N=0 while signer holds pending N+1!
    clock.advanceSeconds(60)
    val crashingPersistence = object : SnapshotPersistence by realPersistence {
        override fun compareAndSwap(expectedPriorDigest: String?, next: PairSnapshotHead): Boolean {
            if (next.sequence == 1L) throw IllegalStateException("simulated hard crash before DB CAS")
            return realPersistence.compareAndSwap(expectedPriorDigest, next)
        }
    }
    val crashedChain = PairSnapshotChain(profile, run, crashingPersistence, clock, headVerifier)
    // Bypass reconcile inside PairSnapshotPublisher by simulating abrupt process crash (Error, or raw sign without reconcile):
    // First test in-process CAS failure reconciliation, then simulate an abrupt process crash where reconcile could not run!
    val crashedPublisher = PairSnapshotPublisher(profile, run, statefulSigner, authority, objectStore, crashedChain, PrivateOperationSeal.inMemoryForTest())
    val listPublisher = StatusListPublisher(profile, run, issuer, listOf(statefulSigner), authority, PrivateOperationSeal.inMemoryForTest())
    val pidReader = PidStatusListReader(database)
    val m1 = listPublisher.publish(checkNotNull(pidReader.load(mdocUri)), mdocUri, clock.instant(), 1).also { objectStore.putIfAbsent(sha256Hex(it.compact.bytes()), it.compact) }
    val s1 = listPublisher.publish(checkNotNull(pidReader.load(sdJwtUri)), sdJwtUri, clock.instant(), 1).also { objectStore.putIfAbsent(sha256Hex(it.compact.bytes()), it.compact) }
    check(runCatching { crashedPublisher.publish(clock.instant(), listOf(m1), listOf(s1), headNDigest) }.isFailure)
    // In-process CAS failure already reconciled the broker back to confirmed N!
    check(statefulSigner.confirmedDigest == headNDigest && statefulSigner.pendingDigest == null)
    check(realPersistence.load().single().sequence == 0L)

    // Now simulate an abrupt process crash right after signing N+1 (before CAS AND before any in-process catch):
    val signedOrphan = CompactJwsCodec(statefulSigner).sign(
        JSON.createObjectNode().put("profile_id", profile).put("run_id", run).put("sequence", 1L)
            .put("issued_at", clock.instant().toString()).put("expires_at", clock.instant().plusSeconds(86_400).toString())
            .put("previous_digest", headNDigest)
            .set("pid_mdoc_lists", JSON.createArrayNode().add(JSON.createObjectNode().put("uri", mdocUri).put("compact_jws_sha256", sha256Hex(m1.compact.bytes()))))
            .set("pid_sd_jwt_vc_lists", JSON.createArrayNode().add(JSON.createObjectNode().put("uri", sdJwtUri).put("compact_jws_sha256", sha256Hex(s1.compact.bytes())))),
        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false,
    )
    check(statefulSigner.pendingDigest == sha256Hex(signedOrphan.bytes()) && statefulSigner.confirmedDigest == headNDigest)

    // 3. Restart status-service: publishGenesisIfAbsent confirms still-public predecessor N=0, clearing pending N+1, then republishes N+1!
    clock.advanceSeconds(60)
    val restartedChain = PairSnapshotChain(profile, run, realPersistence, clock, headVerifier)
    val restartedHeartbeat = ProductionPairSnapshotHeartbeat(
        profile, run, issuer, statefulSigner, authority, objectStore, PidStatusListReader(database),
        listOf(mdocUri), listOf(sdJwtUri), plannedTeardown = teardown,
    )
    restartedHeartbeat.bind(restartedChain, PrivateOperationSeal.inMemoryForTest())
    restartedHeartbeat.publishGenesisIfAbsent(clock.instant())
    check(statefulSigner.confirmedDigest == headNDigest && statefulSigner.pendingDigest == null)
    restartedHeartbeat.publish(clock.instant())
    val recoveredHead = restartedChain.current()
    check(recoveredHead.sequence == 1L && recoveredHead.previousDigest == headNDigest)
    check(statefulSigner.confirmedDigest == sha256Hex(recoveredHead.compact.bytes()) && statefulSigner.pendingDigest == null)
    println("PASS POSTGRES_PID_SNAPSHOT_CRASH_BEFORE_CAS_RECOVERY")
}

private fun repositoryCount(database: DatabaseClient, aggregateId: String, eventType: String): Long = database.sql(
    "SELECT count(*) AS n FROM status_outbox WHERE aggregate_id=:id AND event_type=:type",
).bind("id", aggregateId).bind("type", eventType).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

private fun pidRestartRolloverAndPostTeardownProof(
    database: DatabaseClient,
    factory: io.r2dbc.spi.ConnectionFactory,
    postgres: EmbeddedPostgres,
) {
    val profileId = "onboarding-synthetic-v1"
    val runId = newAssociationId()
    val issuer = "https://status.bg-open-wallet.test"
    val start = Instant.parse("2026-08-10T00:00:00Z")
    val plannedTeardown = start.plusSeconds(3_600)
    val clock = MutableClock(start)
    val random = SecureRandom()

    // Provision PID publication input view (matching pid-provider V4 schema) in the same embedded PostgreSQL instance.
    database.sql(
        """CREATE TABLE IF NOT EXISTS pid_status_list_layout (
               list_id text PRIMARY KEY,
               run_id text NOT NULL,
               configuration text NOT NULL,
               decoys bytea NOT NULL
           )""",
    ).fetch().rowsUpdated().block()
    database.sql(
        """CREATE TABLE IF NOT EXISTS pid_status_publication_slot (
               list_id text NOT NULL REFERENCES pid_status_list_layout(list_id) ON DELETE CASCADE,
               status_index integer NOT NULL,
               status_value integer NOT NULL,
               PRIMARY KEY (list_id, status_index)
           )""",
    ).fetch().rowsUpdated().block()
    database.sql(
        """CREATE OR REPLACE VIEW pid_status_publication_input AS
           SELECT layout.list_id, layout.configuration, layout.decoys,
                  COALESCE(slots.assigned, ARRAY[]::integer[]) AS assigned,
                  COALESCE(slots.assigned_status, ARRAY[]::integer[]) AS assigned_status
           FROM pid_status_list_layout layout
           LEFT JOIN LATERAL (
               SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
                      array_agg(slot.status_value ORDER BY slot.status_index) AS assigned_status
               FROM pid_status_publication_slot slot
               WHERE slot.list_id = layout.list_id
           ) slots ON true""",
    ).fetch().rowsUpdated().block()

    fun insertPidList(uri: String, type: StatusListType) {
        val configuration = if (type == StatusListType.PID_MDOC) "MDOC" else "SD_JWT"
        val decoys = PidStatusLists.newLayout(uri, type, emptySet(), random)
        val freeSlot = (0 until STATUS_ENTRY_COUNT).first { decoys[it].toInt() == 0 }
        database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:id, :run, :cfg, :decoys)")
            .bind("id", uri).bind("run", runId).bind("cfg", configuration).bind("decoys", decoys).fetch().rowsUpdated().block()
        database.sql("INSERT INTO pid_status_publication_slot(list_id, status_index, status_value) VALUES(:id, :idx, 0)")
            .bind("id", uri).bind("idx", freeSlot).fetch().rowsUpdated().block()
    }

    val mdocList1 = "$issuer/pid-mdoc/v1/$runId/list-1"
    val sdJwtList1 = "$issuer/pid-sd-jwt/v1/$runId/list-1"
    insertPidList(mdocList1, StatusListType.PID_MDOC)
    insertPidList(sdJwtList1, StatusListType.PID_SD_JWT_VC)

    val pidSigner = TestSigner("pid-status-signer")
    val authority = TestAuthority()
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val objectStore = R2dbcPublishedObjectStore(database)
    val persistence = R2dbcSnapshotPersistence(profileId, runId, database, transactions)
    val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
    val seal = PrivateOperationSeal.durable(finalPersistence)
    val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
    val pidLists = PidStatusListReader(database)
    // Intentionally pass poaSigner = null (ZERO PoA lists) to test both R15 #6, #7, and #8!
    val heartbeatPublisher = ProductionPairSnapshotHeartbeat(
        profileId, runId, issuer, pidSigner, authority, objectStore, pidLists,
        listOf(mdocList1), listOf(sdJwtList1), database = database, poaSigner = null, plannedTeardown = plannedTeardown,
    )
    heartbeatPublisher.bind(chain, seal)
    heartbeatPublisher.publishGenesisIfAbsent(clock.instant())
    check(chain.current().sequence == 0L)

    // --- R15 #6: Restart PostgreSQL and recreate fresh service beans (zero in-memory cache), fetch head & every list URI ---
    postgres.restart()
    val restartedFactory = ConnectionFactories.get(postgres.r2dbcUrl)
    val restartedDb = DatabaseClient.create(restartedFactory)
    val restartedTx = TransactionalOperator.create(R2dbcTransactionManager(restartedFactory))
    val restartedPersistence = R2dbcSnapshotPersistence(profileId, runId, restartedDb, restartedTx)
    val restartedStore = R2dbcPublishedObjectStore(restartedDb)
    val restartedFinal = R2dbcFinalPublicationPersistence(profileId, runId, restartedDb, restartedTx)
    val restartedSeal = PrivateOperationSeal.durable(restartedFinal)
    val restartedChain = PairSnapshotChain(profileId, runId, restartedPersistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
    val restartedPidLists = PidStatusListReader(restartedDb)
    val restartedPublisher = ProductionPairSnapshotHeartbeat(
        profileId, runId, issuer, pidSigner, authority, restartedStore, restartedPidLists,
        listOf(mdocList1), listOf(sdJwtList1), database = restartedDb, poaSigner = null, plannedTeardown = plannedTeardown,
    )
    restartedPublisher.bind(restartedChain, restartedSeal)
    val restartedInputs = StatusRuntimeInputs(
        profileId, runId, start, plannedTeardown, listOf(pidSigner), authority, restartedPersistence, restartedStore,
        restartedPublisher, UpstreamStatusReader { UpstreamState.VALID }, clock, poaLifecycleSigner = null, issuer = issuer,
    )
    val config = StatusServiceConfiguration()
    val handler = config.statusHttpHandler(restartedChain, restartedInputs)
    val routes = config.statusRoutes(handler)
    val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
        .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
            org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(routes),
        )).bindNow()
    try {
        java.net.http.HttpClient.newHttpClient().use { client ->
            fun get(path: String): java.net.http.HttpResponse<ByteArray> = client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
            fun fetchAndVerifyHead(): tools.jackson.databind.JsonNode {
                val headResp = get("/pid-pair-snapshot/v1/$runId/current.jws")
                check(headResp.statusCode() == 200) { "GET current.jws returned ${headResp.statusCode()}" }
                return CompactJwsCodec(pidSigner).verify(
                    headResp.body(), "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
                    setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
                    statusHeader = false,
                )
            }
            fun verifyAllListsInHead(headPayload: tools.jackson.databind.JsonNode): Set<String> {
                val uris = mutableSetOf<String>()
                for (field in listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists")) {
                    for (row in headPayload[field]) {
                        val rowUri = row["uri"].asString()
                        val expectedSha = row["compact_jws_sha256"].asString()
                        val path = java.net.URI(rowUri).rawPath
                        val resp = get(path)
                        check(resp.statusCode() == 200) { "GET $path returned ${resp.statusCode()}" }
                        check(resp.headers().firstValue("content-type").orElse("").startsWith("application/statuslist+jwt"))
                        check(sha256Hex(resp.body()) == expectedSha) { "digest mismatch for $rowUri" }
                        uris += rowUri
                    }
                }
                return uris
            }

            // Verify every PID mdoc and SD-JWT list URI referenced in head survives restart and matches exact SHA-256!
            val head0 = fetchAndVerifyHead()
            val uris0 = verifyAllListsInHead(head0)
            check(uris0 == setOf(mdocList1, sdJwtList1)) { "expected initial lists, got $uris0" }
            check(get("/pid-mdoc/v1/$runId/list-99").statusCode() == 404)
            check(get("/pid-sd-jwt/v1/$runId/list-99").statusCode() == 404)

            // --- R15 #7: Allocate rollover list-2 for both PID mdoc and PID SD-JWT; next heartbeat includes & serves list-2! ---
            val mdocList2 = "$issuer/pid-mdoc/v1/$runId/list-2"
            val sdJwtList2 = "$issuer/pid-sd-jwt/v1/$runId/list-2"
            fun insertRestartedPidList(uri: String, type: StatusListType) {
                val configuration = if (type == StatusListType.PID_MDOC) "MDOC" else "SD_JWT"
                val decoys = PidStatusLists.newLayout(uri, type, emptySet(), random)
                val freeSlot = (0 until STATUS_ENTRY_COUNT).first { decoys[it].toInt() == 0 }
                restartedDb.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:id, :run, :cfg, :decoys)")
                    .bind("id", uri).bind("run", runId).bind("cfg", configuration).bind("decoys", decoys).fetch().rowsUpdated().block()
                restartedDb.sql("INSERT INTO pid_status_publication_slot(list_id, status_index, status_value) VALUES(:id, :idx, 0)")
                    .bind("id", uri).bind("idx", freeSlot).fetch().rowsUpdated().block()
            }
            insertRestartedPidList(mdocList2, StatusListType.PID_MDOC)
            insertRestartedPidList(sdJwtList2, StatusListType.PID_SD_JWT_VC)

            clock.advanceSeconds(900)
            val scheduledHeartbeat = config.heartbeat(
                restartedChain, restartedInputs, restartedSeal, restartedFinal,
                config.walletStatusLists(restartedInputs, restartedDb, restartedSeal),
            )
            scheduledHeartbeat.observeDue()
            check(restartedChain.current().sequence == 1L)
            val head1 = fetchAndVerifyHead()
            val uris1 = verifyAllListsInHead(head1)
            check(uris1 == setOf(mdocList1, mdocList2, sdJwtList1, sdJwtList2)) {
                "rollover lists must appear in next snapshot head and be served, got $uris1"
            }

            // --- R15 #8: Advance clock past plannedTeardown with ZERO PoA lists -> heartbeat refuses to publish and seals! ---
            clock.advanceSeconds(3_600) // past plannedTeardown
            check(restartedChain.heartbeatDue())
            scheduledHeartbeat.observeDue()
            check(!restartedSeal.isOpen()) { "heartbeat past plannedTeardown must seal" }
            check(restartedChain.currentOrNull()?.sequence == 1L) { "PID snapshot head must NOT advance after plannedTeardown" }
            check(restartedPersistence.load().size == 2) { "no new pair_snapshot_head row may be written after plannedTeardown" }
            expectRefusal(RefusalCode.TEARDOWN_SEALED) { restartedPublisher.publish(clock.instant()) }
        }
    } finally {
        server.disposeNow()
    }
    println("PASS POSTGRES_R15_PID_RESTART_ROLLOVER_AND_POST_TEARDOWN")
    println("PROOF R15-#6/#7/#8 durable_objects=postgres restart_get=200+exact_sha256 rollover_list2=included_and_served post_teardown_zero_poa=sealed")
}

/**
 * Round-16 PostgreSQL + HTTP integration proofs covering:
 * - #1: Atomic `REPEATABLE READ` snapshot read for PID mdoc + SD-JWT pair under concurrent revocation
 * - #2: Public PID routes (`current.jws`, `chain-page`, `successors-after`, `/pid-mdoc/v1/...`, `/pid-sd-jwt/v1/...`)
 *       serving the final tombstone set after teardown and after ordinary head expiry
 * - #3: Deployed GET routes `/wia/v1/{run_id}/{list_id}` and `/ka/v1/{run_id}/{list_id}` + cascade verification
 * - #8: Immediate PID revocation publication driven by PID decision outbox without waiting 900s
 * - #9: V7 in-place upgrade startup recovery when `published_status_object` is empty for existing durable head
 */
private fun r16StatusServicePostgresProof(postgres: EmbeddedPostgres) {
    val factory = ConnectionFactories.get(postgres.r2dbcUrl)
    val database = DatabaseClient.create(factory)
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val repository = R2dbcStatusRepository(database, transactions)
    val random = SecureRandom()
    val profileId = "onboarding-synthetic-v1"
    val runId = "run-r16-pg"
    val issuer = "https://status.bg-open-wallet.test"
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val plannedTeardown = start.plus(Duration.ofDays(5))
    val clock = MutableClock(start)

    // Ensure PID publication tables + PID decision outbox + Wallet status tables exist.
    database.sql(
        """CREATE TABLE IF NOT EXISTS pid_pair_status_outbox (
               commit_reference text PRIMARY KEY,
               issuance_id text NOT NULL,
               predecessor_reference text,
               mdoc_target_status smallint NOT NULL,
               sd_jwt_target_status smallint NOT NULL,
               committed_at timestamptz NOT NULL
           )""",
    ).fetch().rowsUpdated().block()
    database.sql("DELETE FROM pid_pair_status_outbox").fetch().rowsUpdated().block()
    database.sql(
        """CREATE TABLE IF NOT EXISTS wp_status_index (
               kind text NOT NULL,
               list_uri text NOT NULL,
               index_value integer NOT NULL,
               PRIMARY KEY (kind, list_uri, index_value)
           )""",
    ).fetch().rowsUpdated().block()
    database.sql(
        """CREATE TABLE IF NOT EXISTS wp_lifecycle_outbox (
               command_id text NOT NULL,
               row_kind text NOT NULL,
               subject text NOT NULL,
               status text NOT NULL,
               committed_at text NOT NULL,
               next_attempt_at text NOT NULL,
               attempt_count integer NOT NULL,
               PRIMARY KEY (command_id, row_kind, subject)
           )""",
    ).fetch().rowsUpdated().block()

    val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
    val sdJwtUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
    val mdocDecoys = PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), random)
    val sdJwtDecoys = PidStatusLists.newLayout(sdJwtUri, StatusListType.PID_SD_JWT_VC, emptySet(), random)
    val mdocSlot = (0 until STATUS_ENTRY_COUNT).first { mdocDecoys[it].toInt() == 0 }
    val sdJwtSlot = (0 until STATUS_ENTRY_COUNT).first { sdJwtDecoys[it].toInt() == 0 }
    database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:id, :run, 'MDOC', :decoys)")
        .bind("id", mdocUri).bind("run", runId).bind("decoys", mdocDecoys).fetch().rowsUpdated().block()
    database.sql("INSERT INTO pid_status_publication_slot(list_id, status_index, status_value) VALUES(:id, :idx, 0)")
        .bind("id", mdocUri).bind("idx", mdocSlot).fetch().rowsUpdated().block()
    database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:id, :run, 'SD_JWT', :decoys)")
        .bind("id", sdJwtUri).bind("run", runId).bind("decoys", sdJwtDecoys).fetch().rowsUpdated().block()
    database.sql("INSERT INTO pid_status_publication_slot(list_id, status_index, status_value) VALUES(:id, :idx, 0)")
        .bind("id", sdJwtUri).bind("idx", sdJwtSlot).fetch().rowsUpdated().block()

    // --- R16 #1: Concurrent revocation between mdoc and SD-JWT reads MUST NOT produce split epoch ---
    val pidReader = PidStatusListReader(database)
    val atomicSnap = pidReader.loadPairSnapshot(
        runId,
        listOf(mdocUri),
        listOf(sdJwtUri),
        beforeSdJwtRead = {
            // Another transaction atomically revokes BOTH mdoc and SD-JWT right between the two reads!
            transactions.execute {
                database.sql("UPDATE pid_status_publication_slot SET status_value=1 WHERE list_id=:id AND status_index=:idx")
                    .bind("id", mdocUri).bind("idx", mdocSlot).fetch().rowsUpdated()
                    .then(
                        database.sql("UPDATE pid_status_publication_slot SET status_value=1 WHERE list_id=:id AND status_index=:idx")
                            .bind("id", sdJwtUri).bind("idx", sdJwtSlot).fetch().rowsUpdated(),
                    )
            }.single().block()
        },
    )
    check(atomicSnap.mdoc.getValue(mdocUri).valueAt(mdocSlot) == StatusCode.VALID.code &&
        atomicSnap.sdJwt.getValue(sdJwtUri).valueAt(sdJwtSlot) == StatusCode.VALID.code) {
        "REPEATABLE READ snapshot must see BOTH mdoc and SD-JWT VALID before concurrent revocation, not a split epoch"
    }
    val nextSnap = pidReader.loadPairSnapshot(runId, listOf(mdocUri), listOf(sdJwtUri))
    check(nextSnap.mdoc.getValue(mdocUri).valueAt(mdocSlot) == StatusCode.INVALID.code &&
        nextSnap.sdJwt.getValue(sdJwtUri).valueAt(sdJwtSlot) == StatusCode.INVALID.code) {
        "subsequent snapshot must see BOTH mdoc and SD-JWT INVALID"
    }
    // Reset both slots to VALID for the remaining proofs.
    database.sql("UPDATE pid_status_publication_slot SET status_value=0 WHERE list_id IN (:m, :s)")
        .bind("m", mdocUri).bind("s", sdJwtUri).fetch().rowsUpdated().block()

    val pidSigner = TestSigner("pid-status-signer")
    val wiaSigner = TestSigner("wia-status-signer")
    val kaSigner = TestSigner("ka-status-signer")
    val poaSigner = TestSigner("poa-status-signer")
    val allSigners = listOf(pidSigner, wiaSigner, kaSigner, poaSigner)
    val authority = TestAuthority()
    val objectStore = R2dbcPublishedObjectStore(database)
    val persistence = R2dbcSnapshotPersistence(profileId, runId, database, transactions)
    val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
    val finalReader = R2dbcFinalPublicationReader(profileId, runId, database)
    val seal = PrivateOperationSeal.durable(finalPersistence)
    val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, allSigners))
    val heartbeatPublisher = ProductionPairSnapshotHeartbeat(
        profileId, runId, issuer, pidSigner, authority, objectStore, pidReader,
        listOf(mdocUri), listOf(sdJwtUri), database = database, poaSigner = null, plannedTeardown = plannedTeardown,
    )
    heartbeatPublisher.bind(chain, seal)
    heartbeatPublisher.publishGenesisIfAbsent(clock.instant())
    check(chain.current().sequence == 0L)

    // Simulate a head created before V7 without touching objects used by other runs' durable heads.
    val genesis = JSON.readTree(decodeB64(chain.current().compact.bytes().toString(Charsets.US_ASCII).split('.')[1]))
    val genesisDigests = listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists").flatMap { format ->
        genesis[format].values().map { it["compact_jws_sha256"].asString() }
    }
    check(database.sql("DELETE FROM published_status_object WHERE compact_jws_sha256 IN (:digests)")
        .bind("digests", genesisDigests).fetch().rowsUpdated().block() == 2L)
    val upgradedChain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, allSigners))
    val upgradedPublisher = ProductionPairSnapshotHeartbeat(
        profileId, runId, issuer, pidSigner, authority, objectStore, pidReader,
        listOf(mdocUri), listOf(sdJwtUri), database = database, poaSigner = poaSigner, plannedTeardown = plannedTeardown,
    )
    upgradedPublisher.bind(upgradedChain, seal)
    clock.advanceSeconds(1)
    upgradedPublisher.publishGenesisIfAbsent(clock.instant())
    check(upgradedChain.current().sequence == 1L) {
        "V7 upgrade startup must immediately republish when current head's objects are missing from published_status_object"
    }

    // --- R16 #8: Immediate PID revocation publication driven by PID decision outbox (NOT waiting 900s) ---
    clock.advanceMillis(250) // Same whole second as the previous signed publication.
    check(!upgradedChain.heartbeatDue())
    val heartbeatScheduler = StatusHeartbeat(upgradedChain, upgradedPublisher, clock, seal, plannedTeardown)
    // No change yet -> must NOT publish.
    heartbeatScheduler.observeDue()
    check(upgradedChain.current().sequence == 1L)
    // Commit revocation + PID decision outbox row atomically.
    transactions.execute {
        database.sql("UPDATE pid_status_publication_slot SET status_value=1 WHERE list_id IN (:m, :s)")
            .bind("m", mdocUri).bind("s", sdJwtUri).fetch().rowsUpdated()
            .then(
                database.sql(
                    """INSERT INTO pid_pair_status_outbox(commit_reference, issuance_id, predecessor_reference,
                           mdoc_target_status, sd_jwt_target_status, committed_at)
                       VALUES('rev-r16-1', 'iss-1', 'iss-1', 1, 1, :at)""",
                ).bind("at", clock.instant()).fetch().rowsUpdated(),
            )
    }.single().block()
    heartbeatScheduler.observeDue()
    check(upgradedChain.current().sequence == 1L) { "A changed list in the same whole second must be deferred" }
    clock.advanceMillis(750)
    heartbeatScheduler.observeDue()
    check(upgradedChain.current().sequence == 2L) {
        "PID revocation + outbox must publish immediately without waiting 900s, got seq=${upgradedChain.current().sequence}"
    }
    // Calling observeDue() again 1s later with no new change must NOT republish!
    clock.advanceSeconds(1)
    heartbeatScheduler.observeDue()
    check(upgradedChain.current().sequence == 2L)

    // --- R16 #3: GET /wia/v1/{run_id}/{list_id} and GET /ka/v1/{run_id}/{list_id} + cascade verification ---
    val wiaUri = "$issuer/wia/v1/$runId/list-1"
    val kaUri = "$issuer/ka/v1/$runId/list-1"
    val wiaIdx = 42
    val kaIdx = 77
    database.sql("INSERT INTO wp_status_index(kind, list_uri, index_value) VALUES('WIA', :u, :i)")
        .bind("u", wiaUri).bind("i", wiaIdx).fetch().rowsUpdated().block()
    database.sql("INSERT INTO wp_status_index(kind, list_uri, index_value) VALUES('KA', :u, :i)")
        .bind("u", kaUri).bind("i", kaIdx).fetch().rowsUpdated().block()

    val layoutDirectory = java.nio.file.Files.createTempDirectory("wallet-status-layout")
    fun writeLayout(lane: String, uri: String, assigned: Int, conflict: Boolean = false) {
        val bits = java.util.BitSet(STATUS_ENTRY_COUNT)
        (0 until STATUS_ENTRY_COUNT).filter { conflict || it != assigned }.take(STATUS_DECOY_COUNT).forEach(bits::set)
        java.nio.file.Files.write(layoutDirectory.resolve(".$lane-${sha256Hex(ascii(uri))}-layout"),
            bits.toByteArray().copyOf(STATUS_ENTRY_COUNT / 8))
    }
    writeLayout("wia", wiaUri, wiaIdx)
    writeLayout("ka", kaUri, kaIdx)
    val walletLists = WalletStatusListService(
        profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
        statusDatabase = database, walletDatabase = database, seal = seal, layoutDirectory = layoutDirectory,
    )
    val handler = StatusHttpHandler(
        upgradedChain, runId, objectStore, issuer, clock, plannedTeardown, finalReader, walletLists, seal,
        finalTrustCommitted = { _, _ -> true },
    )
    val routes = StatusServiceConfiguration().statusRoutes(handler)
    val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
        .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
            org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(routes),
        )).bindNow()
    try {
        java.net.http.HttpClient.newHttpClient().use { client ->
            fun get(path: String) = client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path"))
                    .header("Accept", "application/statuslist+jwt").GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
            // Verify V7-recovered + immediately-revoked PID lists return 200 and reflect INVALID (1)!
            val mdocResp = get("/pid-mdoc/v1/$runId/list-1")
            val sdJwtResp = get("/pid-sd-jwt/v1/$runId/list-1")
            check(mdocResp.statusCode() == 200 && sdJwtResp.statusCode() == 200)
            val mdocPayload = CompactJwsCodec(pidSigner).verify(
                mdocResp.body(), "statuslist+jwt",
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch"),
                statusHeader = true,
            )
            val sdPayload = CompactJwsCodec(pidSigner).verify(
                sdJwtResp.body(), "statuslist+jwt",
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch"),
                statusHeader = true,
            )
            check(mdocPayload["pid_status_epoch"].asLong() == 2L && sdPayload["pid_status_epoch"].asLong() == 2L)
            check(decodeStatusList(2, mdocPayload["status_list"]["lst"].asString())[mdocSlot] == StatusCode.INVALID.code)
            check(decodeStatusList(2, sdPayload["status_list"]["lst"].asString())[sdJwtSlot] == StatusCode.INVALID.code)

            // Verify WIA and KA GET routes return 200 + valid signed statuslist+jwt and pass VerifiedHttpStatusListReader!
            val wiaPath = layoutDirectory.resolve(".wia-${sha256Hex(ascii(wiaUri))}-layout")
            java.nio.file.Files.delete(wiaPath)
            check(get("/wia/v1/$runId/list-1").statusCode() == 503)
            java.nio.file.Files.write(wiaPath, byteArrayOf(1))
            check(get("/wia/v1/$runId/list-1").statusCode() == 503)
            writeLayout("wia", wiaUri, wiaIdx, conflict = true)
            check(get("/wia/v1/$runId/list-1").statusCode() == 503)
            writeLayout("wia", wiaUri, wiaIdx)
            val wiaResp = get("/wia/v1/$runId/list-1")
            val kaResp = get("/ka/v1/$runId/list-1")
            check(wiaResp.statusCode() == 200 && kaResp.statusCode() == 200) {
                "WIA/KA GET routes must return 200, got wia=${wiaResp.statusCode()} ka=${kaResp.statusCode()}"
            }
            // R23 #3: Regular WIA and KA status JWTs carry exact exp = iat + 2_678_400 (NOT capped at plannedTeardown).
            val wiaJwtPayload = CompactJwsCodec(wiaSigner).verify(
                wiaResp.body(), "statuslist+jwt",
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"),
                statusHeader = true,
            )
            val kaJwtPayload = CompactJwsCodec(kaSigner).verify(
                kaResp.body(), "statuslist+jwt",
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"),
                statusHeader = true,
            )
            check(wiaJwtPayload["exp"].asLong() - wiaJwtPayload["iat"].asLong() == STATUS_EXPIRY_SECONDS)
            check(kaJwtPayload["exp"].asLong() - kaJwtPayload["iat"].asLong() == STATUS_EXPIRY_SECONDS)
            check(wiaResp.headers().firstValue("content-type").orElse("").startsWith("application/statuslist+jwt"))
            check(kaResp.headers().firstValue("content-type").orElse("").startsWith("application/statuslist+jwt"))
            check(get("/wia/v1/$runId/list-99").statusCode() == 404)
            check(get("/ka/v1/$runId/list-99").statusCode() == 404)

            val httpReader = VerifiedHttpStatusListReader(listOf(wiaSigner, kaSigner), clock, issuer, profileId, runId) { uri ->
                val resp = get(uri.rawPath)
                if (resp.statusCode() == 200) resp.body() else null
            }
            val wiaRef = StatusReference(wiaUri, wiaIdx)
            val kaRef = StatusReference(kaUri, kaIdx)
            check(httpReader.status(StatusListType.WIA_CLIENT_STATUS, wiaRef) == UpstreamState.VALID)
            check(httpReader.status(StatusListType.KA_KEY_STORAGE_STATUS, kaRef) == UpstreamState.VALID)

            val sameSecondWalletService = WalletStatusListService(
                profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
                statusDatabase = database, walletDatabase = database, seal = seal, layoutDirectory = layoutDirectory,
            )
            check(sameSecondWalletService.publish(StatusListType.WIA_CLIENT_STATUS, wiaUri, "list-1", clock.instant())!!
                .compact.bytes().contentEquals(wiaResp.body()))
            // Register a PoA association bound to (wiaRef, kaRef); invalidate KA in wallet outbox -> cascade invalidates all 30!
            val poaCreated = clock.instant()
            val poaUri = "$issuer/poa/v1/$runId/list-1"
            database.sql("DELETE FROM status_index_allocation WHERE list_id IN (SELECT list_id FROM status_list WHERE list_uri = :uri)")
                .bind("uri", poaUri).fetch().rowsUpdated().block()
            database.sql("DELETE FROM status_list WHERE list_uri = :uri")
                .bind("uri", poaUri).fetch().rowsUpdated().block()
            database.sql(
                """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,assigned_count,created_at)
                   VALUES(:uri,:profile,:run,'PROOF_OF_AGE_MDOC',:uri,1,30,:at)""",
            ).bind("uri", poaUri).bind("profile", profileId).bind("run", runId).bind("at", poaCreated)
                .fetch().rowsUpdated().block()
            database.sql(
                """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value,assigned_at)
                   SELECT :uri, n,
                          CASE WHEN n < 30 THEN 'ASSIGNED'
                               WHEN n < 30 + :decoys THEN 'RESERVED_DECOY'
                               ELSE 'UNUSED_ALLOCATABLE' END,
                          CASE WHEN n BETWEEN 30 AND 29 + :decoys THEN 1 ELSE 0 END,
                          CASE WHEN n < 30 THEN :at ELSE NULL END
                   FROM generate_series(0, 16383) n""",
            ).bind("uri", poaUri).bind("decoys", STATUS_DECOY_COUNT).bind("at", poaCreated)
                .fetch().rowsUpdated().block()
            val assocId = newAssociationId(random)
            val poaRefs = (0 until 30).map { ord ->
                PoaStatusReference(ord, poaUri, ord, poaCreated.plus(Duration.ofDays(2)))
            }
            val assoc = LifecycleAssociation(
                profileId, runId, assocId, wiaRef, poaCreated.plus(Duration.ofDays(10)),
                kaRef, poaCreated.plus(Duration.ofDays(10)), poaRefs, poaCreated, poaCreated.plus(Duration.ofDays(2)),
            )
            repository.register(assoc)
            database.sql(
                """INSERT INTO wp_lifecycle_outbox(command_id, row_kind, subject, status, committed_at, next_attempt_at, attempt_count)
                   VALUES('cmd-r16-ka', 'STATUS_SOURCE', :subj, 'PENDING', :at, :at, 0)""",
            ).bind("subj", "KA_KEY_STORAGE_STATUS:$kaUri#$kaIdx").bind("at", clock.instant().toString())
                .fetch().rowsUpdated().block()
            clock.advanceMillis(250)
            val unchangedSecond = runCatching {
                sameSecondWalletService.publish(StatusListType.KA_KEY_STORAGE_STATUS, kaUri, "list-1", clock.instant())
            }.exceptionOrNull()
            check(unchangedSecond is StatusRefusal && unchangedSecond.code == RefusalCode.SNAPSHOT_CAS_CONFLICT)
            check(httpReader.status(StatusListType.KA_KEY_STORAGE_STATUS, kaRef) == UpstreamState.UNVERIFIABLE)
            clock.advanceMillis(750)
            check(httpReader.status(StatusListType.KA_KEY_STORAGE_STATUS, kaRef) == UpstreamState.INVALID)
            val cascadeSvc = LifecycleCascadeService(repository, httpReader, seal, clock = clock)
            clock.advanceSeconds(DEFAULT_CASCADE_CHECK_INTERVAL.seconds + 1L)
            val cascaded = cascadeSvc.checkDue(clock.instant()).single()
            check(cascaded.associationId == assocId && cascaded.invalidated.size == 30)

            val horizon = plannedTeardown.plus(Duration.ofDays(31))
            val coverage = TombstoneCoverage(start, horizon, start, horizon, start, horizon, plannedTeardown, horizon)
            val inputs = StatusRuntimeInputs(
                profileId, runId, start, plannedTeardown, listOf(pidSigner, wiaSigner, kaSigner), authority,
                persistence, objectStore, upgradedPublisher, httpReader, clock, poaSigner, issuer,
                finalCoverage = { allSigners.associate { it.logicalKeyId to coverage } },
            )
            val scheduler = StatusServiceConfiguration().heartbeat(upgradedChain, inputs, seal, finalPersistence, walletLists)
            clock.advanceSeconds(Duration.between(clock.instant(), plannedTeardown).seconds)
            check(get("/pid-pair-snapshot/v1/$runId/current.jws").statusCode() == 503)
            check(get("/pid-pair-snapshot/v1/$runId/chain-page/0/through/2.json").statusCode() == 503)
            check(get("/pid-pair-snapshot/v1/$runId/successors-after/1/through/2.json").statusCode() == 503)
            check(get("/pid-mdoc/v1/$runId/list-1").statusCode() == 503)
            check(get("/pid-sd-jwt/v1/$runId/list-1").statusCode() == 503)
            clock.advanceSeconds(1)
            scheduler.observeDue()
            scheduler.observeDue()
            val tombstone = checkNotNull(finalPersistence.loadFinal())

            clock.advanceSeconds(48L * 3600L)
            val sealedBroker = java.lang.reflect.Proxy.newProxyInstance(
                bg.openwallet.infra.keys.OpaqueKeyOperations::class.java.classLoader,
                arrayOf(bg.openwallet.infra.keys.OpaqueKeyOperations::class.java),
            ) { _, _, _ -> error("The sealed broker refuses every operation") } as bg.openwallet.infra.keys.OpaqueKeyOperations
            val leaf = selfSignedCa(pidSigner.keyPair, start, horizon)
            database.sql("DELETE FROM published_status_object WHERE compact_jws_sha256 IN (:digests)")
                .bind("digests", listOf(mdocUri, sdJwtUri).map { sha256Hex(tombstone.statusObjects.getValue(it).bytes()) })
                .fetch().rowsUpdated().block()
            val coldSigner = OpsKeysProjectionSigner(sealedBroker, bg.openwallet.infra.keys.WorkloadSvid(listOf(leaf.encoded)),
                "pid-status-signer", "PID_PAIR_STATUS_LIST_SIGNING", "pid-status", leaf.encoded)
            val coldChain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(coldSigner)))
            val coldHandler = StatusHttpHandler(coldChain, runId, objectStore, issuer, clock, plannedTeardown, finalReader, walletLists, seal,
                finalTrustCommitted = { _, _ -> true })
            val coldRoutes = StatusServiceConfiguration().statusRoutes(coldHandler)
            val coldServer = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
                .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                    org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(coldRoutes),
                )).bindNow()
            try {
                for ((path, expected) in mapOf(
                    "/pid-pair-snapshot/v1/$runId/current.jws" to tombstone.finalPidSnapshot,
                    "/pid-mdoc/v1/$runId/list-1" to tombstone.statusObjects.getValue(mdocUri),
                    "/pid-sd-jwt/v1/$runId/list-1" to tombstone.statusObjects.getValue(sdJwtUri),
                )) {
                    val response = client.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${coldServer.port()}$path")).GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    )
                    check(response.statusCode() == 200 && response.body().contentEquals(expected.bytes()))
                }
            } finally {
                coldServer.disposeNow()
            }

            val finalCurrentResp = get("/pid-pair-snapshot/v1/$runId/current.jws")
            check(finalCurrentResp.statusCode() == 200 && finalCurrentResp.body().contentEquals(tombstone.finalPidSnapshot.bytes())) {
                "current.jws after teardown + 48h must serve exact final tombstone snapshot, got ${finalCurrentResp.statusCode()}"
            }
            val finalSuccResp = get("/pid-pair-snapshot/v1/$runId/successors-after/1/through/3.json")
            check(finalSuccResp.statusCode() == 200) {
                "successors-after including final tombstone seq 3 must return 200, got ${finalSuccResp.statusCode()}"
            }
            val finalSuccJson = JSON.readTree(finalSuccResp.body())
            check(finalSuccJson["first_sequence"].asLong() == 2L && finalSuccJson["last_sequence"].asLong() == 3L &&
                finalSuccJson["target_head_digest"].asString() == sha256Hex(tombstone.finalPidSnapshot.bytes()))

            val finalMdocResp = get("/pid-mdoc/v1/$runId/list-1")
            val finalSdJwtResp = get("/pid-sd-jwt/v1/$runId/list-1")
            val finalWiaResp = get("/wia/v1/$runId/list-1")
            val finalKaResp = get("/ka/v1/$runId/list-1")
            check(finalMdocResp.statusCode() == 200 && finalMdocResp.body().contentEquals(tombstone.statusObjects.getValue(mdocUri).bytes()))
            check(finalSdJwtResp.statusCode() == 200 && finalSdJwtResp.body().contentEquals(tombstone.statusObjects.getValue(sdJwtUri).bytes()))
            check(finalWiaResp.statusCode() == 200 && finalWiaResp.body().contentEquals(tombstone.statusObjects.getValue(wiaUri).bytes()))
            check(finalKaResp.statusCode() == 200 && finalKaResp.body().contentEquals(tombstone.statusObjects.getValue(kaUri).bytes()))
            check("max-age=900" in finalMdocResp.headers().firstValue("cache-control").orElse(""))

            // Past teardown + 31 days -> expired!
            clock.advanceSeconds(31L * 86400L)
            check(get("/pid-pair-snapshot/v1/$runId/current.jws").statusCode() == 410)
            check(get("/pid-mdoc/v1/$runId/list-1").statusCode() == 410)
            check(get("/wia/v1/$runId/list-1").statusCode() == 410)
        }
    } finally {
        server.disposeNow()
    }
    println("PASS POSTGRES_R16_ATOMIC_TOMBSTONE_WIA_KA_OUTBOX_UPGRADE")
    println("PROOF R16-#1/#2/#3/#8/#9 repeatable_read=no_split_epoch tombstone_post_expiry=200 wia_ka_routes=200+cascade outbox_immediate=seq2 v7_upgrade_recovery=200")
}

/** R23 #1 + #8: Final-publication HTTP discovery before public head cutover AND zero-PoA-allocation final teardown. */
private fun r23FinalDiscoveryAndZeroPoaTeardownProof(postgres: EmbeddedPostgres) {
    val factory = io.r2dbc.spi.ConnectionFactories.get(postgres.r2dbcUrl)
    val database = DatabaseClient.create(factory)
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val profileId = "onboarding-synthetic-v1"
    val runId = "r23ZeroPoaRun000000001"
    val issuer = "https://status.bg-open-wallet.test"
    val start = Instant.parse("2026-09-01T00:00:00Z")
    val plannedTeardown = start.plus(Duration.ofDays(3))
    val horizon = plannedTeardown.plus(Duration.ofDays(31))
    val clock = MutableClock(start)
    val random = SecureRandom()

    val pidSigner = TestSigner("pid-status-signer")
    val wiaSigner = TestSigner("wia-status-signer")
    val kaSigner = TestSigner("ka-status-signer")
    val poaSigner = TestSigner("poa-status-signer")
    val allSigners = listOf(pidSigner, wiaSigner, kaSigner, poaSigner)
    val authority = TestAuthority()

    val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
    val sdJwtUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
    val wiaUri = "$issuer/wia/v1/$runId/list-1"
    val kaUri = "$issuer/ka/v1/$runId/list-1"
    val poaUri = "$issuer/poa/v1/$runId/list-1"
    val mdocDecoys = ByteArray(STATUS_ENTRY_COUNT).also { bytes ->
        StatusList.create("r23-mdoc", StatusListType.PID_MDOC, random).decoySnapshot().forEach { (idx, code) -> bytes[idx] = code.toByte() }
    }
    val sdJwtDecoys = ByteArray(STATUS_ENTRY_COUNT).also { bytes ->
        StatusList.create("r23-sd", StatusListType.PID_SD_JWT_VC, random).decoySnapshot().forEach { (idx, code) -> bytes[idx] = code.toByte() }
    }
    database.sql("DELETE FROM pid_status_list_layout WHERE list_id IN (:m, :s)")
        .bind("m", mdocUri).bind("s", sdJwtUri).fetch().rowsUpdated().block()
    database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:u, :r, 'MDOC', :d)")
        .bind("u", mdocUri).bind("r", runId).bind("d", mdocDecoys).fetch().rowsUpdated().block()
    database.sql("INSERT INTO pid_status_list_layout(list_id, run_id, configuration, decoys) VALUES(:u, :r, 'SD_JWT', :d)")
        .bind("u", sdJwtUri).bind("r", runId).bind("d", sdJwtDecoys).fetch().rowsUpdated().block()

    val wiaIdx = 42
    val kaIdx = 77
    database.sql("INSERT INTO wp_status_index(kind, list_uri, index_value) VALUES('WIA', :u, :i)")
        .bind("u", wiaUri).bind("i", wiaIdx).fetch().rowsUpdated().block()
    database.sql("INSERT INTO wp_status_index(kind, list_uri, index_value) VALUES('KA', :u, :i)")
        .bind("u", kaUri).bind("i", kaIdx).fetch().rowsUpdated().block()

    val layoutDirectory = java.nio.file.Files.createTempDirectory("r23-wallet-layout")
    fun writeWalletLayout(lane: String, uri: String, assigned: Int) {
        val bits = java.util.BitSet(STATUS_ENTRY_COUNT)
        (0 until STATUS_ENTRY_COUNT).filter { it != assigned }.take(STATUS_DECOY_COUNT).forEach(bits::set)
        java.nio.file.Files.write(layoutDirectory.resolve(".$lane-${sha256Hex(ascii(uri))}-layout"),
            bits.toByteArray().copyOf(STATUS_ENTRY_COUNT / 8))
    }
    writeWalletLayout("wia", wiaUri, wiaIdx)
    writeWalletLayout("ka", kaUri, kaIdx)

    val persistence = R2dbcSnapshotPersistence(profileId, runId, database, transactions)
    val objectStore = R2dbcPublishedObjectStore(database)
    val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
    val finalReader = R2dbcFinalPublicationReader(profileId, runId, database)
    val seal = PrivateOperationSeal.durable(finalPersistence)
    val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
    val heartbeat = ProductionPairSnapshotHeartbeat(
        profileId, runId, issuer, pidSigner, authority, objectStore, PidStatusListReader(database),
        listOf(mdocUri), listOf(sdJwtUri), database = database, poaSigner = poaSigner,
        plannedTeardown = plannedTeardown, transactions = transactions,
    )
    heartbeat.bind(chain, seal)
    // Run startup initializes genesis PoA list (0 allocations, 4,096 decoys) and genesis PID snapshot!
    heartbeat.ensureGenesisPoaList(start)
    heartbeat.publishGenesisIfAbsent(start)
    val genesisHead = checkNotNull(chain.currentOrNull())
    check(genesisHead.sequence == 0L)
    val poaCount = database.sql("SELECT count(*) AS c FROM status_list WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'")
        .bind("run", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
    check(poaCount == 1L) { "startup must create genesis PoA status list with 0 allocations" }

    val walletLists = WalletStatusListService(
        profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
        statusDatabase = database, walletDatabase = database, seal = seal, layoutDirectory = layoutDirectory,
    )
    val coverage = TombstoneCoverage(start, horizon, start, horizon, start, horizon, plannedTeardown, horizon)
    var trustCommitted = false
    val inputs = StatusRuntimeInputs(
        profileId, runId, start, plannedTeardown, listOf(pidSigner, wiaSigner, kaSigner), authority,
        persistence, objectStore, heartbeat, UpstreamStatusReader { UpstreamState.VALID }, clock, poaSigner, issuer,
        finalCoverage = { allSigners.associate { it.logicalKeyId to coverage } },
        finalTrustCommitted = { _, _ -> trustCommitted },
    )
    val handler = StatusHttpHandler(chain, runId, objectStore, issuer, clock, plannedTeardown, finalReader, walletLists, seal,
        finalTrustCommitted = { _, _ -> trustCommitted })
    val poaPublic = PoaPublicHttp(inputs, R2dbcStatusRepository(database, transactions), database, transactions, seal, releaseDelay = Duration.ZERO)
    val routes = StatusServiceConfiguration().statusRoutes(handler).andOther(poaPublicRouter(poaPublic))
    val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
        .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
            org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(routes),
        )).bindNow()
    try {
        java.net.http.HttpClient.newHttpClient().use { client ->
            fun get(path: String, headers: Map<String, String> = emptyMap()) = client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}$path"))
                    .apply { headers.forEach { (k, v) -> header(k, v) } }.GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
            )
            // Before teardown: publish an ordinary pre-teardown heartbeat 15 minutes before teardown so the prior
            // snapshot remains unexpired at plannedTeardown while waiting for trust commit; verify manifest is 404.
            val scheduler = StatusServiceConfiguration().heartbeat(chain, inputs, seal, finalPersistence, walletLists)
            clock.advanceSeconds(Duration.between(clock.instant(), plannedTeardown.minusSeconds(900)).seconds)
            scheduler.observeDue()
            val preTeardownHead = checkNotNull(chain.currentOrNull())
            check(preTeardownHead.sequence == 1L)
            check(get("/final-publication/v1/$runId/manifest.json").statusCode() == 404)
            val preMdoc = get("/pid-mdoc/v1/$runId/list-1").also { check(it.statusCode() == 200) }.body()
            val preSd = get("/pid-sd-jwt/v1/$runId/list-1").also { check(it.statusCode() == 200) }.body()
            val preWia = get("/wia/v1/$runId/list-1").also { check(it.statusCode() == 200) }.body()
            val preKa = get("/ka/v1/$runId/list-1").also { check(it.statusCode() == 200) }.body()
            val prePoa = get("/poa/v1/$runId/list-1").also { check(it.statusCode() == 200) }.body()

            // Reach plannedTeardown with ZERO PoA allocations and finalize!
            clock.advanceSeconds(Duration.between(clock.instant(), plannedTeardown).seconds)
            scheduler.observeDue()
            val tombstone = checkNotNull(finalPersistence.loadFinal())
            check(tombstone.statusObjects.keys == setOf(mdocUri, sdJwtUri, wiaUri, kaUri, poaUri))

            // Finding #1: BEFORE trust head commits (trustCommitted == false), EVERY ordinary public list URL
            // MUST continue serving pre-teardown bytes (NEVER exposing prepared final tombstones)!
            check(get("/pid-mdoc/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(preMdoc) }) {
                "ordinary /pid-mdoc URL must serve pre-teardown bytes before trust commit"
            }
            check(get("/pid-sd-jwt/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(preSd) }) {
                "ordinary /pid-sd-jwt URL must serve pre-teardown bytes before trust commit"
            }
            check(get("/wia/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(preWia) }) {
                "ordinary /wia URL must serve pre-teardown bytes before trust commit"
            }
            check(get("/ka/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(preKa) }) {
                "ordinary /ka URL must serve pre-teardown bytes before trust commit"
            }
            check(get("/poa/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(prePoa) }) {
                "ordinary /poa URL must serve pre-teardown bytes before trust commit"
            }

            // Meanwhile /final-publication/v1/{runId}/manifest.json and object routes serve every prepared final artifact!
            val manifestResp = get("/final-publication/v1/$runId/manifest.json")
            check(manifestResp.statusCode() == 200) { "prepared manifest must return 200 before trust CAS, got ${manifestResp.statusCode()}" }
            val manifest = JSON.readTree(manifestResp.body())
            check(manifest["schema_version"].asInt() == 1 && manifest["profile_id"].asString() == profileId && manifest["run_id"].asString() == runId)
            val prior = manifest["prior_pid_snapshot"]
            check(prior["sequence"].asLong() == 1L && prior["digest"].asString() == sha256Hex(preTeardownHead.compact.bytes()))
            val snapNode = manifest["final_pid_snapshot"]
            val snapDigest = snapNode["compact_jws_sha256"].asString()
            check(snapDigest == sha256Hex(tombstone.finalPidSnapshot.bytes()))
            val snapObjResp = get(snapNode["path"].asString())
            check(snapObjResp.statusCode() == 200 && snapObjResp.body().contentEquals(tombstone.finalPidSnapshot.bytes()))
            val listsNode = manifest["status_lists"]
            check(listsNode.size() == 5)
            for (row in listsNode) {
                val digest = row["compact_jwt_sha256"].asString()
                val objResp = get(row["path"].asString())
                check(objResp.statusCode() == 200 && sha256Hex(objResp.body()) == digest)
                val layout = row["layout"]
                check(layout["encoding"].asString() == PACKED_2BIT_LAYOUT_ENCODING)
                val bitmapBytes = java.util.Base64.getUrlDecoder().decode(layout["bitmap"].asString())
                check(bitmapBytes.size == STATUS_ENTRY_COUNT / 4)
                if (row["status_type"].asString() == "PROOF_OF_AGE_MDOC") {
                    var assigned = 0; var decoyInvalid = 0; var decoySuspended = 0
                    for (i in 0 until STATUS_ENTRY_COUNT) {
                        when ((bitmapBytes[i / 4].toInt() ushr ((i % 4) * 2)) and 3) {
                            1 -> assigned++; 2 -> decoyInvalid++; 3 -> decoySuspended++
                        }
                    }
                    check(assigned == 0 && decoyInvalid == STATUS_DECOY_COUNT && decoySuspended == 0)
                }
            }
            // Negative checks: wrong run_id -> 404, unknown/bad digest -> 404, query/auth/cookie -> 400!
            check(get("/final-publication/v1/wrong-run/manifest.json").statusCode() == 404)
            check(get("/final-publication/v1/$runId/objects/${"0".repeat(64)}.jwt").statusCode() == 404)
            check(get("/final-publication/v1/$runId/objects/not-hex.jwt").statusCode() == 404)
            check(get("/final-publication/v1/$runId/manifest.json?foo=bar").statusCode() == 400)
            check(get("/final-publication/v1/$runId/manifest.json", mapOf("Authorization" to "Bearer leak")).statusCode() == 400)
            check(get("/final-publication/v1/$runId/manifest.json", mapOf("Cookie" to "a=b")).statusCode() == 400)
            check(get("/final-publication/v1/$runId/objects/${"0".repeat(64)}.jwt", mapOf("Authorization" to "Bearer leak")).statusCode() == 400)

            // Finding #1: Now flip finalTrustCommitted = true -> ALL 5 ordinary public URLs atomically switch to final tombstones!
            trustCommitted = true
            check(get("/pid-mdoc/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(tombstone.statusObjects.getValue(mdocUri).bytes()) })
            check(get("/pid-sd-jwt/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(tombstone.statusObjects.getValue(sdJwtUri).bytes()) })
            check(get("/wia/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(tombstone.statusObjects.getValue(wiaUri).bytes()) })
            check(get("/ka/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(tombstone.statusObjects.getValue(kaUri).bytes()) })
            check(get("/poa/v1/$runId/list-1").let { it.statusCode() == 200 && it.body().contentEquals(tombstone.statusObjects.getValue(poaUri).bytes()) })
            println("PROOF R24-#1 all_5_public_list_urls_gated_on_trust_commit=true pre_commit=ordinary post_commit=tombstone")

            // Zone 2 #1: After final trust commits, corrupted or unavailable final rows MUST fail closed (HTTP 503)
            // and NEVER fall back to serving pre-teardown ordinary VALID bytes (HTTP 200).
            val committedSnapshotDigest = sha256Hex(tombstone.finalPidSnapshot.bytes())
            val committedStatusDigests = finalReader.statusDigests()
            val strictInputs = inputs.copy(finalTrustCommitted = { snapDigest, statuses ->
                if (snapDigest != committedSnapshotDigest || statuses != committedStatusDigests) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                true
            })
            val coldPoaPublic = PoaPublicHttp(
                strictInputs, R2dbcStatusRepository(database, transactions), database, transactions, seal, releaseDelay = Duration.ZERO,
            )
            val coldServer = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
                .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                    org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(poaPublicRouter(coldPoaPublic)),
                )).bindNow()
            try {
                fun coldGet(path: String) = client.send(
                    java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${coldServer.port()}$path")).GET().build(),
                    java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                )
                // 1) Corrupt committed final PoA row in DB -> both latched and cold PoA handlers return 503, never 200 ordinary bytes.
                val tampered = tombstone.statusObjects.getValue(poaUri).bytes().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
                database.sql("UPDATE final_status_publication SET exact_compact_jws=:bad WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri")
                    .bind("bad", tampered).bind("profile", profileId).bind("run", runId).bind("uri", poaUri)
                    .fetch().rowsUpdated().block()
                check(get("/poa/v1/$runId/list-1").statusCode() == 503) {
                    "latched PoaPublicHttp must fail closed (503) when committed final PoA row is corrupted"
                }
                check(coldGet("/poa/v1/$runId/list-1").statusCode() == 503) {
                    "cold PoaPublicHttp must fail closed (503) when verifier rejects corrupted final PoA row"
                }

                // 2) Delete final PoA row and final PID snapshot row -> both latched and cold PoA handlers return 503, never 200.
                database.sql("DELETE FROM final_status_publication WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri")
                    .bind("profile", profileId).bind("run", runId).bind("uri", poaUri)
                    .fetch().rowsUpdated().block()
                database.sql("DELETE FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run")
                    .bind("profile", profileId).bind("run", runId)
                    .fetch().rowsUpdated().block()
                check(get("/poa/v1/$runId/list-1").statusCode() == 503) {
                    "latched PoaPublicHttp must fail closed (503) when final rows disappear after commit"
                }
                check(coldGet("/poa/v1/$runId/list-1").statusCode() == 503) {
                    "cold PoaPublicHttp must fail closed (503) when final rows are missing after commit"
                }
                println("PROOF ZONE2-#1 poa_final_corrupted_and_missing_fail_closed=503 never_reverts_to_ordinary_200=true")
            } finally {
                coldServer.disposeNow()
            }
        }
    } finally {
        server.disposeNow()
    }
    println("PASS POSTGRES_R23_FINAL_DISCOVERY_AND_ZERO_POA_TEARDOWN")
    println("PROOF R23-#1/#8 manifest_before_cas=200 objects=5/5 zero_poa_teardown=complete")
}

private fun r24ZeroAllocRunOpeningReadOnlyTeardownAndV11UpgradeProof(postgres: EmbeddedPostgres) {
    val factory = ConnectionFactories.get(postgres.r2dbcUrl)
    val database = DatabaseClient.create(factory)
    val transactions = TransactionalOperator.create(R2dbcTransactionManager(factory))
    val profileId = "onboarding-synthetic-v1"
    val issuer = "https://status.bg-open-wallet.test"

    // --- PART A: Findings #6 & #7 — Pre-runStart boot -> run opening creates PoA + WIA + KA genesis -> ZERO allocations across WIA, KA, PoA, PID completes teardown cleanly ---
    run {
        val runId = "R24ZeroAllocRun0000001"
        val runStart = Instant.parse("2026-09-10T00:00:00Z")
        val plannedTeardown = runStart.plus(Duration.ofDays(1))
        val horizon = plannedTeardown.plus(Duration.ofDays(31))
        // Start BEFORE runStart!
        val clock = MutableClock(runStart.minusSeconds(60))
        val pidSigner = TestSigner("pid-status-signer")
        val wiaSigner = TestSigner("wia-status-signer")
        val kaSigner = TestSigner("ka-status-signer")
        val poaSigner = TestSigner("poa-status-signer")
        val allSigners = listOf(pidSigner, wiaSigner, kaSigner, poaSigner)
        val authority = TestAuthority()
        val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
        val sdJwtUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
        val wiaUri = "$issuer/wia/v1/$runId/list-1"
        val kaUri = "$issuer/ka/v1/$runId/list-1"
        val poaUri = "$issuer/poa/v1/$runId/list-1"
        val layoutDir = java.nio.file.Files.createTempDirectory("bgow-r24-zero-alloc-layout-")
        try {
            // Seed ONLY empty PID layouts (0 PID allocations, 0 WIA allocations, 0 KA allocations, 0 PoA lists!).
            val rnd = SecureRandom()
            database.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'MDOC',:l,:d)")
                .bind("r", runId).bind("l", mdocUri).bind("d", PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), rnd))
                .fetch().rowsUpdated().block()
            database.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'SD_JWT',:l,:d)")
                .bind("r", runId).bind("l", sdJwtUri).bind("d", PidStatusLists.newLayout(sdJwtUri, StatusListType.PID_SD_JWT_VC, emptySet(), rnd))
                .fetch().rowsUpdated().block()

            val persistence = R2dbcSnapshotPersistence(profileId, runId, database, transactions)
            val objectStore = R2dbcPublishedObjectStore(database)
            val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
            val seal = PrivateOperationSeal.durable(finalPersistence)
            val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
            val heartbeat = ProductionPairSnapshotHeartbeat(
                profileId, runId, issuer, pidSigner, authority, objectStore, PidStatusListReader(database),
                listOf(mdocUri), listOf(sdJwtUri), database = database, poaSigner = poaSigner,
                plannedTeardown = plannedTeardown, transactions = transactions,
            )
            heartbeat.bind(chain, seal)
            val walletLists = WalletStatusListService(
                profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
                statusDatabase = database, walletDatabase = database, seal = seal, layoutDirectory = layoutDir,
            )
            val coverage = TombstoneCoverage(runStart, horizon, runStart, horizon, runStart, horizon, plannedTeardown, horizon)
            val inputs = StatusRuntimeInputs(
                profileId, runId, runStart, plannedTeardown, listOf(pidSigner, wiaSigner, kaSigner), authority,
                persistence, objectStore, heartbeat, UpstreamStatusReader { UpstreamState.VALID }, clock, poaSigner, issuer,
                finalCoverage = { allSigners.associate { it.logicalKeyId to coverage } },
            )
            val scheduler = StatusServiceConfiguration().heartbeat(chain, inputs, seal, finalPersistence, walletLists)

            // Before runStart: observeDue() must NOT open PoA genesis or publish PID snapshot yet.
            scheduler.observeDue()
            check(chain.currentOrNull() == null)
            val poaBeforeStart = database.sql("SELECT count(*) AS c FROM status_list WHERE run_id=:r AND list_type='PROOF_OF_AGE_MDOC'")
                .bind("r", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
            check(poaBeforeStart == 0L)

            // Cross runStart -> observeDue() opens PoA genesis, wallet WIA+KA genesis layouts, and PID genesis snapshot!
            clock.advanceSeconds(60)
            scheduler.observeDue()
            check(chain.currentOrNull()?.sequence == 0L)
            val poaAfterStart = database.sql("SELECT count(*) AS c FROM status_list WHERE run_id=:r AND list_type='PROOF_OF_AGE_MDOC'")
                .bind("r", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
            check(poaAfterStart == 1L) { "PoA genesis list must be created at run opening" }

            // Advance to plannedTeardown with ZERO allocations across WIA, KA, PoA, and PID!
            clock.advanceSeconds(Duration.between(clock.instant(), plannedTeardown).seconds)
            scheduler.observeDue()
            val tombstone = checkNotNull(finalPersistence.loadFinal())
            check(tombstone.statusObjects.keys == setOf(mdocUri, sdJwtUri, wiaUri, kaUri, poaUri)) {
                "Zero-allocation teardown must produce all 5 final status lists, got ${tombstone.statusObjects.keys}"
            }
            println("PROOF R24-#6/#7 pre_runstart_boot=ok run_opening_genesis=ok zero_alloc_all_5_teardown=complete")
        } finally {
            layoutDir.toFile().deleteRecursively()
        }
    }

    // --- PART B: Finding #7 — Final-source collection in Teardown.kt is strictly read-only after teardown freeze ---
    run {
        val runId = "R24ReadOnlyTeardown001"
        val runStart = Instant.parse("2026-09-12T00:00:00Z")
        val plannedTeardown = runStart.plus(Duration.ofDays(1))
        val horizon = plannedTeardown.plus(Duration.ofDays(31))
        val clock = MutableClock(runStart)
        val pidSigner = TestSigner("pid-status-signer")
        val wiaSigner = TestSigner("wia-status-signer")
        val kaSigner = TestSigner("ka-status-signer")
        val poaSigner = TestSigner("poa-status-signer")
        val allSigners = listOf(pidSigner, wiaSigner, kaSigner, poaSigner)
        val authority = TestAuthority()
        val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
        val sdJwtUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
        val layoutDir = java.nio.file.Files.createTempDirectory("bgow-r24-readonly-layout-")
        try {
            val rnd = SecureRandom()
            database.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'MDOC',:l,:d)")
                .bind("r", runId).bind("l", mdocUri).bind("d", PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), rnd))
                .fetch().rowsUpdated().block()
            database.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'SD_JWT',:l,:d)")
                .bind("r", runId).bind("l", sdJwtUri).bind("d", PidStatusLists.newLayout(sdJwtUri, StatusListType.PID_SD_JWT_VC, emptySet(), rnd))
                .fetch().rowsUpdated().block()
            val persistence = R2dbcSnapshotPersistence(profileId, runId, database, transactions)
            val objectStore = R2dbcPublishedObjectStore(database)
            val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, database, transactions)
            val seal = PrivateOperationSeal.durable(finalPersistence)
            val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
            val heartbeat = ProductionPairSnapshotHeartbeat(
                profileId, runId, issuer, pidSigner, authority, objectStore, PidStatusListReader(database),
                listOf(mdocUri), listOf(sdJwtUri), database = database, poaSigner = poaSigner,
                plannedTeardown = plannedTeardown, transactions = transactions,
            )
            heartbeat.bind(chain, seal)
            val walletLists = WalletStatusListService(
                profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
                statusDatabase = database, walletDatabase = database, seal = seal, layoutDirectory = layoutDir,
            )
            walletLists.ensureGenesisLayouts()
            // Do NOT create PoA genesis before teardown; seal and advance to plannedTeardown!
            seal.seal()
            clock.advanceSeconds(Duration.between(runStart, plannedTeardown).seconds)
            val coverage = TombstoneCoverage(runStart, horizon, runStart, horizon, runStart, horizon, plannedTeardown, horizon)
            val inputs = StatusRuntimeInputs(
                profileId, runId, runStart, plannedTeardown, listOf(pidSigner, wiaSigner, kaSigner), authority,
                persistence, objectStore, heartbeat, UpstreamStatusReader { UpstreamState.VALID }, clock, poaSigner, issuer,
                finalCoverage = { allSigners.associate { it.logicalKeyId to coverage } },
            )
            val err = runCatching {
                finalizeProductionStatus(inputs, finalPersistence, seal, heartbeat, walletLists) {
                    allSigners.associate { it.logicalKeyId to coverage }
                }
            }.exceptionOrNull()
            check(err is StatusRefusal && err.code == RefusalCode.SNAPSHOT_INCOMPLETE) {
                "Teardown without pre-existing PoA list must fail closed without creating rows, got $err"
            }
            val poaRowsAfter = database.sql("SELECT count(*) AS c FROM status_list WHERE run_id=:r AND list_type='PROOF_OF_AGE_MDOC'")
                .bind("r", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
            check(poaRowsAfter == 0L) { "Final-source collection must be strictly read-only after teardown freeze" }
            println("PROOF R24-#7 teardown_source_collection_strictly_readonly=true poa_rows_inserted=0")
        } finally {
            layoutDir.toFile().deleteRecursively()
        }
    }

    // --- PART C: Finding #8 — Populated V11 DB (with prepared final publication) upgraded through V12 discovers manifest without re-signing ---
    run {
        val upgradeSchema = "r24_v11_upgrade"
        DriverManager.getConnection(postgres.jdbcUrl, postgres.user, postgres.password).use { conn ->
            conn.createStatement().use { st ->
                st.execute("DROP SCHEMA IF EXISTS $upgradeSchema CASCADE")
                st.execute("CREATE SCHEMA $upgradeSchema")
            }
        }
        val migrations = Path.of("services/status-service/src/main/resources/db/migration").toAbsolutePath()
        fun flyway(target: String?) = org.flywaydb.core.Flyway.configure()
            .dataSource(postgres.jdbcUrl, postgres.user, postgres.password)
            .schemas(upgradeSchema)
            .locations("filesystem:$migrations")
            .apply { if (target != null) target(target) }
            .load()
        // 1. Migrate to V11 (pre-V12: final_status_publication has NO layout_json column!).
        flyway("11").migrate()
        val v11Url = "${postgres.r2dbcUrl}?schema=$upgradeSchema"
        val v11Factory = ConnectionFactories.get(v11Url)
        val v11Db = DatabaseClient.create(v11Factory)
        val v11Tx = TransactionalOperator.create(R2dbcTransactionManager(v11Factory))
        val runId = "R24V11UpgradeRun000001"
        val runStart = Instant.parse("2026-09-14T00:00:00Z")
        val plannedTeardown = runStart.plus(Duration.ofDays(1))
        val horizon = plannedTeardown.plus(Duration.ofDays(31))
        val clock = MutableClock(runStart)
        val pidSigner = TestSigner("pid-status-signer")
        val wiaSigner = TestSigner("wia-status-signer")
        val kaSigner = TestSigner("ka-status-signer")
        val poaSigner = TestSigner("poa-status-signer")
        val allSigners = listOf(pidSigner, wiaSigner, kaSigner, poaSigner)
        val authority = TestAuthority()
        val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
        val sdJwtUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
        val wiaUri = "$issuer/wia/v1/$runId/list-1"
        val kaUri = "$issuer/ka/v1/$runId/list-1"
        val poaUri = "$issuer/poa/v1/$runId/list-1"
        val layoutDir = java.nio.file.Files.createTempDirectory("bgow-r24-v11-upgrade-layout-")
        try {
            // Create PID layout tables + wallet tables in upgrade schema, populate all 5 lists.
            v11Db.sql(
                """CREATE TABLE pid_status_list_layout(run_id text NOT NULL, configuration text NOT NULL, list_id text NOT NULL, decoys bytea NOT NULL, PRIMARY KEY(run_id, configuration, list_id));
                   CREATE TABLE pid_status_publication_slot(list_id text NOT NULL, status_index integer NOT NULL, status_value integer NOT NULL, PRIMARY KEY(list_id, status_index));
                   CREATE OR REPLACE VIEW pid_status_publication_input AS
                   SELECT layout.list_id, layout.configuration, layout.decoys,
                          COALESCE(slots.assigned, ARRAY[]::integer[]) AS assigned,
                          COALESCE(slots.assigned_status, ARRAY[]::integer[]) AS assigned_status
                   FROM pid_status_list_layout layout
                   LEFT JOIN LATERAL (
                       SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
                              array_agg(slot.status_value ORDER BY slot.status_index) AS assigned_status
                       FROM pid_status_publication_slot slot
                       WHERE slot.list_id = layout.list_id
                   ) slots ON true;
                   CREATE TABLE wp_status_index(kind text NOT NULL, list_uri text NOT NULL, index_value integer NOT NULL);
                   CREATE TABLE wp_lifecycle_outbox(row_kind text NOT NULL, subject text NOT NULL);""",
            ).fetch().rowsUpdated().block()
            val rnd = SecureRandom()
            v11Db.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'MDOC',:l,:d)")
                .bind("r", runId).bind("l", mdocUri).bind("d", PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), rnd))
                .fetch().rowsUpdated().block()
            v11Db.sql("INSERT INTO pid_status_list_layout(run_id,configuration,list_id,decoys) VALUES(:r,'SD_JWT',:l,:d)")
                .bind("r", runId).bind("l", sdJwtUri).bind("d", PidStatusLists.newLayout(sdJwtUri, StatusListType.PID_SD_JWT_VC, emptySet(), rnd))
                .fetch().rowsUpdated().block()

            val pidReader = PidStatusListReader(v11Db)
            val persistence = R2dbcSnapshotPersistence(profileId, runId, v11Db, v11Tx)
            val objectStore = R2dbcPublishedObjectStore(v11Db)
            val finalPersistence = R2dbcFinalPublicationPersistence(profileId, runId, v11Db, v11Tx)
            val seal = PrivateOperationSeal.durable(finalPersistence)
            val chain = PairSnapshotChain(profileId, runId, persistence, clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(pidSigner)))
            val heartbeat = ProductionPairSnapshotHeartbeat(
                profileId, runId, issuer, pidSigner, authority, objectStore, pidReader,
                listOf(mdocUri), listOf(sdJwtUri), database = v11Db, poaSigner = poaSigner,
                plannedTeardown = plannedTeardown, transactions = v11Tx,
            )
            heartbeat.bind(chain, seal)
            val walletLists = WalletStatusListService(
                profileId, runId, issuer, plannedTeardown, allSigners, authority, objectStore,
                statusDatabase = v11Db, walletDatabase = v11Db, seal = seal, layoutDirectory = layoutDir,
            )
            walletLists.ensureGenesisLayouts()
            heartbeat.ensureGenesisPoaList(runStart)
            heartbeat.publishGenesisIfAbsent(runStart)

            // Sign and insert pre-V12 final publication rows (WITHOUT layout_json column!) at plannedTeardown.
            clock.advanceSeconds(Duration.between(runStart, plannedTeardown).seconds)
            val sources = heartbeat.finalPidSources() + walletLists.finalSources() + heartbeat.finalPoaSources()
            val publisher = StatusListPublisher(profileId, runId, issuer, allSigners, authority, seal)
            val (published, finalSnapshot) = publisher.publishFinalSet(
                sources, FinalPidSnapshotBuilder(profileId, runId, pidSigner, authority),
                finalPersistence.currentEpoch(), plannedTeardown, horizon,
            )
            val preUpgradeDigests = published.associate { it.uri to sha256Hex(it.compact.bytes()) }
            val preUpgradeSnapshotDigest = sha256Hex(finalSnapshot.compact.bytes())
            v11Db.sql(
                """INSERT INTO final_pid_snapshot(profile_id,run_id,epoch,previous_digest,exact_compact_jws,issued_at,expires_at)
                   VALUES(:p,:r,:e,:prev,:jws,:iat,:exp)""",
            ).bind("p", profileId).bind("r", runId).bind("e", finalSnapshot.sequence).bind("prev", finalSnapshot.previousDigest)
                .bind("jws", finalSnapshot.compact.bytes()).bind("iat", finalSnapshot.issuedAt).bind("exp", finalSnapshot.expiresAt)
                .fetch().rowsUpdated().block()
            for (pub in published) {
                v11Db.sql(
                    """INSERT INTO final_status_publication(profile_id,run_id,list_uri,list_type,pid_status_epoch,exact_compact_jws,issued_at,expires_at)
                       VALUES(:p,:r,:u,:t,:e,:jws,:iat,:exp)""",
                ).bind("p", profileId).bind("r", runId).bind("u", pub.uri).bind("t", pub.type.name)
                    .let { if (pub.epoch == null) it.bindNull("e", Long::class.javaObjectType) else it.bind("e", pub.epoch) }
                    .bind("jws", pub.compact.bytes()).bind("iat", pub.issuedAt).bind("exp", pub.expiresAt)
                    .fetch().rowsUpdated().block()
            }

            // 2. Now upgrade schema from V11 -> latest (V12)! All 5 existing rows have layout_json IS NULL.
            flyway(null).migrate()
            val nullCountBefore = v11Db.sql(
                "SELECT count(*) AS c FROM final_status_publication WHERE profile_id=:p AND run_id=:r AND layout_json IS NULL",
            ).bind("p", profileId).bind("r", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
            check(nullCountBefore == 5L) { "V12 upgrade must leave 5 pre-existing rows with layout_json IS NULL" }

            // 3. Query HTTP /final-publication/v1/{runId}/manifest.json through StatusServiceConfiguration's handler!
            val inputs = StatusRuntimeInputs(
                profileId, runId, runStart, plannedTeardown, listOf(pidSigner, wiaSigner, kaSigner), authority,
                persistence, objectStore, heartbeat, UpstreamStatusReader { UpstreamState.VALID }, clock, poaSigner, issuer,
            )
            val handler = StatusServiceConfiguration().statusHttpHandlerBean(chain, inputs, v11Db, walletLists, pidReader, seal)
            val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
                .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
                    org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(
                        StatusServiceConfiguration().statusRoutes(handler),
                    ),
                )).bindNow()
            try {
                java.net.http.HttpClient.newHttpClient().use { client ->
                    val resp = client.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI("http://127.0.0.1:${server.port()}/final-publication/v1/$runId/manifest.json"))
                            .GET().build(),
                        java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
                    )
                    check(resp.statusCode() == 200) { "V11->V12 upgraded manifest discovery must succeed with 200, got ${resp.statusCode()}" }
                    val manifest = JSON.readTree(resp.body())
                    check(manifest["final_pid_snapshot"]["compact_jws_sha256"].asString() == preUpgradeSnapshotDigest)
                    val listNodes = manifest["status_lists"]
                    check(listNodes.size() == 5)
                    for (node in listNodes) {
                        val uri = node["list_uri"].asString()
                        val digest = node["compact_jwt_sha256"].asString()
                        check(digest == preUpgradeDigests[uri]) { "Upgraded manifest must NOT re-sign JWS for $uri" }
                        check(node["layout"]["encoding"].asString() == PACKED_2BIT_LAYOUT_ENCODING)
                    }
                }
            } finally {
                server.disposeNow()
            }
            val nullCountAfter = v11Db.sql(
                "SELECT count(*) AS c FROM final_status_publication WHERE profile_id=:p AND run_id=:r AND layout_json IS NULL",
            ).bind("p", profileId).bind("r", runId).map { r, _ -> r.get("c", Long::class.javaObjectType)!! }.one().block()
            check(nullCountAfter == 0L) { "All 5 pre-V12 rows must have backfilled layout_json without re-signing" }
            println("PROOF R24-#8 v11_to_v12_upgrade_manifest_discovery=200 backfilled_rows=5 zero_resigning=true")
        } finally {
            layoutDir.toFile().deleteRecursively()
        }
    }
    println("PASS POSTGRES_R24_ZERO_ALLOC_RUN_OPENING_READONLY_TEARDOWN_AND_V11_UPGRADE")
}

private fun productionCompositionProbe(postgres: EmbeddedPostgres) {
    val classpath = requireNotNull(System.getProperty("bgow.status-service.main-classpath"))
    check(classpath.split(System.getProperty("path.separator")).none { it.contains("classes/test") })
    val process = ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp", classpath,
        "bg.openwallet.statusservice.MainKt", "--spring.main.web-application-type=none",
        "--server.ssl.enabled=true", "--server.ssl.enabled-protocols=TLSv1.3",
    ).redirectErrorStream(true).apply { environment().putAll(postgres.environment()) }.start()
    check(process.waitFor(60, TimeUnit.SECONDS)) { process.destroyForcibly(); "production entrypoint did not fail closed" }
    val output = process.inputStream.bufferedReader().readText()
    check(process.exitValue() != 0)
    check("production composition must inject typed OPS-KEYS StatusRuntimeInputs" in output)
    check("Could not enhance configuration class" !in output)
    println("PASS PRODUCTION_COMPOSITION_MAIN_CLASSES_ONLY")
    println("PROOF production-entrypoint main-classes-only=true postgres=migrated lite-mode=cglib-hazard-absent typed-ops-keys=fail-closed")
}
