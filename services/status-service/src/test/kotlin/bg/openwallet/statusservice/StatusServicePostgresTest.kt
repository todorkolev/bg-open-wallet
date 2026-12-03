package bg.openwallet.statusservice

import io.r2dbc.spi.ConnectionFactories
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.context.annotation.Bean
import org.springframework.scheduling.annotation.Scheduled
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
        poaLifecycleHttpProof(database, transactions, repository)
        allocationProof(database, repository)
        finalAllocationRace(database, repository, postgres)
        associationCascadeProof(repository)
        scheduledAssociationCascadeProof(repository)
        snapshotCasProof(database, factory)
        concurrentFinalAndHeartbeatProof(database, factory)
        ordinaryPublicationSigningLockProof(database, factory, postgres)
        durableTeardownProof(database, factory)
        pidRestartRolloverAndPostTeardownProof(database, factory, postgres)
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
            val scheduledHeartbeat = config.heartbeat(restartedChain, restartedInputs, restartedSeal)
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
