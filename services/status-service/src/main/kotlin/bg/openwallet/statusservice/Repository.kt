package bg.openwallet.statusservice

import io.r2dbc.spi.Connection
import org.springframework.r2dbc.connection.SingleConnectionFactory
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import reactor.core.publisher.Mono
import java.time.Duration
import java.time.Instant
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class R2dbcStatusRepository(
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
) : AssociationRepository {
    fun allocate(listId: String, candidates: Iterable<Int>, assignedAt: Instant): Int {
        for (candidate in candidates) {
            if (candidate !in 0 until STATUS_ENTRY_COUNT) continue
            val allocated = transactions.execute { _ ->
                // Lock the list before touching any candidate. PostgreSQL rechecks this
                // predicate after a concurrent winner freezes the list.
                database.sql(
                    """SELECT list_id FROM status_list WHERE list_id=:list
                       AND allocation_frozen=FALSE AND assigned_count<:limit FOR UPDATE""",
                ).bind("list", listId).bind("limit", STATUS_ROLLOVER_ASSIGNMENTS)
                    .map { row, _ -> row.get("list_id", String::class.java)!! }.one()
                    .switchIfEmpty(Mono.error(StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)))
                    .flatMap {
                        database.sql(
                            """UPDATE status_index_allocation SET index_state='ASSIGNED', status_value=0, assigned_at=:at
                               WHERE list_id=:list AND status_index=:idx AND index_state='UNUSED_ALLOCATABLE'
                               RETURNING status_index""",
                        ).bind("at", assignedAt).bind("list", listId).bind("idx", candidate)
                            .map { row, _ -> row.get("status_index", Int::class.javaObjectType)!! }.one()
                    }.flatMap { index ->
                        database.sql(
                            """UPDATE status_list SET assigned_count=assigned_count+1,
                               allocation_frozen=(assigned_count+1=:limit) WHERE list_id=:list""",
                        ).bind("list", listId).bind("limit", STATUS_ROLLOVER_ASSIGNMENTS).fetch().rowsUpdated().map { updated ->
                            check(updated == 1L) { "status list disappeared while locked" }
                            index
                        }
                    }
            }.singleOrEmpty().block()
            if (allocated != null) return allocated
        }
        throw StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)
    }

    override fun register(association: LifecycleAssociation): LifecycleAssociation {
        validateAssociation(association)
        val existing = loadAssociation(association.associationId)
        if (existing != null) {
            if (existing != association) throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
            return existing
        }
        try {
            transactions.execute { _ ->
                database.sql(
                    """INSERT INTO poa_association(profile_id,run_id,association_id,wia_status_uri,wia_status_index,wia_status_exp,
                       ka_status_uri,ka_status_index,ka_status_exp,created_at,expires_at,last_upstream_check_at)
                       VALUES(:profile,:run,:id,:wu,:wi,:we,:ku,:ki,:ke,:created,:expires,:created)""",
                ).bind("profile", association.profileId).bind("run", association.runId).bind("id", association.associationId)
                    .bind("wu", association.wia.listUri).bind("wi", association.wia.statusIndex).bind("we", association.wiaStatusExp)
                    .bind("ku", association.ka.listUri).bind("ki", association.ka.statusIndex).bind("ke", association.kaStatusExp)
                    .bind("created", association.createdAt).bind("expires", association.expiresAt).fetch().rowsUpdated()
                    .thenMany(reactor.core.publisher.Flux.fromIterable(association.poa).concatMap { row ->
                        database.sql(
                            """INSERT INTO poa_status_reference(association_id,credential_ordinal,list_uri,status_index,credential_valid_until,status_value)
                               VALUES(:id,:ordinal,:uri,:idx,:until,0)""",
                        ).bind("id", association.associationId).bind("ordinal", row.credentialOrdinal).bind("uri", row.listUri)
                            .bind("idx", row.statusIndex).bind("until", row.credentialValidUntil).fetch().rowsUpdated()
                    }).then(database.sql(
                        "INSERT INTO status_outbox(event_type,aggregate_id,payload,created_at) VALUES('ASSOCIATION_REGISTERED',:id,:payload,:at)",
                    ).bind("id", association.associationId).bind("payload", "30").bind("at", association.createdAt).fetch().rowsUpdated())
            }.then().block()
        } catch (failure: Exception) {
            loadAssociation(association.associationId)?.let { committed ->
                if (committed == association) return committed
            }
            throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT, failure)
        }
        return loadAssociation(association.associationId) ?: throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
    }

    override fun due(at: Instant, checkInterval: Duration, limit: Int): List<DueAssociation> {
        require(!checkInterval.isNegative && !checkInterval.isZero && checkInterval <= LIFECYCLE_CASCADE_SLA) {
            "checkInterval must be in (0, 24h]"
        }
        require(limit > 0) { "limit must be positive" }
        val heads = database.sql(
            """SELECT profile_id,run_id,association_id,wia_status_uri,wia_status_index,wia_status_exp,
               ka_status_uri,ka_status_index,ka_status_exp,created_at,expires_at,last_upstream_check_at,upstream_failure_count
               FROM poa_association WHERE cascaded_at IS NULL AND expires_at>:at
               AND last_upstream_check_at<=:checkCutoff AND (next_check_at IS NULL OR next_check_at<=:at)
               ORDER BY COALESCE(next_check_at,last_upstream_check_at),association_id LIMIT :limit""",
        ).bind("at", at).bind("checkCutoff", at.minus(checkInterval)).bind("limit", limit).map { row, _ ->
            LifecycleAssociation(
                row.get("profile_id", String::class.java)!!, row.get("run_id", String::class.java)!!,
                row.get("association_id", String::class.java)!!,
                StatusReference(row.get("wia_status_uri", String::class.java)!!, row.get("wia_status_index", Int::class.javaObjectType)!!),
                row.get("wia_status_exp", Instant::class.java)!!,
                StatusReference(row.get("ka_status_uri", String::class.java)!!, row.get("ka_status_index", Int::class.javaObjectType)!!),
                row.get("ka_status_exp", Instant::class.java)!!, emptyList(), row.get("created_at", Instant::class.java)!!,
                row.get("expires_at", Instant::class.java)!!,
            ) to (row.get("last_upstream_check_at", Instant::class.java)!! to
                row.get("upstream_failure_count", Int::class.javaObjectType)!!)
        }.all().collectList().block().orEmpty()
        if (heads.isEmpty()) return emptyList()
        val ids = heads.map { it.first.associationId }
        val refsByAssociation = database.sql(
            """SELECT association_id,credential_ordinal,list_uri,status_index,credential_valid_until
               FROM poa_status_reference WHERE association_id IN (:ids)
               ORDER BY association_id,credential_ordinal""",
        ).bind("ids", ids).map { row, _ ->
            row.get("association_id", String::class.java)!! to PoaStatusReference(
                row.get("credential_ordinal", Int::class.javaObjectType)!!, row.get("list_uri", String::class.java)!!,
                row.get("status_index", Int::class.javaObjectType)!!, row.get("credential_valid_until", Instant::class.java)!!,
            )
        }.all().collectList().block().orEmpty().groupBy({ it.first }, { it.second })
        return heads.map { (head, schedule) ->
            DueAssociation(head.copy(poa = refsByAssociation[head.associationId].orEmpty()),
                schedule.first.plus(LIFECYCLE_CASCADE_SLA), schedule.second)
        }
    }

    override fun completeValidCheck(associationId: String, at: Instant) {
        val updated = database.sql(
            "UPDATE poa_association SET last_upstream_check_at=:at,next_check_at=NULL,upstream_failure_count=0 WHERE association_id=:id AND cascaded_at IS NULL",
        ).bind("at", at).bind("id", associationId).fetch().rowsUpdated().block() ?: 0L
        if (updated != 1L) throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
    }

    override fun deferUnverifiable(associationId: String, retryAt: Instant) {
        val updated = database.sql(
            "UPDATE poa_association SET next_check_at=:retry,upstream_failure_count=LEAST(upstream_failure_count+1,1000) WHERE association_id=:id AND cascaded_at IS NULL",
        ).bind("retry", retryAt).bind("id", associationId).fetch().rowsUpdated().block() ?: 0L
        if (updated != 1L) throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
    }

    override fun cascade(association: LifecycleAssociation, at: Instant): CascadeResult {
        val refs = association.poa.filter { it.credentialValidUntil > at }.map { StatusReference(it.listUri, it.statusIndex) }
        val changed = transactions.execute { _ ->
            cascadeInTransaction(association.associationId, at)
        }.single().block() ?: 0L
        return CascadeResult(association.associationId, refs, changed > 0)
    }

    /** Executes the PoA association cascade inside an already-open caller transaction. */
    internal fun cascadeInTransaction(associationId: String, at: Instant): Mono<Long> =
        database.sql("UPDATE poa_association SET cascaded_at=:at,last_upstream_check_at=:at WHERE association_id=:id AND cascaded_at IS NULL")
            .bind("at", at).bind("id", associationId).fetch().rowsUpdated().flatMap { updated ->
                if (updated == 0L) Mono.just(0L) else database.sql(
                    "UPDATE poa_status_reference SET status_value=1 WHERE association_id=:id AND credential_valid_until>:at",
                ).bind("id", associationId).bind("at", at).fetch().rowsUpdated().flatMap { count ->
                    database.sql(
                        """UPDATE status_index_allocation allocation SET status_value=1
                           FROM status_list list, poa_status_reference ref
                           WHERE ref.association_id=:id AND ref.credential_valid_until>:at
                           AND list.list_uri=ref.list_uri AND list.list_type='PROOF_OF_AGE_MDOC'
                           AND allocation.list_id=list.list_id AND allocation.status_index=ref.status_index
                           AND allocation.index_state='ASSIGNED'""",
                    ).bind("id", associationId).bind("at", at).fetch().rowsUpdated().then(
                        database.sql(
                            "INSERT INTO status_outbox(event_type,aggregate_id,payload,created_at) VALUES('POA_CASCADE_INVALID',:id,:payload,:at)",
                        ).bind("id", associationId).bind("payload", count.toString()).bind("at", at)
                            .fetch().rowsUpdated().map { count },
                    )
                }
            }

    /** Wallet retirement covers every predecessor slot, including expired and already-invalid entries. */
    internal fun retirePredecessorInTransaction(
        associationId: String,
        at: Instant,
        eventType: String = "POA_WALLET_RETIREMENT_INVALID",
    ): Mono<Void> =
        database.sql("UPDATE poa_status_reference SET status_value=1 WHERE association_id=:id")
            .bind("id", associationId).fetch().rowsUpdated().flatMap { count ->
                if (count != 30L) return@flatMap Mono.error(StatusRefusal(RefusalCode.RETIREMENT_INVALID))
                database.sql(
                    """UPDATE status_index_allocation allocation SET status_value=1
                       FROM status_list list, poa_status_reference ref
                       WHERE ref.association_id=:id AND list.list_uri=ref.list_uri
                       AND list.list_type='PROOF_OF_AGE_MDOC' AND allocation.list_id=list.list_id
                       AND allocation.status_index=ref.status_index AND allocation.index_state='ASSIGNED'""",
                ).bind("id", associationId).fetch().rowsUpdated().flatMap verifyAllocations@{ allocations ->
                    if (allocations != count) return@verifyAllocations Mono.error(StatusRefusal(RefusalCode.RETIREMENT_INVALID))
                    database.sql("UPDATE poa_association SET cascaded_at=COALESCE(cascaded_at,:at) WHERE association_id=:id")
                        .bind("id", associationId).bind("at", at).fetch().rowsUpdated()
                }.then(database.sql(
                    """INSERT INTO status_outbox(event_type,aggregate_id,payload,created_at)
                       VALUES(:event,:id,:payload,:at)""",
                ).bind("event", eventType).bind("id", associationId).bind("payload", count.toString()).bind("at", at)
                    .fetch().rowsUpdated()).then()
            }

    override fun retire(associationId: String, ordered: List<PoaStatusReference>, at: Instant): CascadeResult =
        retire(associationId, ordered) { at }.first

    internal fun retire(
        associationId: String, ordered: List<PoaStatusReference>, requireOpen: () -> Instant,
    ): Pair<CascadeResult, Instant> {
        val association = loadAssociation(associationId) ?: throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        if (association.poa != ordered) throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        val eventType = "POA_INTERNAL_RETIREMENT_INVALID"
        val (changed, committedAt) = transactions.execute {
            database.sql("SELECT association_id FROM poa_association WHERE association_id=:id FOR UPDATE")
                .bind("id", associationId).map { row, _ -> row.get("association_id", String::class.java)!! }.one()
                .flatMap {
                    val at = requireOpen()
                    database.sql("SELECT EXISTS(SELECT 1 FROM status_outbox WHERE aggregate_id=:id AND event_type=:event) AS done")
                        .bind("id", associationId).bind("event", eventType)
                        .map { row, _ -> row.get("done", Boolean::class.javaObjectType)!! }.one()
                        .flatMap { done ->
                            if (done) Mono.just(false to at)
                            else retirePredecessorInTransaction(associationId, at, eventType).then(Mono.fromCallable {
                                requireOpen()
                                true to at
                            })
                        }
                }
        }.single().block() ?: throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
        return CascadeResult(associationId, ordered.map { StatusReference(it.listUri, it.statusIndex) }, changed) to committedAt
    }

    fun outboxCount(aggregateId: String, eventType: String): Long = database.sql(
        "SELECT count(*) AS n FROM status_outbox WHERE aggregate_id=:id AND event_type=:type",
    ).bind("id", aggregateId).bind("type", eventType).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

    fun poaInvalidCount(associationId: String): Long = database.sql(
        "SELECT count(*) AS n FROM poa_status_reference WHERE association_id=:id AND status_value=1",
    ).bind("id", associationId).map { row, _ -> row.get("n", Long::class.javaObjectType)!! }.one().block() ?: 0L

    fun cascadeCommit(associationId: String): DurableCascadeCommit {
        val outbox = database.sql(
            """SELECT payload,created_at FROM status_outbox
               WHERE aggregate_id=:id AND event_type='POA_CASCADE_INVALID' ORDER BY outbox_id""",
        ).bind("id", associationId).map { row, _ ->
            row.get("payload", String::class.java)!! to row.get("created_at", Instant::class.java)!!
        }.all().collectList().block().orEmpty()
        val committed = outbox.singleOrNull() ?: throw StatusRefusal(RefusalCode.OUTBOX_COMMIT_INVALID)
        val association = loadAssociation(associationId) ?: throw StatusRefusal(RefusalCode.OUTBOX_COMMIT_INVALID)
        val invalidated = database.sql(
            """SELECT list_uri,status_index FROM poa_status_reference
               WHERE association_id=:id AND status_value=1 AND credential_valid_until>:at ORDER BY credential_ordinal""",
        ).bind("id", associationId).bind("at", committed.second).map { row, _ -> StatusReference(
            row.get("list_uri", String::class.java)!!, row.get("status_index", Int::class.javaObjectType)!!,
        ) }.all().collectList().block().orEmpty()
        val expected = association.poa.filter { it.credentialValidUntil > committed.second }
            .map { StatusReference(it.listUri, it.statusIndex) }
        if (committed.first.toIntOrNull() != invalidated.size || invalidated != expected) {
            throw StatusRefusal(RefusalCode.OUTBOX_COMMIT_INVALID)
        }
        return DurableCascadeCommit(associationId, invalidated, committed.second)
    }

    internal fun loadAssociation(id: String): LifecycleAssociation? {
        val head = database.sql("SELECT * FROM poa_association WHERE association_id=:id").bind("id", id).map { row, _ ->
            LifecycleAssociation(
                row.get("profile_id", String::class.java)!!, row.get("run_id", String::class.java)!!,
                row.get("association_id", String::class.java)!!,
                StatusReference(row.get("wia_status_uri", String::class.java)!!, row.get("wia_status_index", Int::class.javaObjectType)!!),
                row.get("wia_status_exp", Instant::class.java)!!,
                StatusReference(row.get("ka_status_uri", String::class.java)!!, row.get("ka_status_index", Int::class.javaObjectType)!!),
                row.get("ka_status_exp", Instant::class.java)!!, emptyList(), row.get("created_at", Instant::class.java)!!,
                row.get("expires_at", Instant::class.java)!!,
            )
        }.one().block() ?: return null
        val rows = database.sql("SELECT * FROM poa_status_reference WHERE association_id=:id ORDER BY credential_ordinal")
            .bind("id", id).map { row, _ -> PoaStatusReference(
                row.get("credential_ordinal", Int::class.javaObjectType)!!, row.get("list_uri", String::class.java)!!,
                row.get("status_index", Int::class.javaObjectType)!!, row.get("credential_valid_until", Instant::class.java)!!,
            ) }.all().collectList().block().orEmpty()
        return head.copy(poa = rows)
    }
}

internal data class PublicationRun(val profileId: String, val runId: String) {
    fun <T> locked(action: () -> T): T = locks[Math.floorMod(hashCode(), locks.size)].withLock(action)

    private companion object {
        val locks = Array(64) { ReentrantLock() }
    }
}

/** Serializes publication decisions even when a run has no snapshots yet. */
internal class RunPublicationHead(
    private val profileId: String,
    private val runId: String,
    private val database: DatabaseClient,
) {
    private val run = PublicationRun(profileId, runId)
    private val locked get() = active.get()?.takeIf { it.run == run }
    val databaseClient: DatabaseClient get() = locked?.database ?: database

    fun query(sql: String, client: DatabaseClient = databaseClient): DatabaseClient.GenericExecuteSpec =
        client.sql(sql).bind("profile", profileId).bind("run", runId)

    /** Runs blocking signers and storage on the caller thread with the run row held. */
    fun <T> withLock(action: () -> T): T = run.locked {
        if (locked?.committed == false) return@locked action()
        val factory = database.connectionFactory
        val connection = Mono.from(factory.create()).block()!!
        val previous = active.get()
        try {
            val session = LockedPublication(run, connection, DatabaseClient.create(SingleConnectionFactory(connection, factory.metadata, true)))
            Mono.from(connection.beginTransaction()).block()
            active.set(session)
            try {
                checkNotNull(lock().block()) { "publication row disappeared while locking" }
                action().also { session.commit() }
            } catch (failure: Throwable) {
                if (!session.committed) {
                    try { Mono.from(connection.rollbackTransaction()).block() }
                    catch (rollback: Throwable) { failure.addSuppressed(rollback) }
                }
                throw failure
            }
        } finally {
            if (previous == null) active.remove() else active.set(previous)
            Mono.from(connection.close()).block()
        }
    }

    fun <T : Any> write(transactions: TransactionalOperator, operation: (DatabaseClient) -> Mono<T>): T? {
        val session = locked
        if (session == null) {
            return run.locked {
                transactions.execute { lock().then(Mono.defer { operation(database) }) }.singleOrEmpty().block()
            }
        }
        // The durable write completes before a caller can update its in-memory head or seal.
        check(!session.committed) { "publication write already committed" }
        return operation(session.database).block().also { session.commit() }
    }

    fun isSealed(): Boolean = query(
        """SELECT EXISTS (SELECT 1 FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run)
             OR EXISTS (SELECT 1 FROM status_run_publication
                        WHERE profile_id=:profile AND run_id=:run AND early_shutdown_at IS NOT NULL) AS sealed""",
    ).map { row, _ -> row.get("sealed", Boolean::class.javaObjectType)!! }.one().block()!!

    fun lock(): Mono<String> = query(
        """INSERT INTO status_run_publication(profile_id,run_id) VALUES(:profile,:run)
           ON CONFLICT (profile_id,run_id) DO NOTHING""",
    ).fetch().rowsUpdated().then(query(
        """SELECT run_id FROM status_run_publication
           WHERE profile_id=:profile AND run_id=:run FOR UPDATE""",
    ).map { row, _ -> row.get("run_id", String::class.java)!! }.one())

    fun nextEpoch(client: DatabaseClient = databaseClient): Mono<FinalEpoch> = query(
        """SELECT sequence,compact_jws_sha256 FROM pair_snapshot_head
           WHERE profile_id=:profile AND run_id=:run ORDER BY sequence DESC LIMIT 1""",
        client,
    ).map { row, _ ->
        FinalEpoch(row.get("sequence", Long::class.javaObjectType)!! + 1, row.get("compact_jws_sha256", String::class.java)!!)
    }.one().defaultIfEmpty(FinalEpoch(0, "0".repeat(64)))

    private class LockedPublication(val run: PublicationRun, val connection: Connection, val database: DatabaseClient) {
        var committed = false
            private set

        fun commit() {
            if (committed) return
            Mono.from(connection.commitTransaction()).block()
            committed = true
        }
    }

    private companion object {
        val active = ThreadLocal<LockedPublication>()
    }
}

class R2dbcSnapshotPersistence(
    private val profileId: String,
    private val runId: String,
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
) : SnapshotPersistence {
    private val head = RunPublicationHead(profileId, runId, database)

    override fun load(): List<PairSnapshotHead> = database.sql(
        """SELECT sequence,previous_digest,exact_compact_jws,issued_at,expires_at FROM pair_snapshot_head
           WHERE profile_id=:profile AND run_id=:run ORDER BY sequence""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        PairSnapshotHead(
            row.get("sequence", Long::class.javaObjectType)!!,
            row.get("issued_at", Instant::class.java)!!,
            row.get("expires_at", Instant::class.java)!!,
            row.get("previous_digest", String::class.java)!!,
            ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!),
        )
    }.all().collectList().block().orEmpty()

    override fun loadFinal(): PairSnapshotHead? = database.sql(
        """SELECT epoch,previous_digest,exact_compact_jws,issued_at,expires_at FROM final_pid_snapshot
           WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        PairSnapshotHead(
            row.get("epoch", Long::class.javaObjectType)!!,
            row.get("issued_at", Instant::class.java)!!,
            row.get("expires_at", Instant::class.java)!!,
            row.get("previous_digest", String::class.java)!!,
            ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!),
        )
    }.one().block()

    override fun compareAndSwap(expectedPriorDigest: String?, next: PairSnapshotHead): Boolean {
        val expected = expectedPriorDigest ?: "0".repeat(64)
        if (next.previousDigest != expected) return false
        return try {
            head.write(transactions) { client ->
                head.nextEpoch(client).flatMap { epoch ->
                    if (epoch != FinalEpoch(next.sequence, expected)) return@flatMap Mono.just(0L)
                    head.query(
                        """INSERT INTO pair_snapshot_head(profile_id,run_id,sequence,previous_digest,compact_jws_sha256,exact_compact_jws,issued_at,expires_at)
                           SELECT :profile,:run,:sequence,:prior,:digest,:compact,:issued,:expires
                           WHERE NOT EXISTS (SELECT 1 FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run)
                             AND NOT EXISTS (SELECT 1 FROM pair_snapshot_head WHERE profile_id=:profile AND run_id=:run
                                             AND sequence=:sequence - 1 AND issued_at >= :issued)
                             AND NOT EXISTS (SELECT 1 FROM status_run_publication WHERE profile_id=:profile AND run_id=:run
                                             AND early_shutdown_at IS NOT NULL)""",
                        client,
                    ).bind("sequence", next.sequence).bind("prior", expected)
                        .bind("digest", sha256Hex(next.compact.bytes())).bind("compact", next.compact.bytes())
                        .bind("issued", next.issuedAt).bind("expires", next.expiresAt).fetch().rowsUpdated()
                }
            } == 1L
        } catch (_: Exception) {
            false
        }
    }
}

/** Durable PostgreSQL store for published signed status-list objects keyed by SHA-256 digest. */
class R2dbcPublishedObjectStore(
    private val database: DatabaseClient,
) : PublishedObjectStore {
    override fun putIfAbsent(digest: String, compact: ExactBytes): Boolean {
        val bytes = compact.bytes()
        require(sha256Hex(bytes) == digest)
        val inserted = database.sql(
            """INSERT INTO published_status_object(compact_jws_sha256, exact_compact_jws)
               VALUES(:digest, :compact)
               ON CONFLICT (compact_jws_sha256) DO NOTHING""",
        ).bind("digest", digest).bind("compact", bytes).fetch().rowsUpdated().block() ?: 0L
        if (inserted == 1L) return true
        val existing = get(digest) ?: return false
        return existing.bytes().contentEquals(bytes)
    }

    override fun get(digest: String): ExactBytes? = database.sql(
        "SELECT exact_compact_jws FROM published_status_object WHERE compact_jws_sha256=:digest",
    ).bind("digest", digest)
        .map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }
        .one().block()
}


/** Record a conservative, durable observation of an already committed association. */
internal fun observePoaAssociationCommit(database: DatabaseClient, associationId: String, runId: String, now: Instant): Instant {
    val truncated = now.truncatedTo(java.time.temporal.ChronoUnit.MICROS)
    val observed = if (truncated < now) truncated.plusNanos(1_000) else truncated
    return database.sql(
        """UPDATE poa_lifecycle_reservation SET post_commit_observed_at=COALESCE(post_commit_observed_at,:at)
           WHERE association_id=:id AND run_id=:run AND committed_receipt IS NOT NULL
           RETURNING post_commit_observed_at""",
    ).bind("id", associationId).bind("run", runId).bind("at", observed)
        .map { row, _ -> row.get("post_commit_observed_at", Instant::class.java)!! }.one().block()
        ?: throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
}
