package bg.openwallet.statusservice

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.FinalJwsDigestTemplate

import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import java.time.Duration
import java.time.Instant

interface FinalPublicationPersistence {
    fun currentEpoch(): FinalEpoch
    fun commit(statusLists: List<PublishedStatusList>, snapshot: PairSnapshotHead)
    fun earlyShutdownAt(): Instant? = null
    fun recordEarlyShutdown(at: Instant) {}
    fun loadFinal(): FinalTombstone? = null
    fun <T> withPublicationLock(action: () -> T): T = action()
}

private val finalSignerIds = setOf("wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer")

class FinalPidSnapshotBuilder(
    private val profileId: String,
    private val runId: String,
    private val signer: ProjectionSigner,
    private val authority: TrustProjectionAuthority,
) {
    init { require(signer.logicalKeyId == "pid-status-signer") }

    fun build(
        at: Instant,
        expiresAt: Instant,
        epoch: FinalEpoch,
        mdoc: List<PublishedStatusList>,
        sdJwt: List<PublishedStatusList>,
    ): PairSnapshotHead {
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        if (mdoc.isEmpty() || sdJwt.isEmpty()) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val all = mdoc + sdJwt
        if (mdoc.any { it.type != StatusListType.PID_MDOC } ||
            sdJwt.any { it.type != StatusListType.PID_SD_JWT_VC } ||
            all.any { it.epoch != epoch.sequence || it.issuedAt != at || it.expiresAt != expiresAt }
        ) throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
        all.forEach { published ->
            val payload = signer.verifyPidStatusListJws(published.compact.bytes(), published.uri, profileId, runId, epoch.sequence)
            if (payload["iat"]?.asLong() != at.epochSecond || payload["exp"]?.asLong() != expiresAt.epochSecond) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
            }
        }
        val payload = snapshotPayload(at, expiresAt, epoch,
            mdoc.map { it.uri to sha256Hex(it.compact.bytes()) }, sdJwt.map { it.uri to sha256Hex(it.compact.bytes()) })
        val compact = CompactJwsCodec(signer).sign(
            payload, SNAPSHOT_TYP, statusHeader = false, final = true,
        )
        return PairSnapshotHead(epoch.sequence, at, expiresAt, epoch.previousDigest, compact)
    }

    internal fun prepare(
        at: Instant, expiresAt: Instant, epoch: FinalEpoch, lists: List<StatusListPublisher.PreparedList>,
    ): FinalJwsDigestTemplate {
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        val (mdoc, sdJwt) = lists.partition { it.type == StatusListType.PID_MDOC }
        if (mdoc.isEmpty() || sdJwt.isEmpty() || sdJwt.any { it.type != StatusListType.PID_SD_JWT_VC } ||
            lists != mdoc.sortedBy { it.uri } + sdJwt.sortedBy { it.uri } ||
            lists.any { it.epoch != epoch.sequence || it.at != at || it.expiry != expiresAt ||
                it.signer.keyVersionId != signer.keyVersionId }
        ) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val placeholder = "~".repeat(64)
        val payload = snapshotPayload(at, expiresAt, epoch, mdoc.map { it.uri to placeholder }, sdJwt.map { it.uri to placeholder })
        val fragments = Jcs.encode(payload).toString(Charsets.UTF_8).split(placeholder)
        if (fragments.size != lists.size + 1) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        return FinalJwsDigestTemplate(
            CompactJwsCodec(signer).protectedHeader(SNAPSHOT_TYP, statusHeader = false),
            fragments.map { it.toByteArray(Charsets.UTF_8) },
        )
    }

    internal fun complete(
        at: Instant, expiresAt: Instant, epoch: FinalEpoch, template: FinalJwsDigestTemplate,
        lists: List<PublishedStatusList>, signature: ByteArray,
    ): PairSnapshotHead {
        val input = template.signingInput(lists.map { sha256Hex(it.compact.bytes()) })
        val compact = assembleCompactJws(input, signature)
        CompactJwsCodec(signer).verify(compact.bytes(), SNAPSHOT_TYP, PID_SNAPSHOT_FIELDS, statusHeader = false)
        return PairSnapshotHead(epoch.sequence, at, expiresAt, epoch.previousDigest, compact)
    }

    private fun snapshotPayload(
        at: Instant, expiresAt: Instant, epoch: FinalEpoch, mdoc: List<Pair<String, String>>, sdJwt: List<Pair<String, String>>,
    ) = JSON.createObjectNode().put("profile_id", profileId).put("run_id", runId)
        .put("sequence", epoch.sequence).put("issued_at", at.toString()).put("expires_at", expiresAt.toString())
        .put("previous_digest", epoch.previousDigest)
        .set(PidStatusLane.MDOC.snapshotField, rows(mdoc)).set(PidStatusLane.SD_JWT.snapshotField, rows(sdJwt))

    private fun rows(lists: List<Pair<String, String>>) = JSON.createArrayNode().also { array ->
        val sorted = lists.sortedBy { it.first }
        if (sorted.map { it.first }.distinct().size != sorted.size) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        sorted.forEach { (uri, digest) ->
            array.add(JSON.createObjectNode().put("uri", uri).put("compact_jws_sha256", digest))
        }
    }

    private companion object {
        const val SNAPSHOT_TYP = "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"
    }
}

class TeardownService(
    private val runStart: Instant,
    private val plannedTeardown: Instant,
    private val lists: Collection<StatusList>,
    private val publisher: StatusListPublisher,
    private val snapshotBuilder: FinalPidSnapshotBuilder,
    private val persistence: FinalPublicationPersistence,
    private val operationSeal: PrivateOperationSeal = publisher.privateOperationSeal(),
) {
    private var final: FinalTombstone? = null
    private var earlyShutdown: Instant? = persistence.earlyShutdownAt()

    init {
        if (earlyShutdown != null) operationSeal.seal()
        restoreFinal()
    }

    /**
     * Closes the ordinary private-operation plane immediately without creating or
     * changing any signed publication. The exact planned-teardown finalizer below
     * remains the only exceptional signing path after this one-way seal.
     */
    @Synchronized
    fun earlyOperationalShutdown(at: Instant) = publisher.withRunLock {
        persistence.withPublicationLock { earlyOperationalShutdownLocked(at) }
    }

    private fun earlyOperationalShutdownLocked(at: Instant) {
        if (at < runStart || at >= plannedTeardown) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        earlyShutdown?.let { sealedAt ->
            if (sealedAt != at) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            return
        }
        persistence.recordEarlyShutdown(at)
        earlyShutdown = at
        operationSeal.seal()
    }

    @Synchronized fun earlyShutdownAt(): Instant? = earlyShutdown

    @Synchronized
    fun createFinal(
        at: Instant,
        uris: Map<String, String>,
        coverages: Map<String, TombstoneCoverage>,
    ): FinalTombstone = publisher.withRunLock {
        persistence.withPublicationLock { createFinalLocked(at, uris, coverages) }
    }

    private fun createFinalLocked(
        at: Instant,
        uris: Map<String, String>,
        coverages: Map<String, TombstoneCoverage>,
    ): FinalTombstone {
        restoreFinal()?.let { return copy(it) }
        if (at != plannedTeardown || coverages.keys != finalSignerIds) {
            throw StatusRefusal(RefusalCode.TOMBSTONE_COVERAGE)
        }
        val horizon = plannedTeardown.plus(Duration.ofDays(31))
        coverages.forEach { (logical, coverage) -> requireFiveCover(logical, coverage, horizon) }
        val sources = lists.map { list ->
            StatusListSource(list, uris[list.id] ?: throw StatusRefusal(RefusalCode.INVALID_WIRE))
        }
        val (published, finalSnapshot) = publisher.publishFinalSet(sources, snapshotBuilder, persistence.currentEpoch(), at, horizon)
        val tombstone = FinalTombstone(
            plannedTeardown, horizon, coverages.keys.sorted(),
            published.associate { it.uri to ExactBytes(it.compact.bytes()) }, ExactBytes(finalSnapshot.compact.bytes()),
        )
        try {
            persistence.commit(published, finalSnapshot)
        } catch (failure: StatusRefusal) {
            if (failure.code == RefusalCode.SNAPSHOT_CAS_CONFLICT) restoreFinal()?.let { return copy(it) }
            throw failure
        }
        return copy(sealFinal(tombstone))
    }

    @Synchronized fun replay(): FinalTombstone = restoreFinal()?.let(::copy) ?: throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)

    private fun restoreFinal(): FinalTombstone? = final ?: persistence.loadFinal()?.let(::sealFinal)

    private fun sealFinal(tombstone: FinalTombstone): FinalTombstone {
        operationSeal.seal()
        lists.forEach(StatusList::freezeAndInvalidateAssigned)
        final = tombstone
        return tombstone
    }

    @Synchronized fun requirePrivateOperationAllowed() {
        operationSeal.requireOpen()
    }

    private fun copy(value: FinalTombstone): FinalTombstone = value.copy(
        statusObjects = value.statusObjects.mapValues { ExactBytes(it.value.bytes()) },
        finalPidSnapshot = ExactBytes(value.finalPidSnapshot.bytes()),
    )

    private fun requireFiveCover(logical: String, coverage: TombstoneCoverage, horizon: Instant) {
        if (coverage.rootNotBefore != runStart || coverage.leafNotBefore != runStart || coverage.keyNotBefore != runStart ||
            coverage.rootNotAfter != horizon || coverage.leafNotAfter != horizon || coverage.keyNotAfter < horizon ||
            coverage.iat != plannedTeardown || coverage.exp != horizon
        ) throw StatusRefusal(RefusalCode.TOMBSTONE_COVERAGE, IllegalArgumentException(logical))
    }
}

internal fun finalizeProductionStatus(
    inputs: StatusRuntimeInputs,
    persistence: R2dbcFinalPublicationPersistence,
    seal: PrivateOperationSeal,
    heartbeat: ProductionPairSnapshotHeartbeat,
    walletLists: WalletStatusListService,
    coverages: () -> Map<String, TombstoneCoverage>,
) {
    val signers = inputs.signers + listOfNotNull(inputs.poaLifecycleSigner)
    val pidSigner = signers.single { it.logicalKeyId == "pid-status-signer" }
    val publisher = StatusListPublisher(inputs.profileId, inputs.runId, inputs.issuer, signers, inputs.authority, seal)
    publisher.withRunLock {
        persistence.withPublicationLock {
            if (persistence.loadFinal() != null) return@withPublicationLock
            heartbeat.confirmCurrentOrdinaryHead()
            val sources = heartbeat.finalPidSources() + walletLists.finalSources() + heartbeat.finalPoaSources(inputs.runStart)
            TeardownService(
                inputs.runStart, inputs.plannedTeardown, sources.map(StatusListSource::list),
                publisher, FinalPidSnapshotBuilder(inputs.profileId, inputs.runId, pidSigner, inputs.authority),
                persistence, seal,
            ).createFinal(inputs.plannedTeardown, sources.associate { it.list.id to it.uri }, coverages())
        }
    }
}

class R2dbcFinalPublicationReader(
    private val profileId: String,
    private val runId: String,
    private val database: DatabaseClient,
) {
    fun statusObjects(): Map<String, ExactBytes> = database.sql(
        """SELECT list_uri,exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run ORDER BY list_uri""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        row.get("list_uri", String::class.java)!! to ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!)
    }.all().collectList().block().orEmpty().associate { it }

    internal fun statusDigests(): List<FinalStatusListDigest> = database.sql(
        """SELECT list_type,list_uri,exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId).map { row, _ ->
        FinalStatusListDigest(
            row.get("list_type", String::class.java)!!,
            row.get("list_uri", String::class.java)!!,
            sha256Hex(row.get("exact_compact_jws", ByteArray::class.java)!!),
        )
    }.all().collectList().block().orEmpty()
        .sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))

    fun statusObject(uri: String): ExactBytes? = database.sql(
        """SELECT exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri""",
    ).bind("profile", profileId).bind("run", runId).bind("uri", uri)
        .map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }
        .one().block()

    fun pidSnapshot(): ExactBytes = database.sql(
        """SELECT exact_compact_jws FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId)
        .map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }.one().block()
        ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)

    data class PreparedFinalListRow(
        val statusType: String,
        val listUri: String,
        val compactJwtSha256: String,
        val layoutJson: ByteArray,
    )

    data class PreparedFinalManifestData(
        val profileId: String,
        val runId: String,
        val pidSnapshotDigest: String,
        val priorPidSnapshot: Pair<Long, String>?,
        val statusLists: List<PreparedFinalListRow>,
        val issuedAt: Instant,
        val expiresAt: Instant,
    )

    fun loadPreparedManifestData(): PreparedFinalManifestData? {
        val snapshot = database.sql(
            """SELECT epoch, previous_digest, exact_compact_jws, issued_at, expires_at
               FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run""",
        ).bind("profile", profileId).bind("run", runId).map { row, _ ->
            PreparedSnapshotRow(
                row.get("epoch", Long::class.javaObjectType)!!,
                row.get("previous_digest", String::class.java)!!,
                row.get("exact_compact_jws", ByteArray::class.java)!!,
                row.get("issued_at", Instant::class.java)!!,
                row.get("expires_at", Instant::class.java)!!,
            )
        }.one().block() ?: return null
        val rows = database.sql(
            """SELECT list_type, list_uri, exact_compact_jws, layout_json
               FROM final_status_publication WHERE profile_id=:profile AND run_id=:run""",
        ).bind("profile", profileId).bind("run", runId).map { row, _ ->
            val layout = row.get("layout_json", ByteArray::class.java) ?: ByteArray(0)
            PreparedFinalListRow(
                row.get("list_type", String::class.java)!!,
                row.get("list_uri", String::class.java)!!,
                sha256Hex(row.get("exact_compact_jws", ByteArray::class.java)!!),
                layout,
            )
        }.all().collectList().block().orEmpty()
            .sortedWith(compareBy(PreparedFinalListRow::statusType, PreparedFinalListRow::listUri))
        if (rows.isEmpty() || rows.any { it.layoutJson.isEmpty() }) return null
        val digests = rows.map { FinalStatusListDigest(it.statusType, it.listUri, it.compactJwtSha256) }
        if (runCatching { FinalStatusListDigest.requireComplete(digests, runId) }.isFailure) return null
        val prior = if (snapshot.epoch > 0L && snapshot.previousDigest != "0".repeat(64)) {
            (snapshot.epoch - 1L) to snapshot.previousDigest
        } else null
        return PreparedFinalManifestData(
            profileId = profileId,
            runId = runId,
            pidSnapshotDigest = sha256Hex(snapshot.compact),
            priorPidSnapshot = prior,
            statusLists = rows,
            issuedAt = snapshot.issuedAt,
            expiresAt = snapshot.expiresAt,
        )
    }

    fun statusObjectByDigest(digest: String): ExactBytes? = database.sql(
        """SELECT exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId)
        .map { row, _ -> row.get("exact_compact_jws", ByteArray::class.java)!! }
        .all().collectList().block().orEmpty()
        .firstOrNull { sha256Hex(it) == digest }
        ?.let(::ExactBytes)

    private data class PreparedSnapshotRow(
        val epoch: Long,
        val previousDigest: String,
        val compact: ByteArray,
        val issuedAt: Instant,
        val expiresAt: Instant,
    )
}

class R2dbcFinalPublicationPersistence(
    private val profileId: String,
    private val runId: String,
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
) : FinalPublicationPersistence {
    internal val run = PublicationRun(profileId, runId)
    private val head = RunPublicationHead(profileId, runId, database)

    override fun currentEpoch(): FinalEpoch = head.nextEpoch().block()!!

    override fun earlyShutdownAt(): Instant? = head.query(
        """SELECT early_shutdown_at FROM status_run_publication
           WHERE profile_id=:profile AND run_id=:run AND early_shutdown_at IS NOT NULL""",
    ).map { row, _ -> row.get("early_shutdown_at", Instant::class.java)!! }.one().block()

    override fun recordEarlyShutdown(at: Instant) {
        val written = head.write(transactions) { client ->
            head.query(
                """UPDATE status_run_publication SET early_shutdown_at=:at
                   WHERE profile_id=:profile AND run_id=:run AND (early_shutdown_at IS NULL OR early_shutdown_at=:at)""",
                client,
            ).bind("at", at).fetch().rowsUpdated()
        }
        if (written != 1L) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
    }

    fun isSealed(): Boolean = head.isSealed()

    override fun <T> withPublicationLock(action: () -> T): T = head.withLock(action)

    internal fun <T> withOpenPublication(action: () -> T): T = withPublicationLock {
        if (isSealed()) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        action()
    }

    override fun loadFinal(): FinalTombstone? {
        val snapshot = head.query(
            """SELECT issued_at,expires_at,exact_compact_jws FROM final_pid_snapshot
               WHERE profile_id=:profile AND run_id=:run""",
        ).map { row, _ ->
            Triple(row.get("issued_at", Instant::class.java)!!, row.get("expires_at", Instant::class.java)!!,
                ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!))
        }.one().block() ?: return null
        val objects = R2dbcFinalPublicationReader(profileId, runId, head.databaseClient).statusObjects()
        if (objects.isEmpty()) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        return FinalTombstone(snapshot.first, snapshot.second, finalSignerIds.sorted(), objects, snapshot.third)
    }

    override fun commit(statusLists: List<PublishedStatusList>, snapshot: PairSnapshotHead) {
        if (statusLists.isEmpty() || statusLists.map(PublishedStatusList::uri).distinct().size != statusLists.size) {
            throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        head.write(transactions) { client ->
            head.nextEpoch(client).flatMap { epoch ->
                if (epoch != FinalEpoch(snapshot.sequence, snapshot.previousDigest)) {
                    return@flatMap Mono.error(StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT))
                }
                head.query(
                """INSERT INTO final_pid_snapshot(profile_id,run_id,epoch,previous_digest,exact_compact_jws,issued_at,expires_at)
                   SELECT :profile,:run,:epoch,:prior,:compact,:issued,:expires
                   ON CONFLICT (profile_id,run_id) DO NOTHING""",
                    client,
                ).bind("epoch", snapshot.sequence)
                .bind("prior", snapshot.previousDigest).bind("compact", snapshot.compact.bytes())
                .bind("issued", snapshot.issuedAt).bind("expires", snapshot.expiresAt).fetch().rowsUpdated().flatMap { inserted ->
                    if (inserted != 1L) Mono.error(StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT))
                    else Flux.fromIterable(statusLists).concatMap { published ->
                        val compactBytes = published.compact.bytes()
                        val digest = sha256Hex(compactBytes)
                        val layoutBytes = published.layout?.let(::encodeFinalLayout)
                        client.sql(
                            """INSERT INTO final_status_publication(profile_id,run_id,list_uri,list_type,pid_status_epoch,
                               exact_compact_jws,issued_at,expires_at,layout_json)
                               VALUES(:profile,:run,:uri,:type,:epoch,:compact,:issued,:expires,:layout)""",
                        ).bind("profile", profileId).bind("run", runId).bind("uri", published.uri)
                            .bind("type", published.type.name).let { spec ->
                                if (published.epoch == null) spec.bindNull("epoch", Long::class.javaObjectType)
                                else spec.bind("epoch", published.epoch)
                            }.bind("compact", compactBytes).bind("issued", published.issuedAt)
                            .bind("expires", published.expiresAt).let { spec ->
                                if (layoutBytes == null) spec.bindNull("layout", ByteArray::class.java)
                                else spec.bind("layout", layoutBytes)
                            }.fetch().rowsUpdated()
                            .then(
                                client.sql(
                                    """INSERT INTO published_status_object(compact_jws_sha256, exact_compact_jws)
                                       VALUES(:digest, :compact)
                                       ON CONFLICT (compact_jws_sha256) DO NOTHING""",
                                ).bind("digest", digest).bind("compact", compactBytes).fetch().rowsUpdated(),
                            )
                    }.then(
                        client.sql(
                            """UPDATE status_index_allocation allocation SET status_value=1 FROM status_list list
                               WHERE list.run_id=:run AND list.list_uri IN (:uris) AND list.list_id=allocation.list_id
                               AND allocation.index_state='ASSIGNED'""",
                        ).bind("run", runId).bind("uris", statusLists.map(PublishedStatusList::uri)).fetch().rowsUpdated(),
                    ).then(
                        client.sql("UPDATE status_list SET allocation_frozen=true WHERE run_id=:run AND list_uri IN (:uris)")
                            .bind("run", runId).bind("uris", statusLists.map(PublishedStatusList::uri)).fetch().rowsUpdated(),
                    ).then(client.sql(
                        """INSERT INTO status_outbox(event_type,aggregate_id,payload,created_at)
                           VALUES('FINAL_STATUS_PUBLICATION',:run,:payload,:at)""",
                    ).bind("run", runId).bind("payload", snapshot.sequence.toString()).bind("at", snapshot.issuedAt)
                        .fetch().rowsUpdated())
                }
            }
        }
    }
}

class MappingDeletionDeadline(private val teardown: Instant) {
    fun requireDeleted(deletedAt: Instant?) {
        if (deletedAt == null || deletedAt > teardown.plus(Duration.ofHours(24))) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
    }
}

private fun encodeFinalLayout(layout: FinalListLayout): ByteArray {
    fun indices(values: Set<Int>) = JSON.createArrayNode().also { array ->
        values.sorted().forEach(array::add)
    }
    return Jcs.encode(
        JSON.createObjectNode()
            .set("assigned_indices", indices(layout.assignedIndices))
            .set("decoy_invalid_indices", indices(layout.decoyInvalidIndices))
            .set("decoy_suspended_indices", indices(layout.decoySuspendedIndices)),
    )
}
