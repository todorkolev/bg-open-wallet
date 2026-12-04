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
            if (persistence.loadFinal() != null) {
                persistence.backfillMissingLayouts { statusType, listUri ->
                    val source = when (statusType) {
                        StatusListType.PID_MDOC.name, StatusListType.PID_SD_JWT_VC.name ->
                            runCatching { heartbeat.finalPidSources().firstOrNull { it.uri == listUri } }.getOrNull()
                        StatusListType.WIA_CLIENT_STATUS.name, StatusListType.KA_KEY_STORAGE_STATUS.name ->
                            runCatching { walletLists.finalSources().firstOrNull { it.uri == listUri } }.getOrNull()
                        StatusListType.PROOF_OF_AGE_MDOC.name ->
                            runCatching { heartbeat.finalPoaSources().firstOrNull { it.uri == listUri } }.getOrNull()
                        else -> null
                    }
                    source?.list?.finalLayout()
                }
                return@withPublicationLock
            }
            heartbeat.confirmCurrentOrdinaryHead()
            val sources = heartbeat.finalPidSources() + walletLists.finalSources() + heartbeat.finalPoaSources()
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
    private val layoutReconstructor: ((String, String) -> FinalListLayout?)? = null,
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

    fun pidSnapshotOrNull(): ExactBytes? = database.sql(
        """SELECT exact_compact_jws FROM final_pid_snapshot WHERE profile_id=:profile AND run_id=:run""",
    ).bind("profile", profileId).bind("run", runId)
        .map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }.one().block()

    fun pidSnapshot(): ExactBytes = pidSnapshotOrNull()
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
        val rawRows = database.sql(
            """SELECT list_type, list_uri, exact_compact_jws, layout_json
               FROM final_status_publication WHERE profile_id=:profile AND run_id=:run""",
        ).bind("profile", profileId).bind("run", runId).map { row, _ ->
            RawPreparedListRow(
                row.get("list_type", String::class.java)!!,
                row.get("list_uri", String::class.java)!!,
                row.get("exact_compact_jws", ByteArray::class.java)!!,
                row.get("layout_json", ByteArray::class.java),
            )
        }.all().collectList().block().orEmpty()
            .sortedWith(compareBy(RawPreparedListRow::statusType, RawPreparedListRow::listUri))
        if (rawRows.isEmpty()) return null
        val rows = rawRows.map { raw ->
            val layoutBytes = raw.layoutJson?.takeIf { it.isNotEmpty() } ?: run {
                val reconstructed = reconstructLayoutFromStatusDb(raw.statusType, raw.listUri)
                    ?: layoutReconstructor?.invoke(raw.statusType, raw.listUri)
                    ?: return null
                if (!layoutMatchesSignedFinalJws(raw.statusType, raw.compactBytes, reconstructed)) return null
                val encoded = encodeFinalLayout(reconstructed)
                database.sql(
                    """UPDATE final_status_publication SET layout_json=:layout
                       WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri AND layout_json IS NULL""",
                ).bind("layout", encoded).bind("profile", profileId).bind("run", runId).bind("uri", raw.listUri)
                    .fetch().rowsUpdated().block()
                encoded
            }
            PreparedFinalListRow(
                raw.statusType,
                raw.listUri,
                sha256Hex(raw.compactBytes),
                layoutBytes,
            )
        }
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

    private fun reconstructLayoutFromStatusDb(statusType: String, listUri: String): FinalListLayout? {
        val listId = database.sql(
            """SELECT list_id FROM status_list
               WHERE run_id=:run AND list_type=:type AND list_uri=:uri""",
        ).bind("run", runId).bind("type", statusType).bind("uri", listUri)
            .map { row, _ -> row.get("list_id", String::class.java)!! }
            .one().block() ?: return null
        val rows = database.sql(
            """SELECT status_index, index_state, status_value FROM status_index_allocation
               WHERE list_id=:id ORDER BY status_index""",
        ).bind("id", listId).map { row, _ ->
            Triple(
                row.get("status_index", Int::class.javaObjectType)!!,
                IndexState.valueOf(row.get("index_state", String::class.java)!!),
                row.get("status_value", Int::class.javaObjectType)!!,
            )
        }.all().collectList().block().orEmpty()
        if (rows.size != STATUS_ENTRY_COUNT) return null
        val assigned = linkedSetOf<Int>()
        val decoyInvalid = linkedSetOf<Int>()
        val decoySuspended = linkedSetOf<Int>()
        for ((index, state, value) in rows) {
            when (state) {
                IndexState.ASSIGNED -> assigned += index
                IndexState.RESERVED_DECOY -> when (value) {
                    StatusCode.INVALID.code -> decoyInvalid += index
                    StatusCode.SUSPENDED.code -> decoySuspended += index
                    else -> return null
                }
                IndexState.UNUSED_ALLOCATABLE -> Unit
            }
        }
        return FinalListLayout(assigned, decoyInvalid, decoySuspended)
    }

    private data class RawPreparedListRow(
        val statusType: String,
        val listUri: String,
        val compactBytes: ByteArray,
        val layoutJson: ByteArray?,
    )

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

    internal fun backfillMissingLayouts(reconstruct: (String, String) -> FinalListLayout?) {
        val missing = head.query(
            """SELECT list_type, list_uri, exact_compact_jws FROM final_status_publication
               WHERE profile_id=:profile AND run_id=:run AND layout_json IS NULL""",
        ).map { row, _ ->
            Triple(
                row.get("list_type", String::class.java)!!,
                row.get("list_uri", String::class.java)!!,
                row.get("exact_compact_jws", ByteArray::class.java)!!,
            )
        }.all().collectList().block().orEmpty()
        if (missing.isEmpty()) return
        val updates = missing.mapNotNull { (statusType, listUri, compactBytes) ->
            val layout = reconstruct(statusType, listUri) ?: return@mapNotNull null
            if (!layoutMatchesSignedFinalJws(statusType, compactBytes, layout)) return@mapNotNull null
            listUri to encodeFinalLayout(layout)
        }
        if (updates.isEmpty()) return
        head.write(transactions) { client ->
            Flux.fromIterable(updates).concatMap { (listUri, encoded) ->
                client.sql(
                    """UPDATE final_status_publication SET layout_json=:layout
                       WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri AND layout_json IS NULL""",
                ).bind("layout", encoded).bind("profile", profileId).bind("run", runId).bind("uri", listUri)
                    .fetch().rowsUpdated()
            }.then()
        }
    }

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

internal const val PACKED_2BIT_LAYOUT_ENCODING = "packed-2bit-v1"

internal fun encodeFinalLayout(layout: FinalListLayout): ByteArray {
    val packed = ByteArray(STATUS_ENTRY_COUNT / 4)
    fun setSlot(index: Int, code: Int) {
        require(index in 0 until STATUS_ENTRY_COUNT) { "index out of range: $index" }
        val byteIndex = index ushr 2
        val shift = (index and 3) shl 1
        val existing = (packed[byteIndex].toInt() ushr shift) and 3
        require(existing == 0) { "overlapping layout slot at index $index" }
        packed[byteIndex] = (packed[byteIndex].toInt() or (code shl shift)).toByte()
    }
    layout.assignedIndices.forEach { setSlot(it, 1) }
    layout.decoyInvalidIndices.forEach { setSlot(it, 2) }
    layout.decoySuspendedIndices.forEach { setSlot(it, 3) }
    val bitmap = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(packed)
    return Jcs.encode(
        JSON.createObjectNode()
            .put("bitmap", bitmap)
            .put("encoding", PACKED_2BIT_LAYOUT_ENCODING),
    )
}

internal fun normalizeFinalLayoutNode(raw: ByteArray): tools.jackson.databind.node.ObjectNode {
    val node = JSON.readTree(raw) as? tools.jackson.databind.node.ObjectNode
        ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
    if (node["encoding"]?.asString() == PACKED_2BIT_LAYOUT_ENCODING && node["bitmap"]?.isString == true) {
        return node
    }
    fun readIndexSet(name: String, required: Boolean): Set<Int> {
        val array = node[name] ?: if (required) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) else return emptySet()
        if (!array.isArray) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        return (0 until array.size()).mapTo(linkedSetOf()) { array[it].asInt() }
    }
    val layout = FinalListLayout(
        assignedIndices = readIndexSet("assigned_indices", required = true),
        decoyInvalidIndices = readIndexSet("decoy_invalid_indices", required = true),
        decoySuspendedIndices = readIndexSet("decoy_suspended_indices", required = false),
    )
    return JSON.readTree(encodeFinalLayout(layout)) as tools.jackson.databind.node.ObjectNode
}

internal fun layoutMatchesSignedFinalJws(
    statusType: String,
    compactBytes: ByteArray,
    layout: FinalListLayout,
): Boolean = runCatching {
    val type = StatusListType.valueOf(statusType)
    val parts = compactBytes.toString(Charsets.US_ASCII).split('.')
    if (parts.size != 3) return false
    val payload = JSON.readTree(decodeB64(parts[1])) as? tools.jackson.databind.node.ObjectNode ?: return false
    val statusList = payload["status_list"] as? tools.jackson.databind.node.ObjectNode ?: return false
    val bits = statusList["bits"]?.asInt() ?: return false
    if (bits != type.bits) return false
    val lst = statusList["lst"]?.asString() ?: return false
    val values = decodeStatusList(bits, lst)
    if (layout.decoyInvalidIndices.size + layout.decoySuspendedIndices.size != STATUS_DECOY_COUNT) return false
    if (!type.isPid && layout.decoySuspendedIndices.isNotEmpty()) return false
    for (index in 0 until STATUS_ENTRY_COUNT) {
        val expected = when {
            index in layout.assignedIndices -> StatusCode.INVALID.code
            index in layout.decoyInvalidIndices -> StatusCode.INVALID.code
            index in layout.decoySuspendedIndices -> StatusCode.SUSPENDED.code
            else -> StatusCode.VALID.code
        }
        if (values[index] != expected) return false
    }
    true
}.getOrDefault(false)
