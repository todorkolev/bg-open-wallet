package bg.openwallet.statusservice

import java.time.Clock
import java.time.Duration
import java.time.Instant

interface PublishedObjectStore {
    fun putIfAbsent(digest: String, compact: ExactBytes): Boolean
    fun get(digest: String): ExactBytes?
}

class InMemoryPublishedObjectStore : PublishedObjectStore {
    private val objects = linkedMapOf<String, ExactBytes>()
    @Synchronized override fun putIfAbsent(digest: String, compact: ExactBytes): Boolean {
        val bytes = compact.bytes()
        require(sha256Hex(bytes) == digest)
        val current = objects[digest]
        if (current != null) return current == compact
        objects[digest] = ExactBytes(bytes)
        return true
    }
    @Synchronized override fun get(digest: String): ExactBytes? = objects[digest]?.let { ExactBytes(it.bytes()) }
}

class PairSnapshotPublisher(
    private val profileId: String,
    private val runId: String,
    private val signer: ProjectionSigner,
    private val authority: TrustProjectionAuthority,
    private val objectStore: PublishedObjectStore,
    private val chain: PairSnapshotChain,
    private val operationSeal: PrivateOperationSeal,
) {
    private val run = PublicationRun(profileId, runId)
    init {
        require(signer.logicalKeyId == "pid-status-signer")
        operationSeal.requireRun(run)
    }

    fun publish(
        at: Instant,
        mdoc: List<PublishedStatusList>,
        sdJwt: List<PublishedStatusList>,
        expectedPriorDigest: String?,
    ): PairSnapshotHead = withOpenPublication { publishLocked(at, mdoc, sdJwt, expectedPriorDigest) }

    internal fun <T> withOpenPublication(action: () -> T): T = synchronized(chain) {
        run.locked { operationSeal.withOpenPublication(action) }
    }

    private fun publishLocked(
        at: Instant,
        mdoc: List<PublishedStatusList>,
        sdJwt: List<PublishedStatusList>,
        expectedPriorDigest: String?,
    ): PairSnapshotHead {
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        if (mdoc.isEmpty() || sdJwt.isEmpty()) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val sequence = chain.nextSequence()
        val all = mdoc + sdJwt
        if (mdoc.any { it.type != StatusListType.PID_MDOC } || sdJwt.any { it.type != StatusListType.PID_SD_JWT_VC } ||
            all.any { it.epoch != sequence }
        ) throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
        all.forEach { published ->
            val bytes = published.compact.bytes()
            val digest = sha256Hex(bytes)
            val stored = objectStore.get(digest)
            if (stored == null || !stored.bytes().contentEquals(bytes)) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val payload = CompactJwsCodec(signer).verify(
                bytes, "statuslist+jwt",
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch"),
                statusHeader = true,
            )
            if (payload["pid_status_epoch"]?.asLong() != sequence || payload["sub"]?.asString() != published.uri ||
                payload["profile_id"]?.asString() != profileId || payload["run_id"]?.asString() != runId
            ) throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
        }
        val priorHead = chain.currentOrNull()
        val previousDigest = priorHead?.compact?.bytes()?.let(::sha256Hex) ?: "0".repeat(64)
        if (previousDigest != (expectedPriorDigest ?: "0".repeat(64))) throw StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT)
        if (priorHead != null) {
            signer.recordPublishedPidSnapshot(priorHead.compact.bytes().toString(Charsets.US_ASCII))
        }
        val issuedAt = at.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val expiresAt = issuedAt.plus(Duration.ofHours(24))
        val payload = JSON.createObjectNode().put("profile_id", profileId).put("run_id", runId).put("sequence", sequence)
            .put("issued_at", issuedAt.toString()).put("expires_at", expiresAt.toString())
            .put("previous_digest", previousDigest)
            .set("pid_mdoc_lists", rows(mdoc)).set("pid_sd_jwt_vc_lists", rows(sdJwt))
        val compact = CompactJwsCodec(signer).sign(
            payload, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false,
        )
        val head = PairSnapshotHead(sequence, issuedAt, expiresAt, previousDigest, compact)
        val swapped = try {
            chain.compareAndSwap(expectedPriorDigest, head)
        } catch (failure: Throwable) {
            reconcilePublishedHeadBestEffort()
            throw failure
        }
        if (!swapped) {
            reconcilePublishedHeadBestEffort()
            throw StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT)
        }
        signer.recordPublishedPidSnapshot(head.compact.bytes().toString(Charsets.US_ASCII))
        return head
    }

    private fun reconcilePublishedHeadBestEffort() {
        runCatching {
            chain.resync()
            chain.currentOrNull()?.let { current ->
                signer.recordPublishedPidSnapshot(current.compact.bytes().toString(Charsets.US_ASCII))
            }
        }
    }

    private fun rows(lists: List<PublishedStatusList>) = JSON.createArrayNode().also { array ->
        val sorted = lists.sortedBy(PublishedStatusList::uri)
        if (sorted.map(PublishedStatusList::uri).distinct().size != sorted.size) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        sorted.forEach { list ->
            array.add(JSON.createObjectNode().put("uri", list.uri).put("compact_jws_sha256", sha256Hex(list.compact.bytes())))
        }
    }
}

class PidSnapshotConsumer(
    private val profileId: String,
    private val runId: String,
    private val signer: ProjectionSigner,
    private val objectStore: PublishedObjectStore,
    private val clock: Clock,
) {
    private var accepted: PairSnapshotHead? = null

    @Synchronized
    fun stageAndCommit(candidate: PairSnapshotHead, mdoc: List<SnapshotListRow>, sdJwt: List<SnapshotListRow>): Boolean {
        val payload = runCatching {
            CompactJwsCodec(signer).verify(
                candidate.compact.bytes(), "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
                setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
                statusHeader = false,
            )
        }.getOrNull() ?: return false
        val expectedPrior = accepted?.compact?.bytes()?.let(::sha256Hex) ?: "0".repeat(64)
        val expectedSequence = accepted?.sequence?.plus(1) ?: 0L
        if (candidate.sequence != expectedSequence || candidate.previousDigest != expectedPrior || candidate.expiresAt <= clock.instant() ||
            payload["profile_id"]?.asString() != profileId || payload["run_id"]?.asString() != runId ||
            payload["sequence"]?.asLong() != candidate.sequence || payload["issued_at"]?.asString() != candidate.issuedAt.toString() ||
            payload["expires_at"]?.asString() != candidate.expiresAt.toString() || payload["previous_digest"]?.asString() != expectedPrior ||
            snapshotRows(payload["pid_mdoc_lists"]) != mdoc || snapshotRows(payload["pid_sd_jwt_vc_lists"]) != sdJwt
        ) return false
        if (mdoc.isEmpty() || sdJwt.isEmpty() || (mdoc + sdJwt).map(SnapshotListRow::uri).distinct().size != mdoc.size + sdJwt.size) return false
        if (mdoc.any { !isCanonicalPidLaneUri("pid-mdoc", runId, it.uri) } ||
            sdJwt.any { !isCanonicalPidLaneUri("pid-sd-jwt", runId, it.uri) }
        ) return false
        if ((mdoc + sdJwt).any { row ->
                val bytes = objectStore.get(row.compactJwsSha256)?.bytes() ?: return@any true
                if (sha256Hex(bytes) != row.compactJwsSha256) return@any true
                val listPayload = runCatching { CompactJwsCodec(signer).verify(
                    bytes, "statuslist+jwt",
                    setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch"),
                    statusHeader = true,
                ) }.getOrNull() ?: return@any true
                listPayload["sub"]?.asString() != row.uri || listPayload["profile_id"]?.asString() != profileId ||
                    listPayload["run_id"]?.asString() != runId || listPayload["pid_status_epoch"]?.asLong() != candidate.sequence
            }
        ) return false
        accepted = candidate.copy(compact = ExactBytes(candidate.compact.bytes()))
        return true
    }

    @Synchronized fun current(): PairSnapshotHead? = accepted?.copy(compact = ExactBytes(accepted!!.compact.bytes()))

    private fun isCanonicalPidLaneUri(lane: String, runId: String, uri: String): Boolean {
        val prefix = "https://status.bg-open-wallet.test/$lane/v1/$runId/"
        if (!uri.startsWith(prefix)) return false
        val id = uri.substring(prefix.length)
        return id.matches(CANONICAL_LIST_ID) && id != "." && id != ".."
    }

    private companion object {
        val CANONICAL_LIST_ID = Regex("[A-Za-z0-9._~-]+")
    }

    private fun snapshotRows(node: tools.jackson.databind.JsonNode?): List<SnapshotListRow>? {
        if (node == null || !node.isArray) return null
        val rows = mutableListOf<SnapshotListRow>()
        for (row in node) {
            val value = row as? tools.jackson.databind.node.ObjectNode ?: return null
            if (value.propertyNames().asSequence().toSet() != setOf("uri", "compact_jws_sha256")) return null
            rows += SnapshotListRow(value["uri"]?.asString() ?: return null, value["compact_jws_sha256"]?.asString() ?: return null)
        }
        return rows.takeIf { it == it.sortedBy(SnapshotListRow::uri) && it.distinct() == it }
    }
}

data class StatusListSource(val list: StatusList, val uri: String)

fun interface PairSnapshotHeartbeatPublisher {
    fun publish(at: Instant)
    fun hasPendingChanges(): Boolean = false
}

class RepublishingPairSnapshotHeartbeat(
    private val listPublisher: StatusListPublisher,
    private val snapshotPublisher: PairSnapshotPublisher,
    private val objectStore: PublishedObjectStore,
    private val chain: PairSnapshotChain,
    private val mdoc: List<StatusListSource>,
    private val sdJwt: List<StatusListSource>,
) : PairSnapshotHeartbeatPublisher {
    init {
        require(mdoc.isNotEmpty() && sdJwt.isNotEmpty())
        require(mdoc.all { it.list.type == StatusListType.PID_MDOC } && sdJwt.all { it.list.type == StatusListType.PID_SD_JWT_VC })
    }

    override fun publish(at: Instant) {
        snapshotPublisher.withOpenPublication {
            listPublisher.withOpenPublication {
                val epoch = chain.nextSequence()
                val publishedMdoc = publishAll(mdoc, at, epoch)
                val publishedSdJwt = publishAll(sdJwt, at, epoch)
                val prior = chain.currentOrNull()?.compact?.bytes()?.let(::sha256Hex)
                snapshotPublisher.publish(at, publishedMdoc, publishedSdJwt, prior)
            }
        }
    }

    private fun publishAll(sources: List<StatusListSource>, at: Instant, epoch: Long): List<PublishedStatusList> = sources.map { source ->
        listPublisher.publish(source.list, source.uri, at, epoch).also { published ->
            val digest = sha256Hex(published.compact.bytes())
            if (!objectStore.putIfAbsent(digest, published.compact)) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
    }
}
