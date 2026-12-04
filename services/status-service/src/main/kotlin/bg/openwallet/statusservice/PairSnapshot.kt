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

/** The exact claim set of a signed PID pair-snapshot head. */
internal val PID_SNAPSHOT_FIELDS = setOf(
    "profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest",
    PidStatusLane.MDOC.snapshotField, PidStatusLane.SD_JWT.snapshotField,
)

private val PID_STATUS_LIST_FIELDS =
    setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch")

/**
 * The one verification of a PID status-list JWS referenced by a pair snapshot, shared by warm publication, final
 * teardown publication and snapshot consumers: exact signature, header and claim set, bound to the referencing URI,
 * run namespace and PID status epoch. Any binding mismatch refuses as [RefusalCode.SNAPSHOT_EPOCH_MISMATCH].
 */
internal fun ProjectionSigner.verifyPidStatusListJws(
    compact: ByteArray,
    uri: String,
    profileId: String,
    runId: String,
    epoch: Long,
    now: Instant? = null,
    expectedIssuer: String = "https://status.bg-open-wallet.test",
): tools.jackson.databind.node.ObjectNode {
    if (compact.size > 262_144) throw StatusRefusal(RefusalCode.INVALID_WIRE)
    val payload = CompactJwsCodec(this).verify(compact, "statuslist+jwt", PID_STATUS_LIST_FIELDS, statusHeader = true)
    val sub = payload["sub"]?.takeIf { it.isString }?.asString()
    val profile = payload["profile_id"]?.takeIf { it.isString }?.asString()
    val run = payload["run_id"]?.takeIf { it.isString }?.asString()
    val pidEpoch = payload["pid_status_epoch"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
    if (sub != uri || profile != profileId || run != runId || pidEpoch != epoch) {
        throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
    }
    val iss = payload["iss"]?.takeIf { it.isString }?.asString()
    val iat = payload["iat"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
    val exp = payload["exp"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
    val ttl = payload["ttl"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
    if (iss != expectedIssuer || iat == null || exp == null || ttl != STATUS_TTL_SECONDS ||
        exp <= iat || exp - iat != STATUS_EXPIRY_SECONDS
    ) {
        throw StatusRefusal(RefusalCode.INVALID_WIRE)
    }
    if (now != null) {
        val issuedAt = Instant.ofEpochSecond(iat)
        val expiresAt = Instant.ofEpochSecond(exp)
        if (!now.isBefore(expiresAt) || issuedAt.isAfter(now.plusSeconds(300))) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
    }
    val statusList = payload["status_list"] as? tools.jackson.databind.node.ObjectNode
        ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
    val bits = statusList["bits"]?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
        ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
    if (bits != 2) throw StatusRefusal(RefusalCode.INVALID_WIRE)
    val lst = statusList["lst"]?.takeIf { it.isString }?.asString()
        ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
    decodeStatusList(2, lst)
    return payload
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
            signer.verifyPidStatusListJws(bytes, published.uri, profileId, runId, sequence)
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
            .set(PidStatusLane.MDOC.snapshotField, rows(mdoc)).set(PidStatusLane.SD_JWT.snapshotField, rows(sdJwt))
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

data class SnapshotChainLink(
    val head: PairSnapshotHead,
    val mdoc: List<SnapshotListRow>,
    val sdJwt: List<SnapshotListRow>,
)

class PidSnapshotConsumer(
    private val profileId: String,
    private val runId: String,
    private val signer: ProjectionSigner,
    private val objectStore: PublishedObjectStore,
    private val clock: Clock,
    private val expectedGenesisDigest: String,
    private val plannedTeardown: Instant? = null,
) {
    init {
        require(expectedGenesisDigest.matches(Regex("[0-9a-f]{64}"))) {
            "PidSnapshotConsumer requires a 64-hex bootstrap expectedGenesisDigest pin"
        }
    }

    private var accepted: PairSnapshotHead? = null

    @Synchronized
    fun stageAndCommit(candidate: PairSnapshotHead, mdoc: List<SnapshotListRow>, sdJwt: List<SnapshotListRow>): Boolean =
        stageAndCommitChain(listOf(SnapshotChainLink(candidate, mdoc, sdJwt)))

    /**
     * Atomically verifies and commits a contiguous ordered snapshot chain from the pinned genesis (sequence 0)
     * or locally accepted head through one current unexpired target head. Historical links (0..N-1) are verified
     * for cryptographic authenticity, genesis pin, sequence continuity, previous_digest linkage, and exact signed
     * validity interval without failing solely because they have since expired; only the final target head (and
     * every list it references) must be unexpired at [clock].
     */
    @Synchronized
    fun stageAndCommitChain(chain: List<SnapshotChainLink>): Boolean {
        if (chain.isEmpty()) return false
        val now = clock.instant()
        var cursor = accepted
        for ((index, link) in chain.withIndex()) {
            val verified = verifyLink(
                candidate = link.head,
                mdoc = link.mdoc,
                sdJwt = link.sdJwt,
                prior = cursor,
                now = now,
                requireUnexpired = index == chain.lastIndex,
            ) ?: return false
            cursor = verified
        }
        accepted = cursor
        return true
    }

    private fun verifyLink(
        candidate: PairSnapshotHead,
        mdoc: List<SnapshotListRow>,
        sdJwt: List<SnapshotListRow>,
        prior: PairSnapshotHead?,
        now: Instant,
        requireUnexpired: Boolean,
    ): PairSnapshotHead? {
        val candidateBytes = candidate.compact.bytes()
        if (candidateBytes.size > 262_144) return null
        val payload = runCatching {
            CompactJwsCodec(signer).verify(
                candidateBytes, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
                PID_SNAPSHOT_FIELDS,
                statusHeader = false,
            )
        }.getOrNull() ?: return null
        val expectedPrior = prior?.compact?.bytes()?.let(::sha256Hex) ?: "0".repeat(64)
        val expectedSequence = prior?.sequence?.plus(1) ?: 0L
        val candidateDigest = sha256Hex(candidateBytes)
        if (expectedSequence == 0L && candidateDigest != expectedGenesisDigest) return null
        if (candidate.sequence != expectedSequence || candidate.previousDigest != expectedPrior ||
            (requireUnexpired && !now.isBefore(candidate.expiresAt)) ||
            candidate.issuedAt.nano != 0 || candidate.expiresAt.nano != 0 ||
            (prior != null && candidate.issuedAt.isBefore(prior.issuedAt)) ||
            candidate.issuedAt.isAfter(now.plusSeconds(300)) ||
            payload["profile_id"]?.asString() != profileId || payload["run_id"]?.asString() != runId ||
            payload["sequence"]?.asLong() != candidate.sequence || payload["issued_at"]?.asString() != candidate.issuedAt.toString() ||
            payload["expires_at"]?.asString() != candidate.expiresAt.toString() || payload["previous_digest"]?.asString() != expectedPrior ||
            snapshotRows(payload[PidStatusLane.MDOC.snapshotField]) != mdoc || snapshotRows(payload[PidStatusLane.SD_JWT.snapshotField]) != sdJwt
        ) return null
        val isFinal = plannedTeardown != null && candidate.sequence > 0L &&
            candidate.issuedAt == plannedTeardown &&
            candidate.expiresAt == plannedTeardown.plus(Duration.ofDays(31))
        val isOrdinary = candidate.expiresAt == candidate.issuedAt.plus(Duration.ofHours(24)) &&
            (plannedTeardown == null || candidate.issuedAt.isBefore(plannedTeardown))
        if (!isOrdinary && !isFinal) return null
        if (mdoc.isEmpty() || sdJwt.isEmpty() || (mdoc + sdJwt).map(SnapshotListRow::uri).distinct().size != mdoc.size + sdJwt.size) return null
        if (mdoc.any { !PidStatusLane.MDOC.isCanonicalUri(runId, it.uri) } ||
            sdJwt.any { !PidStatusLane.SD_JWT.isCanonicalUri(runId, it.uri) }
        ) return null
        if (requireUnexpired && (mdoc + sdJwt).any { row ->
                val bytes = objectStore.get(row.compactJwsSha256)?.bytes()
                bytes == null || sha256Hex(bytes) != row.compactJwsSha256 ||
                    runCatching { signer.verifyPidStatusListJws(bytes, row.uri, profileId, runId, candidate.sequence, now = now) }.isFailure
            }
        ) return null
        return candidate.copy(compact = ExactBytes(candidateBytes))
    }

    @Synchronized fun current(): PairSnapshotHead? {
        val current = accepted ?: return null
        if (!clock.instant().isBefore(current.expiresAt)) return null
        return current.copy(compact = ExactBytes(current.compact.bytes()))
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
