package bg.openwallet.statusservice

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Duration

interface SnapshotPersistence {
    fun load(): List<PairSnapshotHead>
    fun compareAndSwap(expectedPriorDigest: String?, next: PairSnapshotHead): Boolean
}

class InMemorySnapshotPersistence : SnapshotPersistence {
    private val heads = mutableListOf<PairSnapshotHead>()
    @Synchronized override fun load(): List<PairSnapshotHead> = heads.map { it.copy(compact = ExactBytes(it.compact.bytes())) }
    @Synchronized override fun compareAndSwap(expectedPriorDigest: String?, next: PairSnapshotHead): Boolean {
        val actual = heads.lastOrNull()?.compact?.bytes()?.let(::sha256Hex)
        if (actual != expectedPriorDigest || next.sequence != heads.size.toLong()) return false
        heads += next.copy(compact = ExactBytes(next.compact.bytes()))
        return true
    }
}

/** Verifies a head committed by another replica before this replica serves it. */
fun interface SnapshotHeadVerifier {
    fun verify(head: PairSnapshotHead)
}

/**
 * Verifies the exact OPS-KEYS signature and the signed chain fields of a head
 * reloaded from shared persistence after this replica lost a publication race.
 */
class SignedSnapshotHeadVerifier(
    private val profileId: String,
    private val runId: String,
    signers: List<ProjectionSigner>,
) : SnapshotHeadVerifier {
    private val codecs = signers.filter { it.logicalKeyId == "pid-status-signer" }.map(::CompactJwsCodec)

    override fun verify(head: PairSnapshotHead) {
        // With no pid-status-signer configured nothing can be verified: fail closed.
        val payload = codecs.firstNotNullOfOrNull { codec ->
            runCatching {
                codec.verify(
                    head.compact.bytes(), "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
                    setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
                    statusHeader = false,
                )
            }.getOrNull()
        } ?: throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        if (payload["profile_id"]?.asString() != profileId || payload["run_id"]?.asString() != runId ||
            payload["sequence"]?.asLong() != head.sequence || payload["issued_at"]?.asString() != head.issuedAt.toString() ||
            payload["expires_at"]?.asString() != head.expiresAt.toString() || payload["previous_digest"]?.asString() != head.previousDigest
        ) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
    }
}

class PairSnapshotChain(
    private val profileId: String,
    private val runId: String,
    private val persistence: SnapshotPersistence,
    private val clock: Clock,
    private val headVerifier: SnapshotHeadVerifier,
) {
    // Every persisted head is verified before this replica serves it, including on cold start:
    // shared persistence is not trusted to hold only heads this deployment signed.
    private var heads: List<PairSnapshotHead> = recover(persistence.load()).onEach(headVerifier::verify)

    @Synchronized fun nextSequence(): Long = heads.size.toLong()
    @Synchronized fun currentOrNull(): PairSnapshotHead? = heads.lastOrNull()?.copied()

    @Synchronized fun current(): PairSnapshotHead {
        val head = heads.lastOrNull() ?: throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        if (clock.instant() >= head.expiresAt || head.compact.bytes().size > 262_144) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        return head.copied()
    }

    @Synchronized fun compareAndSwap(expectedPriorDigest: String?, next: PairSnapshotHead): Boolean {
        val actual = heads.lastOrNull()?.compact?.bytes()?.let(::sha256Hex)
        if (actual != expectedPriorDigest || next.sequence != heads.size.toLong() || next.previousDigest != (actual ?: "0".repeat(64))) return false
        if (!persistence.compareAndSwap(expectedPriorDigest, next)) {
            // Another replica won the publication race (or the write failed). Converge on the
            // durable winner immediately instead of serving a stale head and re-contending.
            resyncAfterConflict()
            return false
        }
        heads = heads + next.copied()
        return true
    }

    /**
     * Reloads the durable chain and adopts it only when it is a verified extension of the
     * locally served prefix. A fork or an unverifiable new head fails closed with
     * CHAIN_INVALID and leaves the previously verified chain in place.
     *
     * @return true when a newer durable head was adopted.
     */
    @Synchronized fun resync(): Boolean {
        val reloaded = recover(persistence.load())
        if (reloaded.size < heads.size ||
            heads.indices.any { !heads[it].compact.bytes().contentEquals(reloaded[it].compact.bytes()) }
        ) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        if (reloaded.size == heads.size) return false
        reloaded.drop(heads.size).forEach(headVerifier::verify)
        heads = reloaded
        return true
    }

    private fun resyncAfterConflict() {
        try {
            resync()
        } catch (failure: StatusRefusal) {
            throw failure
        } catch (_: Exception) {
            // Transient persistence failure: keep the verified local chain; the next attempt retries.
        }
    }

    @Synchronized fun chainPage(first: Long, target: Long): ObjectNode {
        if (first < 0 || target < first || target >= heads.size) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        val targetHead = heads[target.toInt()]
        val page = JSON.createObjectNode().put("schema_version", 1).put("artifact_id", "STATUS_PID_PAIR_SNAPSHOT")
            .put("profile_id", profileId).put("run_id", runId).put("first_sequence", first).put("last_sequence", first)
            .put("target_head_sequence", target).put("target_head_digest", sha256Hex(targetHead.compact.bytes()))
            .put("has_more", first < target).set("objects", JSON.createArrayNode())
        val objects = page["objects"] as ArrayNode
        val baseBytes = Jcs.encode(page).size
        val initialLastSeqLen = first.toString().length
        val initialHasMoreLen = if (first < target) 4 else 5
        var objectsBytes = 0
        for (sequence in first..minOf(target, first + 119)) {
            val compact = heads[sequence.toInt()].compact.bytes()
            if (compact.size > 262_144) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
            val entry = compact.toString(Charsets.US_ASCII)
            val entryBytes = JSON.writeValueAsBytes(entry).size
            val commaBytes = if (objects.isEmpty) 0 else 1
            val seqDelta = sequence.toString().length - initialLastSeqLen
            val hasMoreDelta = (if (sequence < target) 4 else 5) - initialHasMoreLen
            val projectedSize = baseBytes + objectsBytes + commaBytes + entryBytes + seqDelta + hasMoreDelta
            if (projectedSize > MAX_CHAIN_PAGE_BYTES) {
                if (objects.isEmpty) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
                page.put("last_sequence", sequence - 1).put("has_more", true)
                break
            }
            objects.add(entry)
            objectsBytes += commaBytes + entryBytes
            page.put("last_sequence", sequence).put("has_more", sequence < target)
        }
        while (Jcs.encode(page).size > MAX_CHAIN_PAGE_BYTES) {
            objects.remove(objects.size() - 1)
            if (objects.isEmpty) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
            page.put("last_sequence", first + objects.size() - 1).put("has_more", true)
        }
        return page
    }

    private companion object {
        const val MAX_CHAIN_PAGE_BYTES = 33_554_432
    }

    fun heartbeatDue(): Boolean = synchronized(this) {
        heads.lastOrNull()?.issuedAt?.plus(Duration.ofMinutes(15))?.let { !clock.instant().isBefore(it) } ?: false
    }

    private fun recover(stored: List<PairSnapshotHead>): List<PairSnapshotHead> {
        var previous: String? = null
        stored.forEachIndexed { index, head ->
            if (head.sequence != index.toLong() || head.previousDigest != (previous ?: "0".repeat(64)) ||
                head.expiresAt != head.issuedAt.plus(Duration.ofHours(24))
            ) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
            previous = sha256Hex(head.compact.bytes())
        }
        return stored.map(PairSnapshotHead::copied)
    }
}

private fun PairSnapshotHead.copied() = copy(compact = ExactBytes(compact.bytes()))
