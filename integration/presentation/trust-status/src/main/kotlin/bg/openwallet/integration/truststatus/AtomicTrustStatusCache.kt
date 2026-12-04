package bg.openwallet.integration.truststatus

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.statusservice.PairSnapshotHead
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.trustpublication.ProjectionHead
import bg.openwallet.trustpublication.TrustedTimeState
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.util.Base64

enum class CacheRejectionReason {
    PARTIAL,
    MIXED_EPOCH,
    CROSS_RUN,
    ROLLBACK,
    FORK,
    INVALID_WIRE,
    STALE,
}

class CacheRejected(val reason: CacheRejectionReason) : RuntimeException(reason.name)

data class CandidateStatusList(
    val type: StatusListType,
    val uri: String,
    private val compactBytes: ByteArray,
) {
    val compact: ByteArray get() = compactBytes.copyOf()
}

data class TrustStatusCandidate(
    val profileId: String,
    val runId: String,
    val trustHead: ProjectionHead,
    val trustedTimeHead: ProjectionHead,
    val trustedTimeSeed: TrustedTimeState,
    val pidSnapshotHead: PairSnapshotHead,
    val pidMdocLists: List<CandidateStatusList>,
    val pidSdJwtVcLists: List<CandidateStatusList>,
    val additionalFinalStatusLists: List<CandidateStatusList> = emptyList(),
)

class TrustStatusCacheSnapshot internal constructor(
    val profileId: String,
    val runId: String,
    val trustSequence: Long,
    trustCompact: ByteArray,
    val trustedTimeSequence: Long,
    trustedTimeCompact: ByteArray,
    val trustedTimeSeed: TrustedTimeState,
    val pidSnapshotSequence: Long,
    pidSnapshotCompact: ByteArray,
    pidMdoc: Map<String, ByteArray>,
    pidSdJwtVc: Map<String, ByteArray>,
    val expiresAt: Instant,
    additionalFinal: Map<StatusListType, Map<String, ByteArray>> = emptyMap(),
) {
    private val trustBytes = trustCompact.copyOf()
    private val timeBytes = trustedTimeCompact.copyOf()
    private val pidBytes = pidSnapshotCompact.copyOf()
    private val mdocBytes = pidMdoc.mapValues { it.value.copyOf() }
    private val sdBytes = pidSdJwtVc.mapValues { it.value.copyOf() }
    private val additionalFinalBytes: Map<StatusListType, Map<String, ByteArray>> =
        additionalFinal.mapValues { (_, lists) -> lists.mapValues { it.value.copyOf() } }

    fun trustCompact(): ByteArray = trustBytes.copyOf()
    fun trustedTimeCompact(): ByteArray = timeBytes.copyOf()
    fun pidSnapshotCompact(): ByteArray = pidBytes.copyOf()
    fun pidMdocLists(): Map<String, ByteArray> = mdocBytes.mapValues { it.value.copyOf() }
    fun pidSdJwtVcLists(): Map<String, ByteArray> = sdBytes.mapValues { it.value.copyOf() }
    fun additionalFinalStatusLists(): Map<StatusListType, Map<String, ByteArray>> =
        additionalFinalBytes.mapValues { (_, lists) -> lists.mapValues { it.value.copyOf() } }
    fun wiaStatusLists(): Map<String, ByteArray> =
        additionalFinalBytes[StatusListType.WIA_CLIENT_STATUS]?.mapValues { it.value.copyOf() }.orEmpty()
    fun kaStatusLists(): Map<String, ByteArray> =
        additionalFinalBytes[StatusListType.KA_KEY_STORAGE_STATUS]?.mapValues { it.value.copyOf() }.orEmpty()
    fun poaStatusLists(): Map<String, ByteArray> =
        additionalFinalBytes[StatusListType.PROOF_OF_AGE_MDOC]?.mapValues { it.value.copyOf() }.orEmpty()
}

/**
 * Final atomic commit point after the real chain, time and status consumers have
 * independently authenticated their inputs. No field from a candidate aliases
 * committed cache storage.
 */
class AtomicTrustStatusCache(
    private val profileId: String,
    private val runId: String,
    private val clock: Clock,
) {
    private var accepted: TrustStatusCacheSnapshot? = null

    @Synchronized fun current(): TrustStatusCacheSnapshot? = accepted?.takeIf { clock.instant() < it.expiresAt }

    @Synchronized fun commit(candidate: TrustStatusCandidate): TrustStatusCacheSnapshot {
        val prior = accepted
        try {
            if (candidate.profileId != profileId || candidate.runId != runId) reject(CacheRejectionReason.CROSS_RUN)
            val trust = payload(candidate.trustHead.compact.bytes())
            val time = payload(candidate.trustedTimeHead.compact.bytes())
            val pid = payload(candidate.pidSnapshotHead.compact.bytes())
            requireNamespace(trust)
            requireNamespace(time)
            requireNamespace(pid)
            requireHead(trust, candidate.trustHead.sequence, candidate.trustHead.issuedAt, candidate.trustHead.expiresAt)
            requireHead(time, candidate.trustedTimeHead.sequence, candidate.trustedTimeHead.issuedAt, candidate.trustedTimeHead.expiresAt)
            requireHead(pid, candidate.pidSnapshotHead.sequence, candidate.pidSnapshotHead.issuedAt, candidate.pidSnapshotHead.expiresAt)
            val now = clock.instant()
            if (now >= candidate.trustHead.expiresAt || now >= candidate.trustedTimeHead.expiresAt ||
                now >= candidate.pidSnapshotHead.expiresAt
            ) reject(CacheRejectionReason.STALE)
            if (candidate.trustedTimeSeed.anchorSequence != candidate.trustedTimeHead.sequence ||
                candidate.trustedTimeSeed.anchorDigest != sha256(candidate.trustedTimeHead.compact.bytes())
            ) reject(CacheRejectionReason.FORK)
            val (mdoc, mdocExpiry) = verifyLists(candidate.pidMdocLists, StatusListType.PID_MDOC, candidate.pidSnapshotHead.sequence, now)
            val (sd, sdExpiry) = verifyLists(candidate.pidSdJwtVcLists, StatusListType.PID_SD_JWT_VC, candidate.pidSnapshotHead.sequence, now)
            if (mdoc.isEmpty() || sd.isEmpty()) reject(CacheRejectionReason.PARTIAL)
            val expectedMdoc = snapshotRows(pid["pid_mdoc_lists"])
            val expectedSd = snapshotRows(pid["pid_sd_jwt_vc_lists"])
            if (expectedMdoc != mdoc.mapValues { sha256(it.value) } || expectedSd != sd.mapValues { sha256(it.value) }) {
                reject(CacheRejectionReason.PARTIAL)
            }
            val additionalFinal = verifyFinalPublication(trust["payload"]?.get("final_teardown_publication"), candidate)
            val snapshotExpiresAt = listOfNotNull(
                candidate.trustHead.expiresAt,
                candidate.trustedTimeHead.expiresAt,
                candidate.pidSnapshotHead.expiresAt,
                mdocExpiry,
                sdExpiry,
            ).min()
            prior?.let {
                rejectRollbackOrFork(it.trustSequence, it.trustCompact(), candidate.trustHead.sequence, candidate.trustHead.compact.bytes())
                rejectRollbackOrFork(
                    it.trustedTimeSequence, it.trustedTimeCompact(), candidate.trustedTimeHead.sequence,
                    candidate.trustedTimeHead.compact.bytes(),
                )
                rejectRollbackOrFork(
                    it.pidSnapshotSequence, it.pidSnapshotCompact(), candidate.pidSnapshotHead.sequence,
                    candidate.pidSnapshotHead.compact.bytes(),
                )
            }
            val next = TrustStatusCacheSnapshot(
                profileId, runId, candidate.trustHead.sequence, candidate.trustHead.compact.bytes(),
                candidate.trustedTimeHead.sequence, candidate.trustedTimeHead.compact.bytes(), candidate.trustedTimeSeed.copy(),
                candidate.pidSnapshotHead.sequence, candidate.pidSnapshotHead.compact.bytes(), mdoc, sd,
                snapshotExpiresAt, additionalFinal,
            )
            accepted = next
            return next
        } catch (failure: CacheRejected) {
            accepted = prior
            throw failure
        } catch (failure: Exception) {
            accepted = prior
            throw CacheRejected(CacheRejectionReason.INVALID_WIRE)
        }
    }

    private fun verifyFinalPublication(
        final: JsonNode?,
        candidate: TrustStatusCandidate,
    ): Map<StatusListType, Map<String, ByteArray>> {
        if (final?.isString == true && final.asString() == "NONE") {
            if (candidate.additionalFinalStatusLists.isNotEmpty()) reject(CacheRejectionReason.INVALID_WIRE)
            return emptyMap()
        }
        if (final == null || !final.isObject || final.propertyNames().toSet() != setOf(
                "teardown_at", "final_status_list_digests", "final_pid_status_snapshot_digest", "final_trusted_time_anchor_digest",
            )
        ) reject(CacheRejectionReason.INVALID_WIRE)
        val issuedAt = candidate.trustHead.issuedAt
        val expiresAt = candidate.trustHead.expiresAt
        if (final.text("teardown_at") != issuedAt.toString() || candidate.trustedTimeHead.issuedAt != issuedAt ||
            candidate.pidSnapshotHead.issuedAt != issuedAt || candidate.trustedTimeHead.expiresAt != expiresAt ||
            candidate.pidSnapshotHead.expiresAt != expiresAt
        ) reject(CacheRejectionReason.MIXED_EPOCH)
        if (final.text("final_pid_status_snapshot_digest") != sha256(candidate.pidSnapshotHead.compact.bytes()) ||
            final.text("final_trusted_time_anchor_digest") != sha256(candidate.trustedTimeHead.compact.bytes())
        ) reject(CacheRejectionReason.PARTIAL)

        val signedRows = final["final_status_list_digests"]
        if (signedRows == null || !signedRows.isArray) reject(CacheRejectionReason.INVALID_WIRE)
        val expected = signedRows.asSequence().map { row ->
            if (!row.isObject || row.propertyNames().toSet() != setOf("status_type", "list_uri", "compact_jwt_sha256")) {
                reject(CacheRejectionReason.INVALID_WIRE)
            }
            FinalStatusListDigest(row.text("status_type"), row.text("list_uri"), row.text("compact_jwt_sha256"))
        }.toList()
        FinalStatusListDigest.requireComplete(expected, runId)
        if (candidate.additionalFinalStatusLists.any { it.type == StatusListType.PID_MDOC || it.type == StatusListType.PID_SD_JWT_VC }) {
            reject(CacheRejectionReason.MIXED_EPOCH)
        }
        val retainedAdditional = linkedMapOf<StatusListType, LinkedHashMap<String, ByteArray>>()
        val actual = (candidate.pidMdocLists + candidate.pidSdJwtVcLists + candidate.additionalFinalStatusLists).map { list ->
            val wire = list.compact
            val body = payload(wire)
            requireNamespace(body)
            if (body.text("sub") != list.uri || body.long("iat") != issuedAt.epochSecond || body.long("exp") != expiresAt.epochSecond) {
                reject(CacheRejectionReason.MIXED_EPOCH)
            }
            if (list.type != StatusListType.PID_MDOC && list.type != StatusListType.PID_SD_JWT_VC) {
                val perType = retainedAdditional.computeIfAbsent(list.type) { linkedMapOf() }
                if (perType.put(list.uri, wire.copyOf()) != null) reject(CacheRejectionReason.MIXED_EPOCH)
            }
            FinalStatusListDigest(list.type.name, list.uri, sha256(wire))
        }.sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))
        if (expected != actual) reject(CacheRejectionReason.PARTIAL)
        return retainedAdditional.mapValues { (_, rows) -> rows.toSortedMap() }
    }

    private fun verifyLists(
        lists: List<CandidateStatusList>,
        expectedType: StatusListType,
        expectedEpoch: Long,
        now: Instant,
    ): Pair<Map<String, ByteArray>, Instant?> {
        if (lists.any { it.type != expectedType } || lists.map(CandidateStatusList::uri).distinct().size != lists.size) {
            reject(CacheRejectionReason.MIXED_EPOCH)
        }
        val expectedLane = when (expectedType) {
            StatusListType.PID_MDOC -> "pid-mdoc"
            StatusListType.PID_SD_JWT_VC -> "pid-sd-jwt"
            else -> reject(CacheRejectionReason.INVALID_WIRE)
        }
        var earliestExpiry: Instant? = null
        val verified = lists.sortedBy(CandidateStatusList::uri).associate { list ->
            if (!isCanonicalPidLaneUri(expectedLane, runId, list.uri)) reject(CacheRejectionReason.INVALID_WIRE)
            val raw = list.compact
            val body = payload(raw)
            requireNamespace(body)
            if (body.text("sub") != list.uri || body.long("pid_status_epoch") != expectedEpoch) {
                reject(CacheRejectionReason.MIXED_EPOCH)
            }
            val exp = Instant.ofEpochSecond(body.long("exp"))
            if (exp <= now) reject(CacheRejectionReason.STALE)
            earliestExpiry = if (earliestExpiry == null || exp < earliestExpiry) exp else earliestExpiry
            list.uri to raw.copyOf()
        }
        return verified to earliestExpiry
    }

    private fun isCanonicalPidLaneUri(lane: String, runId: String, uri: String): Boolean {
        val prefix = "https://status.bg-open-wallet.test/$lane/v1/$runId/"
        if (!uri.startsWith(prefix)) return false
        val id = uri.substring(prefix.length)
        return id.matches(CANONICAL_LIST_ID) && id != "." && id != ".."
    }

    private fun snapshotRows(node: JsonNode?): Map<String, String> {
        if (node == null || !node.isArray || node.isEmpty) reject(CacheRejectionReason.PARTIAL)
        val rows = linkedMapOf<String, String>()
        node.forEach { row ->
            if (!row.isObject || row.propertyNames().asSequence().toSet() != setOf("uri", "compact_jws_sha256")) {
                reject(CacheRejectionReason.INVALID_WIRE)
            }
            val uri = row.text("uri")
            if (rows.put(uri, row.text("compact_jws_sha256")) != null) reject(CacheRejectionReason.PARTIAL)
        }
        if (rows.keys.toList() != rows.keys.sorted()) reject(CacheRejectionReason.INVALID_WIRE)
        return rows
    }

    private fun requireNamespace(payload: JsonNode) {
        if (payload.text("profile_id") != profileId || payload.text("run_id") != runId) reject(CacheRejectionReason.CROSS_RUN)
    }

    private fun requireHead(payload: JsonNode, sequence: Long, issuedAt: Instant, expiresAt: Instant) {
        if (payload.long("sequence") != sequence || payload.text("issued_at") != issuedAt.toString() ||
            payload.text("expires_at") != expiresAt.toString()
        ) reject(CacheRejectionReason.INVALID_WIRE)
    }

    private fun rejectRollbackOrFork(priorSequence: Long, priorBytes: ByteArray, sequence: Long, bytes: ByteArray) {
        if (sequence < priorSequence) reject(CacheRejectionReason.ROLLBACK)
        if (sequence == priorSequence && !bytes.contentEquals(priorBytes)) reject(CacheRejectionReason.FORK)
    }

    private fun payload(compact: ByteArray): JsonNode {
        val parts = compact.toString(StandardCharsets.US_ASCII).split('.')
        if (parts.size != 3) reject(CacheRejectionReason.INVALID_WIRE)
        val raw = runCatching { Base64.getUrlDecoder().decode(parts[1]) }.getOrElse { reject(CacheRejectionReason.INVALID_WIRE) }
        return runCatching { JSON.readTree(raw) }.getOrElse { reject(CacheRejectionReason.INVALID_WIRE) }
    }

    private fun JsonNode.text(name: String): String = this[name]?.takeIf(JsonNode::isString)?.asString()
        ?: reject(CacheRejectionReason.INVALID_WIRE)
    private fun JsonNode.long(name: String): Long = this[name]?.takeIf(JsonNode::isIntegralNumber)?.asLong()
        ?: reject(CacheRejectionReason.INVALID_WIRE)
    private fun reject(reason: CacheRejectionReason): Nothing = throw CacheRejected(reason)

    private companion object {
        val JSON = ObjectMapper()
        val CANONICAL_LIST_ID = Regex("[A-Za-z0-9._~-]+")
        fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}

object CacheGeometry {
    const val ENTRIES_PER_LIST = 16_384
    const val DECOY_ENTRIES = 4_096
    const val ALLOCATABLE_ENTRIES = 12_288
    const val ROLLOVER_ASSIGNMENTS = 9_216
}
