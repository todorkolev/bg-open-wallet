package bg.openwallet.statusservice

import java.time.Instant

const val STATUS_ENTRY_COUNT = 16_384
const val STATUS_DECOY_COUNT = 4_096
const val STATUS_ALLOCATABLE_COUNT = 12_288
const val STATUS_ROLLOVER_ASSIGNMENTS = 9_216
const val STATUS_TTL_SECONDS = 900L
const val STATUS_EXPIRY_SECONDS = 2_678_400L

enum class StatusListType(val bits: Int, val logicalSigner: String) {
    WIA_CLIENT_STATUS(1, "wia-status-signer"),
    KA_KEY_STORAGE_STATUS(1, "ka-status-signer"),
    PID_MDOC(2, "pid-status-signer"),
    PID_SD_JWT_VC(2, "pid-status-signer"),
    PROOF_OF_AGE_MDOC(1, "poa-status-signer"),
    GENERIC_MEMBERSHIP_SD_JWT_VC(2, "membership-status-signer"),
}

enum class IndexState { RESERVED_DECOY, UNUSED_ALLOCATABLE, ASSIGNED }
enum class StatusCode(val code: Int) { VALID(0), INVALID(1), SUSPENDED(2) }
enum class UpstreamState { VALID, INVALID, UNVERIFIABLE }

enum class RefusalCode {
    INVALID_WIRE,
    AUTHORITY_UNAVAILABLE,
    SIGNER_UNAVAILABLE,
    DECOY_REFERENCE,
    ALLOCATION_SEALED,
    ALLOCATION_EXHAUSTED,
    SNAPSHOT_INCOMPLETE,
    SNAPSHOT_EPOCH_MISMATCH,
    SNAPSHOT_CAS_CONFLICT,
    CHAIN_INVALID,
    ASSOCIATION_PARTIAL,
    ASSOCIATION_CONFLICT,
    OUTBOX_COMMIT_INVALID,
    LIFECYCLE_DEADLINE_MISSED,
    RETIREMENT_INVALID,
    TEARDOWN_SEALED,
    TOMBSTONE_COVERAGE,
    CRL_UNAVAILABLE,
    CRL_STALE,
}

class StatusRefusal(val code: RefusalCode, cause: Throwable? = null) : RuntimeException(code.name, cause)

class ExactBytes(bytes: ByteArray) {
    private val stored = bytes.copyOf()
    fun bytes(): ByteArray = stored.copyOf()
    override fun equals(other: Any?): Boolean = other is ExactBytes && stored.contentEquals(other.stored)
    override fun hashCode(): Int = stored.contentHashCode()
}

data class FinalListLayout(
    val assignedIndices: Set<Int>,
    val decoyInvalidIndices: Set<Int>,
    val decoySuspendedIndices: Set<Int> = emptySet(),
)

data class StatusReference(val listUri: String, val statusIndex: Int)
data class PublishedStatusList(
    val type: StatusListType,
    val uri: String,
    val epoch: Long?,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val compact: ExactBytes,
    val layout: FinalListLayout? = null,
)

data class SnapshotListRow(val uri: String, val compactJwsSha256: String)
data class PairSnapshotHead(
    val sequence: Long,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val previousDigest: String,
    val compact: ExactBytes,
)

data class PoaStatusReference(
    val credentialOrdinal: Int,
    val listUri: String,
    val statusIndex: Int,
    val credentialValidUntil: Instant,
)

/** Identity-domain values are absent by construction: only status coordinates can be represented. */
data class LifecycleAssociation(
    val profileId: String,
    val runId: String,
    val associationId: String,
    val wia: StatusReference,
    val wiaStatusExp: Instant,
    val ka: StatusReference,
    val kaStatusExp: Instant,
    val poa: List<PoaStatusReference>,
    val createdAt: Instant,
    val expiresAt: Instant,
)

data class CascadeResult(val associationId: String, val invalidated: List<StatusReference>, val newlyCommitted: Boolean)
@ConsistentCopyVisibility
data class DurableCascadeCommit internal constructor(
    val associationId: String,
    val invalidated: List<StatusReference>,
    val committedAt: Instant,
)
class StatusLifecycleAcknowledgement internal constructor(
    val receiptId: String,
    val commandId: String,
    val kind: String,
    val subject: String,
    val observedAt: Instant,
    mac: ByteArray,
) {
    private val storedMac = mac.copyOf()
    val mac: ByteArray get() = storedMac.copyOf()
}
data class DueAssociation(
    val association: LifecycleAssociation,
    val deadline: Instant,
    /** Transient UNVERIFIABLE reads since the last verified check; drives the retry backoff. */
    val consecutiveFailures: Int = 0,
)

data class SigningInterval(val logicalKeyId: String, val notBefore: Instant, val notAfter: Instant)
data class TombstoneCoverage(
    val rootNotBefore: Instant,
    val rootNotAfter: Instant,
    val leafNotBefore: Instant,
    val leafNotAfter: Instant,
    val keyNotBefore: Instant,
    val keyNotAfter: Instant,
    val iat: Instant,
    val exp: Instant,
)

data class FinalTombstone(
    val teardown: Instant,
    val expiresAt: Instant,
    val signerKeyIds: List<String>,
    val statusObjects: Map<String, ExactBytes>,
    val finalPidSnapshot: ExactBytes,
)

data class FinalEpoch(val sequence: Long, val previousDigest: String)
