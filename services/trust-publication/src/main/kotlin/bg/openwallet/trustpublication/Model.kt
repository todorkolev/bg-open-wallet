package bg.openwallet.trustpublication

import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit

/** Chain timestamps are canonical UTC seconds: every boundary compares the clock's current second. */
internal fun Clock.nowSecond(): Instant = instant().truncatedTo(ChronoUnit.SECONDS)

enum class RetrievalRestriction { CREDENTIALS, COOKIES, QUERY, FRAGMENT, REDIRECT, BUSINESS_IDENTIFIER }

enum class RefusalCode {
    WRONG_BODY,
    WRONG_METHOD,
    WRONG_CONTENT_TYPE,
    WRONG_ACCEPT,
    WRONG_ORIGIN,
    REQUEST_CREDENTIALS_PROHIBITED,
    WRONG_RUN,
    BOOTSTRAP_INVALID,
    SIGNER_UNAVAILABLE,
    RECOVERY_CHAIN_INVALID,
    REFRESH_REPLAY,
    REFRESH_CAPACITY,
    REFRESH_WRONG_CHALLENGE,
    REFRESH_WRONG_HEAD,
    REFRESH_WRONG_SIGNER,
    REFRESH_ROLLBACK,
    REFRESH_FORK,
    REFRESH_CHAIN_BREAK,
    REFRESH_SKEW,
    REFRESH_RTT,
    REFRESH_EXPIRED,
    REFRESH_REBOOT,
    REFRESH_STALE,
    ROUTE_ABSENT,
    FINALIZED,
}

class TrustRefusal(val code: RefusalCode, cause: Throwable? = null) : RuntimeException(code.name, cause)

data class RunContext(
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
)

class ExactBytes(bytes: ByteArray) {
    private val stored = bytes.copyOf()
    fun bytes(): ByteArray = stored.copyOf()
    override fun equals(other: Any?): Boolean = other is ExactBytes && stored.contentEquals(other.stored)
    override fun hashCode(): Int = stored.contentHashCode()
}

data class ProjectionNamespace(val artifactId: String, val profileId: String, val runId: String)

data class ProjectionHead(
    val sequence: Long,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val compact: ExactBytes,
    val decisionPayload: ExactBytes?,
    val signerKeyVersionId: String,
)

data class PersistedChain(val objects: List<ExactBytes>, val finalized: Boolean = false)

data class PendingChainLink(val signingInput: ExactBytes, val previousDigest: String)

data class MissedTeardownFinding(
    val plannedTeardown: Instant,
    val recordedAt: Instant,
    val reason: String,
)

interface ChainPersistence {
    fun load(namespace: ProjectionNamespace): PersistedChain?
    fun pending(namespace: ProjectionNamespace): PendingChainLink?
    fun prepare(namespace: ProjectionNamespace, link: PendingChainLink): Boolean
    fun clearPending(namespace: ProjectionNamespace, link: PendingChainLink)
    fun earlyShutdownAt(namespace: ProjectionNamespace): Instant? = null
    fun recordEarlyShutdown(namespace: ProjectionNamespace, at: Instant): Unit = throw TrustRefusal(RefusalCode.FINALIZED)
    fun preparedFinal(namespace: ProjectionNamespace): ExactBytes? = null
    fun storePreparedFinal(namespace: ProjectionNamespace, expectedPriorDigest: String, compact: ExactBytes): Boolean =
        throw TrustRefusal(RefusalCode.FINALIZED)
    fun acknowledgedTimeDigest(namespace: ProjectionNamespace): String? = null
    fun recordAcknowledgedTimeDigest(namespace: ProjectionNamespace, digest: String) {}
    fun missedTeardownFinding(namespace: ProjectionNamespace): MissedTeardownFinding? = null
    fun recordMissedTeardownFinding(namespace: ProjectionNamespace, finding: MissedTeardownFinding) {}

    fun compareAndSwap(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expected: PersistedChain?,
        next: PersistedChain,
        beforeCommit: () -> Unit = {},
    ): Boolean
}

class InMemoryChainPersistence : ChainPersistence {
    private val states = mutableMapOf<ProjectionNamespace, PersistedChain>()
    private val prepared = mutableMapOf<ProjectionNamespace, PendingChainLink>()

    private val earlyShutdown = mutableMapOf<ProjectionNamespace, Instant>()
    private val finalObjects = mutableMapOf<ProjectionNamespace, ExactBytes>()
    private val acknowledgedTime = mutableMapOf<ProjectionNamespace, String>()
    private val missedTeardowns = mutableMapOf<ProjectionNamespace, MissedTeardownFinding>()

    @Synchronized override fun earlyShutdownAt(namespace: ProjectionNamespace): Instant? = earlyShutdown[namespace]

    @Synchronized override fun recordEarlyShutdown(namespace: ProjectionNamespace, at: Instant) {
        if (earlyShutdown.putIfAbsent(namespace, at)?.let { it != at } == true) throw TrustRefusal(RefusalCode.FINALIZED)
    }

    @Synchronized override fun preparedFinal(namespace: ProjectionNamespace): ExactBytes? = finalObjects[namespace]

    @Synchronized override fun storePreparedFinal(namespace: ProjectionNamespace, expectedPriorDigest: String,
        compact: ExactBytes): Boolean {
        val state = states[namespace] ?: return false
        if (state.finalized || sha256Hex(state.objects.last().bytes()) != expectedPriorDigest) return false
        return finalObjects.putIfAbsent(namespace, compact)?.let { it == compact } ?: true
    }

    @Synchronized override fun acknowledgedTimeDigest(namespace: ProjectionNamespace): String? = acknowledgedTime[namespace]

    @Synchronized override fun recordAcknowledgedTimeDigest(namespace: ProjectionNamespace, digest: String) {
        acknowledgedTime[namespace] = digest
    }

    @Synchronized override fun missedTeardownFinding(namespace: ProjectionNamespace): MissedTeardownFinding? =
        missedTeardowns[namespace]

    @Synchronized override fun recordMissedTeardownFinding(namespace: ProjectionNamespace, finding: MissedTeardownFinding) {
        missedTeardowns.putIfAbsent(namespace, finding)
    }

    @Synchronized override fun pending(namespace: ProjectionNamespace): PendingChainLink? = prepared[namespace]

    @Synchronized override fun prepare(namespace: ProjectionNamespace, link: PendingChainLink): Boolean {
        val state = states[namespace]
        if (state?.finalized == true || (state?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
                ?: "0".repeat(64)) != link.previousDigest || prepared[namespace]?.let { it != link } == true) return false
        prepared[namespace] = link
        return true
    }

    @Synchronized override fun clearPending(namespace: ProjectionNamespace, link: PendingChainLink) {
        prepared.remove(namespace, link)
    }

    @Synchronized override fun load(namespace: ProjectionNamespace): PersistedChain? = states[namespace]?.copied()

    @Synchronized override fun compareAndSwap(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expected: PersistedChain?,
        next: PersistedChain,
        beforeCommit: () -> Unit,
    ): Boolean {
        val current = states[namespace]
        val currentDigest = current?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
        if (current != expected || currentDigest != expectedPriorDigest) return false
        beforeCommit()
        states[namespace] = next.copied()
        return true
    }

    private fun PersistedChain.copied() = PersistedChain(objects.map { ExactBytes(it.bytes()) }, finalized)
}

data class VerifiedBootstrap(
    val context: RunContext,
    val compactDigest: String,
    val payload: ExactBytes,
    val trustRoots: ExactBytes,
    val keyHistory: ExactBytes,
    val genesisDigests: Map<String, String>,
    val initialProjectionSignerKeyVersionId: String,
)

data class TrustedTimeState(
    val signedUtc: Instant,
    val monotonicReadingNanos: Long,
    val anchorSequence: Long,
    val anchorDigest: String,
)
