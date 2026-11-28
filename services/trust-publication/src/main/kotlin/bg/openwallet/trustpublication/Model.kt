package bg.openwallet.trustpublication

import java.time.Instant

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

interface ChainPersistence {
    fun load(namespace: ProjectionNamespace): PersistedChain?
    fun compareAndSwap(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expected: PersistedChain?,
        next: PersistedChain,
    ): Boolean
}

class InMemoryChainPersistence : ChainPersistence {
    private val states = mutableMapOf<ProjectionNamespace, PersistedChain>()

    @Synchronized override fun load(namespace: ProjectionNamespace): PersistedChain? = states[namespace]?.copied()

    @Synchronized override fun compareAndSwap(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expected: PersistedChain?,
        next: PersistedChain,
    ): Boolean {
        val current = states[namespace]
        val currentDigest = current?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
        if (current != expected || currentDigest != expectedPriorDigest) return false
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
