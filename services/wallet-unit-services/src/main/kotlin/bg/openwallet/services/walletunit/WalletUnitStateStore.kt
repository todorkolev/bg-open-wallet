package bg.openwallet.services.walletunit

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Audit entry content supplied by the lifecycle service; the store assigns the monotonic sequence number. */
data class LifecycleAuditDraft(
    val walletUnitId: String,
    val fromState: WalletUnitState?,
    val toState: WalletUnitState,
    val action: String,
    val actorId: String,
    val reason: String?,
    val timestamp: Instant,
)

/**
 * The complete result of one unit-level transition, applied by the store in a single critical section:
 * the new record, its audit drafts, optional key/attestation-leaf fingerprints that must never have been
 * seen before (checked and claimed atomically), and the value returned to the caller.
 */
class WalletUnitWrite<out T>(
    val record: WalletUnitRecord,
    val audit: List<LifecycleAuditDraft>,
    val result: T,
    val claimedKeyFingerprint: String? = null,
    val claimedAttestationLeafFingerprint: String? = null,
)

/** Chooses a free status-list index; [isAllocated] reflects the store's committed allocations. */
fun interface StatusIndexAllocator {
    fun allocate(isAllocated: (Int) -> Boolean, allocatedCount: Int): Int
}

/** A consumed rotation challenge together with the unit snapshot it was redeemed against. */
class RotationChallengeRedemption(
    val challenge: KeyRotationChallenge,
    val unit: WalletUnitRecord,
)

enum class ActorNonceRecordResult {
    RECORDED,
    REPLAYED,
    CAPACITY_EXHAUSTED,
}

/**
 * Operation-level persistence contract for the wallet unit lifecycle service.
 *
 * Every method is one atomic transaction: its checks and mutations happen inside a single critical
 * section, so a challenge can be consumed at most once and fingerprint/status-index claims can never
 * race. Callback parameters (guards, allocators, transitions) run inside that critical section and must
 * not call back into the store. A failed operation leaves the committed state unchanged. Callers never
 * receive mutable views of the store's internals.
 */
interface WalletUnitStateStore {
    /**
     * Prunes expired registration challenges, then stores [challenge] bound to [requesterBinding] unless
     * the global ([maxOutstanding]) or per-requester ([maxPerRequester]) bound is reached. Live challenges
     * are never evicted; exhaustion raises [ChallengeCapacityExceededException].
     */
    fun reserveRegistrationChallenge(
        challenge: RegistrationChallenge,
        requesterBinding: String,
        now: Instant,
        maxOutstanding: Int,
        maxPerRequester: Int,
    )

    /**
     * Single-use redemption of a registration challenge. A requester-binding mismatch is rejected without
     * consuming the challenge (so a third party cannot burn it); otherwise the challenge is removed even if
     * it turns out to be outside its validity window. Raises [InvalidChallengeException] on any failure.
     */
    fun consumeRegistrationChallenge(challengeId: String, requesterBinding: String, now: Instant): RegistrationChallenge

    /**
     * Prunes expired rotation challenges and stores [challenge] after [unitGuard] accepts the bound unit,
     * enforcing the global and per-unit bounds without evicting live challenges.
     */
    fun reserveRotationChallenge(
        challenge: KeyRotationChallenge,
        now: Instant,
        maxOutstanding: Int,
        maxPerUnit: Int,
        unitGuard: (WalletUnitRecord) -> Unit,
    )

    /**
     * Single-use redemption of a rotation challenge bound to [walletUnitId] after [unitGuard] accepts the unit.
     * A challenge bound to another unit is rejected without being consumed.
     */
    fun consumeRotationChallenge(
        challengeId: String,
        walletUnitId: String,
        now: Instant,
        unitGuard: (WalletUnitRecord) -> Unit,
    ): RotationChallengeRedemption

    /**
     * Atomically allocates a status index, builds the new unit, rejects replayed key/attestation-leaf
     * fingerprints, and commits the unit, its fingerprints, its status index and its audit entries.
     */
    fun <T> registerUnit(
        allocator: StatusIndexAllocator,
        maxAuditEntries: Int,
        build: (statusListIndex: Int) -> WalletUnitWrite<T>,
    ): T

    /**
     * Atomically reads the current unit, applies [transition] and commits its write. A bounded store commits a
     * transition into `REVOKED` out of its reserved headroom.
     */
    fun <T> updateUnit(
        walletUnitId: String,
        maxAuditEntries: Int,
        transition: (WalletUnitRecord) -> WalletUnitWrite<T>,
    ): T

    /**
     * Prunes actor nonces issued before [pruneBefore], then records `actorId:nonceHex` unless it is a replay
     * or the live cache already holds [maxNonces] entries (live nonces are never evicted). [revocation] marks the
     * nonce of a revocation, which a bounded store must be able to commit out of its reserved headroom.
     */
    fun recordActorNonce(
        actorId: String,
        nonceHex: String,
        issuedAt: Instant,
        pruneBefore: Instant,
        maxNonces: Int,
        revocation: Boolean = false,
    ): ActorNonceRecordResult

    fun findUnit(walletUnitId: String): WalletUnitRecord?

    fun auditLog(walletUnitId: String): List<LifecycleAuditEntry>

    fun pendingRegistrationChallengeIds(): Set<String>

    fun pendingRotationChallengeIds(): Set<String>
}

/** Raised when a mutation would use capacity that durable state keeps for revocations; nothing was changed. */
class WalletUnitStateCapacityException(message: String) : WalletUnitLifecycleException(message)

/** Raised when durable wallet unit state cannot be loaded or trusted; the store refuses to start. */
class WalletUnitStateCorruptedException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

internal val REQUESTER_BINDING_PATTERN = Regex("^[A-Za-z0-9._~:@/+=-]{1,256}$")

/** Requester bindings are opaque identifiers (session id, DPoP/key thumbprint, device handle). */
fun requireValidRequesterBinding(requesterBinding: String) {
    require(REQUESTER_BINDING_PATTERN.matches(requesterBinding)) {
        "requesterBinding must be 1..256 characters of [A-Za-z0-9._~:@/+=-]"
    }
}

internal class PendingRegistrationChallenge(
    val challenge: RegistrationChallenge,
    val requesterBinding: String,
)

/** Plain state container shared by the in-memory and file stores. Elements are immutable values. */
internal class WalletUnitStateData {
    val units = LinkedHashMap<String, WalletUnitRecord>()
    val seenKeyFingerprints = LinkedHashSet<String>()
    val seenAttestationLeafFingerprints = LinkedHashSet<String>()
    val allocatedStatusIndices = LinkedHashSet<Int>()
    val registrationChallenges = LinkedHashMap<String, PendingRegistrationChallenge>()
    val rotationChallenges = LinkedHashMap<String, KeyRotationChallenge>()
    val seenActorNonces = LinkedHashMap<String, Instant>()
    val auditEntries = ArrayDeque<LifecycleAuditEntry>()
    var nextAuditSequence: Long = 1L

    fun copy(): WalletUnitStateData = WalletUnitStateData().also { next ->
        next.units.putAll(units)
        next.seenKeyFingerprints.addAll(seenKeyFingerprints)
        next.seenAttestationLeafFingerprints.addAll(seenAttestationLeafFingerprints)
        next.allocatedStatusIndices.addAll(allocatedStatusIndices)
        next.registrationChallenges.putAll(registrationChallenges)
        next.rotationChallenges.putAll(rotationChallenges)
        next.seenActorNonces.putAll(seenActorNonces)
        next.auditEntries.addAll(auditEntries)
        next.nextAuditSequence = nextAuditSequence
    }
}

/**
 * Implements every [WalletUnitStateStore] operation over [WalletUnitStateData] under one lock.
 *
 * Without [commit] the state is mutated in place: each operation performs all of its checks (including
 * caller callbacks) before its first mutation, so a thrown exception never leaves a partial write. With
 * [commit] every mutating operation works on a copy that is durably committed before it replaces the
 * live state, so a failed persist leaves both disk and memory at the previous version.
 */
internal class WalletUnitStateEngine(
    initial: WalletUnitStateData,
    private val commit: ((state: WalletUnitStateData, revocation: Boolean) -> Unit)? = null,
) : WalletUnitStateStore {
    private val lock = ReentrantLock()
    private var state: WalletUnitStateData = initial

    private fun <T> read(block: (WalletUnitStateData) -> T): T = lock.withLock { block(state) }

    private fun <T> mutate(revocation: () -> Boolean = { false }, block: (WalletUnitStateData) -> T): T = lock.withLock {
        val persist = commit
        if (persist == null) {
            block(state)
        } else {
            val working = state.copy()
            val result = block(working)
            persist(working, revocation())
            state = working
            result
        }
    }

    override fun reserveRegistrationChallenge(
        challenge: RegistrationChallenge,
        requesterBinding: String,
        now: Instant,
        maxOutstanding: Int,
        maxPerRequester: Int,
    ) {
        requireValidRequesterBinding(requesterBinding)
        require(maxOutstanding > 0 && maxPerRequester > 0) { "challenge bounds must be positive" }
        mutate { s ->
            pruneExpired(s.registrationChallenges, now) { it.challenge.expiresAt }
            if (s.registrationChallenges.size >= maxOutstanding) {
                throw ChallengeCapacityExceededException(
                    "Registration challenge capacity ($maxOutstanding) exhausted; refusing to evict live challenges",
                )
            }
            if (s.registrationChallenges.values.count { it.requesterBinding == requesterBinding } >= maxPerRequester) {
                throw ChallengeCapacityExceededException(
                    "Requester already holds $maxPerRequester pending registration challenges",
                )
            }
            if (challenge.challengeId in s.registrationChallenges) {
                throw InvalidChallengeException("Registration challenge '${challenge.challengeId}' already exists")
            }
            s.registrationChallenges[challenge.challengeId] = PendingRegistrationChallenge(challenge, requesterBinding)
        }
    }

    override fun consumeRegistrationChallenge(
        challengeId: String,
        requesterBinding: String,
        now: Instant,
    ): RegistrationChallenge {
        requireValidRequesterBinding(requesterBinding)
        var outsideWindow = false
        val consumed = mutate { s ->
            pruneExpired(s.registrationChallenges, now) { it.challenge.expiresAt }
            val pending = s.registrationChallenges[challengeId]
                ?: throw InvalidChallengeException("Registration challenge '$challengeId' is unknown, expired, or already consumed")
            if (!constantTimeEquals(pending.requesterBinding, requesterBinding)) {
                throw InvalidChallengeException("Registration challenge '$challengeId' is not bound to this requester")
            }
            s.registrationChallenges.remove(challengeId)
            val stored = pending.challenge
            outsideWindow = !now.isBefore(stored.expiresAt) || now.isBefore(stored.issuedAt)
            stored
        }
        if (outsideWindow) {
            throw InvalidChallengeException("Registration challenge '$challengeId' is outside its validity window")
        }
        return consumed
    }

    override fun reserveRotationChallenge(
        challenge: KeyRotationChallenge,
        now: Instant,
        maxOutstanding: Int,
        maxPerUnit: Int,
        unitGuard: (WalletUnitRecord) -> Unit,
    ) {
        require(maxOutstanding > 0 && maxPerUnit > 0) { "challenge bounds must be positive" }
        mutate { s ->
            val unit = s.units[challenge.walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '${challenge.walletUnitId}' not found")
            unitGuard(unit)
            pruneExpired(s.rotationChallenges, now) { it.expiresAt }
            if (s.rotationChallenges.size >= maxOutstanding) {
                throw ChallengeCapacityExceededException(
                    "Key rotation challenge capacity ($maxOutstanding) exhausted; refusing to evict live challenges",
                )
            }
            if (s.rotationChallenges.values.count { it.walletUnitId == challenge.walletUnitId } >= maxPerUnit) {
                throw ChallengeCapacityExceededException(
                    "Wallet unit '${challenge.walletUnitId}' already holds $maxPerUnit pending rotation challenges",
                )
            }
            if (challenge.challengeId in s.rotationChallenges) {
                throw InvalidChallengeException("Key rotation challenge '${challenge.challengeId}' already exists")
            }
            s.rotationChallenges[challenge.challengeId] = challenge
        }
    }

    override fun consumeRotationChallenge(
        challengeId: String,
        walletUnitId: String,
        now: Instant,
        unitGuard: (WalletUnitRecord) -> Unit,
    ): RotationChallengeRedemption {
        var outsideWindow = false
        val redemption = mutate { s ->
            val unit = s.units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            unitGuard(unit)
            pruneExpired(s.rotationChallenges, now) { it.expiresAt }
            val stored = s.rotationChallenges[challengeId]
                ?: throw InvalidChallengeException("Key rotation challenge '$challengeId' is unknown, expired, or already consumed")
            if (stored.walletUnitId != walletUnitId) {
                throw InvalidChallengeException("Key rotation challenge '$challengeId' is not bound to wallet unit '$walletUnitId'")
            }
            s.rotationChallenges.remove(challengeId)
            outsideWindow = !now.isBefore(stored.expiresAt) || now.isBefore(stored.issuedAt)
            RotationChallengeRedemption(stored, unit)
        }
        if (outsideWindow) {
            throw InvalidChallengeException("Key rotation challenge '$challengeId' is outside its validity window")
        }
        return redemption
    }

    override fun <T> registerUnit(
        allocator: StatusIndexAllocator,
        maxAuditEntries: Int,
        build: (statusListIndex: Int) -> WalletUnitWrite<T>,
    ): T {
        require(maxAuditEntries > 0) { "maxAuditEntries must be positive" }
        return mutate { s ->
            if (s.units.size >= WalletUnitLifecycleService.DEFAULT_STATUS_LIST_CAPACITY) {
                throw WalletUnitStateCapacityException("Wallet unit count has reached the status list capacity")
            }
            val index = allocator.allocate({ it in s.allocatedStatusIndices }, s.allocatedStatusIndices.size)
            check(index >= 0 && index !in s.allocatedStatusIndices) { "Status index allocator returned an unavailable index $index" }
            val write = build(index)
            val record = write.record
            require(record.statusListIndex == index) { "Registered unit must use the allocated status index $index" }
            require(write.claimedKeyFingerprint != null && write.claimedAttestationLeafFingerprint != null) {
                "Unit registration must claim its key and attestation leaf fingerprints"
            }
            if (record.walletUnitId in s.units) {
                throw InvalidStateTransitionException("Wallet unit '${record.walletUnitId}' already exists")
            }
            checkClaims(s, write)
            applyWrite(s, write, maxAuditEntries)
            s.allocatedStatusIndices.add(index)
            write.result
        }
    }

    override fun <T> updateUnit(
        walletUnitId: String,
        maxAuditEntries: Int,
        transition: (WalletUnitRecord) -> WalletUnitWrite<T>,
    ): T {
        require(maxAuditEntries > 0) { "maxAuditEntries must be positive" }
        var revocation = false
        return mutate({ revocation }) { s ->
            val current = s.units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            val write = transition(current)
            revocation = write.record.state == WalletUnitState.REVOKED && current.state != WalletUnitState.REVOKED
            require(write.record.walletUnitId == walletUnitId) { "A transition must not change the wallet unit id" }
            require(write.record.statusListIndex == current.statusListIndex) { "A transition must not change the status index" }
            checkClaims(s, write)
            applyWrite(s, write, maxAuditEntries)
            write.result
        }
    }

    override fun recordActorNonce(
        actorId: String,
        nonceHex: String,
        issuedAt: Instant,
        pruneBefore: Instant,
        maxNonces: Int,
        revocation: Boolean,
    ): ActorNonceRecordResult {
        require(maxNonces > 0) { "maxNonces must be positive" }
        val replayKey = "$actorId:$nonceHex"
        return mutate({ revocation }) { s ->
            val iter = s.seenActorNonces.entries.iterator()
            while (iter.hasNext()) {
                if (iter.next().value.isBefore(pruneBefore)) iter.remove()
            }
            when {
                replayKey in s.seenActorNonces -> ActorNonceRecordResult.REPLAYED
                s.seenActorNonces.size >= maxNonces -> ActorNonceRecordResult.CAPACITY_EXHAUSTED
                else -> {
                    s.seenActorNonces[replayKey] = issuedAt
                    ActorNonceRecordResult.RECORDED
                }
            }
        }
    }

    override fun findUnit(walletUnitId: String): WalletUnitRecord? = read { it.units[walletUnitId] }

    override fun auditLog(walletUnitId: String): List<LifecycleAuditEntry> =
        read { s -> s.auditEntries.filter { it.walletUnitId == walletUnitId } }

    override fun pendingRegistrationChallengeIds(): Set<String> = read { it.registrationChallenges.keys.toSet() }

    override fun pendingRotationChallengeIds(): Set<String> = read { it.rotationChallenges.keys.toSet() }

    private fun checkClaims(s: WalletUnitStateData, write: WalletUnitWrite<*>) {
        write.claimedAttestationLeafFingerprint?.let { leaf ->
            if (leaf in s.seenAttestationLeafFingerprints) {
                throw UntrustedAttestationException(
                    "Attestation leaf certificate ($leaf) has already been used and cannot be replayed",
                )
            }
        }
        write.claimedKeyFingerprint?.let { key ->
            if (key in s.seenKeyFingerprints) {
                throw KeyReuseException("WUA public key ($key) is already registered or retired and cannot be reused")
            }
        }
    }

    private fun applyWrite(s: WalletUnitStateData, write: WalletUnitWrite<*>, maxAuditEntries: Int) {
        write.claimedKeyFingerprint?.let(s.seenKeyFingerprints::add)
        write.claimedAttestationLeafFingerprint?.let(s.seenAttestationLeafFingerprints::add)
        s.units[write.record.walletUnitId] = write.record
        for (draft in write.audit) {
            while (s.auditEntries.size >= maxAuditEntries) {
                s.auditEntries.removeFirst()
            }
            s.auditEntries.addLast(
                LifecycleAuditEntry(
                    sequence = s.nextAuditSequence++,
                    walletUnitId = draft.walletUnitId,
                    fromState = draft.fromState,
                    toState = draft.toState,
                    action = draft.action,
                    actorId = draft.actorId,
                    reason = draft.reason,
                    timestamp = draft.timestamp,
                ),
            )
        }
    }

    private fun <V> pruneExpired(map: MutableMap<String, V>, now: Instant, expiresAt: (V) -> Instant) {
        val iter = map.entries.iterator()
        while (iter.hasNext()) {
            if (!now.isBefore(expiresAt(iter.next().value))) iter.remove()
        }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.toByteArray(StandardCharsets.UTF_8), b.toByteArray(StandardCharsets.UTF_8))
}

/** Single-process, non-durable store (the historical default). */
class InMemoryWalletUnitStateStore private constructor(
    engine: WalletUnitStateEngine,
) : WalletUnitStateStore by engine {
    constructor() : this(WalletUnitStateEngine(WalletUnitStateData()))
}
