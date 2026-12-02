package bg.openwallet.adapters.identityproofing

import java.time.Instant

/** Kinds of SAML replay-protection tokens tracked by an [EAuthReplayStore]. */
enum class EAuthReplayTokenKind {
    REQUEST_ID,
    RESPONSE_ID,
    ASSERTION_ID,
}

/** Outcome of [EAuthReplayStore.checkAndRecord]. */
enum class EAuthReplayDecision {
    ACCEPTED,
    REPLAY,
    CAPACITY_EXCEEDED,
}

/**
 * Persistence seam for eAuth 2.0 SAML replay protection. A shared/durable implementation (for
 * example backed by a database with a unique constraint) lets replay protection survive restarts
 * and span instances. Implementations must:
 * - prune expired entries BEFORE any capacity decision;
 * - never evict an unexpired entry to make room (fail closed with
 *   [EAuthReplayDecision.CAPACITY_EXCEEDED] instead);
 * - make [checkAndRecord] atomic: either every token is recorded or none is.
 * Any thrown exception makes the adapter fail closed.
 */
interface EAuthReplayStore {
    fun isSeen(kind: EAuthReplayTokenKind, id: String, now: Instant): Boolean

    fun checkAndRecord(tokens: Map<EAuthReplayTokenKind, String>, expiresAt: Instant, now: Instant): EAuthReplayDecision
}

/**
 * Process-local bounded replay store (default). Holds at most [capacityPerKind] live entries per
 * token kind; expired entries are pruned first and unexpired entries are never evicted.
 */
class InMemoryEAuthReplayStore(private val capacityPerKind: Int = DEFAULT_CAPACITY) : EAuthReplayStore {
    private val lock = Any()
    private val entries: Map<EAuthReplayTokenKind, LinkedHashMap<String, Instant>> =
        EAuthReplayTokenKind.entries.associateWith { LinkedHashMap() }

    init {
        require(capacityPerKind > 0) { "capacityPerKind must be positive" }
    }

    override fun isSeen(kind: EAuthReplayTokenKind, id: String, now: Instant): Boolean = synchronized(lock) {
        pruneLocked(now)
        entries.getValue(kind).containsKey(id)
    }

    override fun checkAndRecord(
        tokens: Map<EAuthReplayTokenKind, String>,
        expiresAt: Instant,
        now: Instant,
    ): EAuthReplayDecision = synchronized(lock) {
        pruneLocked(now)
        if (tokens.any { (kind, id) -> entries.getValue(kind).containsKey(id) }) {
            return EAuthReplayDecision.REPLAY
        }
        if (tokens.keys.any { entries.getValue(it).size >= capacityPerKind }) {
            return EAuthReplayDecision.CAPACITY_EXCEEDED
        }
        tokens.forEach { (kind, id) -> entries.getValue(kind)[id] = expiresAt }
        EAuthReplayDecision.ACCEPTED
    }

    /** Number of live (unexpired at [now]) entries for [kind]. */
    fun liveEntries(kind: EAuthReplayTokenKind, now: Instant): Int = synchronized(lock) {
        pruneLocked(now)
        entries.getValue(kind).size
    }

    private fun pruneLocked(now: Instant) {
        for (map in entries.values) {
            val iterator = map.entries.iterator()
            while (iterator.hasNext()) {
                if (!now.isBefore(iterator.next().value)) iterator.remove()
            }
        }
    }

    companion object {
        const val DEFAULT_CAPACITY: Int = 10_000
    }
}
