package bg.openwallet.androidwallet

/** What the user was shown before an early deletion. */
data class ConsequenceWarning(val shown: Boolean, val text: String)

/** What a capacity deletion must supply before it removes anything. */
data class CapacityDeletionNotice(
    val advanceNoticeShown: Boolean,
    val exportGuidanceShown: Boolean,
)

/**
 * The minimum retention period, which this core does not know.
 *
 * The canonical contract requires a visible minimum retention period and a
 * consequence warning before a deletion inside it. It does not state the
 * length, and no approved profile in this repository states one either, so
 * this core refuses to invent a number: the period is injected by whoever owns
 * the profile, and `Unknown` is what it looks like until someone does.
 *
 * `Unknown` is deliberately not a silent zero. While no period is pinned every
 * deletion counts as early, so the mandated warning is always required. That is
 * the conservative direction: the alternative would let a made-up boundary
 * switch a user protection off.
 */
sealed interface MinimumRetentionPolicy {
    /** No period is pinned, so every user deletion needs its warning. */
    object Unknown : MinimumRetentionPolicy

    /** A period supplied by the caller that owns the profile. */
    data class Pinned(val seconds: Long) : MinimumRetentionPolicy {
        init { require(seconds > 0) { "pinned minimum retention must be positive" } }
    }
}

/**
 * Whether a capacity-driven deletion is authorised at all.
 *
 * Naming `CAPACITY_POLICY` as the actor says who is asking; it does not say
 * that a capacity policy has been approved for this wallet. No capacity profile
 * is pinned anywhere in this repository, so the authorization is a separate
 * decision the trusted in-process caller injects, and its absence refuses.
 * Nothing here consults a service, a signature, a clock or an authentication
 * framework: the caller IS the policy boundary, and this type only records
 * which of its two states that boundary is in.
 */
sealed interface CapacityDeletionAuthorization {
    /** No capacity policy is configured. Every capacity deletion is refused. */
    object Unconfigured : CapacityDeletionAuthorization

    /** An explicitly authorised capacity policy, named by its owner. */
    data class Authorized(val policyLabel: String) : CapacityDeletionAuthorization {
        init { require(policyLabel.isNotBlank()) { "an authorised capacity policy must name itself" } }
    }
}

/**
 * The device-local history store and its deletion boundary.
 *
 * It is in-process by construction: there is no client, no address and no
 * synchronisation hook anywhere on this path, so "no backend history store,
 * sync path or central index" is a property of the type rather than a policy
 * the caller is asked to respect. Records are validated by the independent
 * oracle on write, so an incomplete record cannot enter the store at all.
 */
class LocalHistoryStore(private val minimumRetention: MinimumRetentionPolicy) {
    private val records = LinkedHashMap<String, LocalHistoryRecord>()

    fun write(record: LocalHistoryRecord): LocalHistoryRecord {
        LocalHistoryFieldOracle.verify(record)
        val identifier = record.envelope.transactionIdentifier
        // The containment test comes BEFORE the insertion on purpose. Refusing
        // with `put(...) == null` would already have overwritten the stored
        // record by the time it refused, so a rejected duplicate would silently
        // replace the original history entry it collided with.
        require(!records.containsKey(identifier)) { "duplicate local-history identifier" }
        records[identifier] = record
        return record
    }

    fun record(identifier: String): LocalHistoryRecord? = records[identifier]

    fun records(): List<LocalHistoryRecord> = records.values.toList()

    fun count(): Int = records.size

    /**
     * The identifier list a later export may carry, in the exact shape
     * `SyntheticHistoryExport` requires. A deleted record is absent here, which
     * is what makes it absent from every later export.
     */
    fun exportableIdentifiers(): List<String> = records.keys.sortedWith { left, right ->
        compareUnsignedBytes(left.toByteArray(Charsets.UTF_8), right.toByteArray(Charsets.UTF_8))
    }

    fun deleteByUser(
        identifier: String,
        observedAtEpochSeconds: Long,
        warning: ConsequenceWarning?,
    ): HistoryDeletionOutcome {
        val record = records[identifier] ?: return HistoryDeletionOutcome.REFUSED_UNKNOWN_RECORD
        // With no pinned period every deletion is inside it, so the warning is
        // always required. A blank warning is not a warning: `isBlank` refuses
        // whitespace-only text as well as the empty string.
        val early = when (val policy = minimumRetention) {
            is MinimumRetentionPolicy.Unknown -> true
            is MinimumRetentionPolicy.Pinned -> observedAtEpochSeconds < writtenAt(record) + policy.seconds
        }
        if (early && (warning == null || !warning.shown || warning.text.isBlank())) {
            return HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING
        }
        records.remove(identifier)
        return HistoryDeletionOutcome.DELETED
    }

    /**
     * The only admitted non-user deletion: a size-driven capacity policy the
     * caller has explicitly authorised, and only with advance notice and export
     * guidance. Every other non-user actor is refused first, and an
     * unconfigured authorization is refused next - being named
     * `CAPACITY_POLICY` is not itself permission to delete. Nothing is removed
     * before all four gates pass.
     */
    fun deleteWithoutUser(
        identifier: String,
        actor: HistoryDeletionActor,
        authorization: CapacityDeletionAuthorization,
        notice: CapacityDeletionNotice?,
    ): HistoryDeletionOutcome {
        if (!records.containsKey(identifier)) return HistoryDeletionOutcome.REFUSED_UNKNOWN_RECORD
        if (actor != HistoryDeletionActor.CAPACITY_POLICY) return HistoryDeletionOutcome.REFUSED_NON_USER_DELETION
        if (authorization !is CapacityDeletionAuthorization.Authorized) {
            return HistoryDeletionOutcome.REFUSED_UNCONFIGURED_CAPACITY_POLICY
        }
        if (notice == null || !notice.advanceNoticeShown) return HistoryDeletionOutcome.REFUSED_MISSING_ADVANCE_NOTICE
        if (!notice.exportGuidanceShown) return HistoryDeletionOutcome.REFUSED_MISSING_EXPORT_GUIDANCE
        records.remove(identifier)
        return HistoryDeletionOutcome.DELETED
    }

    private fun writtenAt(record: LocalHistoryRecord): Long =
        Encoding.utcSecondsToEpoch(record.envelope.time)

    private fun compareUnsignedBytes(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val difference = (left[index].toInt() and 0xff) - (right[index].toInt() and 0xff)
            if (difference != 0) return difference
        }
        return left.size - right.size
    }
}
