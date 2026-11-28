package bg.openwallet.walletprovider

import java.security.SecureRandom
import java.sql.Connection
import java.time.Instant

internal const val WALLET_STATUS_ENTRY_COUNT = 16_384
internal const val WALLET_STATUS_ROLLOVER_ASSIGNMENTS = 9_216

enum class WalletStatusKind { WIA, KA }

fun interface WalletStatusCandidates {
    /** Returns the allocatable indices for this list in candidate order, including any needed for retry. */
    fun candidates(kind: WalletStatusKind, listUri: String): Sequence<Int>
}

interface WalletStatusReservations {
    fun assignmentCount(kind: WalletStatusKind, listUri: String): Int
    fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean
}

internal fun walletStatusListUri(initialUri: String, generation: Int): String = when {
    generation == 1 -> initialUri
    initialUri.endsWith("/list-1") -> initialUri.removeSuffix("1") + generation
    else -> "$initialUri-$generation"
}

internal fun allocateWalletStatus(
    kind: WalletStatusKind,
    initialUri: String,
    expiresAt: Instant,
    candidates: WalletStatusCandidates,
    reservations: WalletStatusReservations,
    excludedIndex: Int? = null,
): StatusReference {
    var generation = 1
    var uri = initialUri
    // The threshold assignment closes this list. The following assignment goes to the successor.
    while (reservations.assignmentCount(kind, uri) >= WALLET_STATUS_ROLLOVER_ASSIGNMENTS) {
        uri = walletStatusListUri(initialUri, ++generation)
    }
    for (index in candidates.candidates(kind, uri)) {
        if (index in 0 until WALLET_STATUS_ENTRY_COUNT && index != excludedIndex && reservations.reserve(kind, uri, index)) {
            return StatusReference(uri, index, expiresAt)
        }
    }
    throw WalletProviderException("WUA_STATUS_INDEX_EXHAUSTED")
}

// Lazy Fisher–Yates: choose uniformly among the remaining candidates without copying the whole layout.
internal fun shuffledWalletStatusIndices(indices: IntArray, random: SecureRandom): Sequence<Int> = sequence {
    val swaps = mutableMapOf<Int, Int>()
    for (last in indices.lastIndex downTo 0) {
        val pick = random.nextInt(last + 1)
        val selected = swaps[pick] ?: indices[pick]
        val replacement = swaps.remove(last) ?: indices[last]
        if (pick != last) swaps[pick] = replacement
        yield(selected)
    }
}

internal fun defaultWalletStatusCandidates(legacyCandidate: (() -> Int)?): WalletStatusCandidates {
    val random = SecureRandom()
    val indices = IntArray(WALLET_STATUS_ENTRY_COUNT) { it }
    return WalletStatusCandidates { _, _ ->
        sequence {
            if (legacyCandidate != null) repeat(128) { yield(legacyCandidate()) }
            yieldAll(shuffledWalletStatusIndices(indices, random))
        }
    }
}

internal class JdbcWalletStatusReservations(private val connection: Connection) : WalletStatusReservations {
    private val lockedKinds = mutableSetOf<WalletStatusKind>()

    override fun assignmentCount(kind: WalletStatusKind, listUri: String): Int {
        lock(kind)
        return connection.prepareStatement("SELECT count(*) FROM wp_status_index WHERE kind=? AND list_uri=?").use {
            it.setString(1, kind.name)
            it.setString(2, listUri)
            it.executeQuery().use { rows -> check(rows.next()); rows.getInt(1) }
        }
    }

    override fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean {
        lock(kind)
        return connection.prepareStatement(
            "INSERT INTO wp_status_index(kind,list_uri,index_value) VALUES (?,?,?) ON CONFLICT DO NOTHING",
        ).use {
            it.setString(1, kind.name)
            it.setString(2, listUri)
            it.setInt(3, index)
            it.executeUpdate() == 1
        }
    }

    private fun lock(kind: WalletStatusKind) {
        // Count, generation choice and insertion must see the same assignment stream across processes.
        if (lockedKinds.add(kind)) {
            connection.prepareStatement("SELECT pg_advisory_xact_lock(hashtext('wp_status_index'), hashtext(?))").use {
                it.setString(1, kind.name)
                it.execute()
            }
        }
    }
}
