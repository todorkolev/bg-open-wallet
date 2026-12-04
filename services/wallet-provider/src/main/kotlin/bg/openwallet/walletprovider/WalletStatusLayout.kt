package bg.openwallet.walletprovider

import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.security.SecureRandom
import java.util.BitSet
import java.util.concurrent.ConcurrentHashMap

internal const val WALLET_STATUS_DECOY_COUNT = 4_096

/**
 * Immutable decoy layouts shared by issuance and status publication. All processes serving
 * the same lists use the same persistent directory. Files hold the packed one-bit decoy mask.
 */
class WalletStatusLayout(
    private val directory: Path,
    private val assignedIndices: (WalletStatusKind, String) -> Set<Int>,
) : WalletStatusCandidates {
    private class Layout(val decoys: BitSet) {
        val allocatable = (0 until WALLET_STATUS_ENTRY_COUNT).filterNot(decoys::get).toIntArray()
    }

    private val random = SecureRandom()
    private val layouts = ConcurrentHashMap<Pair<WalletStatusKind, String>, Layout>()

    override fun candidates(kind: WalletStatusKind, listUri: String): Sequence<Int> =
        shuffledWalletStatusIndices(layout(kind, listUri).allocatable, random)

    /** Starting values for the publisher, which overlays the actual invalidations. */
    fun values(kind: WalletStatusKind, listUri: String): IntArray {
        val decoys = layout(kind, listUri).decoys
        return IntArray(WALLET_STATUS_ENTRY_COUNT) { if (decoys[it]) 1 else 0 }
    }

    /** Eagerly materializes the immutable genesis list-1 decoy layouts for both WIA and KA before admission. */
    fun ensureGenesisLayouts(wiaListUri: String, kaListUri: String) {
        layout(WalletStatusKind.WIA, wiaListUri)
        layout(WalletStatusKind.KA, kaListUri)
    }

    private fun layout(kind: WalletStatusKind, listUri: String): Layout = layouts.computeIfAbsent(kind to listUri) {
        val digest = Encoding.sha256Hex(listUri.toByteArray(Charsets.UTF_8))
        val path = directory.resolve(".${kind.name.lowercase()}-$digest-layout")
        if (Files.notExists(path)) create(path, assignedIndices(kind, listUri))
        val bytes = Files.newInputStream(path).use { it.readNBytes(WALLET_STATUS_ENTRY_COUNT / 8 + 1) }
        require(bytes.size == WALLET_STATUS_ENTRY_COUNT / 8) { "Invalid wallet status layout size" }
        val decoys = BitSet.valueOf(bytes)
        require(decoys.cardinality() == WALLET_STATUS_DECOY_COUNT) { "Invalid wallet status layout decoy count" }
        Layout(decoys)
    }

    private fun create(path: Path, assigned: Set<Int>) {
        require(assigned.size <= WALLET_STATUS_ROLLOVER_ASSIGNMENTS && assigned.all { it in 0 until WALLET_STATUS_ENTRY_COUNT })
        val eligible = (0 until WALLET_STATUS_ENTRY_COUNT).filterNot(assigned::contains).toIntArray()
        val decoys = BitSet(WALLET_STATUS_ENTRY_COUNT)
        shuffledWalletStatusIndices(eligible, random).take(WALLET_STATUS_DECOY_COUNT).forEach(decoys::set)
        Files.createDirectories(directory)
        val staged = Files.createTempFile(directory, ".wallet-status-", ".tmp")
        try {
            Files.write(staged, decoys.toByteArray().copyOf(WALLET_STATUS_ENTRY_COUNT / 8))
            FileChannel.open(staged, WRITE).use { it.force(true) }
            try {
                // Publish a complete file without replacing a layout another process already installed.
                Files.createLink(path, staged)
            } catch (_: FileAlreadyExistsException) {
                // Both processes use the winning layout.
            }
            FileChannel.open(directory, READ).use { it.force(true) }
        } finally {
            Files.deleteIfExists(staged)
        }
    }
}
