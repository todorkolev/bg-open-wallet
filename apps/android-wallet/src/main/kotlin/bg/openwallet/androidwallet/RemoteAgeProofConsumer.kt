package bg.openwallet.androidwallet

import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE

/** Commits a one-way tombstone in the wallet's local, backup-excluded pool storage. */
interface PoaRemoteConsumptionJournal {
    fun wasConsuming(generationId: Long, ordinal: Int): Boolean
    fun commitConsuming(generationId: Long, ordinal: Int)
}

class FilePoaRemoteConsumptionJournal(private val poolDirectory: Path) : PoaRemoteConsumptionJournal {
    init { require(Files.isDirectory(poolDirectory, NOFOLLOW_LINKS)) }

    override fun wasConsuming(generationId: Long, ordinal: Int): Boolean =
        try {
            Files.readAttributes(marker(generationId, ordinal), java.nio.file.attribute.BasicFileAttributes::class.java,
                NOFOLLOW_LINKS)
            true
        } catch (_: java.nio.file.NoSuchFileException) {
            if (!Files.isDirectory(poolDirectory, NOFOLLOW_LINKS)) throw java.io.IOException("pool journal unavailable")
            false
        }

    override fun commitConsuming(generationId: Long, ordinal: Int) {
        FileChannel.open(marker(generationId, ordinal), CREATE_NEW, WRITE, NOFOLLOW_LINKS).use { it.force(true) }
        FileChannel.open(poolDirectory, READ).use { it.force(true) }
    }

    private fun marker(generationId: Long, ordinal: Int): Path {
        require(generationId > 0 && ordinal in 0 until ProofOfAgeContract.KEY_COUNT)
        return poolDirectory.resolve("remote-$generationId-$ordinal.used")
    }
}

/**
 * Uses the existing locally stored, issuer-validated age-only mDoc at the given generation and
 * ordinal. The local proof engine prepares the response while reserved. The only sender is the
 * RP transport, and it can run only after the journal commits.
 */
class RemoteAgeProofConsumer(
    private val pool: ProofOfAgeGenerationStore,
    private val catalogue: CatalogueAdmission,
    private val build: RemoteAgeProofBuild,
) {
    fun present(
        generationId: Long,
        ordinal: Int,
        prepareLocalProof: (generationId: Long, ordinal: Int) -> ByteArray,
        sendResponse: (ByteArray) -> Unit,
    ) {
        catalogue.requireRemoteAgeProof(build)
        val generation = pool.reserveRemote(generationId, ordinal)
        val response = try {
            prepareLocalProof(generation, ordinal).also { bytes ->
                try {
                    val maxProofBytes = catalogue.requireRemoteAgeProof(build)
                    require(bytes.size in 1..maxProofBytes) { "invalid proof size" }
                } catch (failure: Throwable) {
                    bytes.fill(0)
                    throw failure
                }
            }
        } catch (failure: Throwable) {
            pool.cancelRemote(generation, ordinal)
            throw failure
        }
        try {
            pool.beginRemote(generation, ordinal)
            try {
                sendResponse(response)
            } finally {
                pool.finishRemote(generation, ordinal)
            }
        } finally {
            response.fill(0)
        }
    }
}
