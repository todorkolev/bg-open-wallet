package bg.openwallet.synthetic.wallet.storage

import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import java.io.IOException
import java.time.Instant

/** Stores rollback checkpoints by signed release authority in one atomic Keystore vault. */
internal class EncryptedCatalogueCheckpoints(private val vault: EncryptedWalletStorage) {
    fun scope(runId: String, releaseKey: ByteArray?): CatalogueCheckpointStore {
        val id = digest(runId.toByteArray() + (releaseKey ?: byteArrayOf()))
        return object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = synchronized(lock) { checkpoint(readAll()[id]) }

            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean =
                synchronized(lock) {
                    val current = readAll()
                    if (checkpoint(current[id]) != expected) return@synchronized false
                    val entry = with(checkpoint) { listOf(version, digest, releaseIssuedAt.toString(), releaseDigest) }
                    vault.write(vault.seal(json(current + (id to entry)), aad))
                    true
                }
        }
    }

    private fun checkpoint(value: Any?): CatalogueCheckpoint? {
        if (value == null) return null
        return try {
            val (version, digest, issued, releaseDigest) = value as List<*>
            CatalogueCheckpoint(version as Long, digest as String, Instant.parse(issued as String), releaseDigest as String)
        } catch (failure: RuntimeException) {
            throw IOException("Invalid catalogue checkpoint", failure)
        }
    }

    private fun readAll(): Map<String, Any> {
        val ciphertext = vault.read() ?: return emptyMap()
        return try {
            val bytes = vault.open(ciphertext, aad)
            try {
                objectOf(bytes)
            } finally {
                bytes.fill(0)
            }
        } catch (failure: Exception) {
            throw IOException("Catalogue checkpoint vault is unreadable", failure)
        }
    }

    private companion object {
        val lock = Any()
        val aad = "BGOW-ANDROID-WALLET:v1:catalogue".toByteArray(Charsets.UTF_8)
    }
}
