package bg.openwallet.synthetic.wallet.net

import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import kotlinx.coroutines.sync.Mutex

internal data class DeferredMembership(
    val reference: String,
    val issuer: String,
    val account: String,
    val intervalSeconds: Long,
    val nextPollAt: Long,
    val credentials: List<String> = emptyList(),
)

/** Serializes polling and installation over the same durable wallet journal. */
internal class LiveDeferredMembership(private val vault: EncryptedWalletStorage) {
    val lock: Mutex get() = journalLock

    fun entries(): List<DeferredMembership> {
        val ciphertext = vault.read() ?: return emptyList()
        val plaintext = vault.open(ciphertext, aad)
        return try {
            val rows = objectOf(plaintext).getValue("pending") as List<*>
            rows.map { value ->
                val row = value as Map<*, *>
                DeferredMembership(
                    row["reference"] as String, row["issuer"] as String,
                    row["account"] as String, row["interval"] as Long,
                    row["next_poll"] as Long, (row["credentials"] as List<*>).map { it as String },
                )
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun put(entry: DeferredMembership) = update(entry.reference, entry.issuer, entry.account, listOf(entry))

    fun remove(entry: DeferredMembership) = update(entry.reference, entry.issuer, entry.account, emptyList())

    private fun update(reference: String, issuer: String, account: String, replacement: List<DeferredMembership>) {
        val rows = entries().filterNot { it.reference == reference && it.issuer == issuer && it.account == account }
        val plaintext = json(mapOf("pending" to (rows + replacement).map {
            mapOf("reference" to it.reference, "issuer" to it.issuer, "account" to it.account,
                "interval" to it.intervalSeconds, "next_poll" to it.nextPollAt, "credentials" to it.credentials)
        }))
        vault.write(vault.seal(plaintext, aad))
    }

    private companion object {
        val journalLock = Mutex()
        val aad = "BGOW live deferred membership v1".toByteArray(Charsets.US_ASCII)
    }
}
