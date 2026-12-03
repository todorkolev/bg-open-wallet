package bg.openwallet.wallet.net

import bg.openwallet.wallet.json
import bg.openwallet.wallet.objectOf
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import kotlinx.coroutines.sync.Mutex

internal data class DeferredMembership(
    val reference: String,
    val issuer: String,
    val account: String,
    val intervalSeconds: Long,
    val nextPollAt: Long,
    val credentials: List<String> = emptyList(),
    val authorizationExpiresAt: Long? = null,
    val holderKey: String? = null,
    val accessToken: String? = null,
    val dpopAlias: String? = null,
    val catalogueReference: String? = null,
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
                    row["authorization_expires_at"] as Long?, row["holder_key"] as String?,
                    row["access_token"] as? String, row["dpop_alias"] as? String, row["catalogue_reference"] as? String,
                )
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun recoverableEntries(): List<DeferredMembership> {
        val rows = entries()
        val recoverable = rows.filter { !it.holderKey.isNullOrBlank() }
        if (recoverable.size != rows.size) write(recoverable)
        return recoverable
    }

    fun put(entry: DeferredMembership) = update(entry.reference, entry.issuer, entry.account, listOf(entry))

    fun remove(entry: DeferredMembership) = update(entry.reference, entry.issuer, entry.account, emptyList())

    private fun update(reference: String, issuer: String, account: String, replacement: List<DeferredMembership>) {
        val rows = entries().filterNot { it.reference == reference && it.issuer == issuer && it.account == account }
        write(rows + replacement)
    }

    private fun write(rows: List<DeferredMembership>) {
        val plaintext = json(mapOf("pending" to rows.map {
            buildMap {
                put("reference", it.reference)
                put("issuer", it.issuer)
                put("account", it.account)
                put("interval", it.intervalSeconds)
                put("next_poll", it.nextPollAt)
                put("credentials", it.credentials)
                it.authorizationExpiresAt?.let { expiry -> put("authorization_expires_at", expiry) }
                it.accessToken?.let { token -> put("access_token", token) }
                it.dpopAlias?.let { alias -> put("dpop_alias", alias) }
                it.catalogueReference?.let { put("catalogue_reference", it) }
                it.holderKey?.let { holderKey -> put("holder_key", holderKey) }
            }
        }))
        try {
            vault.write(vault.seal(plaintext, aad))
        } finally {
            plaintext.fill(0)
        }
    }

    private companion object {
        val journalLock = Mutex()
        val aad = "BGOW live deferred membership v1".toByteArray(Charsets.US_ASCII)
    }
}
