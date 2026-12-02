package bg.openwallet.wallet.net

import android.content.Context
import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.wallet.digest
import bg.openwallet.wallet.json
import bg.openwallet.wallet.objectOf
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.io.IOException
import java.time.Instant

/** Authenticated, encrypted local store for connection endpoints, trust anchors, and rollback checkpoints. */
internal class LivePreferences(private val vault: EncryptedWalletStorage) {
    private data class StoredPreferences(
        val mode: ConnectionMode,
        val settings: LiveSettings,
        val checkpoints: Map<String, String>,
    )

    @Synchronized
    fun mode(): ConnectionMode = load().mode

    @Synchronized
    fun settings(): LiveSettings = load().settings

    @Synchronized
    fun saveMode(mode: ConnectionMode) {
        val current = load()
        save(current.copy(mode = mode))
    }

    @Synchronized
    fun saveSettings(settings: LiveSettings) {
        val current = load()
        save(current.copy(settings = settings))
    }

    fun checkpoints(settings: LiveSettings): CatalogueCheckpointStore {
        // Scope rollback state to the authenticated release authority. Changing an endpoint
        // or reformatting the trust material cannot reset the checkpoint.
        val key = settings.releasePin()
        val pref = "catalogue-" + digest(settings.runId.toByteArray() + (key?.encoded ?: byteArrayOf()))
        return object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = synchronized(this@LivePreferences) {
                load().checkpoints[pref]?.let { value ->
                    try {
                        val (version, indexDigest, issued, releaseDigest) = value.split('/')
                        CatalogueCheckpoint(version.toLong(), indexDigest, Instant.parse(issued), releaseDigest)
                    } catch (_: RuntimeException) {
                        throw IOException("Catalogue checkpoint unavailable")
                    }
                }
            }

            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean =
                synchronized(this@LivePreferences) {
                    if (read() != expected) return@synchronized false
                    val row = with(checkpoint) { listOf(version, digest, releaseIssuedAt, releaseDigest).joinToString("/") }
                    val current = load()
                    save(current.copy(checkpoints = current.checkpoints + (pref to row)))
                    true
                }
        }
    }

    private fun load(): StoredPreferences {
        val defaults = LiveSettings()
        val ciphertext = vault.read() ?: return StoredPreferences(ConnectionMode.DEMO, defaults, emptyMap())
        val plaintext = vault.open(ciphertext, AAD)
        return try {
            val root = objectOf(plaintext)
            val mode = if (root["mode"] == ConnectionMode.LIVE.name) ConnectionMode.LIVE else ConnectionMode.DEMO
            val basesMap = root["bases"] as? Map<*, *> ?: emptyMap<Any, Any>()
            val settings = LiveSettings(
                defaults.bases.mapValues { (service, address) -> (basesMap[service.name] as? String) ?: address },
                (root["runId"] as? String).orEmpty(),
                (root["releaseSpki"] as? String).orEmpty(),
                (root["tlsRoot"] as? String).orEmpty(),
                (root["readerRoots"] as? String).orEmpty(),
            )
            val checkpointsMap = (root["checkpoints"] as? Map<*, *>).orEmpty()
                .mapNotNull { (k, v) -> if (k is String && v is String) k to v else null }
                .toMap()
            StoredPreferences(mode, settings, checkpointsMap)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun save(state: StoredPreferences) {
        val payload = json(mapOf(
            "mode" to state.mode.name,
            "bases" to state.settings.bases.mapKeys { (service, _) -> service.name },
            "runId" to state.settings.runId,
            "releaseSpki" to state.settings.releaseSpki,
            "tlsRoot" to state.settings.tlsRoot,
            "readerRoots" to state.settings.readerRoots,
            "checkpoints" to state.checkpoints,
        ))
        vault.write(vault.seal(payload, AAD))
    }

    companion object {
        private val AAD = "BGOW-ANDROID-PREFERENCES:v1".toByteArray(Charsets.US_ASCII)

        fun android(context: Context): LivePreferences {
            val storage = EncryptedWalletStorage.android(context, "live-preferences", "bgow.wallet.preferences.v1")
            val prefs = LivePreferences(storage)
            if (storage.read() == null) {
                val legacy = context.getSharedPreferences("connection", Context.MODE_PRIVATE)
                val all = legacy.all
                if (all.isNotEmpty()) {
                    val defaults = LiveSettings()
                    val mode = if (legacy.getString("mode", null) == ConnectionMode.LIVE.name) {
                        ConnectionMode.LIVE
                    } else {
                        ConnectionMode.DEMO
                    }
                    val settings = LiveSettings(
                        defaults.bases.mapValues { (service, address) -> legacy.getString(service.name, address) ?: address },
                        legacy.getString("runId", "").orEmpty(),
                        legacy.getString("releaseSpki", "").orEmpty(),
                        legacy.getString("tlsRoot", "").orEmpty(),
                    )
                    val checkpoints = all.entries.mapNotNull { (k, v) ->
                        if (k.startsWith("catalogue-") && v is String) k to v else null
                    }.toMap()
                    prefs.save(StoredPreferences(mode, settings, checkpoints))
                    legacy.edit().clear().commit()
                }
            }
            return prefs
        }
    }
}
