package bg.openwallet.synthetic.wallet.net

import android.content.SharedPreferences
import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.synthetic.wallet.demo.digest
import java.io.IOException
import java.time.Instant

internal class LivePreferences(private val preferences: SharedPreferences) {
    fun mode() = if (preferences.getString("mode", null) == ConnectionMode.LIVE.name) ConnectionMode.LIVE else ConnectionMode.DEMO

    fun settings(): LiveSettings {
        val defaults = LiveSettings()
        return LiveSettings(
            defaults.bases.mapValues { (service, address) -> preferences.getString(service.name, address) ?: address },
            preferences.getString("runId", "").orEmpty(),
            preferences.getString("releaseSpki", "").orEmpty(),
            preferences.getString("tlsRoot", "").orEmpty(),
        )
    }

    fun saveMode(mode: ConnectionMode) = preferences.edit().putString("mode", mode.name).apply()

    fun saveSettings(settings: LiveSettings) {
        preferences.edit().apply {
            settings.bases.forEach { (service, address) -> putString(service.name, address) }
            putString("runId", settings.runId)
            putString("releaseSpki", settings.releaseSpki)
            putString("tlsRoot", settings.tlsRoot)
        }.apply()
    }

    fun checkpoints(settings: LiveSettings): CatalogueCheckpointStore {
        // Scope rollback state to the authenticated release authority. Changing an endpoint
        // or reformatting the trust material cannot reset the checkpoint.
        val key = settings.releasePin()
        val pref = "catalogue-" + digest(settings.runId.toByteArray() + (key?.encoded ?: byteArrayOf()))
        return object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = preferences.getString(pref, null)?.let { value ->
                try {
                    val (version, indexDigest, issued, releaseDigest) = value.split('/')
                    CatalogueCheckpoint(version.toLong(), indexDigest, Instant.parse(issued), releaseDigest)
                } catch (_: RuntimeException) {
                    throw IOException("Catalogue checkpoint unavailable")
                }
            }

            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean =
                synchronized(preferences) {
                    if (read() != expected) return@synchronized false
                    val row = with(checkpoint) { listOf(version, digest, releaseIssuedAt, releaseDigest).joinToString("/") }
                    preferences.edit().putString(pref, row).commit()
                }
        }
    }
}
