package bg.openwallet.verifier

import android.content.Context
import bg.openwallet.verifier.proximity.AndroidReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.HttpsStatusListFetcher
import bg.openwallet.verifier.proximity.LoadedIacaTrustList
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.StatusListFetcher
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import java.io.File
import java.net.URI
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/**
 * Public trust configuration persisted in no-backup app storage: the signed IACA trust list (JWS,
 * re-verified on every load) and the issued reader certificate chain (the private reader key stays
 * in the Android Keystore). No exchange data is ever written here.
 */
internal class VerifierTrustConfiguration(
    directory: File,
    val reader: VerifierReaderProvisioning,
    private val loader: VerifierTrustListLoader,
    private val clock: () -> Instant = Instant::now,
    /** HTTPS distribution point of the signed IACA trust list (`null`: manual import only). */
    private val trustListUri: URI? = null,
    private val fetcher: StatusListFetcher = HttpsStatusListFetcher(acceptedMediaTypes = TRUST_LIST_MEDIA_TYPES),
) {
    private val trustList = FileTextStore(File(directory, "iaca-trust-list.jws"))
    private val trustSequence = FileTextStore(File(directory, "iaca-trust-list.sequence"))
    private var cached: LoadedIacaTrustList? = null

    @Synchronized
    fun importTrustList(jws: String): LoadedIacaTrustList {
        val loaded = loader.load(jws, lastSequence())
        trustList.save(jws.trim())
        trustSequence.save(loaded.sequenceNumber.toString())
        cached = loaded
        return loaded
    }

    /** The current, verified and unexpired trust list, or `null` (trust unconfigured). */
    @Synchronized
    fun currentTrustList(): LoadedIacaTrustList? {
        cached?.let { if (clock().isBefore(it.nextUpdate)) return it }
        cached = trustList.load()?.let { runCatching { loader.load(it, lastSequence()) }.getOrNull() }
        return cached
    }

    fun iacaRoots(): List<X509Certificate> = currentTrustList()?.roots.orEmpty()

    /**
     * Runtime refresh: downloads the signed trust list from [trustListUri] (HTTPS only, no
     * redirects, size- and deadline-bounded) and imports it through [importTrustList], i.e. it is
     * re-verified against the pinned operator anchors and rollback-protected. Returns `null` when no
     * distribution point is configured or the served list is not newer than the current one. Call
     * off the main thread.
     */
    fun refreshTrustList(): LoadedIacaTrustList? {
        val source = trustListUri ?: return null
        val jws = fetcher.fetch(source, MAX_TRUST_LIST_BYTES, FETCH_TIMEOUT).toString(Charsets.US_ASCII).trim()
        val current = currentTrustList()
        val loaded = loader.load(jws, lastSequence())
        if (current != null && loaded.sequenceNumber <= current.sequenceNumber) return null
        return importTrustList(jws)
    }

    fun readerSigner(): ReaderRequestSigner? = reader.signer()

    private fun lastSequence(): Long? = trustSequence.load()?.trim()?.toLongOrNull()

    companion object {
        val TRUST_LIST_MEDIA_TYPES = setOf("application/lote+jwt", "application/jose", "application/jwt")
        const val MAX_TRUST_LIST_BYTES = 1024 * 1024
        private val FETCH_TIMEOUT: Duration = Duration.ofSeconds(15)

        fun create(context: Context): VerifierTrustConfiguration {
            val directory = File(context.noBackupFilesDir, "verifier-trust").apply { mkdirs() }
            return VerifierTrustConfiguration(
                directory = directory,
                reader = VerifierReaderProvisioning(
                    AndroidReaderProvisioningKeyStore(),
                    FileTextStore(File(directory, "reader-chain.pem")),
                ),
                loader = VerifierTrustListLoader(VerifierTrustListLoader.configuredOperatorAnchors()),
                trustListUri = BuildConfig.TRUST_LIST_URL.takeIf(String::isNotBlank)?.let(URI::create),
            )
        }
    }
}

internal class FileTextStore(private val file: File) : ProvisioningTextStore {
    override fun load(): String? = file.takeIf(File::isFile)?.readText(Charsets.UTF_8)

    override fun save(value: String) {
        val staging = File(file.parentFile, file.name + ".staging")
        staging.writeText(value, Charsets.UTF_8)
        check(staging.renameTo(file)) { "could not persist ${file.name}" }
    }

    override fun clear() {
        file.delete()
    }
}
