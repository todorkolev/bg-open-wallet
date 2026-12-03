package bg.openwallet.verifier

import android.content.Context
import bg.openwallet.verifier.proximity.AndroidReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.LoadedIacaTrustList
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import bg.openwallet.verifier.proximity.VerifierStatusListBundle
import bg.openwallet.verifier.proximity.PoaVerifierTrust
import java.util.Base64
import java.io.File
import java.security.cert.X509Certificate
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
    private val packagedTrustList: () -> String? = { null },
    private val packagedStatusBundle: () -> String? = { null },
    val poaTrust: PoaVerifierTrust? = null,
) {
    private val trustList = FileTextStore(File(directory, "iaca-trust-list.jws"))
    private val trustSequence = FileTextStore(File(directory, "iaca-trust-list.sequence"))
    private var cached: LoadedIacaTrustList? = null
    private val statusBundle = FileTextStore(File(directory, "status-lists.jws"), VerifierStatusListBundle.MAX_BYTES)
    private var cachedStatusBundle: VerifierStatusListBundle? = null
    private var statusBundleLoaded = false

    @Synchronized
    fun importTrustList(jws: String): LoadedIacaTrustList {
        val loaded = loader.load(jws, lastSequence() ?: currentTrustList()?.sequenceNumber)
        trustList.save(jws.trim())
        trustSequence.save(loaded.sequenceNumber.toString())
        cached = loaded
        return loaded
    }

    /** The current, verified and unexpired trust list, or `null` (trust unconfigured). */
    @Synchronized
    fun currentTrustList(): LoadedIacaTrustList? {
        cached?.let { if (clock().isBefore(it.nextUpdate)) return it }
        cached = runCatching {
            (trustList.load() ?: packagedTrustList())?.let { loader.load(it, lastSequence()) }
        }.getOrNull()
        return cached
    }

    fun iacaRoots(): List<X509Certificate> = currentTrustList()?.roots.orEmpty()

    @Synchronized
    fun importStatusBundle(text: String) {
        val bundle = VerifierStatusListBundle.parse(text)
        val trust = requireNotNull(poaTrust) { "Proof-of-age status trust is unconfigured" }
        require(iacaRoots().none { iaca -> trust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } })
        bundle.authenticate(trust, clock())
        statusBundle.save(text)
        cachedStatusBundle = bundle
        statusBundleLoaded = true
    }

    @Synchronized
    fun currentStatusBundle(): VerifierStatusListBundle? {
        if (!statusBundleLoaded) {
            cachedStatusBundle = runCatching {
                (statusBundle.load() ?: packagedStatusBundle())?.let(VerifierStatusListBundle::parse)
            }.getOrNull()
            statusBundleLoaded = true
        }
        return cachedStatusBundle
    }

    fun readerSigner(): ReaderRequestSigner? = reader.signer()

    private fun lastSequence(): Long? = trustSequence.load()?.trim()?.toLongOrNull()

    companion object {
        const val MAX_TRUST_LIST_BYTES = 1024 * 1024

        fun create(context: Context): VerifierTrustConfiguration {
            val directory = File(context.noBackupFilesDir, "verifier-trust").apply { mkdirs() }
            return VerifierTrustConfiguration(
                directory = directory,
                reader = VerifierReaderProvisioning(
                    AndroidReaderProvisioningKeyStore(),
                    FileTextStore(File(directory, "reader-chain.pem")),
                ),
                loader = VerifierTrustListLoader(VerifierTrustListLoader.configuredOperatorAnchors()),
                packagedTrustList = { packagedText("verifier-iaca-trust-list.jws", MAX_TRUST_LIST_BYTES) },
                packagedStatusBundle = { packagedText("status-lists.jws", VerifierStatusListBundle.MAX_BYTES) },
                poaTrust = runCatching {
                    val projection = requireNotNull(packagedText("poa-verifier-trust.json", MAX_TRUST_LIST_BYTES))
                    val crl = requireNotNull(packagedText("poa-document-signer-crl.b64", MAX_TRUST_LIST_BYTES))
                    PoaVerifierTrust.fromRelease(projection, Base64.getDecoder().decode(crl.trim()))
                }.getOrNull(),
            )
        }
        private fun packagedText(name: String, limit: Int): String? =
            VerifierTrustListLoader::class.java.getResourceAsStream(name)?.use { input ->
                val bytes = input.readBoundedBytes(limit) { "Packaged provisioning data exceeds the size limit" }
                bytes.toString(Charsets.UTF_8)
            }
    }
}

internal class FileTextStore(private val file: File, private val maxBytes: Int = 1024 * 1024) : ProvisioningTextStore {
    override fun load(): String? = file.takeIf(File::isFile)?.inputStream()?.use { input ->
        val bytes = input.readBoundedBytes(maxBytes) { "Stored provisioning data exceeds the size limit" }
        bytes.toString(Charsets.UTF_8)
    }

    override fun save(value: String) {
        val staging = File(file.parentFile, file.name + ".staging")
        staging.writeText(value, Charsets.UTF_8)
        check(staging.renameTo(file)) { "could not persist ${file.name}" }
    }

    override fun clear() {
        file.delete()
    }
}
