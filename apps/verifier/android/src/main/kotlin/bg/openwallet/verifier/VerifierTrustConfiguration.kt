package bg.openwallet.verifier

import android.content.Context
import bg.openwallet.verifier.proximity.AndroidReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.LoadedIacaTrustList
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import bg.openwallet.verifier.proximity.VerifierTrustedTime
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
    poaTrust: PoaVerifierTrust? = null,
    private val operatorAnchors: List<X509Certificate> = emptyList(),
    val trustedTime: VerifierTrustedTime? = null,
) {
    private val trustList = FileTextStore(File(directory, "iaca-trust-list.jws"))
    private val trustSequence = FileTextStore(File(directory, "iaca-trust-list.sequence"))
    private var cached: LoadedIacaTrustList? = null
    private val packagedPoaTrust = poaTrust
    private val statusBundle = FileTextStore(File(directory, "status-lists.jws"), MAX_STATUS_IMPORT_BYTES)
    private var cachedStatus: StatusEpoch? = null
    private var statusBundleLoaded = false

    private class StatusEpoch(val bundle: VerifierStatusListBundle, val refresh: String?)

    val poaTrust: PoaVerifierTrust?
        @Synchronized get() = runCatching { resolveTrust(currentStatus()?.refresh)?.trust ?: packagedPoaTrust }.getOrNull()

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
        val previous = currentStatus()
        val candidate = parseStatus(text)
        val refresh = candidate.refresh ?: previous?.refresh
        val updated = resolveTrust(refresh)
        val trust = requireNotNull(updated?.trust ?: packagedPoaTrust) { "Proof-of-age status trust is unconfigured" }
        val roots = iacaRoots()
        require(roots.none { iaca -> trust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } })
        if (candidate.refresh != null) {
            val current = resolveTrust(previous?.refresh)
            val baseline = requireNotNull(current?.trust ?: packagedPoaTrust)
            require(trust.runId == baseline.runId && trust.statusIssuer == baseline.statusIssuer)
            if (current != null) {
                val sequence = checkNotNull(updated).sequence
                require(sequence > current.sequence || (sequence == current.sequence && refresh == previous?.refresh)) {
                    "Proof-of-age trust refresh rollback or fork"
                }
            }
            val oldCrl = baseline.crlHead(roots)
            val newCrl = trust.crlHead(roots, clock())
            require(oldCrl.issuerSpki == newCrl.issuerSpki && oldCrl.point == newCrl.point)
            require(newCrl.number > oldCrl.number || newCrl == oldCrl) { "Document signer CRL rollback or fork" }
        }
        candidate.bundle.authenticate(trust, clock())
        previous?.bundle?.let(candidate.bundle::requireSuccessor)
        val statusText = if (candidate.refresh == null) text.trim() else text.trim().substringAfter('\n')
        val next = if (refresh == null) statusText else "$TRUST_REFRESH_PREFIX$refresh\n$statusText"
        require(next.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES)
        statusBundle.save(next)
        cachedStatus = StatusEpoch(candidate.bundle, refresh)
        statusBundleLoaded = true
    }

    @Synchronized
    fun currentStatusBundle(): VerifierStatusListBundle? = runCatching { currentStatus()?.bundle }.getOrNull()

    private fun currentStatus(): StatusEpoch? {
        if (!statusBundleLoaded) {
            cachedStatus = (statusBundle.load() ?: packagedStatusBundle())?.let(::parseStatus)
            statusBundleLoaded = true
        }
        return cachedStatus
    }

    private fun parseStatus(text: String): StatusEpoch {
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES)
        val input = text.trim()
        if (!input.startsWith(TRUST_REFRESH_PREFIX)) return StatusEpoch(VerifierStatusListBundle.parse(input), null)
        val refresh = input.substringBefore('\n').removePrefix(TRUST_REFRESH_PREFIX)
        require(refresh.isNotBlank() && refresh.length <= MAX_TRUST_REFRESH_BYTES && '\n' in input)
        return StatusEpoch(VerifierStatusListBundle.parse(input.substringAfter('\n')), refresh)
    }

    private fun resolveTrust(refresh: String?): PoaVerifierTrust.Companion.SignedRefresh? =
        refresh?.let { PoaVerifierTrust.importRefresh(it, operatorAnchors, clock()) }

    fun readerSigner(): ReaderRequestSigner? = reader.signer()

    private fun lastSequence(): Long? = trustSequence.load()?.trim()?.toLongOrNull()

    companion object {
        const val MAX_TRUST_LIST_BYTES = 1024 * 1024
        private const val MAX_TRUST_REFRESH_BYTES = 2 * 1024 * 1024
        const val MAX_STATUS_IMPORT_BYTES = VerifierStatusListBundle.MAX_BYTES + MAX_TRUST_REFRESH_BYTES
        private const val TRUST_REFRESH_PREFIX = "poa-trust-refresh "

        fun create(context: Context): VerifierTrustConfiguration {
            val directory = File(context.noBackupFilesDir, "verifier-trust").apply { mkdirs() }
            val operatorAnchors = VerifierTrustListLoader.configuredOperatorAnchors()
            val trustedTime = runCatching {
                val pins = requireNotNull(packagedText("verifier-trusted-time.json", MAX_TRUST_LIST_BYTES))
                VerifierTrustedTime.fromRelease(pins, android.os.SystemClock::elapsedRealtime)
            }.getOrNull()
            val trustedClock: () -> Instant? = { trustedTime?.now() }
            val clock = { checkNotNull(trustedClock()) { "Trusted time is unconfigured" } }
            val configuredAccessRoots = VerifierTrustListLoader.configuredRpAccessRoots()
            var configuration: VerifierTrustConfiguration? = null
            val approvedAccessRoots: () -> List<X509Certificate> = {
                (configuration?.currentTrustList()?.rpAccessRoots.orEmpty() + configuredAccessRoots).distinct()
            }
            return VerifierTrustConfiguration(
                directory = directory,
                reader = VerifierReaderProvisioning(
                    keys = AndroidReaderProvisioningKeyStore(),
                    store = FileTextStore(File(directory, "reader-chain.pem")),
                    approvedAccessRoots = approvedAccessRoots,
                    clock = trustedClock,
                ),
                loader = VerifierTrustListLoader(operatorAnchors, clock),
                clock = clock,
                trustedTime = trustedTime,
                operatorAnchors = operatorAnchors,
                packagedTrustList = { packagedText("verifier-iaca-trust-list.jws", MAX_TRUST_LIST_BYTES) },
                packagedStatusBundle = { packagedText("status-lists.jws", VerifierStatusListBundle.MAX_BYTES) },
                poaTrust = runCatching {
                    val projection = requireNotNull(packagedText("poa-verifier-trust.json", MAX_TRUST_LIST_BYTES))
                    val crl = requireNotNull(packagedText("poa-document-signer-crl.b64", MAX_TRUST_LIST_BYTES))
                    PoaVerifierTrust.fromRelease(projection, Base64.getDecoder().decode(crl.trim()))
                }.getOrNull(),
            ).also { configuration = it }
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
