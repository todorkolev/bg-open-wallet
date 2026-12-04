package bg.openwallet.verifier

import android.content.Context
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpoint
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpointStore
import bg.openwallet.verifier.proximity.AndroidReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.LoadedIacaTrustList
import bg.openwallet.verifier.proximity.PoaVerifierTrust
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierStatusListBundle
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import bg.openwallet.verifier.proximity.VerifierTrustedTime
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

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
    private val trustProjectionSigners: List<PoaVerifierTrust.TrustProjectionSigner> = poaTrust?.trustProjectionSigners.orEmpty(),
) {
    private val trustList = FileTextStore(File(directory, "iaca-trust-list.jws"))
    private val trustSequence = FileTextStore(File(directory, "iaca-trust-list.sequence"))
    private val trustProjectionStore = FileTextStore(File(directory, "trust-projection-chain.jws"), MAX_TRUST_REFRESH_BYTES)
    private var cached: LoadedIacaTrustList? = null
    private val packagedPoaTrust = poaTrust
    private val statusBundle = FileTextStore(File(directory, "status-lists.jws"), MAX_STATUS_IMPORT_BYTES)
    private var cachedStatus: StatusEpoch? = null
    private var statusBundleLoaded = false
    private var cachedProjection: PoaVerifierTrust.Companion.SignedTrustProjection? = null
    private var projectionLoaded = false

    private class StatusEpoch(val bundle: VerifierStatusListBundle, val refresh: String?)

    val poaTrust: PoaVerifierTrust?
        @Synchronized get() = runCatching {
            currentTrustProjection()?.trust
                ?: resolveTrust(currentStatus()?.refresh)?.trust
                ?: packagedPoaTrust
        }.getOrNull()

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

    /**
     * Imports a canonical `trust-projection-signer` compact JWS chain (`PROJECTION_TRUST`), enforcing
     * contiguous sequence and `previous_digest` links against any previously accepted head and CRL
     * rollback protection against the current baseline.
     */
    @Synchronized
    fun importTrustProjectionChain(
        chain: List<String>,
        documentSignerCrlDer: ByteArray? = null,
    ): PoaVerifierTrust.Companion.SignedTrustProjection {
        val current = currentTrustProjection()
        val baseline = current?.trust ?: packagedPoaTrust
        val activeSigners = current?.trust?.trustProjectionSigners?.takeIf { it.isNotEmpty() }
            ?: trustProjectionSigners.takeIf { it.isNotEmpty() }
            ?: baseline?.trustProjectionSigners.orEmpty()
        val verified = PoaVerifierTrust.importTrustProjectionChain(
            chain = chain,
            trustedSigners = activeSigners,
            now = clock(),
            priorHead = current?.head,
            expectedRunId = baseline?.runId,
            plannedTeardown = trustedTime?.plannedTeardown ?: baseline?.plannedTeardown,
            fallbackCrlBytes = documentSignerCrlDer,
        )
        val roots = iacaRoots()
        require(roots.none { iaca -> verified.trust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } }) {
            "Status roots must remain distinct from IACA roots"
        }
        if (baseline != null) {
            require(verified.trust.runId == baseline.runId && verified.trust.statusIssuer == baseline.statusIssuer) {
                "Trust projection changed run_id or status_issuer"
            }
            if (roots.isNotEmpty()) {
                val oldCrl = baseline.crlHead(roots)
                val newCrl = verified.trust.crlHead(roots, clock())
                require(oldCrl.issuerSpki == newCrl.issuerSpki && oldCrl.point == newCrl.point) {
                    "Document signer CRL issuer or distribution point changed"
                }
                require(newCrl.number > oldCrl.number || newCrl == oldCrl) {
                    "Document signer CRL rollback or fork"
                }
            }
        }
        val persistedChain = buildList {
            val existing = trustProjectionStore.load()?.lineSequence()?.map(String::trim)?.filter(String::isNotEmpty)?.toList().orEmpty()
            if (current != null && existing.isNotEmpty()) {
                addAll(existing)
                for (entry in chain.map(String::trim)) {
                    if (lastOrNull() != entry) add(entry)
                }
            } else {
                addAll(chain.map(String::trim))
            }
        }
        val encodedChain = persistedChain.joinToString("\n")
        require(encodedChain.toByteArray(Charsets.UTF_8).size <= MAX_TRUST_REFRESH_BYTES) {
            "Trust projection chain exceeds storage limit"
        }
        trustProjectionStore.save(encodedChain)
        cachedProjection = verified
        projectionLoaded = true
        return verified
    }

    @Synchronized
    fun currentTrustProjection(): PoaVerifierTrust.Companion.SignedTrustProjection? {
        if (!projectionLoaded) {
            val stored = trustProjectionStore.load()?.lineSequence()?.map(String::trim)?.filter(String::isNotEmpty)?.toList().orEmpty()
            if (stored.isNotEmpty()) {
                val activeSigners = trustProjectionSigners.takeIf { it.isNotEmpty() }
                    ?: packagedPoaTrust?.trustProjectionSigners.orEmpty()
                cachedProjection = runCatching {
                    PoaVerifierTrust.importTrustProjectionChain(
                        chain = stored,
                        trustedSigners = activeSigners,
                        now = clock(),
                        priorHead = null,
                        expectedRunId = packagedPoaTrust?.runId,
                        plannedTeardown = trustedTime?.plannedTeardown ?: packagedPoaTrust?.plannedTeardown,
                    )
                }.getOrNull()
            }
            projectionLoaded = true
        }
        return cachedProjection
    }

    @Synchronized
    fun importStatusBundle(text: String) {
        val previous = currentStatus()
        val candidate = parseStatus(text)
        val refresh = candidate.refresh ?: previous?.refresh
        val isCanonicalProjection = candidate.refresh?.let { raw ->
            raw.split(' ').filter(String::isNotBlank).all(PoaVerifierTrust::isCanonicalTrustProjectionJws)
        } == true

        val trust: PoaVerifierTrust
        if (isCanonicalProjection) {
            val chainLinks = checkNotNull(candidate.refresh).split(' ').filter(String::isNotBlank)
            val updated = importTrustProjectionChain(chainLinks)
            trust = updated.trust
        } else {
            val updated = resolveTrust(refresh)
            trust = requireNotNull(updated?.trust ?: currentTrustProjection()?.trust ?: packagedPoaTrust) {
                "Proof-of-age status trust is unconfigured"
            }
            val roots = iacaRoots()
            require(roots.none { iaca -> trust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } })
            if (candidate.refresh != null) {
                val current = resolveTrust(previous?.refresh)
                val baseline = requireNotNull(current?.trust ?: currentTrustProjection()?.trust ?: packagedPoaTrust)
                require(trust.runId == baseline.runId && trust.statusIssuer == baseline.statusIssuer)
                if (current != null) {
                    val sequence = checkNotNull(updated).sequence
                    require(
                        sequence == current.sequence + 1 ||
                            (sequence == current.sequence && refresh == previous?.refresh),
                    ) {
                        "Proof-of-age trust refresh rollback, gap, or fork"
                    }
                }
                val oldCrl = baseline.crlHead(roots)
                val newCrl = trust.crlHead(roots, clock())
                require(oldCrl.issuerSpki == newCrl.issuerSpki && oldCrl.point == newCrl.point)
                require(newCrl.number > oldCrl.number || newCrl == oldCrl) { "Document signer CRL rollback or fork" }
            }
        }
        candidate.bundle.authenticate(trust, clock())
        previous?.bundle?.let(candidate.bundle::requireSuccessor)
        val statusText = if (candidate.refresh == null) text.trim() else text.trim().substringAfter('\n')
        val persistedRefresh = if (isCanonicalProjection) null else refresh
        val next = if (persistedRefresh == null) statusText else "$TRUST_REFRESH_PREFIX$persistedRefresh\n$statusText"
        require(next.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES)
        statusBundle.save(next)
        cachedStatus = StatusEpoch(candidate.bundle, persistedRefresh)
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
        val prefix = when {
            input.startsWith(TRUST_PROJECTION_PREFIX) -> TRUST_PROJECTION_PREFIX
            input.startsWith(TRUST_REFRESH_PREFIX) -> TRUST_REFRESH_PREFIX
            else -> return StatusEpoch(VerifierStatusListBundle.parse(input), null)
        }
        val refresh = input.substringBefore('\n').removePrefix(prefix).trim()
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
        private const val TRUST_PROJECTION_PREFIX = "poa-trust-projection "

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
            val crlCheckpoints = FileReaderAccessCrlCheckpointStore(File(directory, "rp-access-crl-checkpoints.json"))
            var configuration: VerifierTrustConfiguration? = null
            val approvedAccessRoots: () -> List<X509Certificate> = {
                (configuration?.currentTrustList()?.rpAccessRoots.orEmpty() + configuredAccessRoots).distinct()
            }
            val readerAccessPolicy: () -> ProximityReaderAccessPolicy? = {
                runCatching {
                    val crlB64 = requireNotNull(packagedText("rp-access-crl.b64", MAX_TRUST_LIST_BYTES)).trim()
                    val rpJws = requireNotNull(packagedText("rp-registry-projection.jws", MAX_TRUST_LIST_BYTES)).trim()
                    val signers = parseSpkiPublicKeys(
                        requireNotNull(packagedText("rp-projection-signers.base64", MAX_TRUST_LIST_BYTES)),
                    )
                    require(signers.isNotEmpty())
                    ProximityReaderAccessPolicy(
                        accessCertificateCrlDer = Base64.getDecoder().decode(crlB64),
                        rpRegistryProjectionJws = rpJws,
                        trustedProjectionSigners = signers,
                        expectedRunId = configuration?.poaTrust?.runId,
                        expectedIntendedUse = VerifierReaderProvisioning.DEFAULT_INTENDED_USE,
                        crlCheckpointStore = crlCheckpoints,
                    )
                }.getOrNull()
            }
            return VerifierTrustConfiguration(
                directory = directory,
                reader = VerifierReaderProvisioning(
                    keys = AndroidReaderProvisioningKeyStore(),
                    store = FileTextStore(File(directory, "reader-chain.pem")),
                    approvedAccessRoots = approvedAccessRoots,
                    clock = trustedClock,
                    readerAccessPolicy = readerAccessPolicy,
                    plannedTeardown = { trustedTime?.plannedTeardown ?: configuration?.poaTrust?.plannedTeardown },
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

        private fun parseSpkiPublicKeys(encoded: String): List<PublicKey> =
            encoded.lineSequence()
                .map { it.filterNot(Char::isWhitespace) }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .map { line ->
                    val spki = Base64.getDecoder().decode(line)
                    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
                }
                .toList()

        private fun packagedText(name: String, limit: Int): String? =
            VerifierTrustListLoader::class.java.getResourceAsStream(name)?.use { input ->
                val bytes = input.readBoundedBytes(limit) { "Packaged provisioning data exceeds the size limit" }
                bytes.toString(Charsets.UTF_8)
            }
    }
}

internal class FileReaderAccessCrlCheckpointStore(
    private val file: File,
) : ReaderAccessCrlCheckpointStore {
    private val textStore = FileTextStore(file, 256 * 1024)

    @Synchronized
    override fun load(distributionPoint: String): ReaderAccessCrlCheckpoint? = loadAll()[distributionPoint]

    @Synchronized
    override fun save(checkpoint: ReaderAccessCrlCheckpoint) {
        val map = loadAll().toMutableMap()
        map[checkpoint.distributionPoint] = checkpoint
        val encoded = map.entries.sortedBy { it.key }.joinToString("\n") { (dp, entry) ->
            "$dp\t${entry.crlNumber}\t${entry.derDigest}"
        }
        textStore.save(encoded)
    }

    private fun loadAll(): Map<String, ReaderAccessCrlCheckpoint> {
        val raw = textStore.load()?.takeIf(String::isNotBlank) ?: return emptyMap()
        val out = LinkedHashMap<String, ReaderAccessCrlCheckpoint>()
        for (line in raw.lineSequence()) {
            if (line.isBlank()) continue
            val parts = line.split('\t')
            require(parts.size == 3) { "Malformed rp access CRL checkpoint entry" }
            out[parts[0]] = ReaderAccessCrlCheckpoint(
                distributionPoint = parts[0],
                crlNumber = BigInteger(parts[1]),
                derDigest = parts[2],
            )
        }
        return out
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
