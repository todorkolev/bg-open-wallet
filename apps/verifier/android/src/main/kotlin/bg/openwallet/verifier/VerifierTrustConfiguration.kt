package bg.openwallet.verifier

import android.content.Context
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpoint
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.RpProjectionCheckpoint
import bg.openwallet.androidwallet.RpProjectionCheckpointStore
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
import java.security.MessageDigest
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
    private val expectedTrustProjectionGenesisDigest: String? = poaTrust?.initialTrustProjectionDigest,
) {
    private val trustList = FileTextStore(File(directory, "iaca-trust-list.jws"))
    private val trustSequence = FileTextStore(File(directory, "iaca-trust-list.sequence"))
    private val epochStore = FileTextStore(File(directory, "trust-status-epoch.json"), MAX_STATUS_IMPORT_BYTES)
    private val legacyProjectionStore = FileTextStore(File(directory, "trust-projection-chain.jws"), MAX_TRUST_REFRESH_BYTES)
    private val legacyStatusStore = FileTextStore(File(directory, "status-lists.jws"), MAX_STATUS_IMPORT_BYTES)
    private var cached: LoadedIacaTrustList? = null
    private val packagedPoaTrust = poaTrust
    private var epochLoaded = false
    private var hasPersistedProjection = false
    private var persistedProjection: PoaVerifierTrust.Companion.SignedTrustProjection? = null
    private var persistedHeadCheckpoint: PoaVerifierTrust.Companion.PersistedProjectionCheckpoint? = null
    private var persistedCrlDer: ByteArray? = null
    private var cachedStatusBundle: VerifierStatusListBundle? = null
    private var cachedStatusText: String? = null

    private class ParsedStatusImport(
        val bundle: VerifierStatusListBundle,
        val statusText: String,
        val projectionChain: List<String>?,
    )

    private class StagedTrustProjection(
        val verified: PoaVerifierTrust.Companion.SignedTrustProjection,
        val headCheckpoint: PoaVerifierTrust.Companion.PersistedProjectionCheckpoint,
        val crlDer: ByteArray?,
    )

    val poaTrust: PoaVerifierTrust?
        @Synchronized get() = runCatching {
            ensureEpochLoaded()
            if (hasPersistedProjection) {
                currentTrustProjection()?.trust
            } else {
                packagedPoaTrust
            }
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
     * genesis pin, contiguous sequence and `previous_digest` links against any previously accepted
     * head (including an expired persisted head on recovery), CRL rollback protection, atomic
     * generation persistence, and immediate trusted-time signer history refresh.
     */
    @Synchronized
    fun importTrustProjectionChain(
        chain: List<String>,
        documentSignerCrlDer: ByteArray? = null,
    ): PoaVerifierTrust.Companion.SignedTrustProjection {
        ensureEpochLoaded()
        val now = clock()
        val staged = stageTrustProjectionChain(chain, documentSignerCrlDer, now)
        commitEpochLocked(
            stagedProjection = staged,
            nextStatusBundle = cachedStatusBundle,
            nextStatusText = cachedStatusText,
        )
        return staged.verified
    }

    /**
     * Returns the currently active, verified, and UNEXPIRED trust projection head at the current
     * trusted time. Rechecks `head.expiresAt` on every call; expired persisted checkpoints are
     * retained internally solely to authenticate a valid successor chain on recovery.
     */
    @Synchronized
    fun currentTrustProjection(): PoaVerifierTrust.Companion.SignedTrustProjection? {
        ensureEpochLoaded()
        val persisted = persistedProjection ?: return null
        val now = runCatching { clock() }.getOrNull() ?: return null
        return persisted.takeIf { !it.head.issuedAt.isAfter(now.plusSeconds(300L)) && now.isBefore(it.head.expiresAt) }
    }

    /**
     * Atomically stages and validates any accompanying canonical `PROJECTION_TRUST` chain AND the
     * incoming status list bundle before committing BOTH as one generation. Any rejected status
     * bundle or crash between writes leaves the previous trust head and status bundle untouched.
     */
    @Synchronized
    fun importStatusBundle(text: String, documentSignerCrlDer: ByteArray? = null) {
        ensureEpochLoaded()
        val now = clock()
        val previousBundle = currentStatusBundleLocked()
        val parsed = parseStatusImport(text)
        val staged = parsed.projectionChain?.let { links ->
            stageTrustProjectionChain(links, documentSignerCrlDer, now)
        }
        val activeTrust = staged?.verified?.trust
            ?: if (hasPersistedProjection) {
                currentTrustProjection()?.trust
            } else {
                packagedPoaTrust
            }
            ?: throw IllegalArgumentException("Proof-of-age status trust is unconfigured or expired")

        val roots = iacaRoots()
        require(roots.none { iaca -> activeTrust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } }) {
            "Status roots must remain distinct from IACA roots"
        }
        parsed.bundle.authenticate(activeTrust, now)
        previousBundle?.let(parsed.bundle::requireSuccessor)

        commitEpochLocked(
            stagedProjection = staged,
            nextStatusBundle = parsed.bundle,
            nextStatusText = parsed.statusText,
        )
    }

    @Synchronized
    fun currentStatusBundle(): VerifierStatusListBundle? = runCatching {
        ensureEpochLoaded()
        currentStatusBundleLocked()
    }.getOrNull()

    private fun currentStatusBundleLocked(): VerifierStatusListBundle? {
        cachedStatusBundle?.let { return it }
        val packaged = packagedStatusBundle() ?: return null
        val parsed = parseStatusImport(packaged)
        require(parsed.projectionChain == null) { "Packaged status bundle must not carry inline trust refresh" }
        cachedStatusBundle = parsed.bundle
        cachedStatusText = parsed.statusText
        return parsed.bundle
    }

    private fun stageTrustProjectionChain(
        chain: List<String>,
        documentSignerCrlDer: ByteArray?,
        now: Instant,
    ): StagedTrustProjection {
        // Use the persisted checkpoint (even if expired) ONLY to authenticate a valid successor chain.
        val checkpoint = persistedProjection
        val baseline = checkpoint?.trust ?: packagedPoaTrust
        val activeSigners = checkpoint?.trust?.trustProjectionSigners?.takeIf { it.isNotEmpty() }
            ?: trustProjectionSigners.takeIf { it.isNotEmpty() }
            ?: baseline?.trustProjectionSigners.orEmpty()
        val knownStatusRoots = baseline?.statusRoots.orEmpty()
        val effectiveCrl = documentSignerCrlDer ?: persistedCrlDer ?: baseline?.documentSignerCrlEncoded()
        val genesisPin = expectedTrustProjectionGenesisDigest ?: baseline?.initialTrustProjectionDigest
        val verified = PoaVerifierTrust.importTrustProjectionChain(
            chain = chain,
            trustedSigners = activeSigners,
            knownStatusRoots = knownStatusRoots,
            now = now,
            expectedGenesisDigest = if (checkpoint == null) genesisPin else null,
            priorHead = checkpoint?.head,
            expectedRunId = baseline?.runId,
            expectedBootstrapDigest = checkpoint?.head?.bootstrapDigest ?: baseline?.bootstrapDigest,
            plannedTeardown = trustedTime?.plannedTeardown ?: baseline?.plannedTeardown,
            documentSignerCrlDer = effectiveCrl,
            allowExpiredHead = false,
        )
        val roots = iacaRoots()
        require(roots.none { iaca -> verified.trust.statusRoots.any { it.encoded.contentEquals(iaca.encoded) } }) {
            "Status roots must remain distinct from IACA roots"
        }
        if (baseline != null) {
            require(verified.trust.runId == baseline.runId && verified.trust.statusIssuer == baseline.statusIssuer) {
                "Trust projection changed run_id or status_issuer"
            }
            if (roots.isNotEmpty() && baseline.documentSignerCrlEncoded() != null && verified.trust.documentSignerCrlEncoded() != null) {
                val oldCrl = baseline.crlHead(roots)
                val newCrl = verified.trust.crlHead(roots, now)
                require(oldCrl.issuerSpki == newCrl.issuerSpki && oldCrl.point == newCrl.point) {
                    "Document signer CRL issuer or distribution point changed"
                }
                require(newCrl.number > oldCrl.number || newCrl == oldCrl) {
                    "Document signer CRL rollback or fork"
                }
            }
        }
        // Persist ONLY the verified current accepted projection head + chain checkpoint metadata (O(1) storage).
        val headJws = chain.last().trim()
        val headCheckpoint = PoaVerifierTrust.Companion.PersistedProjectionCheckpoint(
            headJws = headJws,
            genesisDigest = persistedHeadCheckpoint?.genesisDigest ?: genesisPin ?: verified.trust.initialTrustProjectionDigest,
            head = verified.head,
            projectionSigners = verified.trust.trustProjectionSigners,
        )
        require(headJws.toByteArray(Charsets.UTF_8).size <= MAX_TRUST_REFRESH_BYTES) {
            "Trust projection head exceeds storage limit"
        }
        return StagedTrustProjection(verified, headCheckpoint, effectiveCrl)
    }

    private fun commitEpochLocked(
        stagedProjection: StagedTrustProjection?,
        nextStatusBundle: VerifierStatusListBundle?,
        nextStatusText: String?,
    ) {
        val headToPersist = stagedProjection?.headCheckpoint ?: persistedHeadCheckpoint
        val crlToPersist = stagedProjection?.crlDer ?: persistedCrlDer
        val encoded = PoaVerifierTrust.encodeAtomicEpochState(
            persistedHead = headToPersist,
            documentSignerCrlDer = crlToPersist,
            statusBundleText = nextStatusText,
        )
        require(encoded.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES) {
            "Combined trust/status epoch exceeds storage limit"
        }
        // Single atomic file write (staging + rename) commits trust projection head and status bundle together.
        epochStore.save(encoded)

        if (stagedProjection != null) {
            persistedProjection = stagedProjection.verified
            hasPersistedProjection = true
            persistedHeadCheckpoint = stagedProjection.headCheckpoint
            persistedCrlDer = stagedProjection.crlDer
            if (stagedProjection.verified.trust.trustedTimeSigners.isNotEmpty()) {
                trustedTime?.updateSigners(stagedProjection.verified.trust.trustedTimeSigners)
            }
        }
        if (nextStatusBundle != null && nextStatusText != null) {
            cachedStatusBundle = nextStatusBundle
            cachedStatusText = nextStatusText
        }
        epochLoaded = true
    }

    private fun ensureEpochLoaded() {
        if (epochLoaded) return
        epochLoaded = true
        val raw = epochStore.load()?.takeIf(String::isNotBlank)
        if (raw == null) {
            migrateLegacyEpochLocked()
            return
        }
        val decoded = PoaVerifierTrust.decodeAtomicEpochState(raw) ?: return
        val crlBytes = decoded.documentSignerCrlDer ?: packagedPoaTrust?.documentSignerCrlEncoded()
        val activeSigners = trustProjectionSigners.takeIf { it.isNotEmpty() }
            ?: packagedPoaTrust?.trustProjectionSigners.orEmpty()
        val knownStatusRoots = packagedPoaTrust?.statusRoots.orEmpty()
        val genesisPin = expectedTrustProjectionGenesisDigest ?: packagedPoaTrust?.initialTrustProjectionDigest
        val now = runCatching { clock() }.getOrNull() ?: Instant.EPOCH

        val decodedHead = decoded.persistedHead
        if (decodedHead != null) {
            // Once a projection has been persisted, never clear it or fall back to packaged trust on expiry.
            hasPersistedProjection = true
            persistedHeadCheckpoint = decodedHead
            persistedCrlDer = crlBytes
            val reloaded = runCatching {
                PoaVerifierTrust.reloadPersistedTrustProjectionHead(
                    persisted = decodedHead,
                    packagedSigners = activeSigners,
                    knownStatusRoots = knownStatusRoots,
                    now = now,
                    expectedGenesisDigest = genesisPin,
                    expectedRunId = packagedPoaTrust?.runId,
                    expectedBootstrapDigest = packagedPoaTrust?.bootstrapDigest,
                    plannedTeardown = trustedTime?.plannedTeardown ?: packagedPoaTrust?.plannedTeardown,
                    documentSignerCrlDer = crlBytes,
                    allowExpiredHead = true,
                )
            }.getOrNull()
            persistedProjection = reloaded
            if (reloaded != null && reloaded.trust.trustedTimeSigners.isNotEmpty()) {
                trustedTime?.updateSigners(reloaded.trust.trustedTimeSigners)
            }
        } else if (decoded.projectionChain.isNotEmpty()) {
            // Backwards compatibility for pre-compaction trust-status-epoch.json files containing full chain arrays.
            hasPersistedProjection = true
            persistedCrlDer = crlBytes
            val reloaded = runCatching {
                PoaVerifierTrust.importTrustProjectionChain(
                    chain = decoded.projectionChain,
                    trustedSigners = activeSigners,
                    knownStatusRoots = knownStatusRoots,
                    now = now,
                    expectedGenesisDigest = genesisPin,
                    priorHead = null,
                    expectedRunId = packagedPoaTrust?.runId,
                    expectedBootstrapDigest = packagedPoaTrust?.bootstrapDigest,
                    plannedTeardown = trustedTime?.plannedTeardown ?: packagedPoaTrust?.plannedTeardown,
                    documentSignerCrlDer = crlBytes,
                    allowExpiredHead = true,
                )
            }.getOrNull()
            persistedProjection = reloaded
            if (reloaded != null) {
                persistedHeadCheckpoint = PoaVerifierTrust.Companion.PersistedProjectionCheckpoint(
                    headJws = decoded.projectionChain.last().trim(),
                    genesisDigest = genesisPin ?: reloaded.trust.initialTrustProjectionDigest,
                    head = reloaded.head,
                    projectionSigners = reloaded.trust.trustProjectionSigners,
                )
                if (reloaded.trust.trustedTimeSigners.isNotEmpty()) {
                    trustedTime?.updateSigners(reloaded.trust.trustedTimeSigners)
                }
            }
        }

        val statusText = decoded.statusBundleText
        if (statusText != null) {
            runCatching { VerifierStatusListBundle.parse(statusText) }.getOrNull()?.let { bundle ->
                cachedStatusBundle = bundle
                cachedStatusText = statusText
            }
        }
    }

    /**
     * One-time upgrade migration from pre-atomic `trust-projection-chain.jws` and/or
     * `status-lists.jws` files into the compact O(1) `trust-status-epoch.json`, verifying
     * signatures and preserving accepted rollback checkpoints instead of falling back to packaged trust.
     */
    private fun migrateLegacyEpochLocked() {
        val rawLegacyProj = legacyProjectionStore.load()?.takeIf(String::isNotBlank)
        val rawLegacyStatus = legacyStatusStore.load()?.takeIf(String::isNotBlank)
        if (rawLegacyProj == null && rawLegacyStatus == null) return

        val projLinks = mutableListOf<String>()
        if (rawLegacyProj != null) {
            projLinks += rawLegacyProj.lineSequence().map(String::trim).filter(String::isNotEmpty)
        }
        var extractedStatusText: String? = null
        if (rawLegacyStatus != null) {
            val trimmed = rawLegacyStatus.trim()
            when {
                trimmed.startsWith(TRUST_PROJECTION_PREFIX) && '\n' in trimmed -> {
                    val header = trimmed.substringBefore('\n').removePrefix(TRUST_PROJECTION_PREFIX).trim()
                    val inlineLinks = header.split(' ').filter(String::isNotBlank)
                    if (projLinks.isEmpty()) projLinks += inlineLinks
                    extractedStatusText = trimmed.substringAfter('\n').trim().takeIf(String::isNotBlank)
                }
                trimmed.startsWith(LEGACY_TRUST_REFRESH_PREFIX) && '\n' in trimmed -> {
                    // Prohibited legacy LoTE refresh authority is ignored, while the status list rollback checkpoint is kept.
                    extractedStatusText = trimmed.substringAfter('\n').trim().takeIf(String::isNotBlank)
                }
                else -> extractedStatusText = trimmed
            }
        }

        val crlBytes = packagedPoaTrust?.documentSignerCrlEncoded()
        var migratedHead: PoaVerifierTrust.Companion.PersistedProjectionCheckpoint? = null
        if (projLinks.isNotEmpty()) {
            hasPersistedProjection = true
            persistedCrlDer = crlBytes
            val activeSigners = trustProjectionSigners.takeIf { it.isNotEmpty() }
                ?: packagedPoaTrust?.trustProjectionSigners.orEmpty()
            val knownStatusRoots = packagedPoaTrust?.statusRoots.orEmpty()
            val genesisPin = expectedTrustProjectionGenesisDigest ?: packagedPoaTrust?.initialTrustProjectionDigest
            val now = runCatching { clock() }.getOrNull() ?: Instant.EPOCH
            val reloaded = runCatching {
                PoaVerifierTrust.importTrustProjectionChain(
                    chain = projLinks,
                    trustedSigners = activeSigners,
                    knownStatusRoots = knownStatusRoots,
                    now = now,
                    expectedGenesisDigest = genesisPin,
                    priorHead = null,
                    expectedRunId = packagedPoaTrust?.runId,
                    expectedBootstrapDigest = packagedPoaTrust?.bootstrapDigest,
                    plannedTeardown = trustedTime?.plannedTeardown ?: packagedPoaTrust?.plannedTeardown,
                    documentSignerCrlDer = crlBytes,
                    allowExpiredHead = true,
                )
            }.getOrNull()
            persistedProjection = reloaded
            if (reloaded != null) {
                migratedHead = PoaVerifierTrust.Companion.PersistedProjectionCheckpoint(
                    headJws = projLinks.last().trim(),
                    genesisDigest = genesisPin ?: reloaded.trust.initialTrustProjectionDigest,
                    head = reloaded.head,
                    projectionSigners = reloaded.trust.trustProjectionSigners,
                )
                persistedHeadCheckpoint = migratedHead
                if (reloaded.trust.trustedTimeSigners.isNotEmpty()) {
                    trustedTime?.updateSigners(reloaded.trust.trustedTimeSigners)
                }
            }
        }

        var migratedStatusText: String? = null
        if (extractedStatusText != null) {
            runCatching { VerifierStatusListBundle.parse(extractedStatusText) }.getOrNull()?.let { bundle ->
                cachedStatusBundle = bundle
                cachedStatusText = extractedStatusText
                migratedStatusText = extractedStatusText
            }
        }

        if (migratedHead != null || migratedStatusText != null) {
            val encoded = PoaVerifierTrust.encodeAtomicEpochState(
                persistedHead = migratedHead,
                documentSignerCrlDer = if (migratedHead != null) crlBytes else null,
                statusBundleText = migratedStatusText,
            )
            if (encoded.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES) {
                epochStore.save(encoded)
                legacyProjectionStore.clear()
                legacyStatusStore.clear()
            }
        }
    }

    private fun parseStatusImport(text: String): ParsedStatusImport {
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_STATUS_IMPORT_BYTES) {
            "Status import exceeds size limit"
        }
        val input = text.trim()
        require(!input.startsWith(LEGACY_TRUST_REFRESH_PREFIX)) {
            "Legacy LoTE operator trust refresh authority is prohibited; use canonical PROJECTION_TRUST"
        }
        if (!input.startsWith(TRUST_PROJECTION_PREFIX)) {
            return ParsedStatusImport(VerifierStatusListBundle.parse(input), input, null)
        }
        require('\n' in input) { "Trust projection import must be followed by a status bundle" }
        val headerLine = input.substringBefore('\n').removePrefix(TRUST_PROJECTION_PREFIX).trim()
        val links = headerLine.split(' ').filter(String::isNotBlank)
        require(links.isNotEmpty() && headerLine.length <= MAX_TRUST_REFRESH_BYTES) {
            "Trust projection header is empty or exceeds limit"
        }
        require(links.all(PoaVerifierTrust::isCanonicalTrustProjectionJws)) {
            "Only canonical trust-projection-signer PROJECTION_TRUST JWS links are accepted"
        }
        val statusText = input.substringAfter('\n').trim()
        return ParsedStatusImport(VerifierStatusListBundle.parse(statusText), statusText, links)
    }

    fun readerSigner(): ReaderRequestSigner? = reader.signer()

    private fun lastSequence(): Long? = trustSequence.load()?.trim()?.toLongOrNull()

    companion object {
        const val MAX_TRUST_LIST_BYTES = 1024 * 1024
        private const val MAX_TRUST_REFRESH_BYTES = 2 * 1024 * 1024
        const val MAX_STATUS_IMPORT_BYTES = VerifierStatusListBundle.MAX_BYTES + MAX_TRUST_REFRESH_BYTES
        private const val LEGACY_TRUST_REFRESH_PREFIX = "poa-trust-refresh "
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
            val projectionCheckpoints = FileRpProjectionCheckpointStore(File(directory, "rp-projection-checkpoints.tsv"))
            var configuration: VerifierTrustConfiguration? = null
            val approvedAccessRoots: () -> List<X509Certificate> = {
                (configuration?.currentTrustList()?.rpAccessRoots.orEmpty() + configuredAccessRoots).distinct()
            }
            val readerAccessPolicy: () -> ProximityReaderAccessPolicy? = {
                runCatching {
                    val crlB64 = requireNotNull(packagedText("rp-access-crl.b64", MAX_TRUST_LIST_BYTES)).trim()
                    val rpJws = requireNotNull(packagedText("rp-registry-projection.jws", MAX_TRUST_LIST_BYTES)).trim()
                    val signersBase64 = requireNotNull(packagedText("rp-projection-signers.base64", MAX_TRUST_LIST_BYTES))
                    val genesisPin = packagedText("rp-projection-genesis.sha256", 256)?.trim()?.takeIf(String::isNotEmpty)
                    buildPackagedReaderAccessPolicy(
                        crlBase64 = crlB64,
                        rpRegistryProjectionJws = rpJws,
                        projectionSignersBase64 = signersBase64,
                        expectedGenesisDigest = genesisPin,
                        expectedRunId = configuration?.poaTrust?.runId,
                        crlCheckpointStore = crlCheckpoints,
                        projectionCheckpointStore = projectionCheckpoints,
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

        internal fun buildPackagedReaderAccessPolicy(
            crlBase64: String,
            rpRegistryProjectionJws: String,
            projectionSignersBase64: String,
            expectedGenesisDigest: String? = null,
            expectedRunId: String? = null,
            crlCheckpointStore: ReaderAccessCrlCheckpointStore,
            projectionCheckpointStore: RpProjectionCheckpointStore,
        ): ProximityReaderAccessPolicy {
            val trimmedJws = rpRegistryProjectionJws.trim()
            val signers = parseSpkiPublicKeys(projectionSignersBase64)
            require(trimmedJws.isNotEmpty() && signers.isNotEmpty()) {
                "Packaged RP registry projection and signers are required"
            }
            val resolvedGenesis = expectedGenesisDigest?.trim()?.takeIf(String::isNotEmpty)
                ?: MessageDigest.getInstance("SHA-256")
                    .digest(trimmedJws.toByteArray(Charsets.US_ASCII))
                    .joinToString("") { "%02x".format(it) }
            return ProximityReaderAccessPolicy(
                accessCertificateCrlDer = Base64.getDecoder().decode(crlBase64.trim()),
                rpRegistryProjectionJws = trimmedJws,
                trustedProjectionSigners = signers,
                expectedRunId = expectedRunId,
                expectedIntendedUse = VerifierReaderProvisioning.DEFAULT_INTENDED_USE,
                crlCheckpointStore = crlCheckpointStore,
                projectionCheckpointStore = projectionCheckpointStore,
                expectedGenesisDigest = resolvedGenesis,
            )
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

internal class FileRpProjectionCheckpointStore(
    private val file: File,
) : RpProjectionCheckpointStore {
    private val textStore = FileTextStore(file, 256 * 1024)

    @Synchronized
    override fun load(profileId: String, runId: String): RpProjectionCheckpoint? = loadAll()["$profileId|$runId"]

    @Synchronized
    override fun save(checkpoint: RpProjectionCheckpoint) {
        val map = loadAll().toMutableMap()
        map["${checkpoint.profileId}|${checkpoint.runId}"] = checkpoint
        val encoded = map.entries.sortedBy { it.key }.joinToString("\n") { (_, entry) ->
            "${entry.profileId}\t${entry.runId}\t${entry.sequence}\t${entry.compactDigest}\t${entry.issuedAt}"
        }
        textStore.save(encoded)
    }

    private fun loadAll(): Map<String, RpProjectionCheckpoint> {
        val raw = textStore.load()?.takeIf(String::isNotBlank) ?: return emptyMap()
        val out = LinkedHashMap<String, RpProjectionCheckpoint>()
        for (line in raw.lineSequence()) {
            if (line.isBlank()) continue
            val parts = line.split('\t')
            require(parts.size == 5) { "Malformed rp projection checkpoint entry" }
            val checkpoint = RpProjectionCheckpoint(
                profileId = parts[0],
                runId = parts[1],
                sequence = parts[2].toLong(),
                compactDigest = parts[3],
                issuedAt = Instant.parse(parts[4]),
            )
            out["${checkpoint.profileId}|${checkpoint.runId}"] = checkpoint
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
