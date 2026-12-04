package bg.openwallet.wallet.trust

import android.content.Context
import bg.openwallet.androidwallet.InMemoryReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.InMemoryRpProjectionCheckpointStore
import bg.openwallet.androidwallet.LoteTrustListVerifier
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpoint
import bg.openwallet.androidwallet.ReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.RpProjectionCheckpoint
import bg.openwallet.androidwallet.RpProjectionCheckpointStore
import bg.openwallet.androidwallet.VerifiedLoteTrustList
import bg.openwallet.androidwallet.VerifiedRpProjectionChainHead
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.json
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.math.BigInteger
import java.security.KeyFactory
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

/** Sealed persistence for the signed trust list (sequence number + compact JWS). */
internal interface TrustListVault {
    fun read(): String?
    fun write(value: String)
}

/** Encrypted persistence for ReaderAuth CRL rollback checkpoints `(dp, crlNumber, derDigest)`. */
internal class EncryptedReaderAccessCrlCheckpointStore(
    private val storage: EncryptedWalletStorage,
) : ReaderAccessCrlCheckpointStore {
    @Synchronized
    override fun load(distributionPoint: String): ReaderAccessCrlCheckpoint? = loadAll()[distributionPoint]

    @Synchronized
    override fun save(checkpoint: ReaderAccessCrlCheckpoint) {
        val next = loadAll().toMutableMap()
        next[checkpoint.distributionPoint] = checkpoint
        val encoded = json(
            next.mapValues { (_, row) ->
                mapOf(
                    "crl_number" to row.crlNumber.toString(),
                    "der_digest" to row.derDigest,
                )
            },
        )
        try {
            storage.write(storage.seal(encoded, AAD))
        } finally {
            encoded.fill(0)
        }
    }

    private fun loadAll(): Map<String, ReaderAccessCrlCheckpoint> {
        val sealed = storage.read() ?: return emptyMap()
        val plain = storage.open(sealed, AAD)
        return try {
            val obj = WalletWireJson.decodeResponseObject(plain)
            obj.mapValues { (dp, entry) ->
                val row = entry as Map<*, *>
                ReaderAccessCrlCheckpoint(
                    distributionPoint = dp,
                    crlNumber = BigInteger(requireNotNull(row["crl_number"]) as String),
                    derDigest = requireNotNull(row["der_digest"]) as String,
                )
            }
        } finally {
            plain.fill(0)
        }
    }

    private companion object {
        val AAD = "bg.openwallet.wallet.trust.rp-access-crl-checkpoints.v1".toByteArray(Charsets.US_ASCII)
    }
}

/** Encrypted persistence for RP registry JWS projection chain checkpoints. */
internal class EncryptedRpProjectionCheckpointStore(
    private val storage: EncryptedWalletStorage,
) : RpProjectionCheckpointStore {
    @Synchronized
    override fun load(profileId: String, runId: String): RpProjectionCheckpoint? = loadAll()["$profileId|$runId"]

    @Synchronized
    override fun save(checkpoint: RpProjectionCheckpoint) {
        val next = loadAll().toMutableMap()
        next["${checkpoint.profileId}|${checkpoint.runId}"] = checkpoint
        val encoded = json(
            next.mapValues { (_, row) ->
                mapOf(
                    "compact_digest" to row.compactDigest,
                    "issued_at" to row.issuedAt.toString(),
                    "profile_id" to row.profileId,
                    "run_id" to row.runId,
                    "sequence" to row.sequence,
                )
            },
        )
        try {
            storage.write(storage.seal(encoded, AAD))
        } finally {
            encoded.fill(0)
        }
    }

    private fun loadAll(): Map<String, RpProjectionCheckpoint> {
        val sealed = storage.read() ?: return emptyMap()
        val plain = storage.open(sealed, AAD)
        return try {
            val obj = WalletWireJson.decodeResponseObject(plain)
            obj.mapValues { (_, entry) ->
                val row = entry as Map<*, *>
                RpProjectionCheckpoint(
                    profileId = requireNotNull(row["profile_id"]) as String,
                    runId = requireNotNull(row["run_id"]) as String,
                    sequence = (requireNotNull(row["sequence"]) as Number).toLong(),
                    compactDigest = requireNotNull(row["compact_digest"]) as String,
                    issuedAt = Instant.parse(requireNotNull(row["issued_at"]) as String),
                )
            }
        } finally {
            plain.fill(0)
        }
    }

    private companion object {
        val AAD = "bg.openwallet.wallet.trust.rp-projection-checkpoints.v1".toByteArray(Charsets.US_ASCII)
    }
}

/**
 * The wallet's signed trust cache: one ETSI LoTE JWS verified against build-pinned operator
 * anchors, persisted encrypted and re-verified on load (expiry, rollback, signer chain). Reader
 * (WRPAC issuer) roots and mdoc issuer (IACA) roots are derived only from it. An absent, stale or
 * invalid list yields no anchors, so proximity requests and credential admission fail closed.
 */
internal class WalletTrustStore(
    private val vault: TrustListVault,
    operatorAnchors: List<X509Certificate>,
    private val clock: () -> Instant = Instant::now,
    private val bundledList: () -> String? = { null },
    private val readerAccessVault: TrustListVault? = null,
    private val bundledReaderAccessCrl: () -> ByteArray? = { null },
    private val bundledRpRegistryProjection: () -> String? = { null },
    private val bundledRpProjectionSigners: () -> List<PublicKey> = { emptyList() },
    private val crlCheckpointStore: ReaderAccessCrlCheckpointStore = InMemoryReaderAccessCrlCheckpointStore(),
    private val projectionCheckpointStore: RpProjectionCheckpointStore = InMemoryRpProjectionCheckpointStore(),
) {
    private val verifier = LoteTrustListVerifier(
        operatorAnchors,
        clock = clock,
        admittedServiceTypes = LoteTrustListVerifier.DEFAULT_SERVICE_TYPES + LoteTrustListVerifier.WRPAC_ISSUANCE,
    )
    private var cached: VerifiedLoteTrustList? = null

    @Synchronized
    fun import(compactJws: String): VerifiedLoteTrustList {
        val verified = verifier.load(compactJws, storedSequence())
        vault.write("${verified.sequenceNumber}\n${compactJws.trim()}")
        cached = verified
        return verified
    }

    @Synchronized
    fun current(): VerifiedLoteTrustList? {
        cached?.let { if (clock().isBefore(it.nextUpdate)) return it }
        val stored = vault.read()?.substringAfter('\n', "")?.takeIf(String::isNotBlank)
        cached = stored?.let { runCatching { verifier.load(it, storedSequence()) }.getOrNull() }
            ?: bundledList()?.let { bundled -> runCatching { import(bundled) }.getOrNull() }
        return cached
    }

    /** ISO/IEC 18013-5 reader trust anchors: CAs of granted WRPAC issuance services. */
    fun readerRoots(): List<X509Certificate> =
        current()?.rootsByServiceType?.get(LoteTrustListVerifier.WRPAC_ISSUANCE).orEmpty()

    /** PID issuer (IACA) roots: CAs of granted PID issuance services only. */
    fun pidIssuerRoots(): List<X509Certificate> =
        current()?.rootsByServiceType?.get(LoteTrustListVerifier.PID_ISSUANCE).orEmpty().distinct()

    /** EAA (mDL / EHIC) issuer roots: CAs of granted EAA issuance services only. */
    fun eaaIssuerRoots(): List<X509Certificate> = current()?.let { list ->
        EAA_SERVICE_TYPES.flatMap { list.rootsByServiceType[it].orEmpty() }.distinct()
    }.orEmpty()

    /** All mdoc/SD-JWT issuer roots (union of granted PID and EAA issuance services). */
    fun issuerRoots(): List<X509Certificate> = (pidIssuerRoots() + eaaIssuerRoots()).distinct()

    @Synchronized
    fun currentRpProjectionCheckpoint(
        runId: String,
        profileId: String = ProximityReaderAccessPolicy.DEFAULT_PROFILE_ID,
    ): RpProjectionCheckpoint? = projectionCheckpointStore.load(profileId, runId)

    /**
     * Verifies a contiguous canonical `PROJECTION_RP_REGISTRY` chain against the current trusted
     * signers, genesis pin, and rollback checkpoint, then atomically persists the verified head
     * JWS, CRL, and advanced checkpoint so ReaderAuth stays active past the initial 24h window.
     */
    @Synchronized
    fun importVerifiedRpRegistryProjectionChain(
        chain: List<String>,
        crlDer: ByteArray? = null,
        expectedRunId: String? = null,
        expectedGenesisDigest: String? = null,
        now: Instant = clock(),
    ): VerifiedRpProjectionChainHead {
        val currentPolicy = proximityReaderAccessPolicy(expectedRunId, expectedGenesisDigest)
        val verified = MdocDeviceRequestVerifier.verifyRpProjectionChain(
            chain = chain,
            policy = currentPolicy,
            now = now,
            commitCheckpoint = false,
        )
        val effectiveCrl = crlDer?.takeIf(ByteArray::isNotEmpty) ?: currentPolicy.accessCertificateCrlDer
        require(effectiveCrl.isNotEmpty() && currentPolicy.trustedProjectionSigners.isNotEmpty()) {
            "Reader access state requires CRL and trusted RP projection signers"
        }
        importReaderAccessState(
            crlDer = effectiveCrl,
            rpRegistryProjectionJws = verified.headJws,
            projectionSigners = currentPolicy.trustedProjectionSigners,
        )
        val prior = projectionCheckpointStore.load(verified.profileId, verified.runId)
        if (prior == null || verified.checkpoint.sequence > prior.sequence) {
            projectionCheckpointStore.save(verified.checkpoint)
        }
        return verified
    }

    /**
     * Persists refreshed ReaderAuth access-certificate CRL and canonical RP registry compact JWS
     * projection state for proximity verification.
     */
    @Synchronized
    fun importReaderAccessState(
        crlDer: ByteArray,
        rpRegistryProjectionJws: String,
        projectionSigners: List<PublicKey>,
    ) {
        require(crlDer.isNotEmpty() && rpRegistryProjectionJws.isNotBlank() && projectionSigners.isNotEmpty()) {
            "Reader access state requires CRL, canonical RP projection JWS, and trusted signers"
        }
        val b64 = Base64.getEncoder()
        val encoded = json(
            mapOf(
                "crl_b64" to b64.encodeToString(crlDer),
                "rp_projection_jws" to rpRegistryProjectionJws.trim(),
                "signers_spki_b64" to projectionSigners.map { b64.encodeToString(it.encoded) },
            ),
        )
        readerAccessVault?.write(encoded.toString(Charsets.UTF_8))
    }

    /**
     * Constructs a real, non-null [ProximityReaderAccessPolicy] backed by refreshed or bundled RP
     * projection/CRL trust state and persistent rollback checkpoint stores. When no trust state has
     * been provisioned yet, the returned policy carries empty material so ReaderAuth fails closed.
     */
    @Synchronized
    fun proximityReaderAccessPolicy(
        expectedRunId: String? = null,
        expectedGenesisDigest: String? = null,
    ): ProximityReaderAccessPolicy {
        val persisted = runCatching {
            val raw = readerAccessVault?.read()?.takeIf(String::isNotBlank) ?: return@runCatching null
            val obj = WalletWireJson.decodeResponseObject(raw.toByteArray(Charsets.UTF_8))
            val crl = Base64.getDecoder().decode(obj.getValue("crl_b64") as String)
            val jws = obj.getValue("rp_projection_jws") as String
            val signers = (obj.getValue("signers_spki_b64") as List<*>).map {
                val der = Base64.getDecoder().decode(it as String)
                KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
            }
            Triple(crl, jws, signers)
        }.getOrNull()
        val crlDer = persisted?.first ?: runCatching { bundledReaderAccessCrl() }.getOrNull() ?: ByteArray(0)
        val rpJws = persisted?.second ?: runCatching { bundledRpRegistryProjection() }.getOrNull().orEmpty().trim()
        val signers = persisted?.third ?: runCatching { bundledRpProjectionSigners() }.getOrDefault(emptyList())
        val resolvedGenesis = expectedGenesisDigest?.takeIf(String::isNotBlank)
            ?: bg.openwallet.wallet.BuildConfig.RP_PROJECTION_GENESIS_SHA256.takeIf(String::isNotBlank)
        return ProximityReaderAccessPolicy(
            accessCertificateCrlDer = crlDer,
            rpRegistryProjectionJws = rpJws,
            trustedProjectionSigners = signers,
            expectedRunId = expectedRunId,
            crlCheckpointStore = crlCheckpointStore,
            projectionCheckpointStore = projectionCheckpointStore,
            expectedGenesisDigest = resolvedGenesis,
        )
    }

    private fun storedSequence(): Long? = vault.read()?.substringBefore('\n')?.trim()?.toLongOrNull()

    companion object {
        private val EAA_SERVICE_TYPES = setOf(
            LoteTrustListVerifier.EAA_Q,
            LoteTrustListVerifier.EAA_PUB,
            LoteTrustListVerifier.EAA_NON_Q,
        )
        private const val OPERATOR_ANCHORS = "wallet-lote-operator-anchors.base64"
        private const val BUNDLED_LIST = "wallet-trust-list.jws"
        private const val BUNDLED_RP_ACCESS_CRL = "wallet-rp-access-crl.b64"
        private const val BUNDLED_RP_PROJECTION = "wallet-rp-registry-projection.jws"
        private const val BUNDLED_RP_SIGNERS = "wallet-rp-projection-signers.base64"
        private val AAD = "bg.openwallet.wallet.trust.lote.v1".toByteArray(Charsets.US_ASCII)
        private val READER_ACCESS_AAD = "bg.openwallet.wallet.trust.rp-access-state.v1".toByteArray(Charsets.US_ASCII)

        fun android(context: Context): WalletTrustStore {
            val storage = EncryptedWalletStorage.android(context, "trust-list", "bgow.wallet.trustlist.v1")
            val vault = object : TrustListVault {
                override fun read(): String? = storage.read()?.let { sealed ->
                    val plain = storage.open(sealed, AAD)
                    try {
                        plain.toString(Charsets.UTF_8)
                    } finally {
                        plain.fill(0)
                    }
                }

                override fun write(value: String) = storage.write(storage.seal(value.toByteArray(Charsets.UTF_8), AAD))
            }
            val readerAccessStorage = EncryptedWalletStorage.android(context, "reader-access-policy", "bgow.wallet.readeraccess.v1")
            val readerAccessVault = object : TrustListVault {
                override fun read(): String? = readerAccessStorage.read()?.let { sealed ->
                    val plain = readerAccessStorage.open(sealed, READER_ACCESS_AAD)
                    try {
                        plain.toString(Charsets.UTF_8)
                    } finally {
                        plain.fill(0)
                    }
                }

                override fun write(value: String) =
                    readerAccessStorage.write(readerAccessStorage.seal(value.toByteArray(Charsets.UTF_8), READER_ACCESS_AAD))
            }
            val crlCheckpoints = EncryptedReaderAccessCrlCheckpointStore(
                EncryptedWalletStorage.android(context, "reader-access-crl-checkpoints", "bgow.wallet.rp-crl-checkpoints.v1"),
            )
            val projectionCheckpoints = EncryptedRpProjectionCheckpointStore(
                EncryptedWalletStorage.android(context, "rp-projection-checkpoints", "bgow.wallet.rp-proj-checkpoints.v1"),
            )
            fun resource(name: String): String? = WalletTrustStore::class.java.getResourceAsStream(name)
                ?.use { it.readBytes().toString(Charsets.US_ASCII) }
            fun parseSpkis(raw: String?): List<PublicKey> = raw.orEmpty().lineSequence()
                .map { it.filterNot(Char::isWhitespace) }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .mapNotNull { line ->
                    runCatching {
                        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(line)))
                    }.getOrNull()
                }
                .toList()
            return WalletTrustStore(
                vault = vault,
                operatorAnchors = LoteTrustListVerifier.parseAnchors(resource(OPERATOR_ANCHORS).orEmpty()),
                bundledList = { resource(BUNDLED_LIST) },
                readerAccessVault = readerAccessVault,
                bundledReaderAccessCrl = {
                    resource(BUNDLED_RP_ACCESS_CRL)?.filterNot(Char::isWhitespace)?.takeIf(String::isNotEmpty)
                        ?.let { Base64.getDecoder().decode(it) }
                },
                bundledRpRegistryProjection = { resource(BUNDLED_RP_PROJECTION) },
                bundledRpProjectionSigners = { parseSpkis(resource(BUNDLED_RP_SIGNERS)) },
                crlCheckpointStore = crlCheckpoints,
                projectionCheckpointStore = projectionCheckpoints,
            )
        }
    }
}
