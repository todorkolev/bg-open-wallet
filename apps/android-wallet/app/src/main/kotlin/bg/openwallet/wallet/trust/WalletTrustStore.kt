package bg.openwallet.wallet.trust

import android.content.Context
import bg.openwallet.androidwallet.LoteTrustListVerifier
import bg.openwallet.androidwallet.VerifiedLoteTrustList
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.security.cert.X509Certificate
import java.time.Instant

/** Sealed persistence for the signed trust list (sequence number + compact JWS). */
internal interface TrustListVault {
    fun read(): String?
    fun write(value: String)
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

    private fun storedSequence(): Long? = vault.read()?.substringBefore('\n')?.trim()?.toLongOrNull()

    companion object {
        private val EAA_SERVICE_TYPES = setOf(
            LoteTrustListVerifier.EAA_Q,
            LoteTrustListVerifier.EAA_PUB,
            LoteTrustListVerifier.EAA_NON_Q,
        )
        private const val OPERATOR_ANCHORS = "wallet-lote-operator-anchors.base64"
        private const val BUNDLED_LIST = "wallet-trust-list.jws"
        private val AAD = "bg.openwallet.wallet.trust.lote.v1".toByteArray(Charsets.US_ASCII)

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
            fun resource(name: String): String? = WalletTrustStore::class.java.getResourceAsStream(name)
                ?.use { it.readBytes().toString(Charsets.US_ASCII) }
            return WalletTrustStore(
                vault = vault,
                operatorAnchors = LoteTrustListVerifier.parseAnchors(resource(OPERATOR_ANCHORS).orEmpty()),
                bundledList = { resource(BUNDLED_LIST) },
            )
        }
    }
}
