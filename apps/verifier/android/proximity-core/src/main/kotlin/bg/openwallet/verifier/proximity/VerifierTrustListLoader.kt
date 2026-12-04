package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.LoteTrustListRejected
import bg.openwallet.androidwallet.LoteTrustListVerifier
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/** IACA and RP access trust anchors extracted from a verified, current ETSI List of Trusted Entities. */
data class LoadedIacaTrustList(
    val roots: List<X509Certificate>,
    val operatorName: String,
    val territory: String,
    val issuedAt: Instant,
    val nextUpdate: Instant,
    val sequenceNumber: Long,
    val rpAccessRoots: List<X509Certificate> = emptyList(),
)

/** The signed trust list was refused; the verifier stays (or becomes) "trust unconfigured". */
class TrustListRejected(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Offline loader for the verifier's IACA trust list: the compact LoTE JWS
 * (`typ: application/lote+jwt`, ES256) is verified by the shared [LoteTrustListVerifier] against the
 * pinned operator anchors (signer chain, signature, issue time, `next_update` expiry and sequence
 * rollback), and only `granted` mdoc-issuer CA certificates become IACA roots while `granted`
 * WRPAC-issuance CA certificates become approved RP access roots. Without a pinned operator anchor
 * nothing is ever admitted.
 */
class VerifierTrustListLoader(
    operatorAnchors: List<X509Certificate>,
    clock: () -> Instant = Instant::now,
    maxClockSkew: Duration = Duration.ofMinutes(5),
    private val admittedServiceTypes: Set<String> = LoteTrustListVerifier.DEFAULT_SERVICE_TYPES,
) {
    private val verifier = LoteTrustListVerifier(
        operatorAnchors,
        clock,
        maxClockSkew,
        admittedServiceTypes + LoteTrustListVerifier.WRPAC_ISSUANCE,
    )

    fun load(compactJws: String, lastAcceptedSequence: Long? = null): LoadedIacaTrustList {
        val verified = try {
            verifier.load(compactJws, lastAcceptedSequence)
        } catch (rejected: LoteTrustListRejected) {
            throw TrustListRejected(rejected.message ?: "trust list rejected", rejected)
        }
        val iacaRoots = admittedServiceTypes.flatMap { verified.rootsByServiceType[it].orEmpty() }.distinct()
        val rpAccessRoots = verified.rootsByServiceType[LoteTrustListVerifier.WRPAC_ISSUANCE].orEmpty().distinct()
        return LoadedIacaTrustList(
            roots = iacaRoots,
            operatorName = verified.operatorName,
            territory = verified.territory,
            issuedAt = verified.issuedAt,
            nextUpdate = verified.nextUpdate,
            sequenceNumber = verified.sequenceNumber,
            rpAccessRoots = rpAccessRoots,
        )
    }

    companion object {
        private const val OPERATOR_ANCHORS_RESOURCE = "lote-operator-anchors.base64"
        private const val RP_ACCESS_ROOTS_RESOURCE = "rp-access-roots.base64"

        /** Pinned LoTE operator anchors packaged with the build (one Base64 DER certificate per line). */
        fun configuredOperatorAnchors(): List<X509Certificate> = LoteTrustListVerifier.parseAnchors(
            VerifierTrustListLoader::class.java.getResourceAsStream(OPERATOR_ANCHORS_RESOURCE)
                ?.use { it.readBytes().toString(Charsets.US_ASCII) }
                .orEmpty(),
        )

        /** Approved RP access CA roots packaged with the build (one Base64 DER certificate per line). */
        fun configuredRpAccessRoots(): List<X509Certificate> = LoteTrustListVerifier.parseAnchors(
            VerifierTrustListLoader::class.java.getResourceAsStream(RP_ACCESS_ROOTS_RESOURCE)
                ?.use { it.readBytes().toString(Charsets.US_ASCII) }
                .orEmpty(),
        )
    }
}
