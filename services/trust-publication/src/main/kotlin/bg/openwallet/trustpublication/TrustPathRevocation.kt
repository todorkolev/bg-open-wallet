package bg.openwallet.trustpublication

import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.IssuingDistributionPoint
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.security.PublicKey
import java.security.cert.CertPathBuilder
import java.security.cert.CertStore
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXCertPathBuilderResult
import java.security.cert.PKIXRevocationChecker
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.security.auth.x500.X500Principal

/**
 * ETSI TS 119 612 `id-tsl-kp-tslSigning` extended key usage (`0.4.0.2231.3.0`). Required on a
 * trusted-list / LoTE signer leaf whenever the signer is accepted through CA chaining rather
 * than through an exact certificate pin.
 */
const val TSL_SIGNING_EKU_OID: String = "0.4.0.2231.3.0"

/**
 * Maximum number of intermediate CA certificates permitted between a pinned trusted-list operator
 * CA and the trusted-list signer leaf (PKIX `maxPathLength`).
 */
const val DEFAULT_TSL_SIGNER_MAX_PATH_LENGTH: Int = 1

/**
 * Revocation policy applied to every non-anchor certificate of a validated trusted-list signer
 * PKIX path, and to exactly pinned (non-self-signed) signer certificates.
 *
 * - Caller-supplied [crls] are always honoured: a certificate listed as revoked by a CRL whose
 *   signature verifies under the certificate's issuer key fails closed.
 * - [issuerCertificates] supplies the issuing CA certificates of exactly pinned signer leaves (a
 *   pinned leaf is not path-built, so its issuer is otherwise unknown unless embedded).
 * - When [requireRevocationEvidence] is true, every non-anchor certificate of a CA-chained path
 *   AND every non-self-signed exactly pinned certificate must be covered by a verified, currently
 *   fresh CRL (thisUpdate <= now + skew and now < nextUpdate) whose only critical extension, if
 *   any, is an in-scope `IssuingDistributionPoint`. A pinned certificate whose issuer is unknown,
 *   or that no fresh CRL covers, fails closed (never silently accepted).
 * - When [onlineRevocationChecking] is true, the JDK `PKIXRevocationChecker` is added in hard-fail
 *   mode (no `SOFT_FAIL`), so OCSP/CRL unavailability fails path building closed.
 */
class TrustRevocationPolicy(
    crls: List<X509CRL> = emptyList(),
    val requireRevocationEvidence: Boolean = false,
    val onlineRevocationChecking: Boolean = false,
    val maxCrlClockSkew: Duration = Duration.ofMinutes(5),
    issuerCertificates: List<X509Certificate> = emptyList(),
) {
    val crls: List<X509CRL> = crls.toList()
    val issuerCertificates: List<X509Certificate> = issuerCertificates.toList()

    init {
        require(!maxCrlClockSkew.isNegative) { "maxCrlClockSkew must not be negative" }
    }

    companion object {
        val NONE: TrustRevocationPolicy = TrustRevocationPolicy()
    }
}

internal class TrustRevocationFailure(
    message: String,
    cause: Throwable? = null,
    /** True when a verified CRL positively lists the certificate as revoked. */
    val revoked: Boolean = false,
) : Exception(message, cause)

internal object TrustPathRevocation {

    /** Wires supplied CRLs and the optional hard-fail online checker into PKIX builder parameters. */
    fun configure(params: PKIXBuilderParameters, builder: CertPathBuilder, policy: TrustRevocationPolicy) {
        params.isRevocationEnabled = false
        if (policy.crls.isNotEmpty()) {
            params.addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(policy.crls)))
        }
        if (policy.onlineRevocationChecking) {
            val checker = builder.revocationChecker as PKIXRevocationChecker
            checker.options = emptySet()
            params.addCertPathChecker(checker)
        }
    }

    /** Checks every certificate of a built PKIX path (excluding the trust anchor) against supplied CRLs. */
    fun checkBuiltPath(result: PKIXCertPathBuilderResult, policy: TrustRevocationPolicy, now: Instant) {
        if (policy.crls.isEmpty() && !policy.requireRevocationEvidence) return
        val certs = result.certPath.certificates.map { it as X509Certificate }
        val anchor = result.trustAnchor
        for ((index, cert) in certs.withIndex()) {
            val next = certs.getOrNull(index + 1)
            val issuerKey: PublicKey
            val issuerPrincipal: X500Principal
            val issuerCert: X509Certificate?
            if (next != null) {
                issuerKey = next.publicKey
                issuerPrincipal = next.subjectX500Principal
                issuerCert = next
            } else if (anchor.trustedCert != null) {
                issuerKey = anchor.trustedCert.publicKey
                issuerPrincipal = anchor.trustedCert.subjectX500Principal
                issuerCert = anchor.trustedCert
            } else {
                issuerKey = anchor.caPublicKey
                issuerPrincipal = anchor.ca
                issuerCert = null
            }
            checkCertificate(cert, issuerKey, issuerPrincipal, issuerCert, policy, now, policy.requireRevocationEvidence)
        }
    }

    /**
     * Checks an exactly-pinned signer certificate against supplied CRLs issued by any of
     * [candidateIssuers] or [TrustRevocationPolicy.issuerCertificates]. A self-signed pin has no
     * issuer CRL; for every other pin, [TrustRevocationPolicy.requireRevocationEvidence] demands a
     * verified fresh CRL from a cryptographically confirmed issuer, otherwise this throws.
     */
    fun checkPinnedCertificate(
        cert: X509Certificate,
        candidateIssuers: List<X509Certificate>,
        policy: TrustRevocationPolicy,
        now: Instant,
    ) {
        if (policy.crls.isEmpty() && !policy.requireRevocationEvidence) return
        if (isSelfSigned(cert)) {
            // A self-signed pin can only be revoked by its own CRL; evidence cannot be demanded.
            checkCertificate(cert, cert.publicKey, cert.subjectX500Principal, cert, policy, now, false)
            return
        }
        val issuers = (candidateIssuers + policy.issuerCertificates)
            .filter { it.subjectX500Principal == cert.issuerX500Principal && !it.encoded.contentEquals(cert.encoded) }
            .filter { issuer -> runCatching { cert.verify(issuer.publicKey) }.isSuccess }
            .distinctBy { it.encoded.toList() }
        if (issuers.isEmpty()) {
            if (policy.requireRevocationEvidence) {
                throw TrustRevocationFailure(
                    "pinned certificate ${cert.subjectX500Principal} serial=${cert.serialNumber.toString(16)} " +
                        "has no known issuer certificate; revocation evidence is required",
                )
            }
            return
        }
        var lastFailure: TrustRevocationFailure? = null
        var covered = false
        for (issuer in issuers) {
            try {
                // Revocation entries always fail closed (checked against every confirmed issuer).
                checkCertificate(cert, issuer.publicKey, issuer.subjectX500Principal, issuer, policy, now,
                    policy.requireRevocationEvidence)
                covered = true
            } catch (failure: TrustRevocationFailure) {
                if (failure.revoked) throw failure
                lastFailure = failure
            }
        }
        if (!covered && policy.requireRevocationEvidence) {
            throw lastFailure ?: TrustRevocationFailure("no verified fresh CRL covers pinned certificate")
        }
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean =
        cert.subjectX500Principal == cert.issuerX500Principal &&
            runCatching { cert.verify(cert.publicKey) }.isSuccess

    private fun checkCertificate(
        cert: X509Certificate,
        issuerKey: PublicKey,
        issuerPrincipal: X500Principal,
        issuerCert: X509Certificate?,
        policy: TrustRevocationPolicy,
        now: Instant,
        requireEvidence: Boolean,
    ) {
        var covered = false
        for (crl in policy.crls) {
            if (crl.issuerX500Principal != issuerPrincipal || cert.issuerX500Principal != issuerPrincipal) continue
            val signatureValid = runCatching { crl.verify(issuerKey) }.isSuccess
            if (!signatureValid) continue
            if (crl.isRevoked(cert)) {
                val revokedAt = crl.getRevokedCertificate(cert)?.revocationDate?.toInstant()
                throw TrustRevocationFailure(
                    "certificate ${cert.subjectX500Principal} serial=${cert.serialNumber.toString(16)} " +
                        "is revoked by CRL issued by $issuerPrincipal (revocationDate=$revokedAt)",
                    revoked = true,
                )
            }
            val issuerMayIssueCrl = issuerCert?.keyUsage?.let { it.size > 6 && it[6] } ?: true
            val thisUpdate = crl.thisUpdate.toInstant()
            val nextUpdate = crl.nextUpdate?.toInstant()
            val fresh = !thisUpdate.isAfter(now.plus(policy.maxCrlClockSkew)) &&
                nextUpdate != null && now.isBefore(nextUpdate)
            if (fresh && issuerMayIssueCrl && crlScopeCovers(crl, cert)) {
                covered = true
            }
        }
        if (requireEvidence && !covered) {
            throw TrustRevocationFailure(
                "no verified fresh CRL covers certificate ${cert.subjectX500Principal} " +
                    "serial=${cert.serialNumber.toString(16)} at $now",
            )
        }
    }

    /**
     * True when [crl] is a complete (non-delta, non-indirect, all-reasons) CRL whose scope includes
     * [cert]. The only critical extension understood is `IssuingDistributionPoint` (2.5.29.28),
     * which real qualified CAs frequently mark critical (RFC 5280 §5.2.5 requires it); any other
     * critical extension makes the CRL unusable as evidence.
     */
    internal fun crlScopeCovers(crl: X509CRL, cert: X509Certificate): Boolean {
        val critical = crl.criticalExtensionOIDs.orEmpty()
        if (!ISSUING_DISTRIBUTION_POINT_OID.let { idp -> critical.all { it == idp } }) return false
        if (crl.getExtensionValue(DELTA_CRL_INDICATOR_OID) != null) return false
        val rawIdp = crl.getExtensionValue(ISSUING_DISTRIBUTION_POINT_OID) ?: return true
        val idp = runCatching {
            IssuingDistributionPoint.getInstance(ASN1OctetString.getInstance(rawIdp).octets)
        }.getOrNull() ?: return false
        val isCa = cert.basicConstraints >= 0
        if (idp.onlyContainsUserCerts() && isCa) return false
        if (idp.onlyContainsCACerts() && !isCa) return false
        if (idp.onlyContainsAttributeCerts() || idp.isIndirectCRL || idp.onlySomeReasons != null) return false
        val idpName = idp.distributionPoint ?: return true
        if (idpName.type != DistributionPointName.FULL_NAME) return false
        val idpUris = uris(GeneralNames.getInstance(idpName.name))
        if (idpUris.isEmpty()) return false
        val rawCdp = cert.getExtensionValue(Extension.cRLDistributionPoints.id) ?: return false
        val certUris = runCatching {
            CRLDistPoint.getInstance(ASN1OctetString.getInstance(rawCdp).octets).distributionPoints
                .mapNotNull { it.distributionPoint }
                .filter { it.type == DistributionPointName.FULL_NAME }
                .flatMap { uris(GeneralNames.getInstance(it.name)) }
        }.getOrDefault(emptyList())
        return certUris.any { it in idpUris }
    }

    private fun uris(names: GeneralNames): Set<String> = names.names
        .filter { it.tagNo == GeneralName.uniformResourceIdentifier }
        .map { it.name.toString() }
        .toSet()

    private val ISSUING_DISTRIBUTION_POINT_OID: String = Extension.issuingDistributionPoint.id
    private val DELTA_CRL_INDICATOR_OID: String = Extension.deltaCRLIndicator.id
}

/**
 * Returns true when [cert] carries the ETSI `id-tsl-kp-tslSigning` extended key usage.
 */
internal fun hasTslSigningEku(cert: X509Certificate): Boolean =
    runCatching { cert.extendedKeyUsage }.getOrNull()?.contains(TSL_SIGNING_EKU_OID) == true

/**
 * Sends [request] with a hard total deadline covering connection, response headers AND the full
 * response body. `HttpRequest.timeout` alone stops applying once response headers arrive, so a
 * slow-drip body could otherwise hang the caller indefinitely. On deadline expiry the in-flight
 * exchange is cancelled and an [HttpTimeoutException] is thrown.
 */
internal fun <T> sendWithTotalDeadline(
    client: HttpClient,
    request: HttpRequest,
    totalTimeout: Duration,
    handlerFactory: (deadlineNanos: Long) -> HttpResponse.BodyHandler<T>,
): HttpResponse<T> {
    require(!totalTimeout.isZero && !totalTimeout.isNegative) { "totalTimeout must be positive" }
    val deadlineNanos = System.nanoTime() + totalTimeout.toNanos()
    val future = client.sendAsync(request, handlerFactory(deadlineNanos))
    try {
        return future.get(totalTimeout.toMillis().coerceAtLeast(1L), TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        future.cancel(true)
        throw HttpTimeoutException("HTTP exchange exceeded total deadline of $totalTimeout")
    } catch (failure: InterruptedException) {
        future.cancel(true)
        Thread.currentThread().interrupt()
        throw java.io.InterruptedIOException("HTTP exchange interrupted").apply { initCause(failure) }
    } catch (failure: CancellationException) {
        throw java.io.IOException("HTTP exchange cancelled", failure)
    } catch (failure: ExecutionException) {
        future.cancel(true)
        val cause = failure.cause ?: failure
        if (cause is java.io.IOException) throw cause
        throw java.io.IOException(cause.message ?: "HTTP exchange failed", cause)
    }
}

/** True once the monotonic [deadlineNanos] has passed. */
internal fun deadlineExceeded(deadlineNanos: Long): Boolean = System.nanoTime() - deadlineNanos > 0
