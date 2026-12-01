package bg.openwallet.validationservice

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1UTF8String
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import java.math.BigInteger
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

internal enum class CrlPurpose {
    DocumentSigner,
    DeviceSigning,
}

/** Service-lifetime high-water marks containing only CRL metadata and digests. */
internal class CrlHeads(private val maxEntries: Int = DEFAULT_MAX_ENTRIES) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private data class IssuerScope(val profileId: String, val rootKeyVersion: String, val purpose: CrlPurpose)
    private data class Namespace(
        val profileId: String,
        val runId: String?,
        val rootKeyVersion: String,
        val distributionPoint: String?,
    )
    private data class Head(val number: BigInteger, val derSha256: String)

    private val heads = mutableMapOf<Namespace, Head>()
    private val unboundLeafScopeModes = mutableMapOf<IssuerScope, Boolean>()

    fun validate(
        der: ByteArray,
        issuer: X509Certificate,
        leaf: X509Certificate,
        at: Instant,
        maximumAge: Duration,
        profileId: String,
        purpose: CrlPurpose,
        docType: String? = null,
    ): String? {
        requireRule(der.isNotEmpty() && der.size <= Limits.CRL, FindingDimension.STATUS, FindingCode.CRL_MISSING,
            ValidationObservation.STATUS_UNKNOWN, "CRL absent or oversize")
        val crl = try {
            (CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL).also {
                require(it.encoded.contentEquals(der) && it.issuerX500Principal == issuer.subjectX500Principal)
                it.verify(issuer.publicKey)
            }
        } catch (_: Exception) {
            refuse(FindingDimension.STATUS, FindingCode.CRL_FAILED, ValidationObservation.STATUS_UNKNOWN,
                "CRL signature, issuer or exact DER invalid")
        }
        val criticalOids = crl.criticalExtensionOIDs.orEmpty()
        if (crl.hasUnsupportedCriticalExtension() || criticalOids.any { it !in UNDERSTOOD_CRITICAL_EXTENSION_OIDS }) {
            invalidScope("CRL contains unsupported critical extension")
        }
        val thisUpdate = crl.thisUpdate.toInstant()
        val nextUpdate = crl.nextUpdate?.toInstant() ?: refuse(FindingDimension.STATUS, FindingCode.CRL_STALE,
            ValidationObservation.STALE, "CRL nextUpdate absent")
        requireRule(!at.isBefore(thisUpdate) && at.isBefore(nextUpdate) && !nextUpdate.isAfter(thisUpdate.plus(maximumAge)),
            FindingDimension.STATUS, FindingCode.CRL_STALE, ValidationObservation.STALE, "CRL is stale or overlong")
        val number = try {
            val extension = requireNotNull(crl.getExtensionValue(Extension.cRLNumber.id))
            ASN1Integer.getInstance(ASN1OctetString.getInstance(extension).octets).value.also { require(it.signum() >= 0) }
        } catch (_: Exception) {
            invalidScope("CRLNumber is missing or invalid")
        }
        // The verified SPKI is the key version identity. No request or CRL label can rename it.
        val issuerScope = IssuerScope(profileId, Digests.sha256Hex(issuer.publicKey.encoded), purpose)
        val leafPoint = leafDistributionPoint(leaf)
        val published = publishedNamespace(crl, issuerScope, docType)
        if (published != null && leafPoint != null && published.distributionPoint != leafPoint) {
            invalidScope("CRL distribution point differs from the certificate")
        }
        val runFromPoint = leafPoint?.let { distributionRun(it, purpose, docType) }
        val namespace = published ?: Namespace(profileId, runFromPoint, issuerScope.rootKeyVersion, leafPoint)
        accept(namespace, Head(number, Digests.sha256Hex(der)), issuerScope.takeIf { leafPoint == null })

        // Advance even when the authentic new head revokes the credential under validation.
        requireRule(!crl.isRevoked(leaf), FindingDimension.STATUS, FindingCode.REVOKED,
            ValidationObservation.REVOKED, "leaf certificate revoked")
        return namespace.runId
    }

    @Synchronized private fun accept(namespace: Namespace, head: Head, unboundIssuer: IssuerScope?) {
        val scoped = namespace.distributionPoint != null
        val priorMode = unboundIssuer?.let { unboundLeafScopeModes[it] }
        if (unboundIssuer != null) {
            requireRule(priorMode == null || priorMode == scoped, FindingDimension.STATUS, FindingCode.CRL_ROLLBACK,
                ValidationObservation.STATUS_INVALID, "CRL namespace binding changed under the same issuer")
        }
        val previous = heads[namespace]
        requireRule(previous == null || head.number > previous.number || head == previous,
            FindingDimension.STATUS, FindingCode.CRL_ROLLBACK, ValidationObservation.STATUS_INVALID,
            "CRL number rolled back or the same number has divergent DER")
        if (previous == null && heads.size >= maxEntries) {
            invalidScope("CRL high-water mark capacity exceeded")
        }
        if (unboundIssuer != null && priorMode == null && unboundLeafScopeModes.size >= maxEntries) {
            invalidScope("CRL issuer scope capacity exceeded")
        }
        if (head != previous) heads[namespace] = head
        if (unboundIssuer != null) unboundLeafScopeModes[unboundIssuer] = scoped
    }

    companion object {
        internal const val DEFAULT_MAX_ENTRIES = 4096
        private val UNDERSTOOD_CRITICAL_EXTENSION_OIDS: Set<String> = emptySet()
    }

    private fun publishedNamespace(crl: X509CRL, scope: IssuerScope, docType: String?): Namespace? {
        if (crl.getExtensionValue(Extension.issuingDistributionPoint.id) != null ||
            crl.getExtensionValue(Extension.deltaCRLIndicator.id) != null) {
            invalidScope("only direct complete CRLs are supported")
        }
        val extension = crl.getExtensionValue("1.3.6.1.4.1.55555.1.1") ?: return null
        return try {
            val sequence = ASN1Sequence.getInstance(ASN1OctetString.getInstance(extension).octets)
            require(sequence.size() == 4)
            val fields = (0..3).map {
                ASN1UTF8String.getInstance(sequence.getObjectAt(it)).string.also { value -> require(value.isNotBlank()) }
            }
            val (profile, run, _, point) = fields
            require(profile == scope.profileId && distributionRun(point, scope.purpose, docType) == run)
            Namespace(profile, run, scope.rootKeyVersion, point)
        } catch (_: Exception) {
            invalidScope("CRL namespace extension is malformed or outside the admitted profile")
        }
    }

    private fun distributionRun(point: String, purpose: CrlPurpose, docType: String?): String {
        val (prefix, suffix) = when (purpose) {
            CrlPurpose.DocumentSigner -> "https://trust.bg-open-wallet.test/mdoc/$docType/crl/" to ".crl"
            CrlPurpose.DeviceSigning -> "https://trust.bg-open-wallet.test/device-signing/" to "/crl.crl"
        }
        val run = point.removePrefix(prefix).removeSuffix(suffix)
        if (point != prefix + run + suffix || !run.matches(Regex("[A-Za-z0-9_-]+"))) {
            invalidScope("CRL distribution point is outside the admitted profile")
        }
        return run
    }

    private fun leafDistributionPoint(leaf: X509Certificate): String? {
        val extension = leaf.getExtensionValue(Extension.cRLDistributionPoints.id) ?: return null
        return try {
            val point = CRLDistPoint.getInstance(ASN1OctetString.getInstance(extension).octets).distributionPoints.single()
            val name = requireNotNull(point.distributionPoint)
            require(name.type == DistributionPointName.FULL_NAME && point.crlIssuer == null && point.reasons == null)
            val uri = GeneralNames.getInstance(name.name).names.single()
            require(uri.tagNo == GeneralName.uniformResourceIdentifier)
            uri.name.toString().also { require(it.isNotBlank()) }
        } catch (_: Exception) {
            invalidScope("certificate must identify a single direct CRL distribution point")
        }
    }

    private fun invalidScope(message: String): Nothing =
        refuse(FindingDimension.STATUS, FindingCode.CRL_FAILED, ValidationObservation.STATUS_INVALID, message)
}
