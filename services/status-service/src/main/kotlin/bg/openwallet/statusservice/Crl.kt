package bg.openwallet.statusservice

import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date

enum class CrlKind(val maximumNextUpdate: Duration) {
    DOCUMENT_SIGNER(Duration.ofHours(24)), DEVICE_SIGNING(Duration.ofMinutes(60)),
}

data class CrlNamespace(
    val profileId: String,
    val runId: String,
    val issuerRootKeyVersionId: String,
    val distributionPointUri: String,
)

data class CrlPublication(
    val documentType: String,
    val profileId: String,
    val runId: String,
    val issuerRootKeyVersionId: String,
    val distributionPoint: String,
    val crlNumber: Long,
    val thisUpdate: Instant,
    val nextUpdate: Instant,
    val mediaType: String,
    val der: ExactBytes,
) {
    fun namespace(): CrlNamespace = CrlNamespace(profileId, runId, issuerRootKeyVersionId, distributionPoint)
}

class CrlPublisher(
    private val profileId: String,
    private val runId: String,
    private val issuerRootKeyVersionId: String,
    private val issuer: X509Certificate,
    private val privateKey: PrivateKey,
) {
    private var highest = -1L
    private var lastChange: Instant? = null

    @Synchronized fun noteRevocationChange(at: Instant) {
        val current = lastChange
        if (current == null || at < current) lastChange = at
    }

    @Synchronized fun publish(documentType: String, kind: CrlKind, at: Instant, revokedSerials: Collection<BigInteger>): CrlPublication {
        lastChange?.let { if (at > it.plus(Duration.ofMinutes(15))) throw StatusRefusal(RefusalCode.CRL_STALE) }
        val number = highest + 1
        val next = at.plus(kind.maximumNextUpdate)
        val distributionPoint = when (kind) {
            CrlKind.DOCUMENT_SIGNER -> mdocDistributionPoint(documentType, runId)
            CrlKind.DEVICE_SIGNING -> "https://trust.bg-open-wallet.test/device-signing/$runId/crl.crl"
        }
        val namespace = CrlNamespace(profileId, runId, issuerRootKeyVersionId, distributionPoint)
        val builder = X509v2CRLBuilder(JcaX509CertificateHolder(issuer).subject, Date.from(at))
            .setNextUpdate(Date.from(next))
        revokedSerials.sorted().forEach { builder.addCRLEntry(it, Date.from(at), 0) }
        builder.addExtension(Extension.cRLNumber, false, CRLNumber(BigInteger.valueOf(number)))
        builder.addExtension(CRL_NAMESPACE_OID, false, encodeNamespace(namespace))
        val holder = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(privateKey))
        val der = holder.encoded
        check((CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL).version == 2)
        highest = number
        lastChange = null
        return CrlPublication(
            documentType, profileId, runId, issuerRootKeyVersionId, distributionPoint,
            number, at, next, "application/pkix-crl", ExactBytes(der),
        )
    }
}

class MdocCrlConsumer(
    private val issuerRoots: Map<String, X509Certificate>,
    private val maximumBytes: Int = 1_048_576,
) {
    private data class AcceptedCrl(val highest: Long, val exactDerSha256: String)
    private val acceptedByNamespace = mutableMapOf<CrlNamespace, AcceptedCrl>()

    @Synchronized fun validate(publication: CrlPublication?, at: Instant): X509CRL {
        if (publication == null || publication.mediaType != "application/pkix-crl") {
            throw StatusRefusal(RefusalCode.CRL_UNAVAILABLE)
        }
        val der = publication.der.bytes()
        if (der.size > maximumBytes) throw StatusRefusal(RefusalCode.CRL_UNAVAILABLE)
        val crl = try { CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL }
        catch (failure: Exception) { throw StatusRefusal(RefusalCode.CRL_UNAVAILABLE, failure) }
        if (!crl.encoded.contentEquals(der)) throw StatusRefusal(RefusalCode.CRL_UNAVAILABLE)
        if (crl.getExtensionValue(Extension.issuingDistributionPoint.id) != null ||
            crl.getExtensionValue(Extension.deltaCRLIndicator.id) != null ||
            crl.hasUnsupportedCriticalExtension() ||
            !crl.criticalExtensionOIDs.isNullOrEmpty()
        ) {
            throw StatusRefusal(RefusalCode.CRL_STALE)
        }
        val namespace = readNamespace(crl)
        if (publication.namespace() != namespace ||
            namespace.distributionPointUri != mdocDistributionPoint(publication.documentType, namespace.runId)
        ) throw StatusRefusal(RefusalCode.CRL_STALE)
        val issuer = issuerRoots[namespace.issuerRootKeyVersionId] ?: throw StatusRefusal(RefusalCode.CRL_STALE)
        if (crl.issuerX500Principal != issuer.subjectX500Principal) throw StatusRefusal(RefusalCode.CRL_STALE)
        try { crl.verify(issuer.publicKey) } catch (failure: Exception) { throw StatusRefusal(RefusalCode.CRL_UNAVAILABLE, failure) }
        val thisUpdate = crl.thisUpdate.toInstant()
        val nextUpdate = crl.nextUpdate?.toInstant() ?: throw StatusRefusal(RefusalCode.CRL_STALE)
        val number = try {
            val wrapped = crl.getExtensionValue(Extension.cRLNumber.id) ?: throw StatusRefusal(RefusalCode.CRL_STALE)
            val octets = ASN1OctetString.getInstance(wrapped).octets
            ASN1Integer.getInstance(octets).positiveValue.longValueExact()
        } catch (failure: StatusRefusal) {
            throw failure
        } catch (failure: Exception) {
            throw StatusRefusal(RefusalCode.CRL_STALE, failure)
        }
        if (at < thisUpdate || at >= nextUpdate || nextUpdate > thisUpdate.plus(Duration.ofHours(24))) {
            throw StatusRefusal(RefusalCode.CRL_STALE)
        }
        val digest = sha256Hex(publication.der.bytes())
        val accepted = acceptedByNamespace[namespace]
        if (accepted != null && (number < accepted.highest ||
                number == accepted.highest && digest != accepted.exactDerSha256)
        ) throw StatusRefusal(RefusalCode.CRL_STALE)
        if (accepted == null || number > accepted.highest) {
            acceptedByNamespace[namespace] = AcceptedCrl(number, digest)
        }
        return crl
    }
}

private val CRL_NAMESPACE_OID = ASN1ObjectIdentifier("1.3.6.1.4.1.55555.1.1")

private fun mdocDistributionPoint(documentType: String, runId: String): String =
    "https://trust.bg-open-wallet.test/mdoc/$documentType/crl/$runId.crl"

private fun encodeNamespace(namespace: CrlNamespace): DERSequence = DERSequence(arrayOf(
    DERUTF8String(namespace.profileId),
    DERUTF8String(namespace.runId),
    DERUTF8String(namespace.issuerRootKeyVersionId),
    DERUTF8String(namespace.distributionPointUri),
))

private fun readNamespace(crl: X509CRL): CrlNamespace {
    return try {
        val wrapped = crl.getExtensionValue(CRL_NAMESPACE_OID.id) ?: throw StatusRefusal(RefusalCode.CRL_STALE)
        val sequence = ASN1Sequence.getInstance(ASN1OctetString.getInstance(wrapped).octets)
        if (sequence.size() != 4) throw StatusRefusal(RefusalCode.CRL_STALE)
        val values = (0 until 4).map { DERUTF8String.getInstance(sequence.getObjectAt(it)).string }
        if (values.any(String::isEmpty)) throw StatusRefusal(RefusalCode.CRL_STALE)
        CrlNamespace(values[0], values[1], values[2], values[3])
    } catch (failure: StatusRefusal) {
        throw failure
    } catch (failure: Exception) {
        throw StatusRefusal(RefusalCode.CRL_STALE, failure)
    }
}
