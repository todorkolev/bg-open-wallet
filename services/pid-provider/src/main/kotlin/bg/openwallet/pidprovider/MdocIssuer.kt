package bg.openwallet.pidprovider

import COSE.AlgorithmID
import COSE.Attribute
import COSE.HeaderKeys
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import java.security.KeyPair
import java.security.SecureRandom
import java.security.InvalidKeyException
import java.security.SignatureException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateException
import java.security.cert.CRLException
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Date

class DocumentSignerMaterial(
    val keyVersionId: String,
    val activation: Instant,
    val teardown: Instant,
    val keyPair: KeyPair,
    documentSignerDer: ByteArray,
    iacaDer: ByteArray,
    crlDer: ByteArray,
) {
    private val documentSignerBytes = documentSignerDer.copyOf()
    private val iacaBytes = iacaDer.copyOf()
    private val crlBytes = crlDer.copyOf()
    init {
        if (keyVersionId != deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, keyPair.public)) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
    }
    fun documentSignerDer(): ByteArray = documentSignerBytes.copyOf()
    internal fun documentSigner(): X509Certificate = parseCertificate(documentSignerBytes)
    internal fun iaca(): X509Certificate = parseCertificate(iacaBytes)
    internal fun crl(): X509CRL = parseCrl(crlBytes)

    private fun parseCertificate(value: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(value.copyOf().inputStream()) as X509Certificate
    private fun parseCrl(value: ByteArray): X509CRL =
        CertificateFactory.getInstance("X.509").generateCRL(value.copyOf().inputStream()) as X509CRL
}

class MdocIssuer(
    private val material: DocumentSignerMaterial,
    private val clock: Clock,
    private val random: SecureRandom = SecureRandom(),
) {
    private val signerFingerprint = sha256Hex(material.documentSignerDer())

    init {
        validateSigner(clock.instant())
    }

    fun issue(
        record: CanonicalPidRecord,
        targetKey: PublicJwk,
        status: StatusReference,
        now: Instant,
    ): CredentialBytes {
        validateSigner(now)
        if (sha256Hex(material.documentSignerDer()) != signerFingerprint) throw ProtocolFailure(FailureReason.SIGNER_REPLACED)
        if (now.isBefore(material.activation) || !now.isBefore(material.teardown)) throw ProtocolFailure(FailureReason.WRONG_TIME)

        val signer = material.documentSigner()
        val iaca = material.iaca()
        val validUntil = minOf(
            material.activation.plusSeconds(30L * 24 * 60 * 60),
            material.teardown,
            signer.notAfter.toInstant(),
            iaca.notAfter.toInstant(),
            record.credentialValidUntil,
        )
        if (!validUntil.isAfter(now)) throw ProtocolFailure(FailureReason.WRONG_TIME)

        val namespace = CanonicalPidProfile.mdocNamespace
        val items = CBORObject.NewArray()
        val valueDigests = CBORObject.NewMap()
        canonicalClaims(record).entries.sortedBy { it.key }.forEachIndexed { digestId, entry ->
            val randomBytes = ByteArray(CanonicalPidProfile.issuerSignedItemRandomBytes).also(random::nextBytes)
            val item = CBORObject.NewMap()
                .Add("digestID", digestId)
                .Add("random", randomBytes.copyOf())
                .Add("elementIdentifier", entry.key)
                .Add("elementValue", entry.value)
            val itemBytes = CBORObject.FromObjectAndTag(item.EncodeToBytes(), 24).EncodeToBytes()
            items.Add(CBORObject.DecodeFromBytes(itemBytes))
            valueDigests.Add(digestId, canonicalDigest(CanonicalPidProfile.msoDigestAlgorithm, itemBytes))
        }

        val canonicalCurve = when (CanonicalPidProfile.deviceKeyCurve) {
            "P-256" -> 1
            "P-384" -> 2
            "P-521" -> 3
            else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (targetKey.crv != CanonicalPidProfile.deviceKeyCurve) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val deviceKey = CBORObject.NewMap().Add(1, 2).Add(-1, canonicalCurve)
            .Add(-2, B64D.decode(targetKey.x)).Add(-3, B64D.decode(targetKey.y))
        val deviceKeyInfo = CBORObject.NewMap().Add("deviceKey", deviceKey)
        val statusMap = CBORObject.NewMap().Add("status_list", CBORObject.NewMap().Add("idx", status.idx).Add("uri", status.uri))
        val validity = CBORObject.NewMap()
            .Add("signed", taggedDate(material.activation))
            .Add("validFrom", taggedDate(material.activation))
            .Add("validUntil", taggedDate(validUntil))
        val mso = CBORObject.NewMap()
            .Add("version", CanonicalPidProfile.msoVersion)
            .Add("digestAlgorithm", CanonicalPidProfile.msoDigestAlgorithm)
            .Add("valueDigests", CBORObject.NewMap().Add(namespace, valueDigests))
            .Add("deviceKeyInfo", deviceKeyInfo)
            .Add("docType", CanonicalPidProfile.mdoc.typeIdentifier)
            .Add("validityInfo", validity)
            .Add("status", statusMap)
        val taggedMso = CBORObject.FromObjectAndTag(mso.EncodeToBytes(), 24).EncodeToBytes()

        val sign1 = Sign1Message(true, true)
        sign1.addAttribute(HeaderKeys.Algorithm, AlgorithmID.ECDSA_256.AsCBOR(), Attribute.PROTECTED)
        sign1.addAttribute(CBORObject.FromObject(33), CBORObject.FromObject(material.documentSignerDer()), Attribute.UNPROTECTED)
        sign1.SetContent(taggedMso.copyOf())
        sign1.sign(OneKey(material.keyPair.public, material.keyPair.private))

        val issuerSigned = CBORObject.NewMap()
            .Add("nameSpaces", CBORObject.NewMap().Add(namespace, items))
            .Add("issuerAuth", sign1.EncodeToCBORObject())
        return CredentialBytes(issuerSigned.EncodeToBytes(CBOREncodeOptions.Default))
    }

    private fun validateSigner(now: Instant) {
        val ds: X509Certificate
        val iaca: X509Certificate
        val crl: X509CRL
        try {
            ds = material.documentSigner()
            iaca = material.iaca()
            crl = material.crl()
            iaca.checkValidity(Date.from(now))
            ds.checkValidity(Date.from(now))
            ds.verify(iaca.publicKey)
            crl.verify(iaca.publicKey)
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: CRLException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: InvalidKeyException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: SignatureException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        requireBoundSigningKey(material.keyPair, ds.publicKey, FailureReason.SIGNER_UNAVAILABLE)
        if (iaca.basicConstraints != 0 || ds.basicConstraints >= 0 ||
            ds.issuerX500Principal != iaca.subjectX500Principal || crl.issuerX500Principal != iaca.subjectX500Principal ||
            crl.thisUpdate == null || crl.thisUpdate.toInstant().isAfter(now) ||
            crl.nextUpdate == null || !crl.nextUpdate.toInstant().isAfter(now) ||
            crl.nextUpdate.toInstant().isAfter(crl.thisUpdate.toInstant().plusSeconds(24 * 60 * 60L)) ||
            crl.nextUpdate.toInstant().isAfter(now.plusSeconds(24 * 60 * 60L)) || crl.isRevoked(ds) ||
            material.activation.isBefore(iaca.notBefore.toInstant()) || material.activation.isBefore(ds.notBefore.toInstant()) ||
            !material.activation.isBefore(material.teardown)) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }

    private fun taggedDate(value: Instant): CBORObject = CBORObject.FromObjectAndTag(value.toString(), 0)

    private fun canonicalClaims(record: CanonicalPidRecord): Map<String, CBORObject> {
        val result = linkedMapOf<String, CBORObject>()
        record.claims.forEach { (canonical, value) ->
            val descriptor = CanonicalPidProfile.claimMapping.getValue(canonical).first
            val wire = descriptor.substringBefore(':')
            when (descriptor.substringAfter(':')) {
                "tstr", "iso-3166-alpha-2-tstr" -> result[wire] = CBORObject.FromObject(value as String)
                "full-date-tag-1004" -> result[wire] = CBORObject.FromObjectAndTag(value as String, 1004)
                "cbor-map-country-region-locality-tstr-at-least-one" -> result[wire] = stringMap(value)
                "array-of-iso-3166-alpha-2-tstr" -> result[wire] = stringArray(value)
                "image-jpeg-bstr" -> result[wire] = CBORObject.FromObject((value as ByteArray).copyOf())
                else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
        }
        return result
    }

    private fun stringMap(value: Any): CBORObject {
        val source = value as? Map<*, *> ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (source.isEmpty() || source.keys.any { it !in setOf("country", "region", "locality") }) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val map = CBORObject.NewMap()
        source.entries.sortedBy { it.key as String }.forEach { map.Add(it.key as String, it.value as String) }
        return map
    }

    private fun stringArray(value: Any): CBORObject {
        val array = CBORObject.NewArray()
        (value as? List<*>)?.forEach { array.Add(it as String) } ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return array
    }
}
