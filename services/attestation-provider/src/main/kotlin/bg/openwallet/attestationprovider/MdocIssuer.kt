package bg.openwallet.attestationprovider

import COSE.AlgorithmID
import COSE.Attribute
import COSE.HeaderKeys
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import java.security.InvalidKeyException
import java.security.KeyPair
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.SignatureException
import java.security.cert.CRLException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Date

class DocumentSignerMaterial(
    val keyVersionId: String,
    val teardown: Instant,
    val keyPair: KeyPair,
    documentSignerDer: ByteArray,
    iacaDer: ByteArray,
    crlDer: ByteArray,
    trustProjectionCompact: String,
    trustProjectionSigner: PublicKey,
    expectedRunId: String,
) {
    private val signerBytes = documentSignerDer.copyOf()
    private val iacaBytes = iacaDer.copyOf()
    private val crlBytes = crlDer.copyOf()
    val activation: Instant
    init {
        if (keyVersionId != deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, keyPair.public)) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        val signer = signer()
        val iaca = iaca()
        try { signer.verify(iaca.publicKey) } catch (_: Exception) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
        activation = authenticatedActivation(trustProjectionCompact, trustProjectionSigner, expectedRunId, signer)
        if (!activation.isAfter(signer.notBefore.toInstant()) || !activation.isAfter(iaca.notBefore.toInstant())) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
    }
    fun signerDer(): ByteArray = signerBytes.copyOf()
    fun signer(): X509Certificate = CertificateFactory.getInstance("X.509").generateCertificate(signerBytes.copyOf().inputStream()) as X509Certificate
    fun iaca(): X509Certificate = CertificateFactory.getInstance("X.509").generateCertificate(iacaBytes.copyOf().inputStream()) as X509Certificate
    fun crl(): X509CRL = CertificateFactory.getInstance("X.509").generateCRL(crlBytes.copyOf().inputStream()) as X509CRL

    private fun authenticatedActivation(
        compact: String,
        projectionSigner: PublicKey,
        expectedRunId: String,
        signer: X509Certificate,
    ): Instant {
        val projection = Jose.decode(compact, projectWire = true)
        Jose.exact(projection.header, setOf("alg", "kid", "typ"), FailureReason.SIGNER_UNAVAILABLE)
        Jose.exact(projection.payload, CanonicalAttestationProfile.trustProjectionClaims, FailureReason.SIGNER_UNAVAILABLE)
        if (projection.header["typ"].requireText(FailureReason.SIGNER_UNAVAILABLE) != CanonicalAttestationProfile.trustProjectionType ||
            projection.header["kid"].requireText(FailureReason.SIGNER_UNAVAILABLE) != deriveKeyVersionId(CanonicalAttestationProfile.trustProjectionKeyId, projectionSigner) ||
            projection.payload["profile_id"].requireText(FailureReason.SIGNER_UNAVAILABLE) != CanonicalAttestationProfile.profileId ||
            projection.payload["run_id"].requireText(FailureReason.SIGNER_UNAVAILABLE) != expectedRunId) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        Jose.verify(projection, projectionSigner, FailureReason.SIGNER_UNAVAILABLE)
        val payload = projection.payload["payload"] as? tools.jackson.databind.node.ObjectNode
            ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        Jose.exact(payload, CanonicalAttestationProfile.trustProjectionPayloadFields, FailureReason.SIGNER_UNAVAILABLE)
        if (projection.payload["payload_digest"].requireText(FailureReason.SIGNER_UNAVAILABLE) != sha256Hex(Jcs.encode(payload))) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        val rows = payload["key_history"]
        if (!rows.isArray) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val matches = (0 until rows.size()).mapNotNull { rows[it] as? tools.jackson.databind.node.ObjectNode }
            .filter { it["logical_key_id"]?.takeIf { node -> node.isString }?.asString() == CanonicalAttestationProfile.signerLogicalKeyId }
        if (matches.size != 1) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val row = matches.single()
        Jose.exact(row, CanonicalAttestationProfile.keyHistoryFields, FailureReason.SIGNER_UNAVAILABLE)
        val publicJwk = PublicJwk.from(row["public_jwk"])
        if (row["key_version_id"].requireText(FailureReason.SIGNER_UNAVAILABLE) != keyVersionId || publicJwk.publicKey() != keyPair.public ||
            row["spki_sha256"].requireText(FailureReason.SIGNER_UNAVAILABLE) != sha256Hex(keyPair.public.encoded) ||
            row["certificate_der_sha256"].requireText(FailureReason.SIGNER_UNAVAILABLE) != sha256Hex(signerBytes) ||
            row["purpose"].requireText(FailureReason.SIGNER_UNAVAILABLE) != "PROOF_OF_AGE_MDOC_ISSUER_AUTH" ||
            row["algorithm"].requireText(FailureReason.SIGNER_UNAVAILABLE) != "ES256" ||
            row["state"].requireText(FailureReason.SIGNER_UNAVAILABLE) != "CURRENT" ||
            row["activation_sequence"].requireLong(FailureReason.SIGNER_UNAVAILABLE) != 1L) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        return try { Instant.parse(row["signing_not_before"].requireText(FailureReason.SIGNER_UNAVAILABLE)) }
        catch (_: Exception) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
    }
}

/** Shared issuer contract for the proximity and remote proof consumers of the same batch. */
object AgeOnlyMdoc {
    const val TYPE = "eu.europa.ec.av.1"
    const val NAMESPACE = "eu.europa.ec.av.1"
    const val CLAIM = "age_over_18"
}

class ProofOfAgeMdocIssuer(
    private val material: DocumentSignerMaterial,
    private val clock: Clock,
    private val random: SecureRandom = SecureRandom(),
) {
    private val signerFingerprint = sha256Hex(material.signerDer())
    init {
        check(CanonicalAttestationProfile.docType == AgeOnlyMdoc.TYPE &&
            CanonicalAttestationProfile.namespace == AgeOnlyMdoc.NAMESPACE)
        validate(clock.instant())
    }

    fun issue(targetKey: PublicJwk, status: StatusReference, now: Instant): ExactBytes {
        validate(now)
        if (signerFingerprint != sha256Hex(material.signerDer())) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        if (now.isBefore(material.activation) || !now.isBefore(material.teardown) || status.ordinal !in 0 until CanonicalAttestationProfile.batchSize) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val validUntil = listOf(material.activation.plusSeconds(CanonicalAttestationProfile.validityDays * 86400), material.teardown,
            material.signer().notAfter.toInstant(), material.iaca().notAfter.toInstant(), status.validUntil).minOrNull()!!
        val item = CBORObject.NewMap().Add("digestID", 0)
            .Add("random", ByteArray(CanonicalAttestationProfile.randomBytes).also(random::nextBytes))
            .Add("elementIdentifier", AgeOnlyMdoc.CLAIM).Add("elementValue", true)
        val itemBytes = CBORObject.FromObjectAndTag(item.EncodeToBytes(), 24).EncodeToBytes()
        val items = CBORObject.NewArray().Add(CBORObject.DecodeFromBytes(itemBytes))
        val valueDigests = CBORObject.NewMap().Add(0, java.security.MessageDigest.getInstance(CanonicalAttestationProfile.digestAlgorithm).digest(itemBytes))
        val deviceKey = CBORObject.NewMap().Add(1, 2).Add(-1, 1)
            .Add(-2, decodeBase64Url(targetKey.x)).Add(-3, decodeBase64Url(targetKey.y))
        val validity = CBORObject.NewMap().Add("signed", tagged(material.activation)).Add("validFrom", tagged(material.activation))
            .Add("validUntil", tagged(validUntil))
        val mso = CBORObject.NewMap().Add("version", CanonicalAttestationProfile.msoVersion)
            .Add("digestAlgorithm", CanonicalAttestationProfile.digestAlgorithm)
            .Add("valueDigests", CBORObject.NewMap().Add(CanonicalAttestationProfile.namespace, valueDigests))
            .Add("deviceKeyInfo", CBORObject.NewMap().Add("deviceKey", deviceKey))
            .Add("docType", CanonicalAttestationProfile.docType).Add("validityInfo", validity)
            .Add("status", CBORObject.NewMap().Add("status_list", CBORObject.NewMap().Add("idx", status.index).Add("uri", status.uri)))
        val taggedMso = CBORObject.FromObjectAndTag(mso.EncodeToBytes(), 24).EncodeToBytes()
        val sign1 = Sign1Message(true, true)
        sign1.addAttribute(HeaderKeys.Algorithm, AlgorithmID.ECDSA_256.AsCBOR(), Attribute.PROTECTED)
        sign1.addAttribute(CBORObject.FromObject(33), CBORObject.FromObject(material.signerDer()), Attribute.UNPROTECTED)
        sign1.SetContent(taggedMso.copyOf()); sign1.sign(OneKey(material.keyPair.public, material.keyPair.private))
        val issuerSigned = CBORObject.NewMap().Add("nameSpaces", CBORObject.NewMap().Add(CanonicalAttestationProfile.namespace, items))
            .Add("issuerAuth", sign1.EncodeToCBORObject())
        return ExactBytes(issuerSigned.EncodeToBytes(CBOREncodeOptions.Default))
    }

    private fun validate(now: Instant) {
        try {
            val signer = material.signer(); val iaca = material.iaca(); val crl = material.crl()
            iaca.checkValidity(Date.from(now)); signer.checkValidity(Date.from(now)); signer.verify(iaca.publicKey); crl.verify(iaca.publicKey)
            requireBoundKey(material.keyPair, signer)
            if (iaca.basicConstraints != 0 || signer.basicConstraints >= 0 || signer.issuerX500Principal != iaca.subjectX500Principal ||
                crl.issuerX500Principal != iaca.subjectX500Principal || crl.thisUpdate == null || crl.thisUpdate.toInstant().isAfter(now) ||
                crl.nextUpdate == null || !crl.nextUpdate.toInstant().isAfter(now) ||
                crl.nextUpdate.toInstant().isAfter(crl.thisUpdate.toInstant().plusSeconds(86400)) ||
                crl.nextUpdate.toInstant().isAfter(now.plusSeconds(86400)) || crl.isRevoked(signer) ||
                material.activation.isBefore(signer.notBefore.toInstant()) || material.activation.isBefore(iaca.notBefore.toInstant())) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
        } catch (_: CertificateException) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
        catch (_: CRLException) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
        catch (_: InvalidKeyException) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
        catch (_: SignatureException) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
    }

    private fun requireBoundKey(pair: KeyPair, certificate: X509Certificate) {
        if (!pair.public.encoded.contentEquals(certificate.publicKey.encoded)) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val probe = "BGOW_ATTEST_SIGNER_BINDING_V1".toByteArray()
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format").apply { initSign(pair.private); update(probe) }
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format").apply { initVerify(certificate.publicKey); update(probe) }
        if (!verifier.verify(signer.sign())) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }

    private fun tagged(value: Instant): CBORObject = CBORObject.FromObjectAndTag(value.toString(), 0)
}
