package bg.openwallet.validationservice

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.cms.CMSAttributes
import org.bouncycastle.asn1.ess.SigningCertificateV2
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.SignerInformation
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.time.Duration

internal object PadesEngine {
    private val signingCertificateV2 = PKCSObjectIdentifiers.id_aa_signingCertificateV2

    fun validate(request: PadesRequest, budget: Budget, crlHeads: CrlHeads): List<ValidationFinding> {
        budget.check()
        requireRule(request.context.artefactVersion == "PAdES-B-B" &&
            request.context.profileId == "onboarding-synthetic-v1", FindingDimension.POLICY,
            FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "only active synthetic PAdES Baseline B-B is supported")
        requireRule(request.pdf.size in 8..Limits.PDF && request.pdf.copyOfRange(0, 5)
            .contentEquals("%PDF-".toByteArray(StandardCharsets.US_ASCII)), FindingDimension.SYNTAX,
            FindingCode.WRONG_FORMAT, ValidationObservation.SYNTAX_INVALID, "input is not bounded PDF")
        val text = request.pdf.toString(StandardCharsets.ISO_8859_1)
        requireRule(text.countSubstring("/Type /Sig") == 1 && text.countSubstring("/ByteRange [") == 1 &&
            text.countSubstring("/Contents <") == 1, FindingDimension.SYNTAX, FindingCode.PADES_BYTE_RANGE,
            ValidationObservation.SYNTAX_INVALID, "PDF signature dictionary is missing or wrapped")
        requireRule("/Filter /Adobe.PPKLite" in text && "/SubFilter /ETSI.CAdES.detached" in text,
            FindingDimension.POLICY, FindingCode.PADES_BYTE_RANGE, ValidationObservation.POLICY_INVALID,
            "PDF is not PAdES B-B detached CMS")
        val match = Regex("/ByteRange \\[(\\d+) (\\d+) (\\d+) (\\d+)]").find(text)
            ?: refuse(FindingDimension.SYNTAX, FindingCode.PADES_BYTE_RANGE,
                ValidationObservation.SYNTAX_INVALID, "ByteRange absent")
        val range = match.groupValues.drop(1).map { it.toLongOrNull() ?: -1L }
        requireRule(range[0] == 0L && range[1] > 0 && range[2] > range[1] &&
            range.all { it in 0L..request.pdf.size.toLong() } && range[2] + range[3] == request.pdf.size.toLong(),
            FindingDimension.BINDING, FindingCode.PADES_BYTE_RANGE, ValidationObservation.BINDING_INVALID,
            "ByteRange does not cover exact PDF around one Contents gap")
        val contentsMarker = "/Contents <"
        val tokenStart = text.indexOf(contentsMarker, match.range.last)
            .takeIf { it >= 0 }?.plus(contentsMarker.length - 1)
            ?: refuse(FindingDimension.BINDING, FindingCode.PADES_BYTE_RANGE,
                ValidationObservation.BINDING_INVALID, "Contents token absent after ByteRange")
        val tokenEnd = text.indexOf('>', tokenStart + 1)
        requireRule(tokenStart == range[1].toInt() && tokenEnd + 1 == range[2].toInt(),
            FindingDimension.BINDING, FindingCode.PADES_BYTE_RANGE, ValidationObservation.BINDING_INVALID,
            "ByteRange gap is not exact Contents hex")
        val hex = text.substring(tokenStart + 1, tokenEnd)
        requireRule(hex.length % 2 == 0 && hex.matches(Regex("^[0-9A-Fa-f]+$")), FindingDimension.SYNTAX,
            FindingCode.PADES_CMS, ValidationObservation.SYNTAX_INVALID, "Contents is not hex CMS")
        val padded = ByteArray(hex.length / 2) { index -> hex.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
        val cmsLength = derLength(padded)
        requireRule(cmsLength in 1..padded.size && padded.copyOfRange(cmsLength, padded.size).all { it == 0.toByte() },
            FindingDimension.SYNTAX, FindingCode.PADES_CMS, ValidationObservation.SYNTAX_INVALID,
            "CMS padding is not zero or DER is malformed")
        val signedContent = request.pdf.copyOfRange(0, range[1].toInt()) +
            request.pdf.copyOfRange(range[2].toInt(), request.pdf.size)
        val cms = try { CMSSignedData(CMSProcessableByteArray(signedContent), padded.copyOf(cmsLength)) }
        catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.PADES_CMS,
            ValidationObservation.SYNTAX_INVALID, "CMS SignedData parse failed") }
        requireRule(cms.signedContentTypeOID == PKCSObjectIdentifiers.data.id, FindingDimension.POLICY,
            FindingCode.PADES_CMS, ValidationObservation.POLICY_INVALID, "CMS eContentType is not id-data")
        val signer = cms.signerInfos.signers.singleOrNull() ?: refuse(FindingDimension.SYNTAX,
            FindingCode.PADES_CMS, ValidationObservation.SYNTAX_INVALID, "CMS must have one signer")
        validateSignerAlgorithms(signer)
        val holder = cms.certificates.getMatches(null).map { it as X509CertificateHolder }
            .singleOrNull(signer.sid::match)
            ?: refuse(FindingDimension.CHAIN, FindingCode.PADES_CERTIFICATE,
                ValidationObservation.CHAIN_INVALID, "CMS signer certificate absent or ambiguous")
        val leaf = parseCertificate(holder.encoded)
        val root = parseCertificate(request.trustedRootDer)
        validateSyntheticChain(leaf, root, request)
        val certHolders = cms.certificates.getMatches(null).map { it as X509CertificateHolder }
        requireRule(certHolders.size == 2 && certHolders.any { it.encoded.contentEquals(root.encoded) } &&
            certHolders.any { it.encoded.contentEquals(leaf.encoded) }, FindingDimension.CHAIN,
            FindingCode.PADES_CERTIFICATE, ValidationObservation.CHAIN_INVALID,
            "CMS certificate set is not exact leaf+synthetic root")
        validateAttributes(signer, leaf)
        val verified = try { signer.verify(JcaSimpleSignerInfoVerifierBuilder().build(holder)) } catch (_: Exception) { false }
        requireRule(verified, FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
            ValidationObservation.SIGNATURE_INVALID, "PAdES CMS signature or messageDigest invalid")
        crlHeads.validate(request.crlDer, root, leaf, request.trustedNow, Duration.ofMinutes(60),
            request.context.profileId, CrlPurpose.DeviceSigning)
        return successFindings("PAdES B-B ByteRange/CMS/P-256/SHA-256/synthetic chain/current CRL mechanics; no timestamp, AdES/QES/QC or legal-effect claim")
    }

    private fun validateSignerAlgorithms(signer: SignerInformation) {
        requireRule(signer.digestAlgOID == NISTObjectIdentifiers.id_sha256.id &&
            signer.encryptionAlgOID == X9_ECDSA_SHA256, FindingDimension.SIGNATURE,
            FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID,
            "CMS signer is not ECDSA P-256/SHA-256")
        requireRule(signer.unsignedAttributes == null || signer.unsignedAttributes.size() == 0,
            FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES, ValidationObservation.POLICY_INVALID,
            "timestamp/unsigned attributes are outside B-B profile")
    }

    private fun validateAttributes(signer: SignerInformation, leaf: X509Certificate) {
        val attributes = signer.signedAttributes ?: refuse(FindingDimension.SYNTAX, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.SYNTAX_INVALID, "CMS signed attributes absent")
        val expected = setOf(CMSAttributes.contentType, CMSAttributes.messageDigest, signingCertificateV2)
        val vector = attributes.toASN1EncodableVector()
        requireRule(vector.size() == expected.size, FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.POLICY_INVALID, "CMS signed attributes contain duplicates or unexpected count")
        val actual = (0 until vector.size()).map {
            org.bouncycastle.asn1.cms.Attribute.getInstance(vector.get(it)).attrType
        }.toSet()
        requireRule(actual == expected, FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.POLICY_INVALID, "CMS signed attributes are not exact B-B set")
        val contentTypeValues = attributes.get(CMSAttributes.contentType).attrValues
        requireRule(contentTypeValues.size() == 1, FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.POLICY_INVALID, "contentType attribute cardinality mismatch")
        val contentType = contentTypeValues.getObjectAt(0) as? ASN1ObjectIdentifier
            ?: refuse(FindingDimension.SYNTAX, FindingCode.PADES_ATTRIBUTES,
                ValidationObservation.SYNTAX_INVALID, "contentType attribute is not an OID")
        requireRule(contentType == PKCSObjectIdentifiers.data, FindingDimension.POLICY,
            FindingCode.PADES_ATTRIBUTES, ValidationObservation.POLICY_INVALID, "contentType attribute mismatch")
        val messageDigestValues = attributes.get(CMSAttributes.messageDigest).attrValues
        requireRule(messageDigestValues.size() == 1, FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.POLICY_INVALID, "messageDigest attribute cardinality mismatch")
        val signingCertValues = attributes.get(signingCertificateV2).attrValues
        requireRule(signingCertValues.size() == 1, FindingDimension.POLICY, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.POLICY_INVALID, "SigningCertificateV2 attribute cardinality mismatch")
        val signing = try { SigningCertificateV2.getInstance(signingCertValues.getObjectAt(0)) }
        catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.PADES_ATTRIBUTES,
            ValidationObservation.SYNTAX_INVALID, "SigningCertificateV2 malformed") }
        val certId = signing.certs.singleOrNull() ?: refuse(FindingDimension.POLICY,
            FindingCode.PADES_ATTRIBUTES, ValidationObservation.POLICY_INVALID,
            "SigningCertificateV2 cardinality mismatch")
        requireRule(certId.hashAlgorithm.algorithm == NISTObjectIdentifiers.id_sha256 &&
            certId.certHash.contentEquals(Digests.sha256(leaf.encoded)), FindingDimension.BINDING,
            FindingCode.PADES_ATTRIBUTES, ValidationObservation.BINDING_INVALID,
            "SigningCertificateV2 does not bind leaf")
    }

    private fun validateSyntheticChain(leaf: X509Certificate, root: X509Certificate, request: PadesRequest) {
        validateCertificateTime(leaf, request.trustedNow)
        validateCertificateTime(root, request.trustedNow)
        requireRule(isExactNistCurve(leaf.publicKey, "secp256r1") &&
            isExactNistCurve(root.publicKey, "secp256r1") &&
            leaf.sigAlgOID == X9_ECDSA_SHA256 && root.basicConstraints >= 0 && leaf.basicConstraints < 0,
            FindingDimension.CHAIN, FindingCode.PADES_CERTIFICATE, ValidationObservation.CHAIN_INVALID,
            "synthetic signing certificate algorithm/basic constraints mismatch")
        requireRule(leaf.subjectX500Principal.name == "CN=Synthetic Test Signer No Identity" &&
            root.subjectX500Principal.name == "CN=synthetic-signing-ca-v1", FindingDimension.POLICY,
            FindingCode.PADES_CERTIFICATE, ValidationObservation.POLICY_INVALID,
            "certificate is not identity-free synthetic test chain")
        val usage = leaf.keyUsage
        requireRule(usage != null && usage.isNotEmpty() && usage[0] && usage.drop(1).none { it } &&
            leaf.getExtensionValue("1.3.6.1.5.5.7.1.3") == null,
            FindingDimension.POLICY, FindingCode.PADES_CERTIFICATE, ValidationObservation.POLICY_INVALID,
            "leaf KeyUsage/QCStatements profile mismatch")
        requireRule(java.time.Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant()) <= Duration.ofDays(30),
            FindingDimension.TIME, FindingCode.PADES_CERTIFICATE, ValidationObservation.TIME_INVALID,
            "synthetic leaf exceeds 30 days")
        requireRule(leaf.issuerX500Principal == root.subjectX500Principal, FindingDimension.CHAIN,
            FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID, "synthetic issuer mismatch")
        try { leaf.verify(root.publicKey); root.verify(root.publicKey) } catch (_: Exception) {
            refuse(FindingDimension.CHAIN, FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID,
                "synthetic certificate chain signature invalid")
        }
    }

    private fun derLength(bytes: ByteArray): Int {
        if (bytes.size < 2 || bytes[0] != 0x30.toByte()) return -1
        val first = bytes[1].toInt() and 0xff
        if (first < 128) return 2 + first
        val octets = first and 0x7f
        if (octets !in 1..4 || bytes.size < 2 + octets || bytes[2] == 0.toByte()) return -1
        var length = 0L
        repeat(octets) { length = (length shl 8) or (bytes[2 + it].toInt() and 0xff).toLong() }
        val total = 2L + octets + length
        return if (length >= 128 && total <= Int.MAX_VALUE) total.toInt() else -1
    }

    private fun String.countSubstring(value: String): Int = Regex(Regex.escape(value)).findAll(this).count()

    private const val X9_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
}
