package bg.openwallet.validationservice

import COSE.AlgorithmID
import COSE.Attribute
import COSE.HeaderKeys
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.cms.Attribute as CmsAttribute
import org.bouncycastle.asn1.cms.AttributeTable
import org.bouncycastle.asn1.cms.CMSAttributes
import org.bouncycastle.asn1.ess.ESSCertIDv2
import org.bouncycastle.asn1.ess.SigningCertificateV2
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.SimpleAttributeTableGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Hashtable

internal fun mdocEngineKat() {
    val material = mdocFixture(32)
    val valid = validateMdoc(material)
    expect(valid, ValidationOutcome.VALID)
    val shortRandom = mdocFixture(31, material.chain, material.activation, material.teardown, material.crl)
    val red = validateMdoc(shortRandom)
    expect(red, ValidationOutcome.INVALID, FindingCode.MDOC_RANDOM)
    println("ATTACKED PID mdoc red=${red.findings.single().code} issuerSignedItem_random_32=true")
}

internal fun mdocEnforcementKat(name: String) {
    val baseline = mdocFixture(32)
    fun assertCases(code: FindingCode, cases: List<Pair<String, MdocFixture>>) {
        cases.forEach { (violation, fixture) ->
            val report = validateMdoc(fixture)
            expect(report, ValidationOutcome.INVALID, code)
            check(report.findings.single().code == code)
            println("ATTACKED MDOC enforcement=$name violation=$violation red=$code isolated=true")
        }
    }
    if (name == "certificate-intervals") {
        assertCases(FindingCode.MDOC_CERTIFICATE_INTERVAL, listOf(
            "DS" to mdocFixture(32, mdocChain(leafNotAfter = NOW.minusSeconds(1))),
            "IACA" to mdocFixture(32, mdocChain(rootNotAfter = NOW.minusSeconds(1))),
        ))
        return
    }
    if (name == "self-signed-anchor") {
        assertCases(FindingCode.MDOC_ANCHOR_IDENTITY, listOf(
            "issuer-name" to mdocFixture(32, mdocChain(anchorIssuer = "different-anchor-name")),
            "self-signature" to mdocFixture(32, mdocChain(signAnchorWithWrongKey = true)),
        ))
        return
    }
    if (name == "pkix-critical-extension") {
        assertCases(FindingCode.MDOC_CRITICAL_EXTENSION, listOf(
            "DS" to mdocFixture(32, mdocChain(leafUnknownCritical = "1.3.6.1.4.1.55555.79.1")),
            "IACA" to mdocFixture(32, mdocChain(rootUnknownCritical = "1.3.6.1.4.1.55555.79.2")),
        ))
        return
    }
    if (name == "exact-ds-iaca-path") {
        assertCases(FindingCode.MDOC_EXACT_PATH, listOf(
            "DS-CA" to mdocFixture(32, mdocChain(leafPathLen = 0)),
            "issuer-name" to mdocFixture(32, mdocChain(leafIssuer = "different-iaca")),
            "leaf-signature" to mdocFixture(32, mdocChain(signLeafWithWrongKey = true)),
        ))
        return
    }
    val candidate: MdocFixture
    val code: FindingCode
    when (name) {
        "ds-digital-signature" -> {
            candidate = mdocFixture(32, mdocChain(leafKeyUsage = KeyUsage.keyEncipherment)); code = FindingCode.MDOC_DS_KEY_USAGE
        }
        "iaca-key-cert-sign" -> {
            candidate = mdocFixture(32, mdocChain(rootKeyUsage = KeyUsage.cRLSign)); code = FindingCode.MDOC_IACA_KEY_USAGE
        }
        "aki-ski-equality" -> {
            candidate = mdocFixture(32, mdocChain(wrongLeafAki = true)); code = FindingCode.MDOC_AKI_SKI
        }
        "issuer-auth-algorithm" -> {
            candidate = mdocFixture(32, issuerAuthAlgorithm = AlgorithmID.ECDSA_384); code = FindingCode.WRONG_ALGORITHM
        }
        "x5chain-exact-leaf" -> {
            candidate = mdocFixture(32, includeRootInX5Chain = true); code = FindingCode.ROOT_INCLUDED
        }
        "issuer-auth-signature" -> {
            candidate = baseline.copy(issuerSigned = baseline.issuerSigned.copyOf().also {
                it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
            }); code = FindingCode.SIGNATURE_FAILED
        }
        "tag24-mso" -> { candidate = mdocFixture(32, tagMso = false); code = FindingCode.MDOC_PROFILE }
        "stale-ds-crl" -> {
            val crl = Oracle.crl(
                baseline.chain.root, baseline.chain.rootPair, NOW.minusSeconds(86_401),
                thisUpdate = NOW.minusSeconds(172_800),
            )
            candidate = mdocFixture(32, baseline.chain, baseline.activation, baseline.teardown, crl)
            code = FindingCode.CRL_STALE
        }
        "revoked-ds-crl" -> {
            val crl = Oracle.crl(
                baseline.chain.root, baseline.chain.rootPair, NOW.plusSeconds(3_600),
                listOf(baseline.chain.leaf.serialNumber),
            )
            candidate = mdocFixture(32, baseline.chain, baseline.activation, baseline.teardown, crl)
            code = FindingCode.REVOKED
        }
        else -> error("unknown mdoc enforcement $name")
    }
    val report = validateMdoc(candidate)
    expect(report, if (code == FindingCode.CRL_STALE) ValidationOutcome.INDETERMINATE else ValidationOutcome.INVALID, code)
    check(report.findings.single().code == code)
    println("ATTACKED MDOC enforcement=$name red=$code isolated=true")
}

private fun validateMdoc(candidate: MdocFixture) = ValidationService().validate(MdocRequest(
    context("mso_mdoc"), candidate.issuerSigned, candidate.chain.root.encoded, candidate.crl.encoded,
    NOW, candidate.activation, candidate.teardown,
))

private data class MdocFixture(
    val chain: OracleChain,
    val crl: java.security.cert.X509CRL,
    val activation: Instant,
    val teardown: Instant,
    val issuerSigned: ByteArray,
)

private fun mdocFixture(
    randomSize: Int,
    suppliedChain: OracleChain? = null,
    suppliedActivation: Instant? = null,
    suppliedTeardown: Instant? = null,
    suppliedCrl: java.security.cert.X509CRL? = null,
    tagMso: Boolean = true,
    issuerAuthAlgorithm: AlgorithmID = AlgorithmID.ECDSA_256,
    includeRootInX5Chain: Boolean = false,
): MdocFixture {
    val chain = suppliedChain ?: Oracle.chain("mdoc-iaca", "mdoc-document-signer", 0)
    val activation = suppliedActivation ?: NOW.minusSeconds(3_600)
    val teardown = suppliedTeardown ?: NOW.plusSeconds(10L * 86_400)
    val crl = suppliedCrl ?: Oracle.crl(chain.root, chain.rootPair, NOW.plusSeconds(82_800))
    val item = CBORObject.NewMap().Add("digestID", 0).Add("random", ByteArray(randomSize) { (it + 1).toByte() })
        .Add("elementIdentifier", "family_name").Add("elementValue", "Synthetic")
    val taggedItem = CBORObject.FromObjectAndTag(item.EncodeToBytes(), 24)
    val namespace = "eu.europa.ec.eudi.pid.1"
    val valueDigests = CBORObject.NewMap().Add(namespace,
        CBORObject.NewMap().Add(0, Oracle.sha(taggedItem.EncodeToBytes())))
    val devicePair = Oracle.p256()
    val key = devicePair.public as java.security.interfaces.ECPublicKey
    val deviceKey = CBORObject.NewMap().Add(1, 2).Add(-1, 1)
        .Add(-2, Oracle.fixed32(key.w.affineX)).Add(-3, Oracle.fixed32(key.w.affineY))
    val validUntil = teardown
    val validity = CBORObject.NewMap()
        .Add("signed", CBORObject.FromObjectAndTag(activation.toString(), 0))
        .Add("validFrom", CBORObject.FromObjectAndTag(activation.toString(), 0))
        .Add("validUntil", CBORObject.FromObjectAndTag(validUntil.toString(), 0))
    val mso = CBORObject.NewMap().Add("version", "1.0").Add("digestAlgorithm", "SHA-256")
        .Add("valueDigests", valueDigests).Add("deviceKeyInfo", CBORObject.NewMap().Add("deviceKey", deviceKey))
        .Add("docType", "eu.europa.ec.eudi.pid.1").Add("validityInfo", validity)
        .Add("status", CBORObject.NewMap().Add("status_list",
            CBORObject.NewMap().Add("idx", 23).Add("uri", "https://status.bg-open-wallet.test/mdoc/oracle")))
    val sign1 = Sign1Message(true, true)
    sign1.addAttribute(HeaderKeys.Algorithm, issuerAuthAlgorithm.AsCBOR(), Attribute.PROTECTED)
    val x5chain = if (includeRootInX5Chain) {
        CBORObject.NewArray().Add(chain.leaf.encoded).Add(chain.root.encoded)
    } else {
        CBORObject.FromObject(chain.leaf.encoded)
    }
    sign1.addAttribute(CBORObject.FromObject(33), x5chain, Attribute.UNPROTECTED)
    sign1.SetContent(if (tagMso) CBORObject.FromObjectAndTag(mso.EncodeToBytes(), 24).EncodeToBytes() else mso.EncodeToBytes())
    sign1.sign(OneKey(chain.leafPair.public, chain.leafPair.private))
    val issuerSigned = CBORObject.NewMap()
        .Add("nameSpaces", CBORObject.NewMap().Add(namespace, CBORObject.NewArray().Add(taggedItem)))
        .Add("issuerAuth", sign1.EncodeToCBORObject()).EncodeToBytes(CBOREncodeOptions.Default)
    return MdocFixture(chain, crl, activation, teardown, issuerSigned)
}

private fun mdocChain(
    leafKeyUsage: Int = KeyUsage.digitalSignature,
    rootKeyUsage: Int = KeyUsage.keyCertSign or KeyUsage.cRLSign,
    anchorIssuer: String = "mdoc-iaca",
    wrongLeafAki: Boolean = false,
    leafNotAfter: Instant = NOW.plusSeconds(40L * 86_400),
    rootNotAfter: Instant = NOW.plusSeconds(40L * 86_400),
    leafUnknownCritical: String? = null,
    rootUnknownCritical: String? = null,
    signAnchorWithWrongKey: Boolean = false,
    leafIssuer: String = "mdoc-iaca",
    leafPathLen: Int? = null,
    signLeafWithWrongKey: Boolean = false,
): OracleChain {
    val rootPair = Oracle.p256()
    val anchorSigningPair = if (signAnchorWithWrongKey) Oracle.p256() else rootPair
    val root = Oracle.certificate(
        "mdoc-iaca", anchorIssuer, rootPair, anchorSigningPair, 0,
        notAfter = rootNotAfter,
        keyUsage = rootKeyUsage,
        unknownCriticalOid = rootUnknownCritical,
    )
    val leafPair = Oracle.p256()
    val signingPair = if (signLeafWithWrongKey) Oracle.p256() else rootPair
    val leaf = Oracle.certificate(
        "mdoc-document-signer", leafIssuer, leafPair, signingPair, leafPathLen, root,
        notAfter = leafNotAfter,
        keyUsage = leafKeyUsage,
        authorityKeyIdentifierPublicKey = if (wrongLeafAki) Oracle.p256().public else null,
        unknownCriticalOid = leafUnknownCritical,
    )
    return OracleChain(rootPair, root, leafPair, leaf)
}

internal fun padesEngineKat() {
    val rootPair = Oracle.p256()
    val root = Oracle.certificate("synthetic-signing-ca-v1", "synthetic-signing-ca-v1", rootPair, rootPair, 1,
        notBefore = NOW.minusSeconds(86_400), notAfter = NOW.plusSeconds(40L * 86_400))
    val leafPair = Oracle.p256()
    val leaf = Oracle.certificate("Synthetic Test Signer No Identity", "synthetic-signing-ca-v1", leafPair,
        rootPair, null, root, NOW.minusSeconds(86_400), NOW.plusSeconds(29L * 86_400))
    val crl = Oracle.crl(root, rootPair, NOW.plusSeconds(3_500))
    val pdf = padesPdf(leafPair, leaf, root)
    expect(ValidationService().validate(PadesRequest(context("PAdES-B-B"), pdf, root.encoded, crl.encoded, NOW)),
        ValidationOutcome.VALID)
    val attacked = pdf.copyOf().also { bytes ->
        val offset = bytes.toString(StandardCharsets.ISO_8859_1).indexOf("%PDF-1.7") + 7
        check(offset >= 7)
        bytes[offset] = '6'.code.toByte()
    }
    val red = ValidationService().validate(PadesRequest(context("PAdES-B-B"), attacked, root.encoded, crl.encoded, NOW))
    expect(red, ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    val revokedCrl = Oracle.crl(root, rootPair, NOW.plusSeconds(3_500), listOf(leaf.serialNumber))
    val revoked = ValidationService().validate(PadesRequest(
        context("PAdES-B-B"), pdf, root.encoded, revokedCrl.encoded, NOW,
    ))
    expect(revoked, ValidationOutcome.INVALID, FindingCode.REVOKED)
    val staleCrl = Oracle.crl(root, rootPair, NOW.minusSeconds(1))
    val stale = ValidationService().validate(PadesRequest(
        context("PAdES-B-B"), pdf, root.encoded, staleCrl.encoded, NOW,
    ))
    expect(stale, ValidationOutcome.INDETERMINATE, FindingCode.CRL_STALE)
    println("ATTACKED PAdES red=${red.findings.single().code} signed_byte_mutation=true " +
        "revoked=${revoked.findings.single().code} stale=${stale.findings.single().code}")
}

private fun padesPdf(
    pair: java.security.KeyPair,
    leaf: java.security.cert.X509Certificate,
    root: java.security.cert.X509Certificate,
): ByteArray {
    val placeholderOctets = 8_192
    val prefix = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Sig 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ".toByteArray(StandardCharsets.US_ASCII)
    val marker = "/ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <"
        .toByteArray(StandardCharsets.US_ASCII)
    val placeholder = ByteArray(placeholderOctets * 2) { '0'.code.toByte() }
    val suffix = ">\n>>\nendobj\n%%EOF\n".toByteArray(StandardCharsets.US_ASCII)
    val template = prefix + marker + placeholder + suffix
    val contentsStart = prefix.size + marker.size
    val contentsEnd = contentsStart + placeholder.size
    val range = listOf(0, contentsStart, contentsEnd, template.size - contentsEnd)
        .joinToString(" ") { it.toString().padStart(10, '0') }
    val markerOffset = template.toString(StandardCharsets.ISO_8859_1).indexOf("/ByteRange [") + "/ByteRange [".length
    range.toByteArray(StandardCharsets.US_ASCII).copyInto(template, markerOffset)
    val signedContent = template.copyOfRange(0, contentsStart) + template.copyOfRange(contentsEnd, template.size)

    val table = Hashtable<org.bouncycastle.asn1.ASN1ObjectIdentifier, CmsAttribute>()
    table[CMSAttributes.contentType] = CmsAttribute(CMSAttributes.contentType, DERSet(PKCSObjectIdentifiers.data))
    table[CMSAttributes.messageDigest] = CmsAttribute(CMSAttributes.messageDigest, DERSet(DEROctetString(Oracle.sha(signedContent))))
    val certId = ESSCertIDv2(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256), Oracle.sha(leaf.encoded))
    table[PKCSObjectIdentifiers.id_aa_signingCertificateV2] = CmsAttribute(
        PKCSObjectIdentifiers.id_aa_signingCertificateV2, DERSet(SigningCertificateV2(certId)),
    )
    val generator = CMSSignedDataGenerator()
    val signerBuilder = JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().build())
        .setSignedAttributeGenerator(SimpleAttributeTableGenerator(AttributeTable(table)))
    generator.addSignerInfoGenerator(signerBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private), leaf))
    generator.addCertificates(JcaCertStore(listOf(leaf, root)))
    val cms = ASN1Primitive.fromByteArray(
        generator.generate(CMSProcessableByteArray(signedContent), false).encoded,
    ).getEncoded(ASN1Encoding.DER)
    check(cms.size <= placeholderOctets)
    val hex = cms.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    return template.also { hex.toByteArray(StandardCharsets.US_ASCII).copyInto(it, contentsStart) }
}
