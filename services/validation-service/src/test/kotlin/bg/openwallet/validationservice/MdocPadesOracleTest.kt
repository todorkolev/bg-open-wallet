package bg.openwallet.validationservice

import bg.openwallet.infra.keys.KeyStatus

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

private const val MDOC_STATUS_URI = "https://status.bg-open-wallet.test/mdoc/oracle"
private const val MDOC_STATUS_INDEX = 23
private const val MDOC_RUN = "RUN-MDOC-ORACLE"
private const val PID_ISSUER = "https://status.bg-open-wallet.test"

internal fun mdocStatusBindingKat() {
    val credential = mdocFixture(32)
    val valid = mdocStatusEvidence()
    expect(validateMdoc(credential, evidence = valid), ValidationOutcome.VALID)
    expect(validateMdoc(credential, evidence = null), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validateMdoc(credential, evidence = mdocStatusEvidence(index = MDOC_STATUS_INDEX + 1, value = 1)),
        ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validateMdoc(credential, evidence = mdocStatusEvidence(uri = "$MDOC_STATUS_URI-other")),
        ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    expect(validateMdoc(credential, evidence = mdocStatusEvidence(value = 1)),
        ValidationOutcome.INVALID, FindingCode.STATUS_INVALID)
    expect(validateMdoc(credential, evidence = mdocStatusEvidence(value = 2)),
        ValidationOutcome.INVALID, FindingCode.STATUS_SUSPENDED)
    expect(validateMdoc(credential, evidence = mdocStatusEvidence(invalidSnapshotSignature = true)),
        ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
}

internal fun mdocCrlRollbackKat() {
    val fixture = mdocFixture(32)
    val service = ValidationService()
    val evidence = mdocStatusEvidence()
    fun checkCrl(crl: java.security.cert.X509CRL, outcome: ValidationOutcome, code: FindingCode? = null) =
        expect(validateMdoc(fixture.copy(crl = crl), service, evidence), outcome, code)

    fun crl(number: Long, revoked: Boolean = false, run: String = MDOC_RUN,
        rootSigner: java.security.KeyPair = fixture.chain.rootPair,
    ) = Oracle.crl(fixture.chain.root, rootSigner, NOW.plusSeconds(3_600),
        if (revoked) listOf(fixture.chain.leaf.serialNumber) else emptyList(),
        number = number, namespace = listOf("onboarding-synthetic-v1", run, "mdoc-crl-root.v1",
            "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.eudi.pid.1/crl/$run.crl"))

    val old = crl(10)
    checkCrl(old, ValidationOutcome.VALID)
    checkCrl(old, ValidationOutcome.VALID)
    checkCrl(crl(20, rootSigner = Oracle.p256()), ValidationOutcome.INDETERMINATE, FindingCode.CRL_FAILED)
    checkCrl(crl(9, run = "different-run"), ValidationOutcome.INDETERMINATE, FindingCode.STATUS_UNKNOWN)
    val revoked = crl(11, revoked = true)
    checkCrl(revoked, ValidationOutcome.INVALID, FindingCode.REVOKED)
    checkCrl(revoked, ValidationOutcome.INVALID, FindingCode.REVOKED)
    checkCrl(old, ValidationOutcome.INVALID, FindingCode.CRL_ROLLBACK)
    checkCrl(crl(11), ValidationOutcome.INVALID, FindingCode.CRL_ROLLBACK)
    checkCrl(fixture.crl, ValidationOutcome.INVALID, FindingCode.CRL_ROLLBACK)
}

internal fun validateMdoc(
    candidate: MdocFixture,
    service: ValidationService = ValidationService(),
    evidence: StatusTrustTimeRequest? = mdocStatusEvidence(),
) = service.validate(MdocRequest(
    context("mso_mdoc"), candidate.issuerSigned, candidate.chain.root.encoded, candidate.crl.encoded,
    NOW, candidate.activation, candidate.teardown, statusEvidence = evidence,
))

private fun mdocStatusEvidence(
    uri: String = MDOC_STATUS_URI,
    index: Int = MDOC_STATUS_INDEX,
    value: Int = 0,
    invalidSnapshotSignature: Boolean = false,
): StatusTrustTimeRequest {
    val chain = Oracle.chain("pid-status-root", "pid-status-leaf")
    val kid = "pid-status-signer.${Oracle.b64(Oracle.sha(chain.leafPair.public.encoded))}"
    val header = mapOf("alg" to "ES256", "kid" to kid, "typ" to "statuslist+jwt", "x5c" to Oracle.x5c(chain.leaf))
    val issued = NOW.minusSeconds(100)
    val profileId = "onboarding-synthetic-v1"
    val sdUri = "$PID_ISSUER/sdjwt/oracle"
    val payload = mapOf(
        "exp" to issued.plusSeconds(2_678_400).epochSecond, "iat" to issued.epochSecond, "ttl" to 900, "iss" to PID_ISSUER,
        "profile_id" to profileId, "run_id" to MDOC_RUN, "sub" to uri, "pid_status_epoch" to 7,
        "status_list" to mapOf("bits" to 2, "lst" to Oracle.statusList(bits = 2, index = index, value = value)),
    )
    val list = Oracle.jws(header, payload, chain.leafPair)
    val sdList = Oracle.jws(header, payload + ("sub" to sdUri), chain.leafPair)
    val snapshotSigner = Oracle.p256()
    val snapshot = Oracle.jws(
        mapOf("alg" to "ES256", "kid" to "pid-status-signer.${Oracle.b64(Oracle.sha(snapshotSigner.public.encoded))}",
            "typ" to "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"),
        mapOf(
            "expires_at" to issued.plusSeconds(86_400).toString(), "issued_at" to issued.toString(),
            "pid_mdoc_lists" to listOf(mapOf("compact_jws_sha256" to Oracle.shaHex(list), "uri" to uri)),
            "pid_sd_jwt_vc_lists" to listOf(mapOf("compact_jws_sha256" to Oracle.shaHex(sdList), "uri" to sdUri)),
            "previous_digest" to "0".repeat(64), "profile_id" to profileId, "run_id" to MDOC_RUN, "sequence" to 7,
        ),
        if (invalidSnapshotSignature) Oracle.p256() else snapshotSigner,
    )
    return StatusTrustTimeRequest(context("statuslist+jwt"), list, chain.root.encoded, kid, PID_ISSUER, MDOC_RUN, 2, index,
        KeyStatus.CURRENT, issued.minusSeconds(60), NOW.plusSeconds(3600), NOW, snapshot, snapshotSigner.public.encoded, 7L,
        expectedListUri = uri, expectedCredentialFormat = PidCredentialFormat.MSO_MDOC,
        statusSignerSpki = chain.leafPair.public.encoded)
}

internal data class MdocFixture(
    val chain: OracleChain,
    val crl: java.security.cert.X509CRL,
    val activation: Instant,
    val teardown: Instant,
    val issuerSigned: ByteArray,
)

internal fun mdocFixture(
    randomSize: Int,
    suppliedChain: OracleChain? = null,
    suppliedActivation: Instant? = null,
    suppliedTeardown: Instant? = null,
    suppliedCrl: java.security.cert.X509CRL? = null,
    tagMso: Boolean = true,
    issuerAuthAlgorithm: AlgorithmID = AlgorithmID.ECDSA_256,
    includeRootInX5Chain: Boolean = false,
    deviceKeyOverride: CBORObject? = null,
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
    val deviceKey = deviceKeyOverride ?: CBORObject.NewMap().Add(1, 2).Add(-1, 1)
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
            CBORObject.NewMap().Add("idx", MDOC_STATUS_INDEX).Add("uri", MDOC_STATUS_URI)))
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
    val service = ValidationService()
    val crl = Oracle.crl(root, rootPair, NOW.plusSeconds(3_500))
    val pdf = padesPdf(leafPair, leaf, root)
    fun validate(crl: java.security.cert.X509CRL, bytes: ByteArray = pdf) =
        service.validate(PadesRequest(context("PAdES-B-B"), bytes, root.encoded, crl.encoded, NOW))

    // The signature covers the same immutable ranges as IOSWalletCore's PDF signing slot.
    val text = pdf.toString(StandardCharsets.US_ASCII)
    val start = text.indexOf("/Contents <") + "/Contents ".length
    val end = text.indexOf('>', start) + 1
    check("/ByteRange [${listOf(0, start, end, pdf.size - end).joinToString(" ") { it.toString().padStart(10, '0') }}]" in text)
    expect(validate(crl), ValidationOutcome.VALID)
    expect(validate(crl), ValidationOutcome.VALID)
    expect(validate(crl, padesPdf(leafPair, leaf, root, excludeDelimiters = false)),
        ValidationOutcome.INVALID, FindingCode.PADES_BYTE_RANGE)
    val attacked = pdf.copyOf().also { bytes -> bytes[7] = '6'.code.toByte() }
    val red = validate(crl, attacked)
    expect(red, ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    val staleCrl = Oracle.crl(root, rootPair, NOW.minusSeconds(1), number = 9)
    val stale = validate(staleCrl)
    expect(stale, ValidationOutcome.INDETERMINATE, FindingCode.CRL_STALE)
    val revokedCrl = Oracle.crl(root, rootPair, NOW.plusSeconds(3_500), listOf(leaf.serialNumber), number = 2)
    val revoked = validate(revokedCrl)
    expect(revoked, ValidationOutcome.INVALID, FindingCode.REVOKED)
    expect(validate(revokedCrl), ValidationOutcome.INVALID, FindingCode.REVOKED)
    expect(validate(crl), ValidationOutcome.INVALID, FindingCode.CRL_ROLLBACK)
    val fork = Oracle.crl(root, rootPair, NOW.plusSeconds(3_500), number = 2)
    expect(validate(fork), ValidationOutcome.INVALID, FindingCode.CRL_ROLLBACK)
    println("ATTACKED PAdES red=${red.findings.single().code} signed_byte_mutation=true " +
        "revoked=${revoked.findings.single().code} stale=${stale.findings.single().code}")
}

private fun padesPdf(
    pair: java.security.KeyPair,
    leaf: java.security.cert.X509Certificate,
    root: java.security.cert.X509Certificate,
    excludeDelimiters: Boolean = true,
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
    val gapStart = if (excludeDelimiters) contentsStart - 1 else contentsStart
    val gapEnd = if (excludeDelimiters) contentsEnd + 1 else contentsEnd
    val range = listOf(0, gapStart, gapEnd, template.size - gapEnd)
        .joinToString(" ") { it.toString().padStart(10, '0') }
    val markerOffset = template.toString(StandardCharsets.ISO_8859_1).indexOf("/ByteRange [") + "/ByteRange [".length
    range.toByteArray(StandardCharsets.US_ASCII).copyInto(template, markerOffset)
    val signedContent = template.copyOfRange(0, gapStart) + template.copyOfRange(gapEnd, template.size)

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
