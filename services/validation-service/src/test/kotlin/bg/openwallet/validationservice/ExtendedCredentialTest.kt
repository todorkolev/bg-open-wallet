package bg.openwallet.validationservice

import COSE.AlgorithmID
import COSE.Attribute
import COSE.HeaderKeys
import COSE.OneKey
import COSE.Sign1Message
import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

// Fixtures reproduce SVC-ATTEST MdlAndEhicIssuer issuance byte-for-byte in structure. SVC-VAL cannot depend on
// attestation-provider (it depends on SVC-VAL), so the issuance algorithm is mirrored here.

internal const val EXT_ISSUER = "https://attest.bg-open-wallet.test"
internal const val EXT_STATUS_PREFIX = "https://attest.bg-open-wallet.test/status/"
internal const val EXT_MDL_STATUS_URI = "${EXT_STATUS_PREFIX}run-ext-1/extended/mdl/list-0"
internal const val EXT_EHIC_STATUS_URI = "${EXT_STATUS_PREFIX}run-ext-1/extended/ehic/list-0"
internal const val EXT_STATUS_INDEX = 17
internal const val EXT_STATUS_LOGICAL_ID = "attestation-status"
internal const val EXT_CLIENT_ID = "x509_san_dns:verifier.bg-open-wallet.test"
internal const val EXT_RESPONSE_URI = "https://verifier.bg-open-wallet.test/oid4vp/response"
internal const val EXT_NONCE = "n-0S6_WzA2Mj-ext"
internal const val EXT_AUDIENCE = "x509_san_dns:verifier.bg-open-wallet.test"
internal val EXT_CERT_NOW: Instant get() = NOW.minusSeconds(7_200)
internal val EXT_ISSUED_AT: Instant get() = NOW.minusSeconds(3_600)
internal val EXT_STATUS_VALID_UNTIL: Instant get() = NOW.plusSeconds(30L * 86_400)
private val random = SecureRandom()

internal class ExtIssuerPki(
    val rootPair: KeyPair,
    val root: X509Certificate,
    val leafPair: KeyPair,
    val leaf: X509Certificate,
) {
    /** Mirrors SVC-ATTEST: direct complete CRL, AKI, no CRLNumber, nextUpdate = thisUpdate + 23h. */
    fun crl(revokeLeaf: Boolean = false, thisUpdate: Instant = EXT_CERT_NOW.minusSeconds(60)): ByteArray {
        val builder = X509v2CRLBuilder(X500Name.getInstance(root.subjectX500Principal.encoded), Date.from(thisUpdate))
        builder.setNextUpdate(Date.from(thisUpdate.plusSeconds(23L * 3_600)))
        builder.addExtension(Extension.authorityKeyIdentifier, false,
            JcaX509ExtensionUtils().createAuthorityKeyIdentifier(root))
        if (revokeLeaf) builder.addCRLEntry(leaf.serialNumber, Date.from(thisUpdate.plusSeconds(30)), 1)
        return builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(rootPair.private)).encoded
    }
}

/** Mirrors attestation-provider `buildIssuerCertPair`: BC(0) root, DS/signer leaf with optional mDL DS EKU. */
internal fun extIssuerPki(
    label: String,
    ekuOid: String?,
    now: Instant = EXT_CERT_NOW,
    under: ExtIssuerPki? = null,
): ExtIssuerPki {
    val rootKey = under?.rootPair ?: Oracle.p256()
    val leafKey = Oracle.p256()
    val rootName = X500Name("CN=BGOW $label Root CA")
    val leafName = X500Name("CN=BGOW $label Document Signer")
    val ext = JcaX509ExtensionUtils()
    val rootCert = under?.root ?: JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.ONE, Date.from(now.minusSeconds(3_600)),
            Date.from(now.plusSeconds(365L * 86_400 * 5)), rootName, rootKey.public).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(rootKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.private)),
    )
    val leafCert = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(rootName, BigInteger.TWO, Date.from(now.minusSeconds(1_800)),
            Date.from(now.plusSeconds(365L * 86_400 * 2)), leafName, leafKey.public).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            if (ekuOid != null) {
                addExtension(Extension.extendedKeyUsage, false,
                    ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(ekuOid))))
            }
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(leafKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(rootCert))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.private)),
    )
    return ExtIssuerPki(rootKey, rootCert, leafKey, leafCert)
}

/** Baseline Token Status List signer: one direct leaf under a pinned status root, kid = logical.b64url(sha256(SPKI)). */
internal class ExtStatusPki(val chain: OracleChain = Oracle.chain("ext-status-root", "ext-status-signer")) {
    fun trust(bits: Int? = null): ExtendedStatusTrust =
        ExtendedStatusTrust(chain.root.encoded, EXT_ISSUER, EXT_STATUS_LOGICAL_ID, EXT_STATUS_PREFIX, bits)

    fun jwt(
        uri: String,
        value: Int = 0,
        bits: Int = 1,
        signer: OracleChain = chain,
        index: Int = EXT_STATUS_INDEX,
        issuedAt: Instant = NOW.minusSeconds(60),
        expiresAt: Instant = NOW.plusSeconds(3_600),
    ): ByteArray {
        val kid = "$EXT_STATUS_LOGICAL_ID.${Oracle.b64(Oracle.sha(signer.leaf.publicKey.encoded))}"
        return Oracle.jws(
            mapOf("alg" to "ES256", "kid" to kid, "typ" to "statuslist+jwt", "x5c" to Oracle.x5c(signer.leaf)),
            mapOf(
                "exp" to expiresAt.epochSecond, "iat" to issuedAt.epochSecond, "iss" to EXT_ISSUER,
                "profile_id" to ValidationService.ACTIVE_PROFILE, "run_id" to "run-ext-1",
                "status_list" to mapOf("bits" to bits, "lst" to Oracle.statusList(bits, index, value)),
                "sub" to uri, "ttl" to 300,
            ),
            signer.leafPair,
        )
    }
}

private fun date(value: String): CBORObject = CBORObject.FromObjectAndTag(value, 1004)

/** Mirrors `MdlAndEhicIssuer.issueMdlMdoc` and returns the exact IssuerSigned bytes. */
internal fun issueMdl(
    pki: ExtIssuerPki,
    device: KeyPair,
    docType: String = ExtendedCredentialProfile.MDL_DOC_TYPE,
    statusUri: String = EXT_MDL_STATUS_URI,
    statusValidUntil: Instant = EXT_STATUS_VALID_UNTIL,
    issuedAt: Instant = EXT_ISSUED_AT,
    signingPair: KeyPair = pki.leafPair,
): ByteArray {
    val issuedSec = issuedAt.truncatedTo(ChronoUnit.SECONDS)
    val recordExpiry = LocalDate.parse("2031-05-01")
    val validUntil = listOf(recordExpiry.atTime(23, 59, 59).toInstant(ZoneOffset.UTC), pki.leaf.notAfter.toInstant(),
        statusValidUntil).min().truncatedTo(ChronoUnit.SECONDS)
    val privileges = CBORObject.NewArray().Add(
        CBORObject.NewMap()
            .Add("vehicle_category_code", "B")
            .Add("issue_date", date("2016-05-01"))
            .Add("expiry_date", date("2031-05-01"))
            .Add("codes", CBORObject.NewArray().Add(CBORObject.NewMap().Add("code", "01"))),
    )
    val elements = linkedMapOf(
        "birth_date" to date("1990-04-12"),
        "document_number" to CBORObject.FromObject("B1234567"),
        "driving_privileges" to privileges,
        "expiry_date" to date(recordExpiry.toString()),
        "family_name" to CBORObject.FromObject("Иванова"),
        "given_name" to CBORObject.FromObject("Мария"),
        "issue_date" to date("2021-05-01"),
        "issuing_authority" to CBORObject.FromObject("МВР"),
        "issuing_country" to CBORObject.FromObject("BG"),
        "portrait" to CBORObject.FromObject(byteArrayOf(-1, -40, -1, -32, 0, 16, 74, 70, 73, 70, 0, 1)),
        "un_distinguishing_sign" to CBORObject.FromObject("BG"),
    )
    val items = CBORObject.NewArray()
    val valueDigests = CBORObject.NewMap()
    elements.entries.forEachIndexed { digestId, (identifier, value) ->
        val item = CBORObject.NewMap()
            .Add("digestID", digestId)
            .Add("random", ByteArray(32).also(random::nextBytes))
            .Add("elementIdentifier", identifier)
            .Add("elementValue", value)
        val taggedItemBytes = CBORObject.FromObjectAndTag(item.EncodeToBytes(), 24).EncodeToBytes()
        items.Add(CBORObject.DecodeFromBytes(taggedItemBytes))
        valueDigests.Add(digestId, Oracle.sha(taggedItemBytes))
    }
    val jwk = Oracle.jwk(device)
    val deviceKey = CBORObject.NewMap()
        .Add(1, 2)
        .Add(-1, 1)
        .Add(-2, Base64.getUrlDecoder().decode(jwk.getValue("x") as String))
        .Add(-3, Base64.getUrlDecoder().decode(jwk.getValue("y") as String))
    val validityInfo = CBORObject.NewMap()
        .Add("signed", CBORObject.FromObjectAndTag(issuedSec.toString(), 0))
        .Add("validFrom", CBORObject.FromObjectAndTag(issuedSec.toString(), 0))
        .Add("validUntil", CBORObject.FromObjectAndTag(validUntil.toString(), 0))
    val status = CBORObject.NewMap().Add("status_list",
        CBORObject.NewMap().Add("idx", EXT_STATUS_INDEX).Add("uri", statusUri))
    val mso = CBORObject.NewMap()
        .Add("version", "1.0")
        .Add("digestAlgorithm", "SHA-256")
        .Add("valueDigests", CBORObject.NewMap().Add(ExtendedCredentialProfile.MDL_NAMESPACE, valueDigests))
        .Add("deviceKeyInfo", CBORObject.NewMap().Add("deviceKey", deviceKey))
        .Add("docType", docType)
        .Add("validityInfo", validityInfo)
        .Add("status", status)
    val sign1 = Sign1Message(true, true)
    sign1.addAttribute(HeaderKeys.Algorithm, AlgorithmID.ECDSA_256.AsCBOR(), Attribute.PROTECTED)
    sign1.addAttribute(CBORObject.FromObject(33), CBORObject.FromObject(pki.leaf.encoded), Attribute.UNPROTECTED)
    sign1.SetContent(CBORObject.FromObjectAndTag(mso.EncodeToBytes(), 24).EncodeToBytes())
    sign1.sign(OneKey(signingPair.public, signingPair.private))
    return CBORObject.NewMap()
        .Add("nameSpaces", CBORObject.NewMap().Add(ExtendedCredentialProfile.MDL_NAMESPACE, items))
        .Add("issuerAuth", sign1.EncodeToCBORObject())
        .EncodeToBytes()
}

/** ISO/IEC 18013-5 DeviceResponse with a detached ES256 DeviceAuth over the OpenID4VP SessionTranscript. */
internal fun mdlDeviceResponse(
    issuerSigned: ByteArray,
    device: KeyPair,
    elements: Set<String> = ExtendedCredentialProfile.MDL_ELEMENTS.toSet(),
    nonce: String = EXT_NONCE,
    deviceAuth: Boolean = true,
    documentDocType: String? = null,
): ByteArray {
    val signed = CBORObject.DecodeFromBytes(issuerSigned)
    val items = signed["nameSpaces"][ExtendedCredentialProfile.MDL_NAMESPACE]
    val selected = CBORObject.NewArray()
    for (index in 0 until items.size()) {
        val item = items[index]
        if (CBORObject.DecodeFromBytes(item.GetByteString())["elementIdentifier"].AsString() in elements) selected.Add(item)
    }
    val docType = documentDocType ?: CBORObject.DecodeFromBytes(
        CBORObject.DecodeFromBytes(Sign1Payload.of(signed["issuerAuth"])).GetByteString(),
    )["docType"].AsString()
    val deviceNameSpaces = CBORObject.FromObjectAndTag(CBORObject.NewMap().EncodeToBytes(), 24)
    val transcript = OpenId4VpSessionBinding(EXT_CLIENT_ID, nonce, EXT_RESPONSE_URI).transcript()
    val deviceAuthentication = CBORObject.NewArray().Add("DeviceAuthentication").Add(transcript).Add(docType)
        .Add(deviceNameSpaces)
    val deviceAuthenticationBytes = CBORObject.FromObjectAndTag(deviceAuthentication.EncodeToBytes(), 24).EncodeToBytes()
    val protectedBytes = CBORObject.NewMap().Add(1, -7).EncodeToBytes()
    val structure = CBORObject.NewArray().Add("Signature1").Add(protectedBytes).Add(ByteArray(0))
        .Add(deviceAuthenticationBytes).EncodeToBytes()
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(device.private)
        update(structure)
        sign()
    }
    val auth = if (deviceAuth) {
        CBORObject.NewMap().Add("deviceSignature", CBORObject.NewArray().Add(protectedBytes).Add(CBORObject.NewMap())
            .Add(CBORObject.Null).Add(signature))
    } else {
        CBORObject.NewMap()
    }
    val document = CBORObject.NewMap()
        .Add("docType", docType)
        .Add("issuerSigned", CBORObject.NewMap()
            .Add("nameSpaces", CBORObject.NewMap().Add(ExtendedCredentialProfile.MDL_NAMESPACE, selected))
            .Add("issuerAuth", signed["issuerAuth"]))
        .Add("deviceSigned", CBORObject.NewMap().Add("nameSpaces", deviceNameSpaces).Add("deviceAuth", auth))
    return CBORObject.NewMap().Add("version", "1.0").Add("documents", CBORObject.NewArray().Add(document))
        .Add("status", 0).EncodeToBytes()
}

private object Sign1Payload {
    fun of(issuerAuth: CBORObject): ByteArray {
        val array = if (issuerAuth.HasMostOuterTag(18)) issuerAuth.UntagOne() else issuerAuth
        return array[2].GetByteString()
    }
}

/** Mirrors `MdlAndEhicIssuer.issueEhicSdJwt`: issuer JWT plus six disclosures, ending with `~` (no KB-JWT). */
internal fun issueEhic(
    pki: ExtIssuerPki,
    holder: KeyPair,
    vct: String = ExtendedCredentialProfile.EHIC_VCT,
    issuer: String = EXT_ISSUER,
    statusUri: String = EXT_EHIC_STATUS_URI,
    statusValidUntil: Instant = EXT_STATUS_VALID_UNTIL,
    issuedAt: Instant = EXT_ISSUED_AT,
    signingPair: KeyPair = pki.leafPair,
): Pair<String, Map<String, String>> {
    val expiry = LocalDate.parse("2030-12-31")
    val expiresSec = listOf(expiry.atTime(23, 59, 59).toInstant(ZoneOffset.UTC), pki.leaf.notAfter.toInstant(),
        statusValidUntil).min().truncatedTo(ChronoUnit.SECONDS)
    val issuedSec = issuedAt.truncatedTo(ChronoUnit.SECONDS)
    val claims = linkedMapOf<String, JsonValue>(
        "date_of_expiry" to JsonString(expiry.toString()),
        "date_of_issuance" to JsonString("2025-01-01"),
        "document_number" to JsonString("80100-0001234567"),
        "issuing_authority" to Oracle.obj(mapOf("id" to "BG-NHIF", "name" to "НЗОК / NHIF")),
        "issuing_country" to JsonString("BG"),
        "personal_administrative_number" to JsonString("9004121234"),
    )
    val disclosures = linkedMapOf<String, String>()
    claims.forEach { (name, value) ->
        val salt = Oracle.b64(ByteArray(16).also(random::nextBytes))
        disclosures[name] = Oracle.b64(CanonicalJson.bytes(JsonArray(mutableListOf(JsonString(salt), JsonString(name), value))))
    }
    val digests = disclosures.values.map { Oracle.b64(Oracle.sha(it.toByteArray(StandardCharsets.US_ASCII))) }.sorted()
    val payload = mapOf(
        "iss" to issuer, "vct" to vct, "iat" to issuedSec.epochSecond, "nbf" to issuedSec.epochSecond,
        "exp" to expiresSec.epochSecond, "_sd_alg" to "sha-256", "_sd" to digests,
        "cnf" to mapOf("jwk" to Oracle.jwk(holder)),
        "status" to mapOf("status_list" to mapOf("idx" to EXT_STATUS_INDEX, "uri" to statusUri)),
    )
    val header = mapOf("alg" to "ES256", "typ" to ExtendedCredentialProfile.EHIC_TYP,
        "x5c" to listOf(Base64.getEncoder().encodeToString(pki.leaf.encoded)))
    val jwt = Oracle.jws(header, payload, signingPair).toString(StandardCharsets.US_ASCII)
    return jwt to disclosures
}

/** Holder presentation: selected disclosures plus KB-JWT {aud, iat, nonce, sd_hash}. */
internal fun ehicPresentation(
    issued: Pair<String, Map<String, String>>,
    holder: KeyPair,
    claims: Set<String> = ExtendedCredentialProfile.EHIC_CLAIMS.toSet(),
    audience: String = EXT_AUDIENCE,
    nonce: String = EXT_NONCE,
    withKb: Boolean = true,
): ByteArray {
    val (jwt, disclosures) = issued
    val prefix = "$jwt~" + disclosures.filterKeys { it in claims }.values.joinToString("") { "$it~" }
    if (!withKb) return prefix.toByteArray(StandardCharsets.US_ASCII)
    val kb = Oracle.jws(
        mapOf("alg" to "ES256", "typ" to "kb+jwt"),
        mapOf("aud" to audience, "iat" to NOW.epochSecond, "nonce" to nonce,
            "sd_hash" to Oracle.b64(Oracle.sha(prefix.toByteArray(StandardCharsets.US_ASCII)))),
        holder,
    ).toString(StandardCharsets.US_ASCII)
    return (prefix + kb).toByteArray(StandardCharsets.US_ASCII)
}

internal class ExtFixture {
    val mdlPki = extIssuerPki("mDL", ExtendedCredentialProfile.MDL_DS_EKU_OID)
    val ehicPki = extIssuerPki("EHIC", null)
    val mdlStatus = ExtStatusPki(Oracle.chain("ext-mdl-status-root", "ext-mdl-status-signer"))
    val ehicStatus = ExtStatusPki(Oracle.chain("ext-ehic-status-root", "ext-ehic-status-signer"))
    val device: KeyPair = Oracle.p256()

    fun mdlTrust(iaca: X509Certificate = mdlPki.root, requireCrl: Boolean = true) =
        MdlIssuerTrust(iaca.encoded, mdlStatus.trust(), requireCrl)

    fun ehicTrust(root: X509Certificate = ehicPki.root) = EhicIssuerTrust(
        root.encoded, EXT_ISSUER, ehicStatus.trust(), listOf(ehicPki.leaf.publicKey.encoded),
    )

    fun service(mdl: MdlIssuerTrust? = mdlTrust(), ehic: EhicIssuerTrust? = ehicTrust()) =
        ValidationService(ExtendedCredentialTrust(mdl, ehic))

    fun mdlRequest(
        deviceResponse: ByteArray = mdlDeviceResponse(issueMdl(mdlPki, device), device),
        statusJwt: ByteArray = mdlStatus.jwt(EXT_MDL_STATUS_URI),
        elements: Set<String> = ExtendedCredentialProfile.MDL_ELEMENTS.toSet(),
        crl: ByteArray? = mdlPki.crl(),
        nonce: String = EXT_NONCE,
    ) = MdlValidationRequest(
        mdlContext(), deviceResponse, statusJwt, OpenId4VpSessionBinding(EXT_CLIENT_ID, nonce, EXT_RESPONSE_URI),
        elements, NOW, crl,
    )

    fun ehicRequest(
        presentation: ByteArray = ehicPresentation(issueEhic(ehicPki, device), device),
        statusJwt: ByteArray = ehicStatus.jwt(EXT_EHIC_STATUS_URI),
        claims: Set<String> = ExtendedCredentialProfile.EHIC_CLAIMS.toSet(),
        audience: String = EXT_AUDIENCE,
        nonce: String = EXT_NONCE,
    ) = EhicValidationRequest(ehicContext(), presentation, statusJwt, audience, nonce, claims, NOW)
}

internal fun mdlContext() = ValidationContext("mso_mdoc", ValidationService.ACTIVE_PROFILE, "1",
    ValidationService.MDL_POLICY_ID, "1", NOW)

internal fun ehicContext() = ValidationContext(ExtendedCredentialProfile.EHIC_TYP, ValidationService.ACTIVE_PROFILE, "1",
    ValidationService.EHIC_POLICY_ID, "1", NOW)

private fun mdlAccept() {
    val f = ExtFixture()
    val report = f.service().validate(f.mdlRequest())
    expect(report, ValidationOutcome.VALID, FindingCode.VALIDATED)
    check(report.policyId == ValidationService.MDL_POLICY_ID && report.artefactType == "mDL mdoc")
    val selective = setOf("family_name", "given_name", "driving_privileges", "portrait")
    expect(f.service().validate(f.mdlRequest(
        deviceResponse = mdlDeviceResponse(issueMdl(f.mdlPki, f.device), f.device, selective), elements = selective,
    )), ValidationOutcome.VALID)
    // An operator may relax the DS CRL requirement only through server configuration.
    expect(f.service(mdl = f.mdlTrust(requireCrl = false)).validate(f.mdlRequest(crl = null)), ValidationOutcome.VALID)
    println("PROOF SVC-ATTEST-shaped mDL DeviceResponse validates with DS/IACA/CRL, DeviceAuth and status")
}

private fun mdlNegatives() {
    val f = ExtFixture()
    val service = f.service()
    fun response(issuerSigned: ByteArray, elements: Set<String> = ExtendedCredentialProfile.MDL_ELEMENTS.toSet()) =
        mdlDeviceResponse(issuerSigned, f.device, elements)
    // Wrong doctype, even when the MSO and document agree.
    expect(service.validate(f.mdlRequest(response(issueMdl(f.mdlPki, f.device, docType = "eu.europa.ec.eudi.pid.1")))),
        ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    // Document docType that disagrees with the signed MSO.
    expect(service.validate(f.mdlRequest(mdlDeviceResponse(issueMdl(f.mdlPki, f.device, docType = "org.iso.18013.5.1.mDLx"),
        f.device, documentDocType = ExtendedCredentialProfile.MDL_DOC_TYPE))), ValidationOutcome.INVALID,
        FindingCode.MDOC_PROFILE)
    // Bad issuer signature: DS certificate presented, MSO signed by an unrelated key.
    expect(service.validate(f.mdlRequest(response(issueMdl(f.mdlPki, f.device, signingPair = Oracle.p256())))),
        ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    // Expired MSO validity.
    expect(service.validate(f.mdlRequest(response(issueMdl(f.mdlPki, f.device, statusValidUntil = NOW.minusSeconds(60))))),
        ValidationOutcome.INVALID, FindingCode.EXPIRED)
    // Revoked and suspended token status.
    expect(service.validate(f.mdlRequest(statusJwt = f.mdlStatus.jwt(EXT_MDL_STATUS_URI, value = 1))),
        ValidationOutcome.INVALID, FindingCode.REVOKED)
    expect(service.validate(f.mdlRequest(statusJwt = f.mdlStatus.jwt(EXT_MDL_STATUS_URI, value = 2, bits = 2))),
        ValidationOutcome.INVALID, FindingCode.STATUS_SUSPENDED)
    // Wrong pinned IACA.
    expect(f.service(mdl = f.mdlTrust(iaca = extIssuerPki("Other", ExtendedCredentialProfile.MDL_DS_EKU_OID).root))
        .validate(f.mdlRequest()), ValidationOutcome.INVALID)
    // DS without the ISO 18013-5 DS EKU.
    val noEku = extIssuerPki("mDL-NoEKU", null)
    expect(f.service(mdl = f.mdlTrust(iaca = noEku.root)).validate(f.mdlRequest(response(issueMdl(noEku, f.device)),
        crl = noEku.crl())), ValidationOutcome.INVALID, FindingCode.MDOC_DS_KEY_USAGE)
    // Missing, wrong-key and wrong-session device binding.
    expect(service.validate(f.mdlRequest(mdlDeviceResponse(issueMdl(f.mdlPki, f.device), f.device, deviceAuth = false))),
        ValidationOutcome.INVALID, FindingCode.DEVICE_KEY_BINDING)
    expect(service.validate(f.mdlRequest(mdlDeviceResponse(issueMdl(f.mdlPki, f.device), Oracle.p256()))),
        ValidationOutcome.INVALID, FindingCode.DEVICE_KEY_BINDING)
    expect(service.validate(f.mdlRequest(nonce = "other-nonce")), ValidationOutcome.INVALID, FindingCode.DEVICE_KEY_BINDING)
    // DS CRL: revoked signer, missing CRL when configured as required.
    expect(service.validate(f.mdlRequest(crl = f.mdlPki.crl(revokeLeaf = true))), ValidationOutcome.INVALID,
        FindingCode.REVOKED)
    expect(service.validate(f.mdlRequest(crl = null)), ValidationOutcome.INDETERMINATE, FindingCode.CRL_MISSING)
    // Disclosed set must equal the verifier's requested allowlisted set.
    expect(service.validate(f.mdlRequest(response(issueMdl(f.mdlPki, f.device), setOf("family_name")),
        elements = setOf("family_name", "given_name"))), ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(service.validate(f.mdlRequest(elements = setOf("family_name", "resident_address"))),
        ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    // Status list signed outside the pinned status root, for another list, or absent.
    expect(service.validate(f.mdlRequest(statusJwt = f.mdlStatus.jwt(EXT_MDL_STATUS_URI, signer = Oracle.chain()))),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)
    expect(service.validate(f.mdlRequest(statusJwt = f.mdlStatus.jwt("${EXT_STATUS_PREFIX}run-ext-1/extended/mdl/list-9"))),
        ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)
    expect(service.validate(f.mdlRequest(statusJwt = ByteArray(0))), ValidationOutcome.INDETERMINATE,
        FindingCode.STATUS_UNKNOWN)
    expect(service.validate(f.mdlRequest(response(issueMdl(f.mdlPki, f.device,
        statusUri = "https://evil.example/status/list-0")))), ValidationOutcome.INVALID, FindingCode.STATUS_INVALID)
    // Stale status list.
    expect(service.validate(f.mdlRequest(statusJwt = f.mdlStatus.jwt(EXT_MDL_STATUS_URI,
        issuedAt = NOW.minusSeconds(7_200), expiresAt = NOW.minusSeconds(1)))), ValidationOutcome.INVALID,
        FindingCode.EXPIRED)
    // No mDL trust configured: fail closed.
    expect(f.service(mdl = null).validate(f.mdlRequest()), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    println("PROOF mDL rejects doctype, signature, expiry, status, anchor, EKU, DeviceAuth, CRL and disclosure faults")
}

private fun ehicAccept() {
    val f = ExtFixture()
    val report = f.service().validate(f.ehicRequest())
    expect(report, ValidationOutcome.VALID, FindingCode.VALIDATED)
    check(report.policyId == ValidationService.EHIC_POLICY_ID && report.artefactType == "EHIC SD-JWT VC")
    val selective = setOf("document_number", "issuing_country", "issuing_authority")
    expect(f.service().validate(f.ehicRequest(
        presentation = ehicPresentation(issueEhic(f.ehicPki, f.device), f.device, selective), claims = selective,
    )), ValidationOutcome.VALID)
    println("PROOF SVC-ATTEST-shaped EHIC SD-JWT VC validates with x5c anchor, KB-JWT aud/nonce and status")
}

private fun ehicNegatives() {
    val f = ExtFixture()
    val service = f.service()
    fun present(issued: Pair<String, Map<String, String>>) = ehicPresentation(issued, f.device)
    expect(service.validate(f.ehicRequest(present(issueEhic(f.ehicPki, f.device, vct = "urn:eudi:pid:1")))),
        ValidationOutcome.INVALID, FindingCode.WRONG_PROFILE)
    expect(service.validate(f.ehicRequest(present(issueEhic(f.ehicPki, f.device, signingPair = Oracle.p256())))),
        ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    expect(service.validate(f.ehicRequest(present(issueEhic(f.ehicPki, f.device, statusValidUntil = NOW.minusSeconds(60))))),
        ValidationOutcome.INVALID, FindingCode.EXPIRED)
    expect(service.validate(f.ehicRequest(present(issueEhic(f.ehicPki, f.device, issuer = "https://evil.example")))),
        ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)
    expect(service.validate(f.ehicRequest(statusJwt = f.ehicStatus.jwt(EXT_EHIC_STATUS_URI, value = 1))),
        ValidationOutcome.INVALID, FindingCode.REVOKED)
    expect(f.service(ehic = f.ehicTrust(root = extIssuerPki("Other", null).root)).validate(f.ehicRequest()),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)
    // Holder binding: missing KB-JWT, foreign holder key, wrong audience and nonce.
    expect(service.validate(f.ehicRequest(ehicPresentation(issueEhic(f.ehicPki, f.device), f.device, withKb = false))),
        ValidationOutcome.INVALID, FindingCode.BINDING_FAILED)
    expect(service.validate(f.ehicRequest(ehicPresentation(issueEhic(f.ehicPki, f.device), Oracle.p256()))),
        ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    expect(service.validate(f.ehicRequest(audience = "x509_san_dns:other.example")), ValidationOutcome.INVALID,
        FindingCode.AUDIENCE_MISMATCH)
    expect(service.validate(f.ehicRequest(nonce = "other-nonce")), ValidationOutcome.INVALID, FindingCode.NONCE_MISMATCH)
    // Disclosures must equal the requested allowlisted claims.
    expect(service.validate(f.ehicRequest(claims = setOf("document_number"))), ValidationOutcome.INVALID,
        FindingCode.WRONG_PROFILE)
    expect(service.validate(f.ehicRequest(claims = setOf("document_number", "family_name"))), ValidationOutcome.INVALID,
        FindingCode.WRONG_PROFILE)
    // Status list outside the pinned root or for another list.
    expect(service.validate(f.ehicRequest(statusJwt = f.ehicStatus.jwt(EXT_EHIC_STATUS_URI, signer = Oracle.chain()))),
        ValidationOutcome.INVALID, FindingCode.CHAIN_FAILED)
    expect(service.validate(f.ehicRequest(statusJwt = f.mdlStatus.jwt(EXT_EHIC_STATUS_URI))), ValidationOutcome.INVALID,
        FindingCode.CHAIN_FAILED)
    expect(service.validate(f.ehicRequest(statusJwt = f.ehicStatus.jwt(EXT_MDL_STATUS_URI))), ValidationOutcome.INVALID,
        FindingCode.BINDING_FAILED)
    expect(f.service(ehic = null).validate(f.ehicRequest()), ValidationOutcome.INDETERMINATE, FindingCode.WRONG_KEY)
    println("PROOF EHIC rejects vct, signature, expiry, issuer, status, anchor, KB-JWT and disclosure faults")
}

private fun ehicSignerPins() {
    val f = ExtFixture()
    fun pin(certificate: X509Certificate): String =
        java.util.HexFormat.of().formatHex(Oracle.sha(certificate.publicKey.encoded))
    val issuerPin = pin(f.ehicPki.leaf)
    val statusPin = pin(f.ehicStatus.chain.leaf)
    fun service(signerPin: String = issuerPin, statusSignerPin: String = statusPin): ValidationService = f.service(
        ehic = EhicIssuerTrust(f.ehicPki.root.encoded, EXT_ISSUER,
            ExtendedStatusTrust(f.ehicStatus.chain.root.encoded, EXT_ISSUER, EXT_STATUS_LOGICAL_ID, EXT_STATUS_PREFIX,
                admittedSignerSpkiSha256 = listOf(statusSignerPin)),
            admittedSignerSpkiSha256 = listOf(signerPin)))
    expect(service().validate(f.ehicRequest()), ValidationOutcome.VALID)
    expect(service(signerPin = statusPin).validate(f.ehicRequest()), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    expect(service(statusSignerPin = issuerPin).validate(f.ehicRequest()), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    // Arbitrary leaves issued under the configured roots: admitted by the chain alone, rejected by the pins.
    val otherIssuer = extIssuerPki("EHIC", null, under = f.ehicPki)
    val otherPresentation = ehicPresentation(issueEhic(otherIssuer, f.device), f.device)
    expect(service(signerPin = pin(otherIssuer.leaf)).validate(f.ehicRequest(otherPresentation)), ValidationOutcome.VALID)
    expect(service().validate(f.ehicRequest(otherPresentation)), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    val chain = f.ehicStatus.chain
    val otherPair = Oracle.p256()
    val otherStatus = f.ehicStatus.jwt(EXT_EHIC_STATUS_URI, signer = chain.copy(leafPair = otherPair,
        leaf = Oracle.certificate("ext-other-signer", "ext-ehic-status-root", otherPair, chain.rootPair, null, chain.root)))
    expect(f.service().validate(f.ehicRequest(statusJwt = otherStatus)), ValidationOutcome.VALID)
    expect(service().validate(f.ehicRequest(statusJwt = otherStatus)), ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    println("PROOF EHIC issuer and status signers are bound to pinned leaf SPKIs, not to any leaf under the root")
}

private fun extendedTrustFailsClosed() {
    val f = ExtFixture()
    fun rejects(block: () -> Unit) = check(runCatching(block).exceptionOrNull() is IllegalArgumentException)
    rejects { MdlIssuerTrust(f.mdlPki.leaf.encoded, f.mdlStatus.trust()) }
    rejects { MdlIssuerTrust(byteArrayOf(0x30, 0x00), f.mdlStatus.trust()) }
    rejects { ExtendedStatusTrust(f.mdlStatus.chain.leaf.encoded) }
    rejects { ExtendedStatusTrust(f.mdlStatus.chain.root.encoded, statusUriPrefix = "http://insecure/") }
    rejects { EhicIssuerTrust(f.ehicPki.root.encoded, EXT_ISSUER, f.ehicStatus.trust()) }
    rejects { EhicIssuerTrust(f.ehicPki.root.encoded, " ", f.ehicStatus.trust()) }
    rejects { EhicIssuerTrust(f.ehicPki.root.encoded, EXT_ISSUER, f.ehicStatus.trust(), admittedSignerSpkiSha256 = listOf("AB")) }
    rejects { ExtendedStatusTrust(f.ehicStatus.chain.root.encoded, admittedSignerSpkiSha256 = listOf("ab")) }
    rejects { ExtendedCredentialTrust(null, null) }
    // The configured trust is copied; caller mutation after construction cannot swap the anchor.
    val der = f.mdlPki.root.encoded
    val trust = MdlIssuerTrust(der, f.mdlStatus.trust())
    der.fill(0)
    expect(f.service(mdl = trust).validate(f.mdlRequest()), ValidationOutcome.VALID)
}

internal val extendedCredentialTests: Map<String, () -> Unit> = linkedMapOf(
    "mdl-extended-accept" to ::mdlAccept,
    "mdl-extended-negatives" to ::mdlNegatives,
    "ehic-extended-accept" to ::ehicAccept,
    "ehic-extended-negatives" to ::ehicNegatives,
    "ehic-signer-pins" to ::ehicSignerPins,
    "extended-trust-fails-closed" to ::extendedTrustFailsClosed,
)
