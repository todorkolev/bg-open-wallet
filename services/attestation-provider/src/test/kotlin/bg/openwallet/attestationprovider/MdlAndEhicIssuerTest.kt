package bg.openwallet.attestationprovider

import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.LocalDate
import java.util.Date

internal fun runMdlAndEhicIssuerTests() {
    testMdlIssuanceVerificationAndNegativeCases()
    testEhicSdJwtIssuanceSelectiveDisclosureAndNegativeCases()
    testOpenId4VciCredentialConfigurationsMetadata()
}

private data class IssuerCertPair(
    val rootKey: KeyPair,
    val rootCert: X509Certificate,
    val leafKey: KeyPair,
    val leafCert: X509Certificate,
)

private fun generateEcP256(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

private fun buildIssuerCertPair(label: String, now: Instant): IssuerCertPair {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = generateEcP256()
    val leafKey = generateEcP256()
    val rootName = X500Name("CN=BGOW $label Root CA")
    val leafName = X500Name("CN=BGOW $label Document Signer")
    val ext = JcaX509ExtensionUtils()

    val rootCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.ONE,
            Date.from(now.minusSeconds(3600)),
            Date.from(now.plusSeconds(365L * 86400 * 5)),
            rootName, rootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(rootKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )

    val leafCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.TWO,
            Date.from(now.minusSeconds(1800)),
            Date.from(now.plusSeconds(365L * 86400 * 2)),
            leafName, leafKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(leafKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(rootCert))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )

    return IssuerCertPair(rootKey, rootCert, leafKey, leafCert)
}

private fun expectProtocolFailure(expected: FailureReason, block: () -> Unit) {
    val failure = try {
        block()
        error("expected ProtocolFailure($expected)")
    } catch (ex: ProtocolFailure) {
        ex
    }
    check(failure.reason == expected) { "expected=$expected actual=${failure.reason}" }
}

private fun testMdlIssuanceVerificationAndNegativeCases() {
    val now = Instant.parse("2026-09-01T12:00:00Z")
    val certs = buildIssuerCertPair("mDL", now)
    val foreignCerts = buildIssuerCertPair("Foreign-mDL", now)
    val holderKey = PublicJwk.fromKey(generateEcP256().public)
    val statusRef = StatusReference(
        ordinal = 0,
        uri = "https://status.bg-open-wallet.test/mdl/v1/list-1",
        index = 4219,
        validUntil = now.plusSeconds(365L * 86400 * 2),
    )

    // Verify all official Bulgarian/EU categories are accepted
    for (category in VALID_BG_EU_VEHICLE_CATEGORIES) {
        val rec = DrivingPrivilegeRecord(category, LocalDate.of(2024, 1, 15), LocalDate.of(2034, 1, 15))
        check(rec.vehicleCategoryCode == category)
    }

    // Invalid BG/EU categories must be rejected
    for (invalidCat in listOf("Z9", "CLASS-B", "b", "", "C2", "T")) {
        val err = runCatching {
            DrivingPrivilegeRecord(invalidCat, LocalDate.of(2024, 1, 15), LocalDate.of(2034, 1, 15))
        }.exceptionOrNull()
        check(err is IllegalArgumentException) { "invalid category '$invalidCat' must be rejected, got $err" }
    }

    val record = MdlSourceRecord(
        familyName = "ИВАНОВ",
        givenName = "ГЕОРГИ",
        birthDate = LocalDate.of(1990, 5, 14),
        issueDate = LocalDate.of(2025, 3, 1),
        expiryDate = LocalDate.of(2027, 3, 1),
        issuingCountry = "BG",
        issuingAuthority = "МВР / MVR",
        documentNumber = "284910293",
        drivingPrivileges = listOf(
            DrivingPrivilegeRecord("B", LocalDate.of(2015, 6, 1), LocalDate.of(2027, 3, 1), listOf("01.06")),
            DrivingPrivilegeRecord("AM", LocalDate.of(2015, 6, 1), LocalDate.of(2027, 3, 1)),
            DrivingPrivilegeRecord("Tkt", LocalDate.of(2025, 3, 1), LocalDate.of(2027, 3, 1)),
        ),
        unDistinguishingSign = "BG",
    )

    val encoded = MdlAndEhicIssuer.issueMdlMdoc(
        record = record,
        holderDeviceKey = holderKey,
        statusRef = statusRef,
        issuedAt = now,
        issuerKey = certs.leafKey,
        issuerCert = certs.leafCert,
    )

    // Full verification passes
    val verified = MdlAndEhicIssuer.verifyMdlMdoc(encoded, certs.rootCert, now.plusSeconds(60))
    check(verified.docType == MDL_DOC_TYPE)
    check(verified.holderDeviceKey == holderKey)
    check(verified.statusUri == statusRef.uri && verified.statusIndex == statusRef.index)
    check(verified.claims["family_name"] == "ИВАНОВ")
    check(verified.claims["given_name"] == "ГЕОРГИ")
    check(verified.claims["birth_date"] == LocalDate.of(1990, 5, 14))
    check(verified.claims["issuing_country"] == "BG")
    check(verified.claims["issuing_authority"] == "МВР / MVR")
    check(verified.claims["document_number"] == "284910293")
    check(verified.claims["un_distinguishing_sign"] == "BG")
    val privileges = verified.claims["driving_privileges"] as List<*>
    check(privileges.size == 3)
    check((privileges[0] as DrivingPrivilegeRecord).codes == listOf("01.06"))

    // Tampered claim digest detection: alter document_number inside IssuerSignedItem without re-signing MSO
    val tamperedRoot = CBORObject.DecodeFromBytes(encoded.bytes())
    val items = tamperedRoot["nameSpaces"][MDL_NAMESPACE]
    var tampered = false
    for (i in 0 until items.size()) {
        val inner = CBORObject.DecodeFromBytes(items[i].GetByteString())
        if (inner["elementIdentifier"].AsString() == "document_number") {
            inner.set("elementValue", CBORObject.FromObject("999999999"))
            items[i] = CBORObject.FromObjectAndTag(inner.EncodeToBytes(), 24)
            tampered = true
        }
    }
    check(tampered)
    val tamperedBytes = ExactBytes(tamperedRoot.EncodeToBytes(CBOREncodeOptions.Default))
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyMdlMdoc(tamperedBytes, certs.rootCert, now.plusSeconds(60))
    }

    // Wrong issuer root certificate -> rejected
    expectProtocolFailure(FailureReason.WRONG_KEY) {
        MdlAndEhicIssuer.verifyMdlMdoc(encoded, foreignCerts.rootCert, now.plusSeconds(60))
    }

    // Expired mDL verification -> rejected with EXPIRED
    expectProtocolFailure(FailureReason.EXPIRED) {
        MdlAndEhicIssuer.verifyMdlMdoc(encoded, certs.rootCert, verified.validUntil.plusSeconds(1))
    }

    // Issuing an already-expired mDL -> rejected with EXPIRED
    val expiredRecord = record.copy(
        issueDate = LocalDate.of(2015, 1, 1),
        expiryDate = LocalDate.of(2025, 1, 1),
        drivingPrivileges = listOf(DrivingPrivilegeRecord("B", LocalDate.of(2015, 1, 1), LocalDate.of(2025, 1, 1))),
    )
    expectProtocolFailure(FailureReason.EXPIRED) {
        MdlAndEhicIssuer.issueMdlMdoc(
            record = expiredRecord,
            holderDeviceKey = holderKey,
            statusRef = statusRef,
            issuedAt = now,
            issuerKey = certs.leafKey,
            issuerCert = certs.leafCert,
        )
    }
}

private fun testEhicSdJwtIssuanceSelectiveDisclosureAndNegativeCases() {
    val now = Instant.parse("2026-09-01T12:00:00Z")
    val certs = buildIssuerCertPair("EHIC", now)
    val foreignCerts = buildIssuerCertPair("Foreign-EHIC", now)
    val holderKey = PublicJwk.fromKey(generateEcP256().public)
    val statusRef = StatusReference(
        ordinal = 0,
        uri = "https://status.bg-open-wallet.test/ehic/v1/list-1",
        index = 8811,
        validUntil = now.plusSeconds(365L * 86400),
    )

    val record = EhicSourceRecord(
        personalAdministrativeNumber = "BG-NHIF-9005140001",
        issuingCountry = "BG",
        issuingAuthorityName = "НЗОК / NHIF",
        issuingAuthorityId = "BG-NHIF",
        documentNumber = "80100001234567890123",
        dateOfIssuance = LocalDate.of(2026, 1, 1),
        dateOfExpiry = LocalDate.of(2027, 1, 1),
    )

    val sdJwt = MdlAndEhicIssuer.issueEhicSdJwt(
        record = record,
        holderDeviceKey = holderKey,
        statusRef = statusRef,
        issuedAt = now,
        issuerKey = certs.leafKey,
        issuerCert = certs.leafCert,
    )

    // Full verification with all disclosures
    val verified = MdlAndEhicIssuer.verifyEhicSdJwt(sdJwt, certs.rootCert, now.plusSeconds(30))
    check(verified.vct == EHIC_VCT)
    check(verified.issuer == DEFAULT_ATTESTATION_ISSUER_ID)
    check(verified.holderDeviceKey == holderKey)
    check(verified.statusUri == statusRef.uri && verified.statusIndex == statusRef.index)
    check(verified.disclosedClaims["personal_administrative_number"] == "BG-NHIF-9005140001")
    check(verified.disclosedClaims["issuing_country"] == "BG")
    check(verified.disclosedClaims["document_number"] == "80100001234567890123")
    check(verified.disclosedClaims["date_of_issuance"] == "2026-01-01")
    check(verified.disclosedClaims["date_of_expiry"] == "2027-01-01")
    val authority = verified.disclosedClaims["issuing_authority"] as Map<*, *>
    check(authority["id"] == "BG-NHIF" && authority["name"] == "НЗОК / NHIF")

    // Selective disclosure: present only a subset of disclosures (e.g. first 2)
    val segments = sdJwt.split('~')
    val selectivePresentation = "${segments[0]}~${segments[1]}~${segments[2]}~"
    val selectiveVerified = MdlAndEhicIssuer.verifyEhicSdJwt(selectivePresentation, certs.rootCert, now.plusSeconds(30))
    check(selectiveVerified.disclosedClaims.size == 2)

    // Tampered disclosure rejection: modify claim value inside disclosure -> digest mismatch
    val forgedDisclosure = B64.encodeToString(
        Jcs.encode(JSON.createArrayNode().add("forged-salt").add("issuing_country").add("DE")),
    )
    val tamperedSdJwt = "${segments[0]}~$forgedDisclosure~"
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyEhicSdJwt(tamperedSdJwt, certs.rootCert, now.plusSeconds(30))
    }

    // Wrong issuer root certificate -> rejected
    expectProtocolFailure(FailureReason.WRONG_KEY) {
        MdlAndEhicIssuer.verifyEhicSdJwt(sdJwt, foreignCerts.rootCert, now.plusSeconds(30))
    }

    // Expired EHIC -> rejected
    expectProtocolFailure(FailureReason.EXPIRED) {
        MdlAndEhicIssuer.verifyEhicSdJwt(sdJwt, certs.rootCert, verified.expiresAt.plusSeconds(1))
    }
}

private fun testOpenId4VciCredentialConfigurationsMetadata() {
    val configs = MdlAndEhicIssuer.supportedCredentialConfigurations()
    check(configs.keys == setOf(MDL_DOC_TYPE, EHIC_VCT))

    val mdl = configs.getValue(MDL_DOC_TYPE)
    check(mdl.format == "mso_mdoc")
    check(mdl.docType == MDL_DOC_TYPE)
    check(mdl.vct == null)
    check("ES256" in mdl.credentialSigningAlgValuesSupported)
    check("cose_key" in mdl.cryptographicBindingMethodsSupported)
    check(mdl.proofTypesSupported.containsKey("attestation"))
    check(mdl.proofTypesSupported.containsKey("jwt"))
    mdl.proofTypesSupported.values.forEach { proof ->
        check(proof.proofSigningAlgValuesSupported == listOf("ES256"))
        check(proof.keyAttestationsRequired.keyStorage.isNotEmpty())
        check(proof.keyAttestationsRequired.userAuthentication.isNotEmpty())
    }

    val ehic = configs.getValue(EHIC_VCT)
    check(ehic.format == EHIC_SD_JWT_TYP)
    check(ehic.vct == EHIC_VCT)
    check(ehic.docType == null)
    check("ES256" in ehic.credentialSigningAlgValuesSupported)
    check("jwk" in ehic.cryptographicBindingMethodsSupported)

    val metadataJson = MdlAndEhicIssuer.supportedCredentialConfigurationsJson()
    check(metadataJson.has(MDL_DOC_TYPE) && metadataJson.has(EHIC_VCT))
    check(metadataJson[MDL_DOC_TYPE]["format"].asString() == "mso_mdoc")
    check(metadataJson[MDL_DOC_TYPE]["doctype"].asString() == MDL_DOC_TYPE)
    check(metadataJson[MDL_DOC_TYPE]["proof_types_supported"]["jwt"].has("key_attestations_required"))
    check(metadataJson[EHIC_VCT]["format"].asString() == EHIC_SD_JWT_TYP)
    check(metadataJson[EHIC_VCT]["vct"].asString() == EHIC_VCT)
    check(metadataJson[EHIC_VCT]["proof_types_supported"]["attestation"]["proof_signing_alg_values_supported"][0].asString() == "ES256")
}
