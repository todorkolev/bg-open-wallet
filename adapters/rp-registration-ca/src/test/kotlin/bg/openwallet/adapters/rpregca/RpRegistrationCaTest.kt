package bg.openwallet.adapters.rpregca

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.qualified.ETSIQCObjectIdentifiers
import org.bouncycastle.asn1.x509.qualified.QCStatement
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date

private val BASE_NOW: Instant = Instant.parse("2026-09-01T12:00:00Z")

fun main(args: Array<String>) {
    val tests = linkedMapOf<String, () -> Unit>(
        "valid-csr-issuance-and-verification" to ::testValidCsrIssuanceAndVerification,
        "rsa-3072-and-ec-p384-support" to ::testRsa3072AndEcP384Support,
        "tampered-csr-and-weak-keys-rejected" to ::testTamperedCsrAndWeakKeysRejected,
        "invalid-request-fields-rejected" to ::testInvalidRequestFieldsRejected,
        "revocation-and-signed-crl-verification" to ::testRevocationAndSignedCrlVerification,
        "expired-wrprc-and-expired-crl-rejected" to ::testExpiredWrprcAndExpiredCrlRejected,
        "hardening-h6-and-l3-regressions" to ::testHardeningH6AndL3Regressions,
        "round3-rsassa-pss-and-ca-backend-regressions" to ::testRound3RsaSsaPssAndCaBackendRegressions,
    )
    tests.putAll(rpCaRound1Tests())
    val selected = if (args.isEmpty()) tests else {
        check(args.size == 2 && args[0] == "--test") { "usage: --test NAME" }
        linkedMapOf(args[1] to requireNotNull(tests[args[1]]) { "unknown test ${args[1]}" })
    }
    selected.forEach { (name, test) ->
        test()
        println("PASS $name")
    }
    println("PROOF rp-registration-ca tests=${selected.size} profile=EU-2025-848-WRPRC eku=$WRPRC_EKU_OID crl=RFC5280-v2")
}

private fun testValidCsrIssuanceAndVerification() {
    var now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG National WRPRC CA, O=Ministry of e-Governance, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })

    val rpPair = generateEcKeyPair("secp256r1")
    val csrDer = createCsr(rpPair, "CN=BG Bank EAD, O=BG Bank EAD, C=BG", "SHA256withECDSA")
    val request = RpRegistrationRequest(
        rpIdentifier = "NTRBG-123456789",
        legalName = "BG Bank EAD",
        countryCode = "BG",
        entitlements = listOf("eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.mdl.1"),
        intendedUses = listOf("KYC_ONBOARDING", "STRONG_CUSTOMER_AUTH"),
        pkcs10CsrDer = csrDer,
        validityDays = 180L,
    )

    val issued = ca.issueRegistrationCertificate(request)
    val cert = issued.certificate
    check(issued.serialNumber == cert.serialNumber)
    check(ca.issuedCertificate(issued.serialNumber) == issued)
    check(cert.basicConstraints == -1)
    check(Extension.basicConstraints.id in cert.criticalExtensionOIDs)
    check(Extension.keyUsage.id in cert.criticalExtensionOIDs)
    check(cert.keyUsage[0] && !cert.keyUsage[5] && !cert.keyUsage[6])
    check(WRPRC_EKU_OID in cert.extendedKeyUsage)
    check(cert.getExtensionValue(Extension.qCStatements.id) != null)
    check(cert.getExtensionValue(Extension.cRLDistributionPoints.id) != null)
    check(cert.getExtensionValue(Extension.subjectKeyIdentifier.id) != null)
    check(cert.getExtensionValue(Extension.authorityKeyIdentifier.id) != null)

    val crl = ca.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
    val verified = RpRegistrationCa.verifyRegistrationCertificate(
        cert = cert,
        caCert = ca.caCertificate,
        crl = crl,
        now = now.plus(Duration.ofMinutes(5)),
    )
    check(verified.rpIdentifier == "NTRBG-123456789")
    check(verified.legalName == "BG Bank EAD")
    check(verified.countryCode == "BG")
    check(verified.entitlements == listOf("eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.mdl.1"))
    check(verified.intendedUses == listOf("KYC_ONBOARDING", "STRONG_CUSTOMER_AUTH"))
    check(verified.serialNumber == issued.serialNumber)
}

private fun testRsa3072AndEcP384Support() {
    val now = BASE_NOW
    val caPair = generateEcKeyPair("secp384r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG P-384 WRPRC CA, O=Ministry of e-Governance, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })

    // 1. P-384 RP CSR
    val p384Rp = generateEcKeyPair("secp384r1")
    val p384Issued = ca.issueRegistrationCertificate(
        RpRegistrationRequest(
            rpIdentifier = "VATDE-998877665",
            legalName = "Deutsche Verifier GmbH",
            countryCode = "DE",
            entitlements = listOf("eu.europa.ec.eudi.pid.1"),
            intendedUses = listOf("AGE_VERIFICATION"),
            pkcs10CsrDer = createCsr(p384Rp, "CN=Deutsche Verifier GmbH, C=DE", "SHA384withECDSA"),
            validityDays = 90L,
        ),
    )
    val p384Verified = RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(p384Issued.certificate, ca.caCertificate, now)
    check(p384Verified.countryCode == "DE" && p384Verified.entitlements == listOf("eu.europa.ec.eudi.pid.1"))

    // 2. RSA-3072 RP CSR
    val rsa3072Rp = generateRsaKeyPair(3072)
    val rsaIssued = ca.issueRegistrationCertificate(
        RpRegistrationRequest(
            rpIdentifier = "NTRFR-445566778",
            legalName = "Banque Verifier SA",
            countryCode = "FR",
            entitlements = listOf("eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.iban.1"),
            intendedUses = listOf("PAYMENT_INITIATION"),
            pkcs10CsrDer = createCsr(rsa3072Rp, "CN=Banque Verifier SA, C=FR", "SHA256withRSA"),
            validityDays = 60L,
        ),
    )
    val rsaVerified = RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(rsaIssued.certificate, ca.caCertificate, now)
    check(rsaVerified.rpIdentifier == "NTRFR-445566778" && rsaVerified.intendedUses == listOf("PAYMENT_INITIATION"))
}

private fun testTamperedCsrAndWeakKeysRejected() {
    val now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG WRPRC CA, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })

    // 1. Tampered CSR signature rejected
    val validRpPair = generateEcKeyPair("secp256r1")
    val validCsr = createCsr(validRpPair, "CN=Tampered RP, C=BG", "SHA256withECDSA")
    val tamperedCsr = validCsr.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
    expectRefusal(RpCaRefusal.INVALID_CSR_SIGNATURE) {
        ca.issueRegistrationCertificate(baseRequest(tamperedCsr))
    }

    // 2. CSR signed by a different private key than the embedded public key
    val otherPair = generateEcKeyPair("secp256r1")
    val mismatchedCsr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=Mismatch RP, C=BG"), validRpPair.public)
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(otherPair.private))
        .encoded
    expectRefusal(RpCaRefusal.INVALID_CSR_SIGNATURE) {
        ca.issueRegistrationCertificate(baseRequest(mismatchedCsr))
    }

    // 3. Garbage DER rejected
    expectRefusal(RpCaRefusal.INVALID_CSR) {
        ca.issueRegistrationCertificate(baseRequest(byteArrayOf(0x01, 0x02, 0x03)))
    }

    // 4. Weak RSA-2048 key rejected (< 3072 bits)
    val weakRsaPair = generateRsaKeyPair(2048)
    val weakRsaCsr = createCsr(weakRsaPair, "CN=Weak RSA RP, C=BG", "SHA256withRSA")
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        ca.issueRegistrationCertificate(baseRequest(weakRsaCsr))
    }

    // 5. Non-P256/P384 EC key (P-521) rejected
    val p521Pair = generateEcKeyPair("secp521r1")
    val p521Csr = createCsr(p521Pair, "CN=Unsupported EC RP, C=BG", "SHA512withECDSA")
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        ca.issueRegistrationCertificate(baseRequest(p521Csr))
    }

    // 6. Reusing the CA's own key in an RP CSR rejected
    val caKeyCsr = createCsr(caPair, "CN=CA Key Reuse RP, C=BG", "SHA256withECDSA")
    expectRefusal(RpCaRefusal.CA_KEY_REUSE) {
        ca.issueRegistrationCertificate(baseRequest(caKeyCsr))
    }
}

private fun testInvalidRequestFieldsRejected() {
    val now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG WRPRC CA, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })
    val rpPair = generateEcKeyPair("secp256r1")
    val csr = createCsr(rpPair, "CN=Field Test RP, C=BG", "SHA256withECDSA")

    // Invalid country code
    expectRefusal(RpCaRefusal.INVALID_COUNTRY_CODE) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "ZZ", listOf("pid"), listOf("AUTH"), csr, 30L),
        )
    }
    expectRefusal(RpCaRefusal.INVALID_COUNTRY_CODE) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "bg", listOf("pid"), listOf("AUTH"), csr, 30L),
        )
    }

    // Empty entitlements
    expectRefusal(RpCaRefusal.EMPTY_ENTITLEMENTS) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "BG", emptyList(), listOf("AUTH"), csr, 30L),
        )
    }

    // Empty intended uses
    expectRefusal(RpCaRefusal.EMPTY_INTENDED_USES) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "BG", listOf("pid"), emptyList(), csr, 30L),
        )
    }

    // Invalid validity period
    expectRefusal(RpCaRefusal.INVALID_VALIDITY_PERIOD) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "BG", listOf("pid"), listOf("AUTH"), csr, 0L),
        )
    }
    expectRefusal(RpCaRefusal.INVALID_VALIDITY_PERIOD) {
        ca.issueRegistrationCertificate(
            RpRegistrationRequest("NTRBG-100", "RP", "BG", listOf("pid"), listOf("AUTH"), csr, 366L),
        )
    }
}

private fun testRevocationAndSignedCrlVerification() {
    var now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG Revocation WRPRC CA, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })

    val activeRp = generateEcKeyPair("secp256r1")
    val revokedRp = generateEcKeyPair("secp256r1")
    val activeCert = ca.issueRegistrationCertificate(
        RpRegistrationRequest(
            rpIdentifier = "NTRBG-ACTIVE-1",
            legalName = "Active Relying Party",
            countryCode = "BG",
            entitlements = listOf("eu.europa.ec.eudi.pid.1"),
            intendedUses = listOf("LOGIN"),
            pkcs10CsrDer = createCsr(activeRp, "CN=Active RP, C=BG", "SHA256withECDSA"),
            validityDays = 90L,
        ),
    )
    val revokedCert = ca.issueRegistrationCertificate(
        RpRegistrationRequest(
            rpIdentifier = "NTRBG-REVOKED-2",
            legalName = "Compromised Relying Party",
            countryCode = "BG",
            entitlements = listOf("eu.europa.ec.eudi.pid.1"),
            intendedUses = listOf("LOGIN"),
            pkcs10CsrDer = createCsr(revokedRp, "CN=Compromised RP, C=BG", "SHA256withECDSA"),
            validityDays = 90L,
        ),
    )

    // Revoking an unknown serial must fail
    expectRefusal(RpCaRefusal.UNKNOWN_SERIAL) {
        ca.revoke(BigInteger.valueOf(999999999L), RevocationReason.KEY_COMPROMISE, now)
    }

    // Revoke second WRPRC and publish signed RFC 5280 v2 CRL
    now = now.plus(Duration.ofHours(2))
    ca.revoke(revokedCert.serialNumber, RevocationReason.KEY_COMPROMISE, now)
    check(ca.isRevoked(revokedCert.serialNumber) && !ca.isRevoked(activeCert.serialNumber))

    val crl = ca.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
    check(crl.version == 2)
    check(crl.getRevokedCertificate(revokedCert.serialNumber) != null)
    check(crl.getRevokedCertificate(activeCert.serialNumber) == null)

    // Active WRPRC passes verification against the signed CRL
    val verifiedActive = RpRegistrationCa.verifyRegistrationCertificate(
        cert = activeCert.certificate,
        caCert = ca.caCertificate,
        crl = crl,
        now = now.plus(Duration.ofMinutes(10)),
    )
    check(verifiedActive.rpIdentifier == "NTRBG-ACTIVE-1")

    // Revoked WRPRC fails verification against the signed CRL
    expectRefusal(RpCaRefusal.CERTIFICATE_REVOKED) {
        RpRegistrationCa.verifyRegistrationCertificate(
            cert = revokedCert.certificate,
            caCert = ca.caCertificate,
            crl = crl,
            now = now.plus(Duration.ofMinutes(10)),
        )
    }

    // Wrong CA certificate rejected
    val otherCaPair = generateEcKeyPair("secp256r1")
    val otherCa = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = otherCaPair,
        subjectDn = "CN=Other CA, C=DE",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    ).certificateChain().first()
    expectRefusal(RpCaRefusal.ISSUER_MISMATCH) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(activeCert.certificate, otherCa, now)
    }
}

private fun testExpiredWrprcAndExpiredCrlRejected() {
    val now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG Expiry WRPRC CA, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })
    val rpPair = generateEcKeyPair("secp256r1")
    val issued = ca.issueRegistrationCertificate(
        RpRegistrationRequest(
            rpIdentifier = "NTRBG-SHORT-1",
            legalName = "Short Lived RP",
            countryCode = "BG",
            entitlements = listOf("eu.europa.ec.eudi.pid.1"),
            intendedUses = listOf("AUTH"),
            pkcs10CsrDer = createCsr(rpPair, "CN=Short Lived RP, C=BG", "SHA256withECDSA"),
            validityDays = 10L,
        ),
    )

    // Before notBefore rejected
    expectRefusal(RpCaRefusal.CERTIFICATE_NOT_YET_VALID) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(issued.certificate, ca.caCertificate, now.minusSeconds(1))
    }

    // After notAfter rejected
    expectRefusal(RpCaRefusal.CERTIFICATE_EXPIRED) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(
            issued.certificate,
            ca.caCertificate,
            issued.notAfter.plusSeconds(1),
        )
    }

    // Expired CRL rejected (fail-closed)
    val crl = ca.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(12)))
    expectRefusal(RpCaRefusal.INVALID_CRL) {
        RpRegistrationCa.verifyRegistrationCertificate(
            issued.certificate,
            ca.caCertificate,
            crl,
            now.plus(Duration.ofHours(12)),
        )
    }
}

private fun testHardeningH6AndL3Regressions() {
    val now = BASE_NOW
    val caPair = generateEcKeyPair("secp256r1")
    val backend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = caPair,
        subjectDn = "CN=BG Hardening WRPRC CA, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = backend, clock = { now })

    // 1. Oversized CSR (> 32 KiB) rejected
    expectRefusal(RpCaRefusal.INVALID_CSR) {
        ca.issueRegistrationCertificate(baseRequest(ByteArray(33 * 1024)))
    }

    // 2. Weak SHA-1 CSR signature algorithm rejected
    val rpPair = generateEcKeyPair("secp256r1")
    val sha1Csr = createCsr(rpPair, "CN=Weak Sig RP, C=BG", "SHA1withECDSA")
    expectRefusal(RpCaRefusal.INVALID_CSR_SIGNATURE) {
        ca.issueRegistrationCertificate(baseRequest(sha1Csr))
    }

    // 3. Issue valid cert, test minCrlNumber rollback rejection
    val validCsr = createCsr(rpPair, "CN=Valid RP, C=BG", "SHA256withECDSA")
    val issued = ca.issueRegistrationCertificate(baseRequest(validCsr))
    val crl1 = ca.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
    val crl2 = ca.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
    // CRL #2 passes minCrlNumber=2, CRL #1 fails minCrlNumber=2
    RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, ca.caCertificate, crl2, now, minCrlNumber = BigInteger.TWO)
    expectRefusal(RpCaRefusal.INVALID_CRL) {
        RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, ca.caCertificate, crl1, now, minCrlNumber = BigInteger.TWO)
    }

    // 4. Non-CA cert passed as caCert to verifyRegistrationCertificate rejected
    expectRefusal(RpCaRefusal.INVALID_EXTENSIONS) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(issued.certificate, issued.certificate, now)
    }

    // 5. Cert with qcStatements lacking QcType=WRPRC rejected
    val fakeLeafPair = generateEcKeyPair("secp256r1")
    val badQcBuilder = JcaX509v3CertificateBuilder(
        X500Name.getInstance(ca.caCertificate.subjectX500Principal.encoded),
        BigInteger.valueOf(777777L),
        Date.from(now.minusSeconds(60)),
        Date.from(now.plus(Duration.ofDays(30))),
        X500Name("CN=Bad QC RP, O=Bad QC RP, organizationIdentifier=NTRBG-987654321, C=BG"),
        fakeLeafPair.public,
    )
    badQcBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    badQcBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    badQcBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(WRPRC_EKU_OID))))
    // Only QcCompliance, missing QcType=WRPRC
    badQcBuilder.addExtension(
        Extension.qCStatements,
        false,
        DERSequence(arrayOf<ASN1Encodable>(QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance))),
    )
    badQcBuilder.addExtension(
        ASN1ObjectIdentifier(WRPRC_ENTITLEMENTS_EXTENSION_OID),
        false,
        DERSequence(
            arrayOf<ASN1Encodable>(
                ASN1Integer(1L),
                DERUTF8String("NTRBG-987654321"),
                DERSequence(DERUTF8String("eu.europa.ec.eudi.pid.1")),
                DERSequence(DERUTF8String("ONLINE_AUTH")),
            ),
        ),
    )
    val badQcCert = JcaX509CertificateConverter().getCertificate(
        badQcBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").build(caPair.private)),
    )
    expectRefusal(RpCaRefusal.INVALID_EXTENSIONS) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(badQcCert, ca.caCertificate, now)
    }

    // 6. CERTIFICATE_HOLD release and upgrade, plus conflicting permanent revocation rejection
    ca.revoke(issued.serialNumber, RevocationReason.CERTIFICATE_HOLD, now)
    check(ca.isRevoked(issued.serialNumber))
    ca.releaseHold(issued.serialNumber)
    check(!ca.isRevoked(issued.serialNumber))
    ca.revoke(issued.serialNumber, RevocationReason.CERTIFICATE_HOLD, now)
    // Upgrade hold -> permanent KEY_COMPROMISE succeeds
    ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, now)
    check(ca.isRevoked(issued.serialNumber))
    // Conflicting duplicate permanent revocation rejected
    expectRefusal(RpCaRefusal.ALREADY_REVOKED) {
        ca.revoke(issued.serialNumber, RevocationReason.SUPERSEDED, now)
    }

    // 7. Round-2 MEDIUM-4 Regressions: cert/CRL sigAlgOID, CA/leaf key strength & exact ECParameterSpec matching
    fun buildManualWrprc(subjectPubKey: PublicKey, sigAlg: String, issuerPair: KeyPair = caPair, issuerCert: X509Certificate = ca.caCertificate): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(issuerCert.subjectX500Principal.encoded),
            BigInteger.valueOf(888888L + System.nanoTime().and(0xFFFFL)),
            Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(30))),
            X500Name("CN=Manual RP, O=Manual RP, organizationIdentifier=NTRBG-987654321, C=BG"),
            subjectPubKey,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(WRPRC_EKU_OID))))
        builder.addExtension(
            Extension.qCStatements,
            false,
            DERSequence(
                arrayOf<ASN1Encodable>(
                    QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance),
                    QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcType, DERSequence(ASN1ObjectIdentifier(WRPRC_QC_TYPE_OID))),
                ),
            ),
        )
        builder.addExtension(
            ASN1ObjectIdentifier(WRPRC_ENTITLEMENTS_EXTENSION_OID),
            false,
            DERSequence(
                arrayOf<ASN1Encodable>(
                    ASN1Integer(1L),
                    DERUTF8String("NTRBG-987654321"),
                    DERSequence(DERUTF8String("eu.europa.ec.eudi.pid.1")),
                    DERSequence(DERUTF8String("ONLINE_AUTH")),
                ),
            ),
        )
        return JcaX509CertificateConverter().getCertificate(
            builder.build(JcaContentSignerBuilder(sigAlg).build(issuerPair.private)),
        )
    }

    // 7a. WRPRC signed with weak SHA1withECDSA rejected
    val sha1Cert = buildManualWrprc(generateEcKeyPair("secp256r1").public, "SHA1withECDSA")
    expectRefusal(RpCaRefusal.INVALID_SIGNATURE) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(sha1Cert, ca.caCertificate, now)
    }

    // 7b. CRL signed with weak SHA1withECDSA rejected
    val sha1CrlBuilder = X509v2CRLBuilder(
        X500Name.getInstance(ca.caCertificate.subjectX500Principal.encoded),
        Date.from(now.minusSeconds(60)),
    )
    sha1CrlBuilder.setNextUpdate(Date.from(now.plus(Duration.ofHours(24))))
    val sha1Crl = JcaX509CRLConverter().getCRL(
        sha1CrlBuilder.build(JcaContentSignerBuilder("SHA1withECDSA").build(caPair.private)),
    )
    expectRefusal(RpCaRefusal.INVALID_CRL) {
        RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, ca.caCertificate, sha1Crl, now)
    }

    // 7c. WRPRC with weak RSA-2048 leaf key rejected during verification
    val weakLeafCert = buildManualWrprc(generateRsaKeyPair(2048).public, "SHA256withECDSA")
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(weakLeafCert, ca.caCertificate, now)
    }

    // 7d. CA certificate with weak RSA-2048 key rejected during verification
    val weakCaPair = generateRsaKeyPair(2048)
    val weakCaDn = X500Name("CN=Weak RSA-2048 CA, C=BG")
    val weakCaBuilder = JcaX509v3CertificateBuilder(
        weakCaDn,
        BigInteger.valueOf(999001L),
        Date.from(now.minus(Duration.ofDays(10))),
        Date.from(now.plus(Duration.ofDays(365))),
        weakCaDn,
        weakCaPair.public,
    )
    weakCaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
    weakCaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    val weakCaCert = JcaX509CertificateConverter().getCertificate(
        weakCaBuilder.build(JcaContentSignerBuilder("SHA256withRSA").build(weakCaPair.private)),
    )
    val leafUnderWeakCa = buildManualWrprc(generateEcKeyPair("secp256r1").public, "SHA256withRSA", weakCaPair, weakCaCert)
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(leafUnderWeakCa, weakCaCert, now)
    }

    // 7e. Spoofed ECParameterSpec with P-256 order & cofactor=1 but modified generator rejected
    val realEcPub = issued.certificate.publicKey as ECPublicKey
    val realParams = realEcPub.params
    val spoofedGenerator = ECPoint(realParams.generator.affineX.add(BigInteger.ONE), realParams.generator.affineY)
    val spoofedParams = ECParameterSpec(realParams.curve, spoofedGenerator, realParams.order, realParams.cofactor)
    val spoofedPubKey = object : ECPublicKey by realEcPub {
        override fun getParams(): ECParameterSpec = spoofedParams
    }
    val spoofedCert = object : X509Certificate() {
        override fun getPublicKey(): PublicKey = spoofedPubKey
        override fun getEncoded(): ByteArray = issued.certificate.encoded
        override fun verify(key: PublicKey) = issued.certificate.verify(key)
        override fun verify(key: PublicKey, sigProvider: String) = issued.certificate.verify(key, sigProvider)
        override fun toString(): String = issued.certificate.toString()
        override fun checkValidity() = issued.certificate.checkValidity()
        override fun checkValidity(date: Date) = issued.certificate.checkValidity(date)
        override fun getVersion(): Int = issued.certificate.version
        override fun getSerialNumber(): BigInteger = issued.certificate.serialNumber
        @Deprecated("Deprecated in X509Certificate")
        @Suppress("DEPRECATION")
        override fun getIssuerDN(): java.security.Principal = issued.certificate.issuerDN
        @Deprecated("Deprecated in X509Certificate")
        @Suppress("DEPRECATION")
        override fun getSubjectDN(): java.security.Principal = issued.certificate.subjectDN
        override fun getNotBefore(): Date = issued.certificate.notBefore
        override fun getNotAfter(): Date = issued.certificate.notAfter
        override fun getTBSCertificate(): ByteArray = issued.certificate.tbsCertificate
        override fun getSignature(): ByteArray = issued.certificate.signature
        override fun getSigAlgName(): String = issued.certificate.sigAlgName
        override fun getSigAlgOID(): String = issued.certificate.sigAlgOID
        override fun getSigAlgParams(): ByteArray? = issued.certificate.sigAlgParams
        override fun getIssuerUniqueID(): BooleanArray? = issued.certificate.issuerUniqueID
        override fun getSubjectUniqueID(): BooleanArray? = issued.certificate.subjectUniqueID
        override fun getKeyUsage(): BooleanArray? = issued.certificate.keyUsage
        override fun getBasicConstraints(): Int = issued.certificate.basicConstraints
        override fun hasUnsupportedCriticalExtension(): Boolean = issued.certificate.hasUnsupportedCriticalExtension()
        override fun getCriticalExtensionOIDs(): MutableSet<String>? = issued.certificate.criticalExtensionOIDs
        override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = issued.certificate.nonCriticalExtensionOIDs
        override fun getExtensionValue(oid: String): ByteArray? = issued.certificate.getExtensionValue(oid)
    }
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(spoofedCert, ca.caCertificate, now)
    }
}

private fun testRound3RsaSsaPssAndCaBackendRegressions() {
    val now = BASE_NOW
    val rsaCaPair = generateRsaKeyPair(3072)
    val rsaBackend = InMemoryCaSigningBackend.createSelfSigned(
        keyPair = rsaCaPair,
        subjectDn = "CN=BG RSA-3072 WRPRC CA, O=Ministry of e-Governance, C=BG",
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
    )
    val ca = RpRegistrationCa(backend = rsaBackend, clock = { now })

    // 1. MEDIUM-1: SHA-1 RSASSA-PSS CSR rejected, omitted-params RSASSA-PSS CSR rejected, valid SHA-256 RSASSA-PSS CSR accepted
    val rsaRpPair = generateRsaKeyPair(3072)
    val sha1PssCsr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=SHA1 PSS RP, C=BG"), rsaRpPair.public)
        .build(pssContentSigner(rsaRpPair.private, "SHA-1", OIWObjectIdentifiers.idSHA1, MGF1ParameterSpec.SHA1, 20))
        .encoded
    expectRefusal(RpCaRefusal.INVALID_CSR_SIGNATURE) {
        ca.issueRegistrationCertificate(baseRequest(sha1PssCsr))
    }

    val omittedParamsPssSigner = object : ContentSigner {
        private val out = ByteArrayOutputStream()
        override fun getAlgorithmIdentifier(): AlgorithmIdentifier =
            AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS)
        override fun getOutputStream(): ByteArrayOutputStream = out
        override fun getSignature(): ByteArray = ByteArray(384)
    }
    val omittedParamsPssCsr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=Omitted PSS RP, C=BG"), rsaRpPair.public)
        .build(omittedParamsPssSigner)
        .encoded
    expectRefusal(RpCaRefusal.INVALID_CSR_SIGNATURE) {
        ca.issueRegistrationCertificate(baseRequest(omittedParamsPssCsr))
    }

    val validSha256PssCsr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=SHA256 PSS RP, C=BG"), rsaRpPair.public)
        .build(pssContentSigner(rsaRpPair.private, "SHA-256", NISTObjectIdentifiers.id_sha256, MGF1ParameterSpec.SHA256, 32))
        .encoded
    val issuedFromPssCsr = ca.issueRegistrationCertificate(baseRequest(validSha256PssCsr))
    check(issuedFromPssCsr.rpIdentifier == "NTRBG-987654321")

    // Helper to build a WRPRC signed with an arbitrary ContentSigner under rsaCaPair
    fun buildWrprcWithSigner(signer: ContentSigner): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(ca.caCertificate.subjectX500Principal.encoded),
            BigInteger.valueOf(777000L + System.nanoTime().and(0xFFFFL)),
            Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(30))),
            X500Name("CN=PSS RP, O=PSS RP, organizationIdentifier=NTRBG-987654321, C=BG"),
            rsaRpPair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(WRPRC_EKU_OID))),
        )
        builder.addExtension(
            Extension.qCStatements,
            false,
            DERSequence(
                arrayOf<ASN1Encodable>(
                    QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance),
                    QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcType, DERSequence(ASN1ObjectIdentifier(WRPRC_QC_TYPE_OID))),
                ),
            ),
        )
        builder.addExtension(
            ASN1ObjectIdentifier(WRPRC_ENTITLEMENTS_EXTENSION_OID),
            false,
            DERSequence(
                arrayOf<ASN1Encodable>(
                    ASN1Integer(1L),
                    DERUTF8String("NTRBG-987654321"),
                    DERSequence(DERUTF8String("eu.europa.ec.eudi.pid.1")),
                    DERSequence(DERUTF8String("ONLINE_AUTH")),
                ),
            ),
        )
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    // 2. MEDIUM-1: SHA-1 RSASSA-PSS cert and omitted-params RSASSA-PSS cert rejected; valid SHA-256 RSASSA-PSS cert accepted
    val sha1PssCert = buildWrprcWithSigner(
        pssContentSigner(rsaCaPair.private, "SHA-1", OIWObjectIdentifiers.idSHA1, MGF1ParameterSpec.SHA1, 20),
    )
    expectRefusal(RpCaRefusal.INVALID_SIGNATURE) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(sha1PssCert, ca.caCertificate, now)
    }

    val omittedParamsPssCert = buildWrprcWithSigner(omittedParamsPssSigner)
    expectRefusal(RpCaRefusal.INVALID_SIGNATURE) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(omittedParamsPssCert, ca.caCertificate, now)
    }

    val validSha256PssCert = buildWrprcWithSigner(
        pssContentSigner(rsaCaPair.private, "SHA-256", NISTObjectIdentifiers.id_sha256, MGF1ParameterSpec.SHA256, 32),
    )
    val verifiedPssCert = RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(validSha256PssCert, ca.caCertificate, now)
    check(verifiedPssCert.rpIdentifier == "NTRBG-987654321")

    // 3. MEDIUM-1: SHA-1 RSASSA-PSS CRL rejected; valid SHA-256 RSASSA-PSS CRL accepted
    fun buildCrlWithSigner(signer: ContentSigner): java.security.cert.X509CRL {
        val crlBuilder = X509v2CRLBuilder(
            X500Name.getInstance(ca.caCertificate.subjectX500Principal.encoded),
            Date.from(now.minusSeconds(60)),
        )
        crlBuilder.setNextUpdate(Date.from(now.plus(Duration.ofHours(24))))
        return JcaX509CRLConverter().getCRL(crlBuilder.build(signer))
    }

    val sha1PssCrl = buildCrlWithSigner(
        pssContentSigner(rsaCaPair.private, "SHA-1", OIWObjectIdentifiers.idSHA1, MGF1ParameterSpec.SHA1, 20),
    )
    expectRefusal(RpCaRefusal.INVALID_CRL) {
        RpRegistrationCa.verifyRegistrationCertificate(validSha256PssCert, ca.caCertificate, sha1PssCrl, now)
    }

    val validSha256PssCrl = buildCrlWithSigner(
        pssContentSigner(rsaCaPair.private, "SHA-256", NISTObjectIdentifiers.id_sha256, MGF1ParameterSpec.SHA256, 32),
    )
    RpRegistrationCa.verifyRegistrationCertificate(validSha256PssCert, ca.caCertificate, validSha256PssCrl, now)

    // 4. LOW-1: Custom CaSigningBackend with weak RSA-2048 CA cert fails closed in RpRegistrationCa constructor
    val weakRsaCaPair = generateRsaKeyPair(2048)
    val weakCaDn = X500Name("CN=Custom Weak RSA-2048 CA, C=BG")
    val weakCaBuilder = JcaX509v3CertificateBuilder(
        weakCaDn,
        BigInteger.valueOf(999002L),
        Date.from(now.minus(Duration.ofDays(10))),
        Date.from(now.plus(Duration.ofDays(365))),
        weakCaDn,
        weakRsaCaPair.public,
    )
    weakCaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
    weakCaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    val weakRsaCaCert = JcaX509CertificateConverter().getCertificate(
        weakCaBuilder.build(JcaContentSignerBuilder("SHA256withRSA").build(weakRsaCaPair.private)),
    )
    val customWeakBackend = object : CaSigningBackend {
        override fun sign(algorithm: String, data: ByteArray): ByteArray =
            Signature.getInstance(algorithm).run {
                initSign(weakRsaCaPair.private)
                update(data)
                sign()
            }
        override fun certificateChain(): List<X509Certificate> = listOf(weakRsaCaCert)
    }
    expectRefusal(RpCaRefusal.WEAK_PUBLIC_KEY) {
        RpRegistrationCa(backend = customWeakBackend, clock = { now })
    }

    // Also verify custom backend with empty certificate chain fails closed with IllegalArgumentException
    val emptyChainBackend = object : CaSigningBackend {
        override fun sign(algorithm: String, data: ByteArray): ByteArray = ByteArray(0)
        override fun certificateChain(): List<X509Certificate> = emptyList()
    }
    val emptyChainThrew = try {
        RpRegistrationCa(backend = emptyChainBackend, clock = { now })
        false
    } catch (_: IllegalArgumentException) {
        true
    }
    check(emptyChainThrew) { "expected IllegalArgumentException for empty CA certificate chain" }
}

private fun pssContentSigner(
    privateKey: PrivateKey,
    digestName: String,
    digestOid: ASN1ObjectIdentifier,
    mgf1Spec: MGF1ParameterSpec,
    saltLen: Int,
): ContentSigner {
    val digestAlgId = AlgorithmIdentifier(digestOid, DERNull.INSTANCE)
    val mgfAlgId = AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, digestAlgId)
    val pssParams = RSASSAPSSparams(
        digestAlgId,
        mgfAlgId,
        ASN1Integer(saltLen.toLong()),
        ASN1Integer(1L),
    )
    val sigAlgId = AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, pssParams)
    val pssSpec = PSSParameterSpec(digestName, "MGF1", mgf1Spec, saltLen, 1)
    return object : ContentSigner {
        private val out = ByteArrayOutputStream()
        override fun getAlgorithmIdentifier(): AlgorithmIdentifier = sigAlgId
        override fun getOutputStream(): ByteArrayOutputStream = out
        override fun getSignature(): ByteArray = Signature.getInstance("RSASSA-PSS").run {
            setParameter(pssSpec)
            initSign(privateKey)
            update(out.toByteArray())
            sign()
        }
    }
}

private fun baseRequest(csrDer: ByteArray): RpRegistrationRequest = RpRegistrationRequest(
    rpIdentifier = "NTRBG-987654321",
    legalName = "Test Relying Party OOD",
    countryCode = "BG",
    entitlements = listOf("eu.europa.ec.eudi.pid.1"),
    intendedUses = listOf("ONLINE_AUTH"),
    pkcs10CsrDer = csrDer,
    validityDays = 30L,
)

private fun createCsr(keyPair: KeyPair, subjectDn: String, sigAlg: String): ByteArray =
    JcaPKCS10CertificationRequestBuilder(X500Name(subjectDn), keyPair.public)
        .build(JcaContentSignerBuilder(sigAlg).build(keyPair.private))
        .encoded

private fun generateEcKeyPair(curve: String): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec(curve), SecureRandom())
    generateKeyPair()
}

private fun generateRsaKeyPair(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").run {
    initialize(bits, SecureRandom())
    generateKeyPair()
}

private fun expectRefusal(expected: RpCaRefusal, block: () -> Unit) {
    try {
        block()
    } catch (failure: RpRegistrationCaException) {
        check(failure.refusal == expected) {
            "expected refusal $expected, got ${failure.refusal}: ${failure.message}"
        }
        return
    }
    error("expected RpRegistrationCaException($expected) but succeeded")
}
