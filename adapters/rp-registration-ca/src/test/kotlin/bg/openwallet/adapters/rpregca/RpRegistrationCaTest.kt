package bg.openwallet.adapters.rpregca

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant

private val BASE_NOW: Instant = Instant.parse("2026-09-01T12:00:00Z")

fun main(args: Array<String>) {
    val tests = linkedMapOf<String, () -> Unit>(
        "valid-csr-issuance-and-verification" to ::testValidCsrIssuanceAndVerification,
        "rsa-3072-and-ec-p384-support" to ::testRsa3072AndEcP384Support,
        "tampered-csr-and-weak-keys-rejected" to ::testTamperedCsrAndWeakKeysRejected,
        "invalid-request-fields-rejected" to ::testInvalidRequestFieldsRejected,
        "revocation-and-signed-crl-verification" to ::testRevocationAndSignedCrlVerification,
        "expired-wrprc-and-expired-crl-rejected" to ::testExpiredWrprcAndExpiredCrlRejected,
    )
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
        crlOrNull = crl,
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
    val p384Verified = RpRegistrationCa.verifyRegistrationCertificate(p384Issued.certificate, ca.caCertificate, null, now)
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
    val rsaVerified = RpRegistrationCa.verifyRegistrationCertificate(rsaIssued.certificate, ca.caCertificate, null, now)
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
        crlOrNull = crl,
        now = now.plus(Duration.ofMinutes(10)),
    )
    check(verifiedActive.rpIdentifier == "NTRBG-ACTIVE-1")

    // Revoked WRPRC fails verification against the signed CRL
    expectRefusal(RpCaRefusal.CERTIFICATE_REVOKED) {
        RpRegistrationCa.verifyRegistrationCertificate(
            cert = revokedCert.certificate,
            caCert = ca.caCertificate,
            crlOrNull = crl,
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
        RpRegistrationCa.verifyRegistrationCertificate(activeCert.certificate, otherCa, null, now)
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
        RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, ca.caCertificate, null, now.minusSeconds(1))
    }

    // After notAfter rejected
    expectRefusal(RpCaRefusal.CERTIFICATE_EXPIRED) {
        RpRegistrationCa.verifyRegistrationCertificate(
            issued.certificate,
            ca.caCertificate,
            null,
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
