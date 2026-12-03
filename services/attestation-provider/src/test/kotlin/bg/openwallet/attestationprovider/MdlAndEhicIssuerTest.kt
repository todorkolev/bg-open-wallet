package bg.openwallet.attestationprovider

import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

internal fun runMdlAndEhicIssuerTests() {
    testMdlIssuanceVerificationAndNegativeCases()
    testEhicSdJwtIssuanceSelectiveDisclosureAndNegativeCases()
    testOpenId4VciCredentialConfigurationsMetadata()
    testMdlAndEhicHttp2EndpointsLoopback()
}

internal data class IssuerCertPair(
    val rootKey: KeyPair,
    val rootCert: X509Certificate,
    val leafKey: KeyPair,
    val leafCert: X509Certificate,
    val crl: X509CRL,
)

internal val SAMPLE_PORTRAIT = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x01, 0x02, 0x03, 0x04)

internal fun generateEcP256(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

internal fun buildIssuerCertPair(
    label: String,
    now: Instant,
    ekuOid: String? = null,
    revokeLeaf: Boolean = false,
    sanDnsNames: List<String> = listOf("attest.bg-open-wallet.test"),
): IssuerCertPair {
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
            if (ekuOid != null) {
                addExtension(
                    Extension.extendedKeyUsage,
                    false,
                    ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(ekuOid))),
                )
            }
            if (sanDnsNames.isNotEmpty()) {
                addExtension(
                    Extension.subjectAlternativeName,
                    false,
                    GeneralNames(sanDnsNames.map { GeneralName(GeneralName.dNSName, it) }.toTypedArray()),
                )
            }
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(leafKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(rootCert))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )

    val crlBuilder = X509v2CRLBuilder(rootName, Date.from(now.minusSeconds(60))).apply {
        setNextUpdate(Date.from(now.plusSeconds(23 * 3600L)))
        addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(rootCert))
        if (revokeLeaf) {
            addCRLEntry(leafCert.serialNumber, Date.from(now.minusSeconds(30)), 1)
        }
    }
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private))
            .encoded.inputStream(),
    ) as X509CRL

    return IssuerCertPair(rootKey, rootCert, leafKey, leafCert, crl)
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
    // Sub-second timestamp tests M-1 truncation of MSO signed/validFrom/validUntil to ChronoUnit.SECONDS
    val now = Instant.parse("2026-09-01T12:00:00.456789Z")
    val certs = buildIssuerCertPair("mDL", now, ekuOid = MDL_DS_EKU_OID)
    val noEkuCerts = buildIssuerCertPair("mDL-NoEKU", now, ekuOid = null)
    val foreignCerts = buildIssuerCertPair("Foreign-mDL", now, ekuOid = MDL_DS_EKU_OID)
    val holderKey = PublicJwk.fromKey(generateEcP256().public)
    val statusRef = StatusReference(
        ordinal = 0,
        uri = "https://status.bg-open-wallet.test/mdl/v1/list-1",
        index = 4219,
        validUntil = now.plusSeconds(365L * 86400 * 2),
    )

    for (category in VALID_BG_EU_VEHICLE_CATEGORIES) {
        val rec = DrivingPrivilegeRecord(category, LocalDate.of(2024, 1, 15), LocalDate.of(2034, 1, 15))
        check(rec.vehicleCategoryCode == category)
    }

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
        portrait = SAMPLE_PORTRAIT,
    )

    // H-6: Issuing mDL with a cert missing ISO 18013-5 DS EKU 1.0.18013.5.1.2 -> rejected
    expectProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) {
        MdlAndEhicIssuer.issueMdlMdoc(record, holderKey, statusRef, now, noEkuCerts.leafKey, noEkuCerts.leafCert)
    }

    // M-1: Negative status index rejected
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.issueMdlMdoc(record, holderKey, statusRef.copy(index = -1), now, certs.leafKey, certs.leafCert)
    }

    val encoded = MdlAndEhicIssuer.issueMdlMdoc(
        record = record,
        holderDeviceKey = holderKey,
        statusRef = statusRef,
        issuedAt = now,
        issuerKey = certs.leafKey,
        issuerCert = certs.leafCert,
    )

    // Full verification passes and checks MSO truncation + mandatory portrait
    val verified = MdlAndEhicIssuer.verifyMdlMdoc(encoded, certs.rootCert, now.plusSeconds(60))
    check(verified.docType == MDL_DOC_TYPE)
    check(verified.holderDeviceKey == holderKey)
    check(verified.statusUri == statusRef.uri && verified.statusIndex == statusRef.index)
    check(verified.validFrom == now.truncatedTo(ChronoUnit.SECONDS))
    check(verified.validUntil.nano == 0)
    check(verified.claims["family_name"] == "ИВАНОВ")
    check(verified.claims["given_name"] == "ГЕОРГИ")
    check(verified.claims["birth_date"] == LocalDate.of(1990, 5, 14))
    check(verified.claims["issuing_country"] == "BG")
    check(verified.claims["issuing_authority"] == "МВР / MVR")
    check(verified.claims["document_number"] == "284910293")
    check(verified.claims["un_distinguishing_sign"] == "BG")
    check((verified.claims["portrait"] as ByteArray).contentEquals(SAMPLE_PORTRAIT))
    val privileges = verified.claims["driving_privileges"] as List<*>
    check(privileges.size == 3)
    check((privileges[0] as DrivingPrivilegeRecord).codes == listOf("01.06"))

    // Tampered claim digest detection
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
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyMdlMdoc(ExactBytes(tamperedRoot.EncodeToBytes(CBOREncodeOptions.Default)), certs.rootCert, now.plusSeconds(60))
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
        MdlAndEhicIssuer.issueMdlMdoc(expiredRecord, holderKey, statusRef, now, certs.leafKey, certs.leafCert)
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

    // Selective disclosure
    val segments = sdJwt.split('~')
    val selectivePresentation = "${segments[0]}~${segments[1]}~${segments[2]}~"
    val selectiveVerified = MdlAndEhicIssuer.verifyEhicSdJwt(selectivePresentation, certs.rootCert, now.plusSeconds(30))
    check(selectiveVerified.disclosedClaims.size == 2)

    // M-1: SD-JWT disclosure whose claim name collides with a top-level claim in jws.payload MUST be rejected!
    val collidingDisclosure = B64.encodeToString(
        Jcs.encode(JSON.createArrayNode().add("salt-collide-1").add("custom_top").add("overridden")),
    )
    val collidingPayload = JSON.createObjectNode()
        .put("iss", DEFAULT_ATTESTATION_ISSUER_ID)
        .put("vct", EHIC_VCT)
        .put("iat", now.epochSecond)
        .put("nbf", now.epochSecond)
        .put("exp", now.plusSeconds(3600).epochSecond)
        .put("_sd_alg", "sha-256")
        .put("custom_top", "original")
    collidingPayload.set("_sd", JSON.createArrayNode().add(sha256B64(collidingDisclosure)))
    collidingPayload.set("cnf", JSON.createObjectNode().set("jwk", holderKey.node()))
    collidingPayload.set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 1).put("uri", statusRef.uri)))
    val collidingHeader = JSON.createObjectNode()
        .put("alg", "ES256")
        .put("typ", EHIC_SD_JWT_TYP)
        .also { it.set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(certs.leafCert.encoded))) }
    val collidingSdJwt = "${Jose.sign(collidingHeader, collidingPayload, certs.leafKey)}~$collidingDisclosure~"
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyEhicSdJwt(collidingSdJwt, certs.rootCert, now.plusSeconds(30))
    }

    // Tampered disclosure rejection
    val forgedDisclosure = B64.encodeToString(
        Jcs.encode(JSON.createArrayNode().add("forged-salt").add("issuing_country").add("DE")),
    )
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyEhicSdJwt("${segments[0]}~$forgedDisclosure~", certs.rootCert, now.plusSeconds(30))
    }

    // Wrong issuer root certificate -> rejected
    expectProtocolFailure(FailureReason.WRONG_KEY) {
        MdlAndEhicIssuer.verifyEhicSdJwt(sdJwt, foreignCerts.rootCert, now.plusSeconds(30))
    }

    // Expired EHIC -> rejected
    expectProtocolFailure(FailureReason.EXPIRED) {
        MdlAndEhicIssuer.verifyEhicSdJwt(sdJwt, certs.rootCert, verified.expiresAt.plusSeconds(1))
    }

    // LOW-10: Sub-second expiresAt in the same epoch second as issuedAt must be rejected BEFORE signing
    val subSecondIssuedAt = Instant.ofEpochSecond(now.epochSecond, 100_000_000)
    val sameSecondStatusRef = statusRef.copy(
        validUntil = Instant.ofEpochSecond(now.epochSecond, 900_000_000),
    )
    expectProtocolFailure(FailureReason.EXPIRED) {
        MdlAndEhicIssuer.issueEhicSdJwt(
            record = record,
            holderDeviceKey = holderKey,
            statusRef = sameSecondStatusRef,
            issuedAt = subSecondIssuedAt,
            issuerKey = certs.leafKey,
            issuerCert = certs.leafCert,
        )
    }

    // LOW-10: Oversized integral JSON number (> Long.MAX_VALUE) in SD-JWT disclosure -> WRONG_BODY
    val bigIntDisclosureJson = """["salt-bigint-1","oversized_int",99999999999999999999999999999999999999]"""
    val bigIntDisclosure = B64.encodeToString(bigIntDisclosureJson.toByteArray(StandardCharsets.UTF_8))
    val bigIntPayload = JSON.createObjectNode()
        .put("iss", DEFAULT_ATTESTATION_ISSUER_ID)
        .put("vct", EHIC_VCT)
        .put("iat", now.epochSecond)
        .put("nbf", now.epochSecond)
        .put("exp", now.plusSeconds(3600).epochSecond)
        .put("_sd_alg", "sha-256")
    bigIntPayload.set("_sd", JSON.createArrayNode().add(sha256B64(bigIntDisclosure)))
    bigIntPayload.set("cnf", JSON.createObjectNode().set("jwk", holderKey.node()))
    bigIntPayload.set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 1).put("uri", statusRef.uri)))
    val bigIntSdJwt = "${Jose.sign(collidingHeader, bigIntPayload, certs.leafKey)}~$bigIntDisclosure~"
    expectProtocolFailure(FailureReason.WRONG_BODY) {
        MdlAndEhicIssuer.verifyEhicSdJwt(bigIntSdJwt, certs.rootCert, now.plusSeconds(30))
    }
}

private fun testOpenId4VciCredentialConfigurationsMetadata() {
    val configs = MdlAndEhicIssuer.supportedCredentialConfigurations()
    check(configs.keys == setOf(MDL_DOC_TYPE, EHIC_VCT))

    val mdl = configs.getValue(MDL_DOC_TYPE)
    check(mdl.format == "mso_mdoc")
    check(mdl.docType == MDL_DOC_TYPE)
    check(mdl.vct == null)
    // M-1: mso_mdoc MUST advertise integer COSE algorithm -7 (not string "ES256")
    check(-7 in mdl.credentialSigningAlgValuesSupported)
    check("cose_key" in mdl.cryptographicBindingMethodsSupported)
    check(mdl.proofTypesSupported.containsKey("attestation"))
    check(mdl.proofTypesSupported.containsKey("jwt"))
    // LOW-10: default policy (HIGH) advertises only iso_18045_high
    check(mdl.proofTypesSupported.getValue("jwt").keyAttestationsRequired.keyStorage == listOf("iso_18045_high"))

    // LOW-10: MODERATE policy propagates iso_18045_moderate + iso_18045_high to metadata
    val moderateMeta = MdlAndEhicIssuer.extendedCredentialConfigurationsMetadata(
        runId = "RUN-META-TEST",
        acceptedAssurances = AttestationKeyAssurance.MODERATE.acceptedWireValues(),
    )
    val modKeyStorage = moderateMeta["credential_configurations_supported"][MDL_DOC_TYPE]["proof_types_supported"]["jwt"]["key_attestations_required"]["key_storage"]
    check(modKeyStorage.size() == 2 && modKeyStorage[0].asString() == "iso_18045_moderate" && modKeyStorage[1].asString() == "iso_18045_high")

    val ehic = configs.getValue(EHIC_VCT)
    check(ehic.format == EHIC_SD_JWT_TYP)
    check(ehic.vct == EHIC_VCT)
    check(ehic.docType == null)
    check("ES256" in ehic.credentialSigningAlgValuesSupported)
    check("jwk" in ehic.cryptographicBindingMethodsSupported)

    val metadataJson = MdlAndEhicIssuer.supportedCredentialConfigurationsJson()
    check(metadataJson[MDL_DOC_TYPE]["credential_signing_alg_values_supported"][0].isInt)
    check(metadataJson[MDL_DOC_TYPE]["credential_signing_alg_values_supported"][0].asInt() == -7)
    check(metadataJson[EHIC_VCT]["credential_signing_alg_values_supported"][0].asString() == "ES256")
}

internal data class SimpleH2Response(
    val status: Int,
    val headers: Map<String, String>,
    val body: ByteArray,
    val tlsProtocol: String,
    val alpn: String,
)

internal class SimpleH2Client(
    private val port: Int,
    rootCert: X509Certificate,
    private val authority: String = "attest.bg-open-wallet.test",
    private val sniHost: String = authority.substringBefore(':'),
) {
    private val sslContext: SSLContext = SSLContext.getInstance("TLSv1.3").apply {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("root", rootCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
        init(null, tmf.trustManagers, SecureRandom())
    }

    fun exchange(
        method: String,
        path: String,
        body: ByteArray = ByteArray(0),
        extraHeaders: List<Pair<String, String>> = emptyList(),
        customDataFrames: List<Pair<ByteArray, Boolean>>? = null,
    ): SimpleH2Response {
        val socket = sslContext.socketFactory.createSocket() as SSLSocket
        socket.use { tls ->
            tls.connect(InetSocketAddress("127.0.0.1", port), 3_000)
            tls.soTimeout = 5_000
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.sslParameters = tls.sslParameters.apply {
                serverNames = listOf(SNIHostName(sniHost))
                applicationProtocols = arrayOf("h2")
                endpointIdentificationAlgorithm = "HTTPS"
            }
            tls.startHandshake()
            val tlsProtocol = tls.session.protocol
            val alpn = tls.applicationProtocol

            val output = BufferedOutputStream(tls.getOutputStream())
            val input = BufferedInputStream(tls.getInputStream())
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(6).putShort(1).putInt(0).array())

            val headers = buildList {
                add(":method" to method)
                add(":scheme" to "https")
                add(":authority" to authority)
                add(":path" to path)
                addAll(extraHeaders)
            }
            val headerBlock = encodeNeverIndexed(headers)
            val endStreamOnHeaders = customDataFrames == null && body.isEmpty()
            writeFrame(output, 1, if (endStreamOnHeaders) 5 else 4, 1, headerBlock)
            if (customDataFrames != null) {
                for ((chunk, endStream) in customDataFrames) {
                    writeFrame(output, 0, if (endStream) 1 else 0, 1, chunk)
                }
            } else if (!endStreamOnHeaders) {
                var offset = 0
                while (offset < body.size) {
                    val count = minOf(16_384, body.size - offset)
                    val end = offset + count
                    writeFrame(output, 0, if (end == body.size) 1 else 0, 1, body.copyOfRange(offset, end))
                    offset = end
                }
            }
            output.flush()

            var status = -1
            val responseHeaders = linkedMapOf<String, String>()
            val responseBody = ByteArrayOutputStream()
            while (true) {
                val frame = readFrame(input)
                when (frame.type) {
                    4 -> {
                        if (frame.flags and 1 == 0) {
                            writeFrame(output, 4, 1, 0, ByteArray(0))
                            output.flush()
                        }
                    }
                    6 -> {
                        if (frame.flags and 1 == 0) {
                            writeFrame(output, 6, 1, 0, frame.payload)
                            output.flush()
                        }
                    }
                    8 -> { /* WINDOW_UPDATE */ }
                    1 -> {
                        val decoded = decodeNeverIndexed(frame.payload)
                        decoded.forEach { (name, value) ->
                            if (name == ":status") status = value.toInt()
                            else responseHeaders[name] = value
                        }
                        if (frame.flags and 1 != 0) break
                    }
                    0 -> {
                        responseBody.write(frame.payload)
                        if (frame.flags and 1 != 0) break
                    }
                    7 -> break
                }
            }
            return SimpleH2Response(status, responseHeaders, responseBody.toByteArray(), tlsProtocol, alpn)
        }
    }

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)

    private fun readFrame(input: BufferedInputStream): Frame {
        val header = input.readNBytes(9)
        if (header.size != 9) throw EOFException("truncated HTTP/2 frame header")
        val length = ((header[0].toInt() and 0xff) shl 16) or ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        val stream = ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff
        val payload = input.readNBytes(length)
        if (payload.size != length) throw EOFException("truncated HTTP/2 frame payload")
        return Frame(header[3].toInt() and 0xff, header[4].toInt() and 0xff, stream, payload)
    }

    private fun writeFrame(output: BufferedOutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        output.write(byteArrayOf((payload.size ushr 16).toByte(), (payload.size ushr 8).toByte(), payload.size.toByte(), type.toByte(), flags.toByte()))
        output.write(ByteBuffer.allocate(4).putInt(stream).array())
        output.write(payload)
    }

    private fun encodeNeverIndexed(headers: List<Pair<String, String>>): ByteArray {
        val out = ByteArrayOutputStream()
        headers.forEach { (name, value) ->
            out.write(0x10)
            writeString(out, name)
            writeString(out, value)
        }
        return out.toByteArray()
    }

    private fun writeString(out: ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII)
        var length = bytes.size
        if (length < 0x7f) {
            out.write(length)
        } else {
            out.write(0x7f)
            length -= 0x7f
            while (length >= 128) {
                out.write((length and 0x7f) or 0x80)
                length = length ushr 7
            }
            out.write(length)
        }
        out.write(bytes)
    }

    private fun decodeNeverIndexed(block: ByteArray): List<Pair<String, String>> {
        val buf = ByteBuffer.wrap(block)
        val result = mutableListOf<Pair<String, String>>()
        while (buf.hasRemaining()) {
            check((buf.get().toInt() and 0xff) == 0x10) { "expected literal-never-indexed header" }
            result += readString(buf) to readString(buf)
        }
        return result
    }

    private fun readString(buf: ByteBuffer): String {
        val first = buf.get().toInt() and 0xff
        var length = first and 0x7f
        if (length == 0x7f) {
            var shift = 0
            while (true) {
                val next = buf.get().toInt() and 0xff
                length += (next and 0x7f) shl shift
                if (next and 0x80 == 0) break
                shift += 7
            }
        }
        val bytes = ByteArray(length)
        buf.get(bytes)
        return bytes.toString(StandardCharsets.US_ASCII)
    }
}

internal fun buildAppDocumentSignerMaterial(now: Instant, runId: String): Pair<DocumentSignerMaterial, X509Certificate> {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activation = now.minusSeconds(3600)
    val teardown = now.plusSeconds(30L * 86400)
    val iacaKey = generateEcP256()
    val signerKey = generateEcP256()
    val trustProjectionKey = generateEcP256()
    val iacaName = X500Name("CN=BGOW PoA App Test IACA")
    val signerName = X500Name("CN=BGOW PoA App Test DS")
    val ext = JcaX509ExtensionUtils()

    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
            Date.from(activation.plusSeconds(90L * 86400)), iacaName, iacaKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(iacaKey.public))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val signer = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
            Date.from(activation.plusSeconds(60L * 86400)), signerName, signerKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(signerKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
            setNextUpdate(Date.from(now.plusSeconds(23 * 3600L)))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(iaca))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream(),
    ) as X509CRL

    val keyVersionId = deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, signerKey.public)
    val keyHistoryRow = JSON.createObjectNode()
        .put("activation_sequence", 1)
        .set("artifact_ids", JSON.createArrayNode().add("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"))
        .put("algorithm", "ES256")
        .put("certificate_der_sha256", sha256Hex(signer.encoded))
        .put("key_version_id", keyVersionId)
        .put("logical_key_id", CanonicalAttestationProfile.signerLogicalKeyId)
        .put("purpose", "PROOF_OF_AGE_MDOC_ISSUER_AUTH")
        .set("public_jwk", PublicJwk.fromKey(signerKey.public).node())
        .put("signing_not_after", teardown.toString())
        .put("signing_not_before", activation.toString())
        .put("spki_sha256", sha256Hex(signerKey.public.encoded))
        .put("state", "CURRENT")
        .put("valid_from", signer.notBefore.toInstant().toString())
        .put("valid_until", signer.notAfter.toInstant().toString())
    val projectionPayload = JSON.createObjectNode()
        .put("bootstrap_digest", "0".repeat(64))
        .put("final_teardown_publication", "NONE")
        .set("key_history", JSON.createArrayNode().add(keyHistoryRow))
        .put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", runId)
        .put("schema_version", 1)
        .set("trust_domains", JSON.createArrayNode())
    val projectionClaims = JSON.createObjectNode()
        .put("expires_at", teardown.toString())
        .put("issued_at", now.toString())
        .set("payload", projectionPayload)
        .put("payload_digest", sha256Hex(Jcs.encode(projectionPayload)))
        .put("previous_digest", "0".repeat(64))
        .put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", runId)
        .put("sequence", 1)
    val projection = Jose.sign(
        JSON.createObjectNode()
            .put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.trustProjectionKeyId, trustProjectionKey.public))
            .put("typ", CanonicalAttestationProfile.trustProjectionType),
        projectionClaims,
        trustProjectionKey,
    )
    return DocumentSignerMaterial(
        keyVersionId, teardown, signerKey, signer.encoded, iaca.encoded, crl.encoded,
        projection, trustProjectionKey.public, runId,
    ) to iaca
}

internal fun buildAppTlsMaterial(now: Instant, hostname: String = "attest.bg-open-wallet.test"): Pair<TlsServerMaterial, X509Certificate> {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = generateEcP256()
    val edgeKey = generateEcP256()
    val rootName = X500Name("CN=BGOW mDL/EHIC TLS Test Root")
    val edgeName = X500Name("CN=BGOW mDL/EHIC TLS Test Edge")
    val ext = JcaX509ExtensionUtils()
    val root = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(501), Date.from(now.minusSeconds(60)),
            Date.from(now.plusSeconds(31L * 86400)), rootName, rootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    val edge = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(502), Date.from(now.minusSeconds(30)),
            Date.from(now.plusSeconds(31L * 86400)), edgeName, edgeKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, hostname)))
            addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(edgeKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(root))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    return TlsServerMaterial(edgeKey, listOf(edge.encoded, root.encoded)) to root
}

private fun testMdlAndEhicHttp2EndpointsLoopback() {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val today = LocalDate.ofInstant(now, ZoneOffset.UTC)
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    val runId = B64.encodeToString(ByteArray(16) { (it + 33).toByte() })
    val (poaDocSigner, _) = buildAppDocumentSignerMaterial(now, runId)
    val (tlsMaterial, tlsRoot) = buildAppTlsMaterial(now)
    val tempDir = Files.createTempDirectory("bgow-mdl-ehic-h2-test")
    val statePath = tempDir.resolve("state.jcs")

    // Dedicated purpose-scoped mDL (with ISO 18013-5 DS EKU 1.0.18013.5.1.2) and EHIC signers (H-6)
    val mdlCerts = buildIssuerCertPair("Dedicated-mDL", now, ekuOid = MDL_DS_EKU_OID)
    val ehicCerts = buildIssuerCertPair("Dedicated-EHIC", now, ekuOid = null)
    val mdlSignerMaterial = ExtendedDocumentSignerMaterial(
        purpose = ExtendedSignerPurpose.MDL,
        keyPair = mdlCerts.leafKey,
        documentSignerDer = mdlCerts.leafCert.encoded,
        iacaDer = mdlCerts.rootCert.encoded,
        crlDer = mdlCerts.crl.encoded,
        teardown = poaDocSigner.teardown,
    )
    val ehicSignerMaterial = ExtendedDocumentSignerMaterial(
        purpose = ExtendedSignerPurpose.EHIC,
        keyPair = ehicCerts.leafKey,
        documentSignerDer = ehicCerts.leafCert.encoded,
        iacaDer = ehicCerts.rootCert.encoded,
        crlDer = ehicCerts.crl.encoded,
        teardown = poaDocSigner.teardown,
    )

    // Access token signer + Wallet Authority + admitted KA signer
    val accessTokenSignerKey = generateEcP256()
    val kaCerts = buildIssuerCertPair("Wallet-KA", now)
    val kaStatusUri = CanonicalAttestationProfile.kaStatusUriTemplate
        .replace("{run_id}", runId)
        .replace("{list_id}", "list-1")
    val kaStatusExpiry = poaDocSigner.teardown.plusSeconds(31L * 86400)

    // Authoritative server-side record provider (C-1: never trust caller-supplied records!)
    val authoritativeMdlRecord = MdlSourceRecord(
        familyName = "ПЕТРОВ",
        givenName = "ИВАН",
        birthDate = LocalDate.of(1988, 4, 21),
        issueDate = today.minusYears(1),
        expiryDate = today.plusYears(5),
        issuingCountry = "BG",
        issuingAuthority = "МВР / MVR",
        documentNumber = "285001122",
        drivingPrivileges = listOf(
            DrivingPrivilegeRecord("B", today.minusYears(5), today.plusYears(5), listOf("01.06")),
            DrivingPrivilegeRecord("Tkt", today.minusYears(1), today.plusYears(5)),
        ),
        unDistinguishingSign = "BG",
        portrait = SAMPLE_PORTRAIT,
    )
    val authoritativeEhicRecord = EhicSourceRecord(
        personalAdministrativeNumber = "BG-NHIF-8804210001",
        issuingCountry = "BG",
        issuingAuthorityName = "НЗОК / NHIF",
        issuingAuthorityId = "BG-NHIF",
        documentNumber = "80100009998887776655",
        dateOfIssuance = today.minusDays(30),
        dateOfExpiry = today.plusYears(1),
    )
    val recordProvider = object : AuthoritativeExtendedRecordProvider {
        override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? =
            if (subject == "bg-citizen-880421") authoritativeMdlRecord else null

        override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? =
            if (subject == "bg-citizen-880421") authoritativeEhicRecord else null
    }

    // H-6 negative check: reusing PoA documentSigner key for mDL MUST be rejected!
    val reusePoaKeyError = runCatching {
        AttestationApplication.start(
            AttestationConfiguration(
                runId = runId,
                clock = clock,
                teardown = poaDocSigner.teardown,
                grantSigner = generateEcP256().public,
                accessTokenSigner = accessTokenSignerKey.public,
                walletAuthority = kaCerts.rootCert.publicKey,
                statusEvidenceKey = generateEcP256().public,
                pidTerminalizationKey = generateEcP256().public,
                walletTerminalizationKey = generateEcP256().public,
                documentSigner = poaDocSigner,
                statePath = statePath,
                mdlSigner = ExtendedDocumentSignerMaterial(
                    purpose = ExtendedSignerPurpose.MDL,
                    keyPair = poaDocSigner.keyPair,
                    documentSignerDer = mdlCerts.leafCert.encoded,
                    iacaDer = mdlCerts.rootCert.encoded,
                    crlDer = mdlCerts.crl.encoded,
                    teardown = poaDocSigner.teardown,
                ),
            ),
            tlsMaterial,
        )
    }.exceptionOrNull()
    check(reusePoaKeyError is IllegalArgumentException) { "PoA signer key reuse for mDL must be rejected" }

    val config = AttestationConfiguration(
        runId = runId,
        clock = clock,
        teardown = poaDocSigner.teardown,
        grantSigner = generateEcP256().public,
        accessTokenSigner = accessTokenSignerKey.public,
        walletAuthority = kaCerts.rootCert.publicKey,
        statusEvidenceKey = generateEcP256().public,
        pidTerminalizationKey = generateEcP256().public,
        walletTerminalizationKey = generateEcP256().public,
        documentSigner = poaDocSigner,
        statePath = statePath,
        admittedKaSignerSpkiSha256 = setOf(sha256Hex(kaCerts.leafCert.publicKey.encoded)),
        statusLifecycle = fixtureExtendedWiaStatus(runId, kaStatusExpiry),
        upstreamStatusResolver = UpstreamStatusResolver { _, _, _, _ -> kaStatusExpiry },
        issuerNonceTokens = IssuerNonceTokens(generateEcP256()),
        minimumKeyAssurance = AttestationKeyAssurance.MODERATE,
        mdlSigner = mdlSignerMaterial,
        ehicSigner = ehicSignerMaterial,
        extendedRecordProvider = recordProvider,
    )

    try {
        AttestationApplication.start(config, tlsMaterial).use { app ->
            val client = SimpleH2Client(app.localPort, tlsRoot)
            var jtiSeq = 0
            fun nextJti(): String {
                val seq = ++jtiSeq
                val bytes = ByteArray(16)
                bytes[0] = (seq ushr 24).toByte()
                bytes[1] = (seq ushr 16).toByte()
                bytes[2] = (seq ushr 8).toByte()
                bytes[3] = seq.toByte()
                return B64.encodeToString(bytes)
            }

            val dpopKey = generateEcP256()
            val dpopJwk = PublicJwk.fromKey(dpopKey.public)
            val dpopJkt = dpopJwk.thumbprint()

            fun mintAccessToken(scope: String, subject: String = "bg-citizen-880421"): String = Jose.sign(
                JSON.createObjectNode()
                    .put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenSignerKey.public))
                    .put("typ", CanonicalAttestationProfile.accessTokenType),
                JSON.createObjectNode()
                    .set("aud", JSON.createArrayNode().add("SVC-ATTEST").add("SVC-PID"))
                    .set("cnf", JSON.createObjectNode().put("jkt", dpopJkt))
                    .put("epoch_id", "1")
                    .put("exp", now.plusSeconds(CanonicalAttestationProfile.accessTokenTtlSeconds).epochSecond)
                    .put("iat", now.epochSecond)
                    .put("iss", CanonicalAttestationProfile.pidIssuer)
                    .put("jti", nextJti())
                    .put("profile_id", CanonicalAttestationProfile.profileId)
                    .put("run_id", runId)
                    .put("scope", scope)
                    .put("sub", subject)
                    .put("wia_sha256", "a".repeat(64)),
                accessTokenSignerKey,
            )

            fun mintDpop(endpoint: String, accessToken: String, key: KeyPair = dpopKey): String = Jose.sign(
                JSON.createObjectNode()
                    .put("alg", "ES256")
                    .set("jwk", PublicJwk.fromKey(key.public).node())
                    .put("typ", "dpop+jwt"),
                JSON.createObjectNode()
                    .put("ath", sha256B64(accessToken))
                    .put("htm", "POST")
                    .put("htu", endpoint)
                    .put("iat", now.epochSecond)
                    .put("jti", nextJti()),
                key,
            )

            fun fetchNonce(): String = app.service.extendedNonce(app.extendedIssuerIdentifier, null)

            fun mintProofJwt(
                holderKeyPair: KeyPair,
                nonce: String,
                assurance: String = "iso_18045_moderate",
                kaSignerPair: KeyPair = kaCerts.leafKey,
                kaSignerCert: X509Certificate = kaCerts.leafCert,
            ): String {
                val holderJwk = PublicJwk.fromKey(holderKeyPair.public)
                val ka = Jose.sign(
                    JSON.createObjectNode()
                        .put("alg", "ES256")
                        .put("typ", CanonicalAttestationProfile.kaType)
                        .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(kaSignerCert.encoded))),
                    JSON.createObjectNode()
                        .set("attested_keys", JSON.createArrayNode().add(holderJwk.node()))
                        .put("certification", CanonicalAttestationProfile.kaCertificationUri)
                        .put("exp", now.plusSeconds(600).epochSecond)
                        .put("iat", now.epochSecond)
                        .set("key_storage", JSON.createArrayNode().add(assurance))
                        .set(
                            "key_storage_status",
                            JSON.createObjectNode()
                                .put("exp", kaStatusExpiry.epochSecond)
                                .set(
                                    "status",
                                    JSON.createObjectNode().set(
                                        "status_list",
                                        JSON.createObjectNode().put("idx", 11).put("uri", kaStatusUri),
                                    ),
                                ),
                        )
                        .put("nonce", nonce)
                        .set("user_authentication", JSON.createArrayNode().add(assurance)),
                    kaSignerPair,
                )
                return Jose.sign(
                    JSON.createObjectNode()
                        .put("alg", "ES256")
                        .set("jwk", holderJwk.node())
                        .put("key_attestation", ka)
                        .put("typ", CanonicalAttestationProfile.proofType),
                    JSON.createObjectNode()
                        .put("aud", CanonicalAttestationProfile.issuer)
                        .put("iat", now.epochSecond)
                        .put("nonce", nonce),
                    holderKeyPair,
                )
            }

            fun buildProofRequestBody(configId: String, proofJwt: String): ByteArray = Jcs.encode(
                JSON.createObjectNode()
                    .put("credential_configuration_id", configId)
                    .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proofJwt))),
            )

            // 1. Existing /.well-known/openid-credential-issuer remains 100% untouched
            val baseMeta = client.exchange("GET", "/.well-known/openid-credential-issuer")
            check(baseMeta.status == 200 && baseMeta.tlsProtocol == "TLSv1.3" && baseMeta.alpn == "h2")
            val baseConfigs = JSON.readTree(baseMeta.body)["credential_configurations_supported"]
            check(baseConfigs.propertyNames().toSet() == setOf(CanonicalAttestationProfile.configurationId))

            // 2. GET /openid4vci/{runId}/extended-credential-configurations
            val extMeta = client.exchange("GET", "/openid4vci/$runId/extended-credential-configurations")
            check(extMeta.status == 200)
            val supported = JSON.readTree(extMeta.body)["credential_configurations_supported"]
            check(supported.has(MDL_DOC_TYPE) && supported.has(EHIC_VCT))
            check(supported[MDL_DOC_TYPE]["credential_signing_alg_values_supported"][0].asInt() == -7)

            // 3. POST /openid4vci/{runId}/mdl-credential with full OpenID4VCI auth (DPoP + access token + c_nonce + PoP + KA)
            val mdlEndpoint = "${CanonicalAttestationProfile.issuer}/openid4vci/$runId/mdl-credential"
            val mdlToken = mintAccessToken(MDL_DOC_TYPE)
            val mdlDpop = mintDpop(mdlEndpoint, mdlToken)
            val mdlNonce = fetchNonce()
            val mdlHolderKp = generateEcP256()
            val mdlHolderJwk = PublicJwk.fromKey(mdlHolderKp.public)
            val mdlBody = buildProofRequestBody(MDL_DOC_TYPE, mintProofJwt(mdlHolderKp, mdlNonce))
            val mdlRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = mdlBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to mdlBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mdlDpop,
                ),
            )
            check(mdlRes.status == 200) { "mDL HTTP/2 issuance failed: ${mdlRes.status} ${String(mdlRes.body)}" }
            val mdlRespJson = JSON.readTree(mdlRes.body)
            check(mdlRespJson["format"].asString() == "mso_mdoc")
            check(mdlRespJson["doctype"].asString() == MDL_DOC_TYPE)
            val verifiedMdl = MdlAndEhicIssuer.verifyMdlMdoc(
                ExactBytes(decodeBase64Url(mdlRespJson["credential"].asString())),
                mdlCerts.rootCert,
                now.plusSeconds(30),
            )
            check(verifiedMdl.holderDeviceKey == mdlHolderJwk)
            check(verifiedMdl.claims["family_name"] == "ПЕТРОВ")
            check(verifiedMdl.claims["document_number"] == "285001122")
            check((verifiedMdl.claims["portrait"] as ByteArray).contentEquals(SAMPLE_PORTRAIT))

            // 4. POST /openid4vci/{runId}/ehic-credential with full OpenID4VCI auth
            val ehicEndpoint = "${CanonicalAttestationProfile.issuer}/openid4vci/$runId/ehic-credential"
            val ehicToken = mintAccessToken(EHIC_VCT)
            val ehicDpop = mintDpop(ehicEndpoint, ehicToken)
            val ehicNonce = fetchNonce()
            val ehicHolderKp = generateEcP256()
            val ehicHolderJwk = PublicJwk.fromKey(ehicHolderKp.public)
            val ehicBody = buildProofRequestBody(EHIC_VCT, mintProofJwt(ehicHolderKp, ehicNonce))
            val ehicRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/ehic-credential",
                body = ehicBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to ehicBody.size.toString(),
                    "authorization" to "DPoP $ehicToken",
                    "dpop" to ehicDpop,
                ),
            )
            check(ehicRes.status == 200) { "EHIC HTTP/2 issuance failed: ${ehicRes.status} ${String(ehicRes.body)}" }
            val ehicRespJson = JSON.readTree(ehicRes.body)
            val verifiedEhic = MdlAndEhicIssuer.verifyEhicSdJwt(
                ehicRespJson["credential"].asString(),
                ehicCerts.rootCert,
                now.plusSeconds(30),
            )
            check(verifiedEhic.holderDeviceKey == ehicHolderJwk)
            check(verifiedEhic.disclosedClaims["personal_administrative_number"] == "BG-NHIF-8804210001")
            check(verifiedEhic.disclosedClaims["document_number"] == "80100009998887776655")

            // 5. Negative security regression tests (C-1, H-6, L-1)
            // 5a. C-1: `Authorization: Bearer x` MUST be REJECTED with 401!
            val bearerRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = mdlBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to mdlBody.size.toString(),
                    "authorization" to "Bearer x",
                ),
            )
            check(bearerRes.status == 401) { "Authorization: Bearer x must be rejected with 401, got ${bearerRes.status}" }

            // 5b. C-1: Caller-injected `mdl_record` / `ehic_record` MUST be REJECTED with 400!
            val injectedMdlBody = Jcs.encode(
                JSON.createObjectNode()
                    .put("credential_configuration_id", MDL_DOC_TYPE)
                    .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(mintProofJwt(generateEcP256(), fetchNonce()))))
                    .set("mdl_record", JSON.createObjectNode().put("family_name", "FORGED")),
            )
            val injectedMdlRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = injectedMdlBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to injectedMdlBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
            )
            check(injectedMdlRes.status == 400) { "Caller-injected mdl_record must be rejected with 400, got ${injectedMdlRes.status}" }

            // 5c. C-1: Replayed DPoP proof MUST be REJECTED with 401!
            val replayDpopBody = buildProofRequestBody(MDL_DOC_TYPE, mintProofJwt(generateEcP256(), fetchNonce()))
            val replayDpopRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = replayDpopBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to replayDpopBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mdlDpop,
                ),
            )
            check(replayDpopRes.status == 401) { "Replayed DPoP must be rejected with 401, got ${replayDpopRes.status}" }

            // 5d. C-1: Replayed c_nonce MUST be REJECTED with 400!
            val replayNonceBody = buildProofRequestBody(MDL_DOC_TYPE, mintProofJwt(generateEcP256(), mdlNonce))
            val replayNonceRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = replayNonceBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to replayNonceBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
            )
            check(replayNonceRes.status == 400) { "Replayed c_nonce must be rejected with 400, got ${replayNonceRes.status}" }

            // 5e. C-1: Wrong token scope (mDL token presented on EHIC endpoint) -> 401!
            val wrongScopeBody = buildProofRequestBody(EHIC_VCT, mintProofJwt(generateEcP256(), fetchNonce()))
            val wrongScopeRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/ehic-credential",
                body = wrongScopeBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to wrongScopeBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(ehicEndpoint, mdlToken),
                ),
            )
            check(wrongScopeRes.status == 401) { "Wrong scope token must be rejected with 401, got ${wrongScopeRes.status}" }

            // 5f. C-1: Insufficient KA assurance (`iso_18045_basic` when MODERATE required) -> 400!
            val lowAssuranceBody = buildProofRequestBody(
                MDL_DOC_TYPE,
                mintProofJwt(generateEcP256(), fetchNonce(), assurance = "iso_18045_basic"),
            )
            val lowAssuranceRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = lowAssuranceBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to lowAssuranceBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
            )
            check(lowAssuranceRes.status == 400) { "Insufficient KA assurance must be rejected with 400, got ${lowAssuranceRes.status}" }

            // 5g. C-1: Unadmitted / rogue KA signer -> 400!
            val rogueKa = buildIssuerCertPair("Rogue-KA", now)
            val rogueKaBody = buildProofRequestBody(
                MDL_DOC_TYPE,
                mintProofJwt(generateEcP256(), fetchNonce(), kaSignerPair = rogueKa.leafKey, kaSignerCert = rogueKa.leafCert),
            )
            val rogueKaRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = rogueKaBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to rogueKaBody.size.toString(),
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
            )
            check(rogueKaRes.status == 400) { "Rogue KA signer must be rejected with 400, got ${rogueKaRes.status}" }

            // 5h. L-1: Empty non-terminal DATA frame MUST be REJECTED with 400!
            val emptyFrameRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
                customDataFrames = listOf(
                    ByteArray(0) to false,
                    "{}".toByteArray(StandardCharsets.UTF_8) to true,
                ),
            )
            check(emptyFrameRes.status == 400) { "Empty non-terminal DATA frame must be rejected with 400, got ${emptyFrameRes.status}" }

            // 5i. L-1: More than 16 DATA frames MUST be REJECTED with 400!
            val tooManyFrames = List(17) { idx ->
                byteArrayOf(' '.code.toByte()) to (idx == 16)
            }
            val manyFramesRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "authorization" to "DPoP $mdlToken",
                    "dpop" to mintDpop(mdlEndpoint, mdlToken),
                ),
                customDataFrames = tooManyFrames,
            )
            check(manyFramesRes.status == 400) { ">16 DATA frames must be rejected with 400, got ${manyFramesRes.status}" }

            // 5j. Missing Authorization header -> 401
            val noAuthRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = mdlBody,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to mdlBody.size.toString(),
                ),
            )
            check(noAuthRes.status == 401) { "Missing Authorization must be rejected with 401, got ${noAuthRes.status}" }
        }

        // H-6: Revoked dedicated mDL signer on CRL fails validation with SIGNER_UNAVAILABLE!
        val revokedMdlCerts = buildIssuerCertPair("Revoked-mDL", now, ekuOid = MDL_DS_EKU_OID, revokeLeaf = true)
        val revokedMaterial = ExtendedDocumentSignerMaterial(
            purpose = ExtendedSignerPurpose.MDL,
            keyPair = revokedMdlCerts.leafKey,
            documentSignerDer = revokedMdlCerts.leafCert.encoded,
            iacaDer = revokedMdlCerts.rootCert.encoded,
            crlDer = revokedMdlCerts.crl.encoded,
            teardown = poaDocSigner.teardown,
        )
        expectProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) {
            revokedMaterial.validateAt(now)
        }
        // H-6: Post-teardown signing fails with EXPIRED!
        expectProtocolFailure(FailureReason.EXPIRED) {
            mdlSignerMaterial.validateAt(poaDocSigner.teardown.plusSeconds(1))
        }
    } finally {
        Files.walk(tempDir).sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }
}
