package bg.openwallet.attestationprovider

import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORObject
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

private data class SimpleH2Response(
    val status: Int,
    val headers: Map<String, String>,
    val body: ByteArray,
    val tlsProtocol: String,
    val alpn: String,
)

private class SimpleH2Client(private val port: Int, rootCert: X509Certificate) {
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
    ): SimpleH2Response {
        val socket = sslContext.socketFactory.createSocket() as SSLSocket
        socket.use { tls ->
            tls.connect(InetSocketAddress("127.0.0.1", port), 3_000)
            tls.soTimeout = 5_000
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.sslParameters = tls.sslParameters.apply {
                serverNames = listOf(SNIHostName("attest.bg-open-wallet.test"))
                applicationProtocols = arrayOf("h2")
                endpointIdentificationAlgorithm = "HTTPS"
            }
            tls.startHandshake()
            val tlsProtocol = tls.session.protocol
            val alpn = tls.applicationProtocol

            val output = BufferedOutputStream(tls.getOutputStream())
            val input = BufferedInputStream(tls.getInputStream())
            // Client preface + SETTINGS(HEADER_TABLE_SIZE=0)
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(6).putShort(1).putInt(0).array())

            val headers = buildList {
                add(":method" to method)
                add(":scheme" to "https")
                add(":authority" to "attest.bg-open-wallet.test")
                add(":path" to path)
                addAll(extraHeaders)
            }
            val headerBlock = encodeNeverIndexed(headers)
            val endStreamOnHeaders = body.isEmpty()
            writeFrame(output, 1, if (endStreamOnHeaders) 5 else 4, 1, headerBlock)
            if (!endStreamOnHeaders) {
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

private fun buildAppDocumentSignerMaterial(now: Instant, runId: String): Pair<DocumentSignerMaterial, X509Certificate> {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activation = now.minusSeconds(3600)
    val teardown = now.plusSeconds(30L * 86400)
    val iacaKey = generateEcP256()
    val signerKey = generateEcP256()
    val trustProjectionKey = generateEcP256()
    val iacaName = X500Name("CN=BGOW mDL/EHIC App Test IACA")
    val signerName = X500Name("CN=BGOW mDL/EHIC App Test DS")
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

private fun buildAppTlsMaterial(now: Instant): Pair<TlsServerMaterial, X509Certificate> {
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
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, "attest.bg-open-wallet.test")))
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
    val (docSigner, iacaRoot) = buildAppDocumentSignerMaterial(now, runId)
    val (tlsMaterial, tlsRoot) = buildAppTlsMaterial(now)
    val tempDir = Files.createTempDirectory("bgow-mdl-ehic-h2-test")
    val statePath = tempDir.resolve("state.jcs")

    val config = AttestationConfiguration(
        runId = runId,
        clock = clock,
        teardown = docSigner.teardown,
        grantSigner = generateEcP256().public,
        accessTokenSigner = generateEcP256().public,
        walletAuthority = generateEcP256().public,
        statusEvidenceKey = generateEcP256().public,
        pidTerminalizationKey = generateEcP256().public,
        walletTerminalizationKey = generateEcP256().public,
        documentSigner = docSigner,
        statePath = statePath,
    )

    try {
        AttestationApplication.start(config, tlsMaterial).use { app ->
            val client = SimpleH2Client(app.localPort, tlsRoot)

            // 1. Existing /.well-known/openid-credential-issuer remains 100% untouched
            val baseMeta = client.exchange("GET", "/.well-known/openid-credential-issuer")
            check(baseMeta.status == 200 && baseMeta.tlsProtocol == "TLSv1.3" && baseMeta.alpn == "h2")
            val baseMetaJson = JSON.readTree(baseMeta.body)
            val baseConfigs = baseMetaJson["credential_configurations_supported"]
            check(baseConfigs.propertyNames().toSet() == setOf(CanonicalAttestationProfile.configurationId))

            // 2. GET /openid4vci/{runId}/extended-credential-configurations
            val extMeta = client.exchange("GET", "/openid4vci/$runId/extended-credential-configurations")
            check(extMeta.status == 200 && extMeta.tlsProtocol == "TLSv1.3" && extMeta.alpn == "h2")
            val extMetaJson = JSON.readTree(extMeta.body)
            check(extMetaJson["credential_issuer"].asString() == CanonicalAttestationProfile.issuer)
            val supported = extMetaJson["credential_configurations_supported"]
            check(supported.has(MDL_DOC_TYPE) && supported.has(EHIC_VCT))
            check(supported[MDL_DOC_TYPE]["format"].asString() == "mso_mdoc")
            check(supported[EHIC_VCT]["format"].asString() == EHIC_SD_JWT_TYP)

            // 3. POST /openid4vci/{runId}/mdl-credential (Bearer auth)
            val mdlHolderKey = PublicJwk.fromKey(generateEcP256().public)
            val mdlRequestJson = JSON.createObjectNode().apply {
                set("holder_public_key", mdlHolderKey.node())
                set(
                    "mdl_record",
                    JSON.createObjectNode()
                        .put("family_name", "ПЕТРОВ")
                        .put("given_name", "ИВАН")
                        .put("birth_date", "1988-04-21")
                        .put("issue_date", today.minusYears(1).toString())
                        .put("expiry_date", today.plusYears(5).toString())
                        .put("issuing_country", "BG")
                        .put("issuing_authority", "МВР / MVR")
                        .put("document_number", "285001122")
                        .put("un_distinguishing_sign", "BG")
                        .set(
                            "driving_privileges",
                            JSON.createArrayNode()
                                .add(
                                    JSON.createObjectNode()
                                        .put("vehicle_category_code", "B")
                                        .put("issue_date", today.minusYears(5).toString())
                                        .put("expiry_date", today.plusYears(5).toString())
                                        .set("codes", JSON.createArrayNode().add("01.06")),
                                )
                                .add(
                                    JSON.createObjectNode()
                                        .put("vehicle_category_code", "Tkt")
                                        .put("issue_date", today.minusYears(1).toString())
                                        .put("expiry_date", today.plusYears(5).toString()),
                                ),
                        ),
                )
            }
            val mdlPayloadBytes = Jcs.encode(mdlRequestJson)
            val mdlRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/mdl-credential",
                body = mdlPayloadBytes,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to mdlPayloadBytes.size.toString(),
                    "authorization" to "Bearer mdl-access-token-1",
                ),
            )
            check(mdlRes.status == 200) { "mDL HTTP/2 issuance failed: ${mdlRes.status} ${String(mdlRes.body)}" }
            check(mdlRes.tlsProtocol == "TLSv1.3" && mdlRes.alpn == "h2")
            val mdlRespJson = JSON.readTree(mdlRes.body)
            check(mdlRespJson["format"].asString() == "mso_mdoc")
            check(mdlRespJson["doctype"].asString() == MDL_DOC_TYPE)
            val mdlCredB64 = mdlRespJson["credential"].asString()
            val mdlStatusIdx = mdlRespJson["status"]["idx"].asInt()
            val mdlStatusUri = mdlRespJson["status"]["uri"].asString()
            check(mdlStatusUri.contains("/$runId/"))
            val verifiedMdl = MdlAndEhicIssuer.verifyMdlMdoc(ExactBytes(decodeBase64Url(mdlCredB64)), iacaRoot, now.plusSeconds(30))
            check(verifiedMdl.docType == MDL_DOC_TYPE)
            check(verifiedMdl.holderDeviceKey == mdlHolderKey)
            check(verifiedMdl.statusIndex == mdlStatusIdx && verifiedMdl.statusUri == mdlStatusUri)
            check(verifiedMdl.claims["family_name"] == "ПЕТРОВ")
            check(verifiedMdl.claims["document_number"] == "285001122")

            // 4. POST /openid4vci/{runId}/ehic-credential (DPoP auth)
            val ehicHolderKey = PublicJwk.fromKey(generateEcP256().public)
            val ehicRequestJson = JSON.createObjectNode().apply {
                set("holder_public_key", ehicHolderKey.node())
                set(
                    "ehic_record",
                    JSON.createObjectNode()
                        .put("personal_administrative_number", "BG-NHIF-8804210001")
                        .put("issuing_country", "BG")
                        .put("issuing_authority_name", "НЗОК / NHIF")
                        .put("issuing_authority_id", "BG-NHIF")
                        .put("document_number", "80100009998887776655")
                        .put("date_of_issuance", today.minusDays(30).toString())
                        .put("date_of_expiry", today.plusYears(1).toString()),
                )
            }
            val ehicPayloadBytes = Jcs.encode(ehicRequestJson)
            val ehicRes = client.exchange(
                method = "POST",
                path = "/openid4vci/$runId/ehic-credential",
                body = ehicPayloadBytes,
                extraHeaders = listOf(
                    "content-type" to "application/json",
                    "content-length" to ehicPayloadBytes.size.toString(),
                    "authorization" to "DPoP ehic-access-token-1",
                    "dpop" to "dpop-proof-token-1",
                ),
            )
            check(ehicRes.status == 200) { "EHIC HTTP/2 issuance failed: ${ehicRes.status} ${String(ehicRes.body)}" }
            check(ehicRes.tlsProtocol == "TLSv1.3" && ehicRes.alpn == "h2")
            val ehicRespJson = JSON.readTree(ehicRes.body)
            check(ehicRespJson["format"].asString() == EHIC_SD_JWT_TYP)
            check(ehicRespJson["vct"].asString() == EHIC_VCT)
            val ehicSdJwt = ehicRespJson["credential"].asString()
            val ehicStatusIdx = ehicRespJson["status"]["idx"].asInt()
            val ehicStatusUri = ehicRespJson["status"]["uri"].asString()
            check(ehicStatusUri.contains("/$runId/"))
            val verifiedEhic = MdlAndEhicIssuer.verifyEhicSdJwt(ehicSdJwt, iacaRoot, now.plusSeconds(30))
            check(verifiedEhic.vct == EHIC_VCT)
            check(verifiedEhic.holderDeviceKey == ehicHolderKey)
            check(verifiedEhic.statusIndex == ehicStatusIdx && verifiedEhic.statusUri == ehicStatusUri)
            check(verifiedEhic.disclosedClaims["personal_administrative_number"] == "BG-NHIF-8804210001")
            check(verifiedEhic.disclosedClaims["document_number"] == "80100009998887776655")

            // 5. Negative HTTP 400 / 401 tests over real HTTP/2
            fun postJson(path: String, bytes: ByteArray, auth: String? = "Bearer token"): SimpleH2Response {
                val headers = buildList {
                    add("content-type" to "application/json")
                    add("content-length" to bytes.size.toString())
                    if (auth != null) add("authorization" to auth)
                }
                return client.exchange("POST", path, bytes, headers)
            }

            // 5a. Malformed JSON -> 400
            val malformedRes = postJson("/openid4vci/$runId/mdl-credential", "{not-valid-json".toByteArray(StandardCharsets.UTF_8))
            check(malformedRes.status == 400) { "expected 400 for malformed JSON, got ${malformedRes.status}" }

            // 5b. Invalid BG driving category -> 400
            val invalidCatJson = mdlRequestJson.deepCopy()
            (invalidCatJson["mdl_record"]["driving_privileges"][0] as tools.jackson.databind.node.ObjectNode)
                .put("vehicle_category_code", "Z9")
            val invalidCatRes = postJson("/openid4vci/$runId/mdl-credential", Jcs.encode(invalidCatJson))
            check(invalidCatRes.status == 400) { "expected 400 for invalid BG category, got ${invalidCatRes.status}" }

            // 5c. Off-curve JWK -> 400
            val offCurveJwk = JSON.createObjectNode()
                .put("kty", "EC")
                .put("crv", "P-256")
                .put("x", B64.encodeToString(ByteArray(32)))
                .put("y", B64.encodeToString(ByteArray(32)))
            val offCurveReq = ehicRequestJson.deepCopy().also { it.set("holder_public_key", offCurveJwk) }
            val offCurveRes = postJson("/openid4vci/$runId/ehic-credential", Jcs.encode(offCurveReq))
            check(offCurveRes.status == 400) { "expected 400 for off-curve JWK, got ${offCurveRes.status}" }

            // 5d. Missing required field -> 400
            val missingFieldReq = ehicRequestJson.deepCopy()
            (missingFieldReq["ehic_record"] as tools.jackson.databind.node.ObjectNode).remove("document_number")
            val missingFieldRes = postJson("/openid4vci/$runId/ehic-credential", Jcs.encode(missingFieldReq))
            check(missingFieldRes.status == 400) { "expected 400 for missing field, got ${missingFieldRes.status}" }

            // 5e. Wrong runId on all 3 endpoints -> 400
            val wrongRunId = B64.encodeToString(ByteArray(16) { 0x55 })
            check(client.exchange("GET", "/openid4vci/$wrongRunId/extended-credential-configurations").status == 400)
            check(postJson("/openid4vci/$wrongRunId/mdl-credential", mdlPayloadBytes).status == 400)
            check(postJson("/openid4vci/$wrongRunId/ehic-credential", ehicPayloadBytes).status == 400)

            // 5f. Missing Authorization header -> 401
            val noAuthRes = postJson("/openid4vci/$runId/mdl-credential", mdlPayloadBytes, auth = null)
            check(noAuthRes.status == 401) { "expected 401 for missing auth, got ${noAuthRes.status}" }
        }
    } finally {
        Files.walk(tempDir).sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }
}
