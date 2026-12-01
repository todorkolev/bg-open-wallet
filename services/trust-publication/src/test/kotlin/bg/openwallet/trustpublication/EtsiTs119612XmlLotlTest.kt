package bg.openwallet.trustpublication

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.SignatureMethod

private val XML_LOTL_TEST_NOW: Instant = Instant.parse("2026-12-01T12:00:00Z")
private val XML_SERIAL_SEQ = AtomicLong(5000L)

fun runEtsiTs119612XmlLotlTests() {
    testEuLotlAndTwoTierBgTslVerification()
    testXmlTslNegativeSecurityCases()
    testXmlLotlTls13FetchAndGuards()
    println("PROOF etsi-ts-119-612-xml-lotl 2-tier=EU-LOTL->BG-TSL xmldsig=RSA-SHA256,ECDSA-SHA256 xxe=hardened transport=tls1.3-16MiB")
}

private fun testEuLotlAndTwoTierBgTslVerification() {
    val now = XML_LOTL_TEST_NOW
    val issueTime = now.minus(Duration.ofHours(2))
    val nextUpdate = now.plus(Duration.ofDays(180))

    // 1. European Commission LOTL Root CA + Leaf Signer (RSA-2048)
    val ecRootPair = genRsaKeyPair(2048)
    val ecRootCert = issueXmlTestCert(
        subject = "CN=European Commission LOTL Root CA, C=EU",
        subjectKey = ecRootPair,
        issuerCert = null,
        issuerKey = ecRootPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
        isCa = true,
        sigAlg = "SHA256withRSA",
    )
    val ecSignerPair = genRsaKeyPair(2048)
    val ecSignerCert = issueXmlTestCert(
        subject = "CN=European Commission LOTL Signer, C=EU",
        subjectKey = ecSignerPair,
        issuerCert = ecRootCert,
        issuerKey = ecRootPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )

    // 2. Member State Scheme Operator certificates: BG (ECDSA P-256), DE (RSA-2048), IT (ECDSA P-256)
    val bgOpPair = genEcKeyPair("secp256r1")
    val bgOpCert = issueXmlTestCert(
        subject = "CN=Bulgarian Trusted List Operator 1, O=Communications Regulation Commission, C=BG",
        subjectKey = bgOpPair,
        issuerCert = null,
        issuerKey = bgOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = false,
        sigAlg = "SHA256withECDSA",
    )
    val deOpPair = genRsaKeyPair(2048)
    val deOpCert = issueXmlTestCert(
        subject = "CN=Bundesnetzagentur TSL Signer, C=DE",
        subjectKey = deOpPair,
        issuerCert = null,
        issuerKey = deOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )
    val itOpPair = genEcKeyPair("secp256r1")
    val itOpCert = issueXmlTestCert(
        subject = "CN=AgID Trusted List Signer, C=IT",
        subjectKey = itOpPair,
        issuerCert = null,
        issuerKey = itOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = false,
        sigAlg = "SHA256withECDSA",
    )

    // 3. Build & sign realistic EU LOTL XML with EU pivot pointer + BG (PDF & XML) + DE + IT pointers
    val euLotlDoc = XmlTslDocument(
        schemeInformation = XmlTslSchemeInformation(
            tslVersionIdentifier = 6,
            tslSequenceNumber = 398L,
            tslType = LoteListTypes.EU_LOTL,
            schemeOperatorNames = mapOf("en" to "European Commission", "bg" to "Европейска комисия"),
            schemeTerritory = "EU",
            listIssueDateTime = issueTime,
            nextUpdate = nextUpdate,
            pointersToOtherTsl = listOf(
                XmlTslPointer(
                    tslLocation = PUBLIC_EU_LOTL_URL,
                    schemeTerritory = "EU",
                    mimeType = ETSI_TSL_XML_MIME_TYPE,
                    tslType = LoteListTypes.EU_LOTL,
                    schemeOperatorNames = mapOf("en" to "European Commission"),
                    certificatesDer = listOf(ecSignerCert.encoded),
                ),
                XmlTslPointer(
                    tslLocation = "https://crc.bg/files/_en/TSL_BG.pdf",
                    schemeTerritory = "BG",
                    mimeType = "application/pdf",
                    tslType = LoteListTypes.MEMBER_STATE_LOTE,
                    schemeOperatorNames = mapOf(
                        "en" to "Communications Regulation Commission",
                        "bg" to "Комисия за регулиране на съобщенията",
                    ),
                    certificatesDer = listOf(bgOpCert.encoded),
                ),
                XmlTslPointer(
                    tslLocation = "https://crc.bg/files/_en/TSL_BG.xml",
                    schemeTerritory = "BG",
                    mimeType = ETSI_TSL_XML_MIME_TYPE,
                    tslType = LoteListTypes.MEMBER_STATE_LOTE,
                    schemeOperatorNames = mapOf(
                        "en" to "Communications Regulation Commission",
                        "bg" to "Комисия за регулиране на съобщенията",
                    ),
                    certificatesDer = listOf(bgOpCert.encoded),
                ),
                XmlTslPointer(
                    tslLocation = "https://tl.bundesnetzagentur.de/TL-DE.xml",
                    schemeTerritory = "DE",
                    mimeType = ETSI_TSL_XML_MIME_TYPE,
                    tslType = LoteListTypes.MEMBER_STATE_LOTE,
                    schemeOperatorNames = mapOf("en" to "Federal Network Agency"),
                    certificatesDer = listOf(deOpCert.encoded),
                ),
                XmlTslPointer(
                    tslLocation = "https://eidas.agid.gov.it/TL/TSL-IT.xml",
                    schemeTerritory = "IT",
                    mimeType = ETSI_TSL_XML_MIME_TYPE,
                    tslType = LoteListTypes.MEMBER_STATE_LOTE,
                    schemeOperatorNames = mapOf("en" to "Agenzia per l'Italia Digitale"),
                    certificatesDer = listOf(itOpCert.encoded),
                ),
            ),
        ),
    )

    val signedEuLotlBytes = EtsiTs119612XmlLotl.signXmlTsl(
        document = euLotlDoc,
        signerKey = ecSignerPair.private,
        signerCertChain = listOf(ecSignerCert, ecRootCert),
        signatureMethodUri = SignatureMethod.RSA_SHA256,
        digestMethodUri = DigestMethod.SHA256,
    )

    // Verify EU LOTL both against exact pinned signer leaf AND against pinned EC Root CA
    val verifiedByPin = EtsiTs119612XmlLotl.verifyXmlTsl(
        xmlBytes = signedEuLotlBytes,
        pinnedSigningCertificates = listOf(ecSignerCert),
        now = now,
    )
    val verifiedByCa = EtsiTs119612XmlLotl.verifyXmlTsl(
        xmlBytes = signedEuLotlBytes,
        pinnedSigningCertificates = listOf(ecRootCert),
        now = now,
    )
    check(verifiedByPin.document == verifiedByCa.document)
    check(verifiedByPin.signatureAlgorithmUri == SignatureMethod.RSA_SHA256)
    check(verifiedByPin.signerCertificate.encoded.contentEquals(ecSignerCert.encoded))
    check(verifiedByPin.sha256DigestHex == sha256Hex(signedEuLotlBytes))

    val lotlScheme = verifiedByPin.document.schemeInformation
    check(lotlScheme.tslVersionIdentifier == 6)
    check(lotlScheme.tslSequenceNumber == 398L)
    check(lotlScheme.tslType == LoteListTypes.EU_LOTL)
    check(lotlScheme.schemeTerritory == "EU")
    check(lotlScheme.primaryOperatorName() == "European Commission")
    check(lotlScheme.schemeOperatorNames["bg"] == "Европейска комисия")
    check(lotlScheme.pointersToOtherTsl.size == 5)
    check(lotlScheme.euLotlPivotPointers().single().tslLocation == PUBLIC_EU_LOTL_URL)
    check(lotlScheme.pointersForTerritory("BG").size == 2)

    val bgXmlPointer = requireNotNull(lotlScheme.xmlPointerForTerritory("BG")) { "missing BG XML pointer" }
    check(bgXmlPointer.tslLocation == "https://crc.bg/files/_en/TSL_BG.xml")
    check(bgXmlPointer.isXmlTsl())
    check(bgXmlPointer.certificates().single().encoded.contentEquals(bgOpCert.encoded))
    check(requireNotNull(lotlScheme.xmlPointerForTerritory("DE")).tslLocation == "https://tl.bundesnetzagentur.de/TL-DE.xml")
    check(requireNotNull(lotlScheme.xmlPointerForTerritory("IT")).tslLocation == "https://eidas.agid.gov.it/TL/TSL-IT.xml")

    // 4. Tier 2: Build & sign BG Member State TSL with TSPs, then verify strictly using certs extracted from EU LOTL BG pointer
    val bgTspCaPair = genEcKeyPair("secp256r1")
    val bgTspCaCert = issueXmlTestCert(
        subject = "CN=Bulgaria National eIDAS QCA, O=Information Services AD, C=BG",
        subjectKey = bgTspCaPair,
        issuerCert = null,
        issuerKey = bgTspCaPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(730)),
        isCa = true,
        sigAlg = "SHA256withECDSA",
    )
    val bgPidServicePair = genEcKeyPair("secp256r1")
    val bgPidServiceCert = issueXmlTestCert(
        subject = "CN=BG National PID Issuance Service, O=Ministry of e-Governance, C=BG",
        subjectKey = bgPidServicePair,
        issuerCert = null,
        issuerKey = bgPidServicePair,
        notBefore = now.minus(Duration.ofDays(15)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
        sigAlg = "SHA256withECDSA",
    )

    val bgTslDoc = XmlTslDocument(
        schemeInformation = XmlTslSchemeInformation(
            tslVersionIdentifier = 6,
            tslSequenceNumber = 84L,
            tslType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeOperatorNames = mapOf(
                "en" to "Communications Regulation Commission",
                "bg" to "Комисия за регулиране на съобщенията",
            ),
            schemeTerritory = "BG",
            listIssueDateTime = issueTime,
            nextUpdate = now.plus(Duration.ofDays(90)),
        ),
        trustServiceProviders = listOf(
            XmlTrustServiceProvider(
                tspNames = mapOf("en" to "Information Services AD", "bg" to "Информационно обслужване АД"),
                tspTradeNames = mapOf("en" to "StampIT"),
                services = listOf(
                    XmlTspService(
                        serviceTypeIdentifier = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
                        serviceNames = mapOf("en" to "StampIT Qualified CA"),
                        serviceStatus = LoteServiceStatuses.GRANTED,
                        statusStartingTime = now.minus(Duration.ofDays(120)),
                        certificatesDer = listOf(bgTspCaCert.encoded),
                    ),
                ),
            ),
            XmlTrustServiceProvider(
                tspNames = mapOf("en" to "Ministry of e-Governance"),
                services = listOf(
                    XmlTspService(
                        serviceTypeIdentifier = LoteEntityServiceType.PID_PROVIDER.etsiUri,
                        serviceNames = mapOf("en" to "Bulgaria National PID Issuer"),
                        serviceStatus = LoteServiceStatuses.GRANTED,
                        statusStartingTime = now.minus(Duration.ofDays(10)),
                        certificatesDer = listOf(bgPidServiceCert.encoded),
                    ),
                ),
            ),
        ),
    )

    val signedBgTslBytes = EtsiTs119612XmlLotl.signXmlTsl(
        document = bgTslDoc,
        signerKey = bgOpPair.private,
        signerCertChain = listOf(bgOpCert),
        signatureMethodUri = SignatureMethod.ECDSA_SHA256,
        digestMethodUri = DigestMethod.SHA256,
    )

    // Cryptographic 2-tier handoff: pin strictly the cert(s) parsed from the verified EU LOTL's BG pointer!
    val verifiedBgTsl = EtsiTs119612XmlLotl.verifyXmlTsl(
        xmlBytes = signedBgTslBytes,
        pinnedSigningCertificates = bgXmlPointer.certificates(),
        now = now,
    )
    check(verifiedBgTsl.signatureAlgorithmUri == SignatureMethod.ECDSA_SHA256)
    check(verifiedBgTsl.document.schemeInformation.schemeTerritory == "BG")
    check(verifiedBgTsl.document.schemeInformation.tslSequenceNumber == 84L)
    check(verifiedBgTsl.document.trustServiceProviders.size == 2)
    val pidTsp = verifiedBgTsl.document.trustServiceProviders[1]
    check(pidTsp.primaryName() == "Ministry of e-Governance")
    val pidSvc = pidTsp.services.single()
    check(pidSvc.serviceTypeIdentifier == LoteEntityServiceType.PID_PROVIDER.etsiUri)
    check(pidSvc.isGranted())
    check(pidSvc.certificates().single().encoded.contentEquals(bgPidServiceCert.encoded))
}

private fun testXmlTslNegativeSecurityCases() {
    val now = XML_LOTL_TEST_NOW
    val issueTime = now.minus(Duration.ofHours(1))
    val nextUpdate = now.plus(Duration.ofDays(30))

    val trustedPair = genRsaKeyPair(2048)
    val trustedCert = issueXmlTestCert(
        subject = "CN=Trusted EU LOTL Signer, C=EU",
        subjectKey = trustedPair,
        issuerCert = null,
        issuerKey = trustedPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )
    val roguePair = genRsaKeyPair(2048)
    val rogueCert = issueXmlTestCert(
        subject = "CN=Untrusted Attacker Signer, C=XX",
        subjectKey = roguePair,
        issuerCert = null,
        issuerKey = roguePair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )
    val bgCert = issueXmlTestCert(
        subject = "CN=BG Operator, C=BG",
        subjectKey = genEcKeyPair("secp256r1"),
        issuerCert = null,
        issuerKey = trustedPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )

    val doc = XmlTslDocument(
        schemeInformation = XmlTslSchemeInformation(
            tslVersionIdentifier = 6,
            tslSequenceNumber = 400L,
            tslType = LoteListTypes.EU_LOTL,
            schemeOperatorNames = mapOf("en" to "European Commission"),
            schemeTerritory = "EU",
            listIssueDateTime = issueTime,
            nextUpdate = nextUpdate,
            pointersToOtherTsl = listOf(
                XmlTslPointer(
                    tslLocation = "https://crc.bg/files/_en/TSL_BG.xml",
                    schemeTerritory = "BG",
                    mimeType = ETSI_TSL_XML_MIME_TYPE,
                    tslType = LoteListTypes.MEMBER_STATE_LOTE,
                    certificatesDer = listOf(bgCert.encoded),
                ),
            ),
        ),
    )

    val unsignedXml = EtsiTs119612XmlLotl.buildXmlTsl(doc)
    val signedXml = EtsiTs119612XmlLotl.signXmlTsl(unsignedXml, trustedPair.private, listOf(trustedCert))
    val signedXmlText = String(signedXml, StandardCharsets.UTF_8)

    // 1. Tampered <TSLLocation> rejected
    val tamperedLocation = signedXmlText
        .replace("https://crc.bg/files/_en/TSL_BG.xml", "https://evil.example/TSL_BG.xml")
        .toByteArray(StandardCharsets.UTF_8)
    expectXmlRefusal(XmlTslRefusalReason.INVALID_SIGNATURE) {
        EtsiTs119612XmlLotl.verifyXmlTsl(tamperedLocation, listOf(trustedCert), now)
    }

    // 2. Tampered <SchemeTerritory> rejected
    val tamperedTerritory = signedXmlText
        .replace("<SchemeTerritory>BG</SchemeTerritory>", "<SchemeTerritory>DE</SchemeTerritory>")
        .toByteArray(StandardCharsets.UTF_8)
    expectXmlRefusal(XmlTslRefusalReason.INVALID_SIGNATURE) {
        EtsiTs119612XmlLotl.verifyXmlTsl(tamperedTerritory, listOf(trustedCert), now)
    }

    // 3. Untrusted signer cert rejected even when validly self-signed & embedded in ds:KeyInfo
    val rogueSignedXml = EtsiTs119612XmlLotl.signXmlTsl(unsignedXml, roguePair.private, listOf(rogueCert))
    expectXmlRefusal(XmlTslRefusalReason.UNTRUSTED_SIGNER) {
        EtsiTs119612XmlLotl.verifyXmlTsl(rogueSignedXml, listOf(trustedCert), now)
    }

    // 4. Empty pinnedSigningCertificates rejected fail-closed
    expectXmlRefusal(XmlTslRefusalReason.UNTRUSTED_SIGNER) {
        EtsiTs119612XmlLotl.verifyXmlTsl(signedXml, emptyList(), now)
    }

    // 5. Expired <NextUpdate> rejected by default, allowed only when allowExpiredForInspection = true
    expectXmlRefusal(XmlTslRefusalReason.EXPIRED_NEXT_UPDATE) {
        EtsiTs119612XmlLotl.verifyXmlTsl(signedXml, listOf(trustedCert), nextUpdate)
    }
    expectXmlRefusal(XmlTslRefusalReason.EXPIRED_NEXT_UPDATE) {
        EtsiTs119612XmlLotl.verifyXmlTsl(signedXml, listOf(trustedCert), nextUpdate.plusSeconds(60))
    }
    val inspectedExpired = EtsiTs119612XmlLotl.verifyXmlTsl(
        xmlBytes = signedXml,
        pinnedSigningCertificates = listOf(trustedCert),
        now = nextUpdate.plusSeconds(60),
        allowExpiredForInspection = true,
    )
    check(inspectedExpired.document.schemeInformation.tslSequenceNumber == 400L)

    // 6. XXE <!DOCTYPE> rejected before signature or schema processing
    val xxePayload = """<?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
        <TrustServiceStatusList xmlns="$ETSI_TSL_V2_NS">
            <SchemeInformation><TSLType>&xxe;</TSLType></SchemeInformation>
        </TrustServiceStatusList>
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)
    expectXmlRefusal(XmlTslRefusalReason.XXE_OR_DOCTYPE_REJECTED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(xxePayload, listOf(trustedCert), now)
    }
    expectXmlRefusal(XmlTslRefusalReason.XXE_OR_DOCTYPE_REJECTED) {
        EtsiTs119612XmlLotl.parseXmlTslUnverified(xxePayload)
    }

    // 7. Missing <ds:Signature> rejected
    expectXmlRefusal(XmlTslRefusalReason.MISSING_SIGNATURE) {
        EtsiTs119612XmlLotl.verifyXmlTsl(unsignedXml, listOf(trustedCert), now)
    }
}

private fun testXmlLotlTls13FetchAndGuards() {
    val now = XML_LOTL_TEST_NOW
    val serverPair = genEcKeyPair("secp256r1")
    val serverCert = issueXmlTestCert(
        subject = "CN=127.0.0.1",
        subjectKey = serverPair,
        issuerCert = null,
        issuerKey = serverPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(30)),
        isCa = false,
        sigAlg = "SHA256withECDSA",
        sanIp = "127.0.0.1",
    )
    val sslContext = buildXmlLoopbackSslContext(serverPair, serverCert)

    // Verify PUBLIC_EU_LOTL_URL constant matches official EC URL
    check(PUBLIC_EU_LOTL_URL == "https://ec.europa.eu/tools/lotl/eu-lotl.xml")

    val lotlPayload = "<TrustServiceStatusList xmlns=\"$ETSI_TSL_V2_NS\"/>".toByteArray(StandardCharsets.UTF_8)
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
        override fun configure(params: HttpsParameters) {
            val sslParams = sslContext.defaultSSLParameters
            sslParams.protocols = arrayOf("TLSv1.3")
            params.setSSLParameters(sslParams)
        }
    }
    server.createContext("/eu-lotl.xml") { exchange ->
        exchange.responseHeaders.add("Content-Type", ETSI_TSL_XML_MIME_TYPE)
        exchange.sendResponseHeaders(200, lotlPayload.size.toLong())
        exchange.responseBody.use { it.write(lotlPayload) }
    }
    server.createContext("/oversize.xml") { exchange ->
        val oversized = ByteArray(2048) { 'A'.code.toByte() }
        exchange.sendResponseHeaders(200, oversized.size.toLong())
        exchange.responseBody.use { it.write(oversized) }
    }
    server.start()
    try {
        val port = server.address.port
        val tls13Client = EtsiTs119612XmlLotl.createTls13HttpClient(sslContext)
        try {
            // Valid TLS 1.3 fetch
            val fetched = EtsiTs119612XmlLotl.fetchPublicEuLotl(
                client = tls13Client,
                uri = URI("https://127.0.0.1:$port/eu-lotl.xml"),
            )
            check(fetched.contentEquals(lotlPayload))

            // Plain HTTP rejected fail-closed
            expectXmlRefusal(XmlTslRefusalReason.INSECURE_TRANSPORT) {
                EtsiTs119612XmlLotl.fetchPublicEuLotl(
                    client = tls13Client,
                    uri = URI("http://127.0.0.1:$port/eu-lotl.xml"),
                )
            }

            // Oversize response rejected fail-closed
            expectXmlRefusal(XmlTslRefusalReason.RESPONSE_TOO_LARGE) {
                EtsiTs119612XmlLotl.fetchPublicEuLotl(
                    client = tls13Client,
                    uri = URI("https://127.0.0.1:$port/oversize.xml"),
                    maxResponseBytes = 1024,
                )
            }
        } finally {
            tls13Client.close()
        }

        // HttpClient allowing TLS 1.2 rejected before sending request
        val tls12Client = HttpClient.newBuilder()
            .sslContext(sslContext)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2", "TLSv1.3") })
            .build()
        try {
            expectXmlRefusal(XmlTslRefusalReason.INSECURE_TRANSPORT) {
                EtsiTs119612XmlLotl.fetchPublicEuLotl(
                    client = tls12Client,
                    uri = URI("https://127.0.0.1:$port/eu-lotl.xml"),
                )
            }
        } finally {
            tls12Client.close()
        }
    } finally {
        server.stop(0)
    }
}

private fun expectXmlRefusal(expected: XmlTslRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: XmlTslVerificationException) {
        check(failure.reason == expected) {
            "expected XmlTslRefusalReason.$expected, got ${failure.reason}: ${failure.message}"
        }
        return
    }
    error("expected XmlTslVerificationException($expected) but succeeded")
}

private fun genEcKeyPair(curve: String): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec(curve), SecureRandom())
    generateKeyPair()
}

private fun genRsaKeyPair(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").run {
    initialize(bits, SecureRandom())
    generateKeyPair()
}

private fun issueXmlTestCert(
    subject: String,
    subjectKey: KeyPair,
    issuerCert: X509Certificate?,
    issuerKey: KeyPair,
    notBefore: Instant,
    notAfter: Instant,
    isCa: Boolean,
    sigAlg: String,
    sanIp: String? = null,
): X509Certificate {
    val subjectName = X500Name(subject)
    val issuerName = issuerCert?.let { X500Name.getInstance(it.subjectX500Principal.encoded) } ?: subjectName
    val builder = JcaX509v3CertificateBuilder(
        issuerName,
        BigInteger.valueOf(XML_SERIAL_SEQ.incrementAndGet()),
        Date.from(notBefore),
        Date.from(notAfter),
        subjectName,
        subjectKey.public,
    )
    val extUtils = JcaX509ExtensionUtils()
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
    val keyUsage = if (isCa) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature
    builder.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage))
    builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(subjectKey.public))
    builder.addExtension(
        Extension.authorityKeyIdentifier,
        false,
        extUtils.createAuthorityKeyIdentifier(issuerCert?.publicKey ?: subjectKey.public),
    )
    if (sanIp != null) {
        builder.addExtension(
            Extension.subjectAlternativeName,
            false,
            GeneralNames(GeneralName(GeneralName.iPAddress, sanIp)),
        )
    }
    val signer = JcaContentSignerBuilder(sigAlg).build(issuerKey.private)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

private fun buildXmlLoopbackSslContext(keyPair: KeyPair, cert: X509Certificate): SSLContext {
    val password = "test-xml-lotl-tls".toCharArray()
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("server", keyPair.private, password, arrayOf(cert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(keyStore, password)
    }
    val trustStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setCertificateEntry("server", cert)
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(trustStore)
    }
    return SSLContext.getInstance("TLSv1.3").apply {
        init(kmf.keyManagers, tmf.trustManagers, SecureRandom())
    }
}
