package bg.openwallet.adapters.authenticsources

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsExchange
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.io.StringReader
import java.io.StringWriter
import java.math.BigDecimal
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMSignContext
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec
import javax.xml.crypto.dsig.spec.TransformParameterSpec
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource

private const val VALID_EGN = "8506151239"
private const val INVALID_EGN = "8506151238"
private const val OTHER_EGN = "7501020018"
private const val VALID_LNCH = "1234567893"
private const val DOC_NO = "645123456"
private const val T_NS = "http://tempuri.org/"
private const val WSA = "http://www.w3.org/2005/08/addressing"

/** `GetPersonalIdentityV3` container element as published, with a Cyrillic `о` (U+043E). */
private const val DL_CATEGORIES_CYRILLIC = "DLCategоries"

private fun assertTrue(condition: Boolean, message: () -> String = { "assertion failed" }) {
    if (!condition) throw AssertionError(message())
}

private fun assertEquals(expected: Any?, actual: Any?) {
    assertTrue(expected == actual) { "expected <$expected>, got <$actual>" }
}

private inline fun <reified T : Throwable> assertThrows(crossinline block: () -> Unit): T {
    try {
        block()
    } catch (ex: Throwable) {
        if (ex is T) return ex
        throw AssertionError("Expected ${T::class.java.simpleName}, got ${ex::class.java.simpleName}: ${ex.message}", ex)
    }
    throw AssertionError("Expected ${T::class.java.simpleName} to be thrown")
}

private fun regixCode(block: () -> Unit): String = assertThrows<RegiXException> { block() }.code

private data class TestPki(
    val caCert: X509Certificate,
    val serverSslContext: SSLContext,
    val clientMtlsSslContext: SSLContext,
    val clientNoCertSslContext: SSLContext,
    val signerCaCert: X509Certificate,
    val signerCaKey: PrivateKey,
    val signerKey: PrivateKey,
    val signerCert: X509Certificate,
    val rogueKey: PrivateKey,
    val rogueCert: X509Certificate,
)

private fun genEc(): KeyPair = KeyPairGenerator.getInstance("EC")
    .apply { initialize(ECGenParameterSpec("secp256r1")) }
    .generateKeyPair()

private fun issue(
    issuer: X500Name,
    issuerKey: PrivateKey,
    serial: Long,
    subject: X500Name,
    publicKey: PublicKey,
    ca: Boolean,
    keyUsage: Int,
    eku: KeyPurposeId? = null,
    san: GeneralNames? = null,
): X509Certificate {
    val now = Instant.now()
    val builder = JcaX509v3CertificateBuilder(
        issuer,
        BigInteger.valueOf(serial),
        Date.from(now.minus(Duration.ofHours(1))),
        Date.from(now.plus(Duration.ofDays(30))),
        subject,
        publicKey,
    )
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
    builder.addExtension(Extension.keyUsage, true, KeyUsage(keyUsage))
    if (eku != null) builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(eku))
    if (san != null) builder.addExtension(Extension.subjectAlternativeName, false, san)
    return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)))
}

private fun buildTestPki(): TestPki {
    val caKp = genEc()
    val caName = X500Name("CN=BGOW RegiX Test CA, O=MEU, C=BG")
    val caCert = issue(caName, caKp.private, 1, caName, caKp.public, true, KeyUsage.keyCertSign or KeyUsage.cRLSign)

    val serverKp = genEc()
    val serverCert = issue(
        caName, caKp.private, 2, X500Name("CN=localhost, O=RegiX Test, C=BG"), serverKp.public, false,
        KeyUsage.digitalSignature, KeyPurposeId.id_kp_serverAuth,
        GeneralNames(arrayOf(GeneralName(GeneralName.iPAddress, "127.0.0.1"), GeneralName(GeneralName.dNSName, "localhost"))),
    )
    val clientKp = genEc()
    val clientCert = issue(
        caName, caKp.private, 3, X500Name("CN=bg-open-wallet-regix-client, O=BGOW, C=BG"), clientKp.public, false,
        KeyUsage.digitalSignature, KeyPurposeId.id_kp_clientAuth,
    )

    // RegiX result-signing hierarchy (independent of the TLS CA).
    val signerCaKp = genEc()
    val signerCaName = X500Name("CN=RegiX Result Signing Test CA, O=IISDA, C=BG")
    val signerCaCert = issue(signerCaName, signerCaKp.private, 10, signerCaName, signerCaKp.public, true, KeyUsage.keyCertSign)
    val signerKp = genEc()
    val signerCert = issue(
        signerCaName, signerCaKp.private, 11, X500Name("CN=RegiX Result Signer, O=IISDA, C=BG"), signerKp.public, false,
        KeyUsage.digitalSignature or KeyUsage.nonRepudiation,
    )
    val rogueKp = genEc()
    val rogueName = X500Name("CN=RegiX Result Signer, O=Rogue, C=BG")
    val rogueCert = issue(rogueName, rogueKp.private, 12, rogueName, rogueKp.public, false, KeyUsage.digitalSignature)

    fun makeSslContext(keyPair: KeyPair?, certChain: Array<X509Certificate>?): SSLContext {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
        val keyManagers = if (keyPair != null && certChain != null) {
            val password = "changeit".toCharArray()
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry("identity", keyPair.private, password, certChain)
            }
            KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }.keyManagers
        } else {
            null
        }
        return SSLContext.getInstance("TLSv1.3").apply { init(keyManagers, tmf.trustManagers, null) }
    }

    return TestPki(
        caCert = caCert,
        serverSslContext = makeSslContext(serverKp, arrayOf(serverCert, caCert)),
        clientMtlsSslContext = makeSslContext(clientKp, arrayOf(clientCert, caCert)),
        clientNoCertSslContext = makeSslContext(null, null),
        signerCaCert = signerCaCert,
        signerCaKey = signerCaKp.private,
        signerKey = signerKp.private,
        signerCert = signerCert,
        rogueKey = rogueKp.private,
        rogueCert = rogueCert,
    )
}

private fun parseXml(xml: String): Document {
    val dbf = DocumentBuilderFactory.newInstance()
    dbf.isNamespaceAware = true
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    return dbf.newDocumentBuilder().parse(InputSource(StringReader(xml)))
}

private fun serialize(node: Node, omitDeclaration: Boolean): String {
    val transformer = TransformerFactory.newInstance().newTransformer()
    transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
    if (omitDeclaration) transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes")
    val writer = StringWriter()
    transformer.transform(DOMSource(node), StreamResult(writer))
    return writer.toString()
}

private fun childElements(parent: Element): List<Element> {
    val out = mutableListOf<Element>()
    var child = parent.firstChild
    while (child != null) {
        if (child is Element) out += child
        child = child.nextSibling
    }
    return out
}

/** Enveloping RegiX-style XMLDSig over `Data` (Reference `#<Data/@id>`), inserted before `HasError`. */
private fun signResultData(xml: String, key: PrivateKey, cert: X509Certificate): String {
    val doc = parseXml(xml)
    val data = doc.getElementsByTagNameNS(T_NS, "Data").item(0) as? Element ?: return xml
    data.setIdAttribute("id", true)
    var next: Node? = data.nextSibling
    while (next != null && next !is Element) next = next.nextSibling
    val fac = XMLSignatureFactory.getInstance("DOM")
    val noTransformParams: TransformParameterSpec? = null
    val noC14nParams: C14NMethodParameterSpec? = null
    val reference = fac.newReference(
        "#" + data.getAttribute("id"),
        fac.newDigestMethod(DigestMethod.SHA256, null),
        listOf(fac.newTransform(CanonicalizationMethod.EXCLUSIVE, noTransformParams)),
        null,
        null,
    )
    val signedInfo = fac.newSignedInfo(
        fac.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, noC14nParams),
        fac.newSignatureMethod(SignatureMethod.ECDSA_SHA256, null),
        listOf(reference),
    )
    val kif = fac.keyInfoFactory
    val keyInfo = kif.newKeyInfo(listOf(kif.newX509Data(listOf(cert))))
    val ctx = if (next != null) DOMSignContext(key, data.parentNode, next) else DOMSignContext(key, data.parentNode)
    fac.newXMLSignature(signedInfo, keyInfo).sign(ctx)
    return serialize(doc, omitDeclaration = false)
}

// --- WSDL/XSD-conformant registry fixtures (shapes from the info-regix.egov.bg sample responses) ---

private fun graoValidInner(ns: String? = RegiXAuthenticSourceAdapter.GRAO_VALID_PERSON_SEARCH.responseNamespace, extra: String = ""): String {
    val xmlns = if (ns == null) "" else " xmlns=\"$ns\""
    return "<ValidPersonResponse$xmlns><FirstName>ИВАН</FirstName><SurName>ГЕОРГИЕВ</SurName><FamilyName>ПЕТРОВ</FamilyName>" +
        "<BirthDate>1985-06-15</BirthDate>$extra</ValidPersonResponse>"
}

private fun personDataInner(egn: String = VALID_EGN): String =
    "<PersonDataResponse xmlns=\"http://egov.bg/RegiX/GRAO/NBD/PersonDataResponse\">" +
        "<PersonNames><FirstName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">ИВАН</FirstName>" +
        "<SurName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">ГЕОРГИЕВ</SurName>" +
        "<FamilyName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">ПЕТРОВ</FamilyName></PersonNames><Alias/>" +
        "<LatinNames><FirstName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">IVAN</FirstName>" +
        "<SurName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">GEORGIEV</SurName>" +
        "<FamilyName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">PETROV</FamilyName></LatinNames><ForeignNames/>" +
        "<Gender><GenderCode xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">1</GenderCode>" +
        "<GenderName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">Мъж</GenderName></Gender>" +
        "<EGN>$egn</EGN><BirthDate>1985-06-15</BirthDate><PlaceBirth>гр. София</PlaceBirth><BirthPlaceCode>68134</BirthPlaceCode>" +
        "<Nationality><NationalityCode xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">BG</NationalityCode>" +
        "<NationalityName xmlns=\"http://egov.bg/RegiX/GRAO/NBD\">България</NationalityName></Nationality>" +
        "</PersonDataResponse>"

private const val PERMANENT_ADDRESS_INNER =
    "<PermanentAddressResponse xmlns=\"http://egov.bg/RegiX/GRAO/PNA/PermanentAddressResponse\">" +
        "<DistrictCode>SF</DistrictCode><DistrictName>София град</DistrictName><MunicipalityCode>SF</MunicipalityCode>" +
        "<MunicipalityName>София град</MunicipalityName><SettlementCode>BG001</SettlementCode><SettlementName>София</SettlementName>" +
        "<CityAreaCode>SL</CityAreaCode><CityArea>Слатина</CityArea><LocationCode/><BuildingNumber>33</BuildingNumber>" +
        "<Entrance>A</Entrance><Floor>4</Floor><Apartment>23</Apartment><FromDate>2005-03-12</FromDate></PermanentAddressResponse>"

private fun mvrInner(
    returnCode: String = "0000",
    categoriesContainers: List<String> = listOf(DL_CATEGORIES_CYRILLIC),
    documentNumber: String = DOC_NO,
    egn: String = VALID_EGN,
): String = buildString {
    append("<PersonalIdentityInfoResponse xmlns=\"http://egov.bg/RegiX/MVR/BDS/PersonalIdentityInfoResponse\">")
    append("<ReturnInformations><ReturnCode>$returnCode</ReturnCode><Info>Успешна операция</Info></ReturnInformations>")
    append("<EGN>$egn</EGN>")
    append("<PersonNames><FirstName>ИВАН</FirstName><Surname>ГЕОРГИЕВ</Surname><FamilyName>ПЕТРОВ</FamilyName>")
    append("<FirstNameLatin>IVAN</FirstNameLatin><SurnameLatin>GEORGIEV</SurnameLatin><LastNameLatin>PETROV</LastNameLatin></PersonNames>")
    for (container in categoriesContainers) {
        append("<$container>")
        append("<DLCategory><Category>B</Category><DateCategory>2012-04-01</DateCategory>")
        append("<EndDateCategory>2032-03-10</EndDateCategory><Restrictions>01.01</Restrictions></DLCategory>")
        append("<DLCategory><Category>AM</Category><DateCategory>2012-04-01</DateCategory><EndDateCategory>2032-03-10</EndDateCategory></DLCategory>")
        append("</$container>")
    }
    append("<DLCommonRestrictions>78</DLCommonRestrictions>")
    append("<DocumentType>ЛИЧНА КАРТА</DocumentType><DocumentTypeLatin>IDENTITY CARD</DocumentTypeLatin>")
    append("<DocumentActualStatus>ВАЛИДЕН</DocumentActualStatus><ActualStatusDate>2022-03-10T10:15:00+02:00</ActualStatusDate>")
    append("<IdentityDocumentNumber>$documentNumber</IdentityDocumentNumber><IssueDate>2022-03-10T00:00:00+02:00</IssueDate>")
    append("<IssuerPlace>СОФИЯ</IssuerPlace><IssuerName>МВР София</IssuerName><ValidDate>2032-03-10T00:00:00+02:00</ValidDate>")
    append("<BirthDate>1985-06-15T00:00:00+02:00</BirthDate><GenderName>МЪЖ</GenderName>")
    append("</PersonalIdentityInfoResponse>")
}

private val NACID_INNER =
    "<AcademicRecognitionResponse xmlns=\"http://egov.bg/RegiX/NACID/PDVO/AcademicRecognitionResponse\">" +
        "<InternalAppNum>654321XX</InternalAppNum><InternalAppDate>2012-01-01</InternalAppDate>" +
        "<AcademicRecognitionStatus>признато</AcademicRecognitionStatus><FirstName>Лиляна</FirstName><MiddleName>Петкова</MiddleName>" +
        "<LastName>Димова</LastName><IdentificatorType>1</IdentificatorType><IdentificatorTypeName>ЕГН</IdentificatorTypeName>" +
        "<Identificator>$VALID_EGN</Identificator><RecognizedEduLevel>магистър</RecognizedEduLevel>" +
        "<UniversityOriginalName>Technische Universität München</UniversityOriginalName><CountryNameCyrillic>Германия</CountryNameCyrillic>" +
        "<CertificateNums><CertificateNum>1234</CertificateNum><CertificateNum>32323</CertificateNum><CertificateNum>332</CertificateNum></CertificateNums>" +
        "<RecognizedSpecialities><RecognizedSpecialityName>Информатика</RecognizedSpecialityName>" +
        "<RecognizedSpecialityName>Математика</RecognizedSpecialityName></RecognizedSpecialities></AcademicRecognitionResponse>"

private fun rdsoInner(studentId: String = VALID_EGN): String {
    val r = "http://egov.bg/RegiX/MOMN/RDSO"
    fun f(name: String, value: String) = "<$name xmlns=\"$r\">$value</$name>"
    return "<DiplomaDocumentsResponse xmlns=\"http://egov.bg/RegiX/MOMN/RDSO/DiplomaDocumentsResponse\"><DiplomaDocument>" +
        f("intID", "7") + f("intStudentID", studentId) + f("IDType", "EGN") + f("vcName1", "Петър") + f("vcName2", "Велков") +
        f("vcName3", "Петков") + f("intDocumentType", "6") + f("vcDocumentName", "Диплома за средно образование") +
        f("intYearGraduated", "2013") + f("vcPrnSer", "164/56-94") + f("vcPrnNo", "46546") + f("vcRegNo1", "354-1351/435") +
        f("dtRegDate", "2016-03-31T12:07:20.3069319+03:00") + f("vcSchoolName", "СУ Св. Климент Охридски") +
        f("vcVETSpecialityName", "Софтуерно инженерство") + f("vcVETLevelName", "III СПК") + f("vcEdFormName", "редовна") +
        "<DocumentImages xmlns=\"$r\"><DocumentImage>AQE=</DocumentImage></DocumentImages>" +
        "</DiplomaDocument></DiplomaDocumentsResponse>"
}

private class MockRegiXServer(
    private val pki: TestPki,
    @Volatile var mode: String = "NORMAL",
    serverProtocols: Array<String> = arrayOf("TLSv1.3"),
) : AutoCloseable {
    val requestCount = AtomicInteger(0)
    @Volatile var lastRequestBody: String = ""
    @Volatile var lastPeerDn: String = ""
    @Volatile var lastSoapAction: String? = null
    @Volatile var lastContentType: String = ""
    @Volatile var innerOverride: String = ""
    @Volatile var notReadyPolls: Int = 0
    @Volatile var serviceCallIdText: String = "4242"
    @Volatile private var pendingArgument: String = ""
    @Volatile private var pendingOperation: String = ""

    private val executor = Executors.newFixedThreadPool(4)
    private val server: HttpsServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : HttpsConfigurator(pki.serverSslContext) {
            override fun configure(params: HttpsParameters) {
                val sslParams = sslContext.defaultSSLParameters
                sslParams.needClientAuth = true
                sslParams.protocols = serverProtocols
                params.setSSLParameters(sslParams)
            }
        }
        createContext("/RegiX/RegiXEntryPoint.svc") { exchange -> handle(exchange) }
        this.executor = this@MockRegiXServer.executor
        start()
    }

    val wsUrl: String = "https://127.0.0.1:${server.address.port}/RegiX/RegiXEntryPoint.svc"
    val basicUrl: String = "$wsUrl/basic"

    private fun handle(exchange: HttpExchange) {
        requestCount.incrementAndGet()
        val peerCert = (exchange as HttpsExchange).sslSession.peerCertificates.firstOrNull() as? X509Certificate
        lastPeerDn = peerCert?.subjectX500Principal?.name ?: ""
        lastSoapAction = exchange.requestHeaders.getFirst("SOAPAction")
        lastContentType = exchange.requestHeaders.getFirst("Content-Type") ?: ""
        val body = exchange.requestBody.readAllBytes().decodeToString()
        lastRequestBody = body
        if (mode == "DRIP") {
            exchange.responseHeaders.add("Content-Type", "text/xml; charset=utf-8")
            exchange.sendResponseHeaders(200, 0)
            try {
                exchange.responseBody.use { out ->
                    out.write("<".toByteArray())
                    out.flush()
                    repeat(100) {
                        Thread.sleep(200)
                        out.write(" ".toByteArray())
                        out.flush()
                    }
                }
            } catch (_: Exception) {
                // client aborted
            }
            return
        }
        val binding = if (exchange.requestURI.path.endsWith("/basic")) RegiXBinding.BASIC_HTTP else RegiXBinding.WS_HTTP
        val (status, xml) = respond(binding, body)
        val bytes = xml.toByteArray(Charsets.UTF_8)
        val contentType = if (binding == RegiXBinding.BASIC_HTTP) "text/xml; charset=utf-8" else "application/soap+xml; charset=utf-8"
        exchange.responseHeaders.add("Content-Type", contentType)
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { out -> out.write(bytes) }
    }

    private fun respond(binding: RegiXBinding, requestBody: String): Pair<Int, String> {
        when (mode) {
            "SOAP_FAULT" -> return 500 to soapFault("s:Server")
            "SOAP_FAULT_UNSAFE" -> return 500 to soapFault("bad code; DROP TABLE")
            "XXE" -> return 200 to """<?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE regix [ <!ENTITY secret SYSTEM "file:///etc/passwd"> ]>
                <s:Envelope xmlns:s="${RegiXBinding.BASIC_HTTP.soapNamespace}"><s:Body><Data>&secret;</Data></s:Body></s:Envelope>
            """.trimIndent()
        }
        val request = parseXml(requestBody)
        val soapBody = request.getElementsByTagNameNS(binding.soapNamespace, "Body").item(0) as Element
        val soapOperation = childElements(soapBody).single().localName
        val messageId = request.getElementsByTagNameNS(WSA, "MessageID").item(0)?.textContent?.trim().orEmpty()
        val action = "${T_NS}IRegiXEntryPoint/$soapOperation"
        val relatesTo = if (mode == "WSA_MISMATCH") "urn:uuid:00000000-0000-0000-0000-000000000000" else messageId

        val resultBody = when (soapOperation) {
            "Execute" -> {
                pendingArgument = argumentXml(request)
                pendingOperation = operationName(request)
                "<ExecuteResponse xmlns=\"$T_NS\"><ExecuteResult><ServiceCallID>$serviceCallIdText</ServiceCallID>" +
                    "<HasError>false</HasError></ExecuteResult></ExecuteResponse>"
            }
            "CheckResult" -> if (notReadyPolls > 0) {
                notReadyPolls -= 1
                "<CheckResultResponse xmlns=\"$T_NS\"><CheckResultResult><IsReady>false</IsReady>" +
                    "<HasError>false</HasError></CheckResultResult></CheckResultResponse>"
            } else {
                serviceResult("CheckResult", pendingArgument, successInner(pendingOperation))
            }
            else -> {
                val argument = argumentXml(request)
                when (mode) {
                    "HAS_ERROR" -> "<ExecuteSynchronousResponse xmlns=\"$T_NS\"><ExecuteSynchronousResult><IsReady>true</IsReady>" +
                        "<HasError>true</HasError><Error>Access denied for administration OID, citizen $VALID_EGN</Error>" +
                        "</ExecuteSynchronousResult></ExecuteSynchronousResponse>"
                    "NOT_READY" -> "<ExecuteSynchronousResponse xmlns=\"$T_NS\"><ExecuteSynchronousResult><IsReady>false</IsReady>" +
                        "<HasError>false</HasError></ExecuteSynchronousResult></ExecuteSynchronousResponse>"
                    else -> serviceResult(
                        "ExecuteSynchronous",
                        if (mode == "ECHO_MISMATCH") argument.replace(VALID_EGN, OTHER_EGN) else argument,
                        if (mode == "INNER_OVERRIDE") innerOverride else successInner(operationName(request)),
                    )
                }
            }
        }
        val extraHeader = if (mode == "ID_WRAPPING") "<x:Decoy xmlns:x=\"urn:decoy\" id=\"data-1\"/>" else ""
        var xml = envelope(binding, action, relatesTo, resultBody, extraHeader)
        xml = when (mode) {
            "UNSIGNED" -> xml
            "WRONG_SIGNER" -> signResultData(xml, pki.rogueKey, pki.rogueCert)
            else -> signResultData(xml, pki.signerKey, pki.signerCert)
        }
        xml = when (mode) {
            "TAMPERED" -> xml.replace("ИВАН<", "ПЕТЪР<").also { tampered -> check(tampered != xml) { "tamper target missing" } }
            "MISSING_HAS_ERROR" -> xml.replace("<HasError>false</HasError>", "")
            "DUPLICATE_HAS_ERROR" -> xml.replace("<HasError>false</HasError>", "<HasError>false</HasError><HasError>true</HasError>")
            "DUPLICATE_BODY" -> xml.replace("</s:Body>", "</s:Body><s:Body/>")
            "UNEXPECTED_ELEMENT" -> xml.replaceFirst(
                "<HasError>false</HasError>",
                "<HasError>false</HasError><x:PWNEDSecret xmlns:x=\"urn:PWNED-namespace\">x</x:PWNEDSecret>",
            ).also { injected -> check(injected != xml) { "injection target missing" } }
            else -> xml
        }
        return 200 to xml
    }

    private fun operationName(request: Document): String =
        request.getElementsByTagNameNS(T_NS, "Operation").item(0).textContent.trim()

    private fun argumentXml(request: Document): String {
        val argument = request.getElementsByTagNameNS(T_NS, "Argument").item(0) as Element
        return serialize(childElements(argument).single(), omitDeclaration = true)
    }

    private fun serviceResult(soapOperation: String, argumentXml: String, innerXml: String): String =
        "<${soapOperation}Response xmlns=\"$T_NS\"><${soapOperation}Result><IsReady>true</IsReady>" +
            "<Data id=\"data-1\"><Request id=\"req-1\">$argumentXml</Request><Response id=\"resp-1\">$innerXml</Response></Data>" +
            "<HasError>false</HasError></${soapOperation}Result></${soapOperation}Response>"

    private fun successInner(operation: String): String = when (operation) {
        RegiXAuthenticSourceAdapter.OP_GRAO_VALID_PERSON_SEARCH -> graoValidInner()
        RegiXAuthenticSourceAdapter.OP_GRAO_PERSON_DATA_SEARCH -> personDataInner()
        RegiXAuthenticSourceAdapter.OP_GRAO_PERMANENT_ADDRESS_SEARCH -> PERMANENT_ADDRESS_INNER
        RegiXAuthenticSourceAdapter.OP_MVR_PERSONAL_IDENTITY_V3 -> mvrInner()
        RegiXAuthenticSourceAdapter.OP_NACID_ACADEMIC_RECOGNITION -> NACID_INNER
        RegiXAuthenticSourceAdapter.OP_RDSO_DIPLOMA_INFO -> rdsoInner()
        else -> error("Unexpected RegiX operation in test request: $operation")
    }

    private fun envelope(binding: RegiXBinding, action: String, relatesTo: String, body: String, extraHeader: String): String =
        when (binding) {
            RegiXBinding.BASIC_HTTP -> "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"${binding.soapNamespace}\">" +
                (if (extraHeader.isEmpty()) "" else "<s:Header>$extraHeader</s:Header>") +
                "<s:Body>$body</s:Body></s:Envelope>"
            RegiXBinding.WS_HTTP -> "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<s:Envelope xmlns:s=\"${binding.soapNamespace}\" xmlns:a=\"$WSA\"><s:Header>" +
                "<a:Action s:mustUnderstand=\"1\">${action}Response</a:Action><a:RelatesTo>$relatesTo</a:RelatesTo>$extraHeader" +
                "</s:Header><s:Body>$body</s:Body></s:Envelope>"
        }

    private fun soapFault(code: String): String =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"${RegiXBinding.BASIC_HTTP.soapNamespace}\"><s:Body><s:Fault>" +
            "<faultcode>$code</faultcode><faultstring>Registry backend unavailable for citizen $VALID_EGN</faultstring>" +
            "</s:Fault></s:Body></s:Envelope>"

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }
}

private fun makeConfig(
    url: String,
    sslContext: SSLContext,
    pki: TestPki,
    allowLoopback: Boolean = true,
    binding: RegiXBinding = RegiXBinding.BASIC_HTTP,
    policy: TlsTransportPolicy = TlsTransportPolicy.TLS_1_3_ONLY,
    allowStatePrivateNetwork: Boolean = false,
): RegiXConfig = RegiXConfig(
    entryPointUrl = url,
    administrationOid = "2.16.100.1.1.1.1.13",
    administrationName = "Министерство на електронното управление",
    serviceUri = "BGOW-PID-ISSUANCE-001",
    employeeIdentifier = "system@bg-open-wallet.egov.bg",
    mtlsSslContext = sslContext,
    timeout = Duration.ofSeconds(10),
    allowLoopbackTlsForTest = allowLoopback,
    binding = binding,
    tlsTransportPolicy = policy,
    allowStatePrivateNetwork = allowStatePrivateNetwork,
    resultSignerTrustAnchors = listOf(pki.signerCaCert),
)

private fun testBasicHttpAllSixOperationsOverMtls(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(
                lawReason = "чл. 2, ал. 1 от ЗЕУ & Регламент (ЕС) 2024/1183 <eIDAS 2.0>",
                remark = "PID & EAA issuance",
            )

            val valid = adapter.queryGraoValidPerson(VALID_EGN, ctx)
            assertEquals("ИВАН", valid.firstName)
            assertEquals("ГЕОРГИЕВ", valid.surName)
            assertEquals("ПЕТРОВ", valid.familyName)
            assertEquals(LocalDate.of(1985, 6, 15), valid.birthDate)
            assertEquals(null, valid.deathDate)
            assertEquals("\"${RegiXAuthenticSourceAdapter.SOAP_ACTION_EXECUTE_SYNCHRONOUS}\"", server.lastSoapAction)
            assertTrue(server.lastContentType.startsWith("text/xml")) { "BasicHttpBinding must use SOAP 1.1 text/xml" }
            assertTrue(server.lastPeerDn.contains("bg-open-wallet-regix-client")) { "server must see the client mTLS cert" }
            assertTrue(server.lastRequestBody.contains("&amp;")) { "XML escaping must escape '&' in LawReason" }
            assertTrue(server.lastRequestBody.contains("&lt;eIDAS 2.0&gt;")) { "XML escaping must escape '<' and '>'" }
            assertTrue(server.lastRequestBody.contains("<ExecuteSynchronous xmlns=\"http://tempuri.org/\">"))

            val person = adapter.queryGraoPersonData(VALID_EGN, ctx)
            assertEquals(VALID_EGN, person.egn)
            assertEquals("ИВАН", person.firstName)
            assertEquals("IVAN", person.latinFirstName)
            assertEquals("PETROV", person.latinFamilyName)
            assertEquals("1", person.genderCode)
            assertEquals("BG", person.nationalityCode)
            assertEquals("гр. София", person.placeOfBirth)

            val address = adapter.queryGraoPermanentAddress(VALID_EGN, LocalDate.of(2026, 1, 15), ctx)
            assertTrue(server.lastRequestBody.contains("<SearchDate>2026-01-15</SearchDate>"))
            assertEquals("София", address.settlementName)
            assertEquals("Слатина", address.cityArea)
            assertEquals(null, address.locationCode)
            assertEquals("33", address.buildingNumber)
            assertEquals(LocalDate.of(2005, 3, 12), address.fromDate)

            val mvr = adapter.queryMvrPersonalIdentity(VALID_EGN, DOC_NO, ctx)
            assertTrue(
                server.lastRequestBody.contains(
                    "<IdentityDocumentNumber>$DOC_NO</IdentityDocumentNumber><EGN>$VALID_EGN</EGN>",
                ),
            ) { "PersonalIdentityInfoRequest must be IdentityDocumentNumber then EGN" }
            assertEquals(VALID_EGN, mvr.egn)
            assertEquals(DOC_NO, mvr.identityDocumentNumber)
            assertEquals("ВАЛИДЕН", mvr.documentActualStatus)
            assertEquals(LocalDate.of(2022, 3, 10), mvr.issueDate)
            assertEquals(LocalDate.of(2032, 3, 10), mvr.validDate)
            assertEquals(LocalDate.of(1985, 6, 15), mvr.birthDate)
            assertEquals(2, mvr.drivingCategories.size)
            assertEquals("B", mvr.drivingCategories[0].category)
            assertEquals(LocalDate.of(2012, 4, 1), mvr.drivingCategories[0].dateCategory)
            assertEquals(listOf("01.01"), mvr.drivingCategories[0].restrictions)
            assertEquals("AM", mvr.drivingCategories[1].category)
            assertEquals(emptyList<String>(), mvr.drivingCategories[1].restrictions)
            assertEquals("78", mvr.commonRestrictions)

            val nacid = adapter.queryNacidAcademicRecognition("654321XX", LocalDate.of(2012, 1, 1), ctx)
            assertTrue(server.lastRequestBody.contains("<InternalAppDate>2012-01-01T00:00:00</InternalAppDate>"))
            assertEquals("654321XX", nacid.internalAppNum)
            assertEquals("признато", nacid.recognitionStatus)
            assertEquals("Лиляна", nacid.firstName)
            assertEquals(listOf("1234", "32323", "332"), nacid.certificateNums)
            assertEquals(2, nacid.recognizedSpecialities.size)

            val diplomas = adapter.queryRdsoDiplomaInfo(VALID_EGN, "EGN", "46546", ctx)
            assertTrue(server.lastRequestBody.contains("<StudentID>$VALID_EGN</StudentID><IDType>EGN</IDType><DocumentNumber>46546</DocumentNumber>"))
            assertEquals(1, diplomas.size)
            assertEquals(VALID_EGN, diplomas[0].studentId)
            assertEquals(2013, diplomas[0].yearGraduated)
            assertEquals(LocalDate.of(2016, 3, 31), diplomas[0].registrationDate)
            assertEquals("Софтуерно инженерство", diplomas[0].vetSpecialityName)

            assertEquals(6, server.requestCount.get())
        }
    }
}

private fun testWsHttpSoap12WsAddressing(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val config = makeConfig(server.wsUrl, pki.clientMtlsSslContext, pki, binding = RegiXBinding.WS_HTTP)
        RegiXAuthenticSourceAdapter(config).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertEquals("ИВАН", adapter.queryGraoValidPerson(VALID_EGN, ctx).firstName)
            assertTrue(server.lastContentType.startsWith("application/soap+xml")) { "WSHttpBinding is SOAP 1.2" }
            assertTrue(server.lastContentType.contains("action=\"${RegiXAuthenticSourceAdapter.SOAP_ACTION_EXECUTE_SYNCHRONOUS}\"")) {
                "SOAP 1.2 action parameter missing: ${server.lastContentType}"
            }
            assertEquals(null, server.lastSoapAction)
            val request = parseXml(server.lastRequestBody)
            assertEquals(RegiXAuthenticSourceAdapter.SOAP12_NS, request.documentElement.namespaceURI)
            val wsaAction = request.getElementsByTagNameNS(WSA, "Action").item(0) as Element
            assertEquals(RegiXAuthenticSourceAdapter.SOAP_ACTION_EXECUTE_SYNCHRONOUS, wsaAction.textContent)
            assertEquals("1", wsaAction.getAttributeNS(RegiXAuthenticSourceAdapter.SOAP12_NS, "mustUnderstand"))
            assertEquals(server.wsUrl, request.getElementsByTagNameNS(WSA, "To").item(0).textContent)
            assertTrue(request.getElementsByTagNameNS(WSA, "MessageID").item(0).textContent.startsWith("urn:uuid:"))
            assertEquals(RegiXAuthenticSourceAdapter.WSA_ANONYMOUS, request.getElementsByTagNameNS(WSA, "Address").item(0).textContent)

            server.mode = "WSA_MISMATCH"
            assertEquals("WS_ADDRESSING_MISMATCH", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
        }
        // The WSHttpBinding port is `/RegiXEntryPoint.svc`; the `/basic` (SOAP 1.1) port is refused for it.
        assertThrows<IllegalArgumentException> {
            makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki, binding = RegiXBinding.WS_HTTP)
        }
    }
}

private fun testServiceRequestDataAndCallContextSequence(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki).copy(
            employeeEgn = OTHER_EGN,
            employeeNames = "Мария Иванова",
            employeeAdditionalIdentifier = "EMP-0042",
            employeePosition = "Старши експерт",
            responsiblePersonIdentifier = "RESP-7",
        )
        RegiXAuthenticSourceAdapter(config).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ", remark = "преписка 2026/77")
            adapter.queryGraoValidPerson(VALID_EGN, ctx, eidToken = "eid-token-abc")
            val request = parseXml(server.lastRequestBody)
            val serviceRequest = request.getElementsByTagNameNS(T_NS, "request").item(0) as Element
            val children = childElements(serviceRequest)
            assertTrue(children.all { child -> child.namespaceURI == T_NS }) { "ServiceRequestData children must be tempuri-qualified" }
            assertEquals(
                listOf("Operation", "Argument", "EIDToken", "CallContext", "EmployeeEGN", "CitizenEGN", "SignResult", "ReturnAccessMatrix"),
                children.map { child -> child.localName },
            )
            fun text(name: String) = children.single { child -> child.localName == name }.textContent
            assertEquals(RegiXAuthenticSourceAdapter.OP_GRAO_VALID_PERSON_SEARCH, text("Operation"))
            assertEquals("eid-token-abc", text("EIDToken"))
            assertEquals(OTHER_EGN, text("EmployeeEGN"))
            assertEquals(VALID_EGN, text("CitizenEGN"))
            assertEquals("true", text("SignResult"))
            assertEquals("false", text("ReturnAccessMatrix"))
            val callContext = children.single { child -> child.localName == "CallContext" }
            assertEquals(
                listOf(
                    "ServiceURI", "ServiceType", "EmployeeIdentifier", "EmployeeNames", "EmployeeAditionalIdentifier",
                    "EmployeePosition", "AdministrationOId", "AdministrationName", "ResponsiblePersonIdentifier", "LawReason", "Remark",
                ),
                childElements(callContext).map { child -> child.localName },
            )
            val argument = childElements(children.single { child -> child.localName == "Argument" }).single()
            assertEquals("http://egov.bg/RegiX/GRAO/NBD/ValidPersonRequest", argument.namespaceURI)
            assertEquals("ValidPersonRequest", argument.localName)

            // NACID queries carry no CitizenEGN; optional elements are omitted entirely.
            val plain = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            adapter.queryNacidAcademicRecognition("654321XX", LocalDate.of(2012, 1, 1), plain)
            val nacidChildren = childElements(parseXml(server.lastRequestBody).getElementsByTagNameNS(T_NS, "request").item(0) as Element)
            assertEquals(
                listOf("Operation", "Argument", "CallContext", "EmployeeEGN", "SignResult", "ReturnAccessMatrix"),
                nacidChildren.map { child -> child.localName },
            )
        }
    }
}

private fun testExecuteAndCheckResultAsync(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            val op = RegiXAuthenticSourceAdapter.GRAO_VALID_PERSON_SEARCH
            val argument = RegiXAuthenticSourceAdapter.argument(op, "EGN" to VALID_EGN)
            val call = adapter.execute(op, argument, ctx, citizenEgn = VALID_EGN)
            assertEquals(BigDecimal(4242), call.serviceCallId)
            assertEquals("\"${RegiXAuthenticSourceAdapter.SOAP_ACTION_EXECUTE}\"", server.lastSoapAction)
            assertTrue(server.lastRequestBody.contains("<Execute xmlns=\"http://tempuri.org/\">"))

            server.notReadyPolls = 1
            assertEquals(null, adapter.checkResult(call, op, argument))
            assertEquals("\"${RegiXAuthenticSourceAdapter.SOAP_ACTION_CHECK_RESULT}\"", server.lastSoapAction)
            assertTrue(server.lastRequestBody.contains("<ServiceCallID>4242</ServiceCallID>"))
            val record = adapter.checkResult(call, op, argument) ?: throw AssertionError("expected a ready result")
            assertEquals("ValidPersonResponse", record.localName)
            assertEquals(3, server.requestCount.get())

            // A different argument than the one RegiX signed over is refused.
            val otherArgument = RegiXAuthenticSourceAdapter.argument(op, "EGN" to OTHER_EGN)
            assertEquals("REQUEST_ECHO_MISMATCH", regixCode { adapter.checkResult(call, op, otherArgument) })
            // Loopback callback URLs are refused before any request is sent.
            val before = server.requestCount.get()
            assertThrows<IllegalArgumentException> { adapter.execute(op, argument, ctx, callbackUrl = "https://127.0.0.1/cb") }
            assertEquals(before, server.requestCount.get())
            // Wrong Argument root for the operation is refused before network.
            assertEquals(
                "INVALID_ARGUMENT",
                regixCode { adapter.execute(RegiXAuthenticSourceAdapter.MVR_PERSONAL_IDENTITY_V3, argument, ctx) },
            )
            assertEquals(before, server.requestCount.get())
        }
    }
}

private fun testXmlDsigResultSignatureEnforced(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            for ((mode, expected) in listOf(
                "UNSIGNED" to "MISSING_SIGNATURE",
                "TAMPERED" to "SIGNATURE_INVALID",
                "WRONG_SIGNER" to "SIGNATURE_INVALID",
                "ID_WRAPPING" to "SIGNATURE_INVALID",
                "ECHO_MISMATCH" to "REQUEST_ECHO_MISMATCH",
            )) {
                server.mode = mode
                assertEquals(expected, regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            }
            server.mode = "NORMAL"
            assertEquals("ИВАН", adapter.queryGraoValidPerson(VALID_EGN, ctx).firstName)
        }
        // SignResult=false is an explicit opt-out; unsigned results are then accepted.
        server.mode = "UNSIGNED"
        val unsignedConfig = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)
            .copy(signResult = false, resultSignerTrustAnchors = emptyList())
        RegiXAuthenticSourceAdapter(unsignedConfig).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertEquals("ИВАН", adapter.queryGraoValidPerson(VALID_EGN, ctx).firstName)
            assertTrue(server.lastRequestBody.contains("<SignResult>false</SignResult>"))
        }
    }
}

private fun testServiceCallIdDecimalBounds(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            val op = RegiXAuthenticSourceAdapter.GRAO_VALID_PERSON_SEARCH
            val argument = RegiXAuthenticSourceAdapter.argument(op, "EGN" to VALID_EGN)
            for (invalid in listOf("1E+2000000000", "0", "01", "1.0", "9".repeat(29))) {
                server.serviceCallIdText = invalid
                assertEquals("INVALID_SERVICE_CALL_ID", regixCode { adapter.execute(op, argument, ctx) })
            }
            for (valid in listOf("1", "4242", "9".repeat(28))) {
                server.serviceCallIdText = " $valid "
                val call = adapter.execute(op, argument, ctx)
                assertEquals(BigDecimal(valid), call.serviceCallId)
                assertEquals("ValidPersonResponse", adapter.checkResult(call, op, argument)?.localName)
                assertTrue(server.lastRequestBody.contains("<ServiceCallID>$valid</ServiceCallID>"))
            }
            val before = server.requestCount.get()
            val invalidCall = RegiXServiceCall(BigDecimal("1E+28"))
            assertEquals("INVALID_SERVICE_CALL_ID", regixCode { adapter.checkResult(invalidCall, op, argument) })
            assertEquals(before, server.requestCount.get())
        }
    }
}

private fun testResultSignerIdentityAndEndEntity(pki: TestPki) {
    val otherSigner = genEc()
    val issuer = X500Name.getInstance(pki.signerCaCert.subjectX500Principal.encoded)
    val subject = X500Name("CN=Other Service, O=IISDA, C=BG")
    val otherLeaf = issue(issuer, pki.signerCaKey, 13, subject, otherSigner.public, false, KeyUsage.digitalSignature)
    val caSigner = issue(
        issuer, pki.signerCaKey, 14, subject, otherSigner.public, true, KeyUsage.keyCertSign or KeyUsage.digitalSignature,
    )
    fun query(config: RegiXConfig) = RegiXAuthenticSourceAdapter(config).use { adapter ->
        adapter.queryGraoValidPerson(VALID_EGN, adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ"))
    }
    MockRegiXServer(pki).use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)
            .copy(expectedResultSignerIdentity = pki.signerCert.subjectX500Principal)
        assertEquals("ИВАН", query(config).firstName)
        assertEquals("ИВАН", query(config.copy(
            resultSignerTrustAnchors = listOf(pki.signerCert),
            expectedResultSignerIdentity = null,
        )).firstName)
    }
    MockRegiXServer(pki.copy(signerKey = otherSigner.private, signerCert = otherLeaf)).use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)
        assertEquals("ИВАН", query(config).firstName)
        val constrained = config.copy(expectedResultSignerIdentity = pki.signerCert.subjectX500Principal)
        assertEquals("SIGNATURE_INVALID", regixCode { query(constrained) })
    }
    MockRegiXServer(pki.copy(signerKey = otherSigner.private, signerCert = caSigner)).use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)
        assertEquals("SIGNATURE_INVALID", regixCode { query(config) })
        assertEquals("SIGNATURE_INVALID", regixCode { query(config.copy(resultSignerTrustAnchors = listOf(caSigner))) })
    }
}

private fun testSoapFaultHasErrorXxeNotReadyRedacted(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")

            server.mode = "SOAP_FAULT"
            val fault = assertThrows<RegiXException> { adapter.queryGraoValidPerson(VALID_EGN, ctx) }
            assertEquals("SOAP_FAULT", fault.code)
            assertTrue(fault.message.orEmpty().contains("code=s:Server")) { fault.message.orEmpty() }
            assertTrue(!fault.message.orEmpty().contains("Registry backend") && !fault.message.orEmpty().contains(VALID_EGN)) {
                "A-M5: SOAP faultstring must not be propagated: ${fault.message}"
            }

            server.mode = "SOAP_FAULT_UNSAFE"
            val unsafe = assertThrows<RegiXException> { adapter.queryGraoValidPerson(VALID_EGN, ctx) }
            assertTrue(unsafe.message.orEmpty().contains("code=UNRECOGNIZED")) { unsafe.message.orEmpty() }

            server.mode = "HAS_ERROR"
            val hasError = assertThrows<RegiXException> { adapter.queryMvrPersonalIdentity(VALID_EGN, DOC_NO, ctx) }
            assertEquals("REGIX_OPERATION_ERROR", hasError.code)
            assertTrue(!hasError.message.orEmpty().contains("Access denied") && !hasError.message.orEmpty().contains(VALID_EGN)) {
                "A-M5: RegiX Error text must not be propagated: ${hasError.message}"
            }

            server.mode = "NOT_READY"
            assertEquals("REGIX_NOT_READY", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })

            server.mode = "XXE"
            assertEquals("XML_PARSE_ERROR", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
        }
    }
}

private fun testInvalidInputsRefusedBeforeNetworkCall(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            val invalidEgn = assertThrows<RegiXException> { adapter.queryGraoValidPerson(INVALID_EGN, ctx) }
            assertEquals("INVALID_EGN", invalidEgn.code)
            assertTrue(!invalidEgn.message.orEmpty().contains(INVALID_EGN)) { "INVALID_EGN must not leak the EGN" }
            assertEquals("INVALID_EGN", regixCode { adapter.queryGraoPersonData(INVALID_EGN, ctx) })
            assertEquals("INVALID_EGN", regixCode { adapter.queryGraoPermanentAddress(INVALID_EGN, LocalDate.now(), ctx) })
            assertEquals("INVALID_EGN", regixCode { adapter.queryMvrPersonalIdentity(INVALID_EGN, DOC_NO, ctx) })
            assertEquals("INVALID_DOCUMENT_NUMBER", regixCode { adapter.queryMvrPersonalIdentity(VALID_EGN, "12<34>", ctx) })
            assertEquals("INVALID_ARGUMENT", regixCode { adapter.queryNacidAcademicRecognition("bad num", LocalDate.now(), ctx) })
            assertEquals("INVALID_LNCH", regixCode { adapter.queryRdsoDiplomaInfo("1234567890", "LNCh", null, ctx) })
            assertEquals("INVALID_LNCH", regixCode { adapter.queryRdsoDiplomaInfo("0000000000", "LNCh", null, ctx) })
            assertEquals("INVALID_ARGUMENT", regixCode { adapter.queryRdsoDiplomaInfo(VALID_EGN, "IDN", null, ctx) })
            assertEquals(0, server.requestCount.get())
            assertTrue(RegiXAuthenticSourceAdapter.isValidLnch(VALID_LNCH))
            assertEquals("IDENTIFIER_MISMATCH", regixCode { adapter.queryRdsoDiplomaInfo(VALID_LNCH, "LNCh", null, ctx) })
        }
    }
}

private fun testMtlsClientCertRequiredByServer(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientNoCertSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertEquals("TRANSPORT_FAILURE", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            assertEquals(0, server.requestCount.get())
        }
    }
}

private fun testMvrReturnCodeAndDlCategoriesSpellings(pki: TestPki) {
    MockRegiXServer(pki, mode = "INNER_OVERRIDE").use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            fun mvr() = adapter.queryMvrPersonalIdentity(VALID_EGN, DOC_NO, ctx)
            server.innerOverride = mvrInner(categoriesContainers = listOf("DLCategories"))
            assertEquals(2, mvr().drivingCategories.size)
            server.innerOverride = mvrInner(categoriesContainers = emptyList())
            assertEquals(0, mvr().drivingCategories.size)
            server.innerOverride = mvrInner(categoriesContainers = listOf(DL_CATEGORIES_CYRILLIC, "DLCategories"))
            assertEquals("AMBIGUOUS_XML_ELEMENT", regixCode { mvr() })
            server.innerOverride = mvrInner(returnCode = "0100")
            val noData = assertThrows<RegiXException> { mvr() }
            assertEquals("REGIX_NO_DATA", noData.code)
            assertTrue(noData.message.orEmpty().contains("ReturnCode=0100"))
            server.innerOverride = mvrInner(returnCode = "Грешка: $VALID_EGN")
            assertTrue(!assertThrows<RegiXException> { mvr() }.message.orEmpty().contains(VALID_EGN))
            server.innerOverride = mvrInner(documentNumber = "999999999")
            assertEquals("DOCUMENT_MISMATCH", regixCode { mvr() })
            server.innerOverride = mvrInner(egn = OTHER_EGN)
            assertEquals("EGN_MISMATCH", regixCode { mvr() })
            server.innerOverride = personDataInner(egn = OTHER_EGN)
            assertEquals("EGN_MISMATCH", regixCode { adapter.queryGraoPersonData(VALID_EGN, ctx) })
            server.innerOverride = rdsoInner(studentId = OTHER_EGN)
            assertEquals("IDENTIFIER_MISMATCH", regixCode { adapter.queryRdsoDiplomaInfo(VALID_EGN, "EGN", null, ctx) })
        }
    }
}

private fun testDuplicateAndMissingCriticalFields(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            for ((mode, expected) in listOf(
                "MISSING_HAS_ERROR" to "MISSING_HAS_ERROR",
                "DUPLICATE_HAS_ERROR" to "AMBIGUOUS_XML_ELEMENT",
                "DUPLICATE_BODY" to "AMBIGUOUS_XML_ELEMENT",
            )) {
                server.mode = mode
                assertEquals(expected, regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            }
            server.mode = "INNER_OVERRIDE"
            for (dup in listOf(
                graoValidInner(extra = "<FirstName>ПЕТЪР</FirstName>"),
                graoValidInner(extra = "<BirthDate>1990-01-01</BirthDate>"),
                graoValidInner(extra = "<DeathDate>2024-01-01</DeathDate><DeathDate>2025-01-01</DeathDate>"),
            )) {
                server.innerOverride = dup
                assertEquals("AMBIGUOUS_XML_ELEMENT", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            }
            server.innerOverride = personDataInner().replace("<EGN>$VALID_EGN</EGN>", "<EGN>$VALID_EGN</EGN><EGN>$OTHER_EGN</EGN>")
            assertEquals("AMBIGUOUS_XML_ELEMENT", regixCode { adapter.queryGraoPersonData(VALID_EGN, ctx) })
            server.innerOverride = mvrInner().replace("<DocumentActualStatus>", "<DocumentActualStatus>ИЗГУБЕН</DocumentActualStatus><DocumentActualStatus>")
            assertEquals("AMBIGUOUS_XML_ELEMENT", regixCode { adapter.queryMvrPersonalIdentity(VALID_EGN, DOC_NO, ctx) })
            server.innerOverride = graoValidInner().replace("<FirstName>ИВАН</FirstName>", "")
            assertEquals("MISSING_FIELD", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
        }
    }
}

private fun testResponseElementAndDeathDate(pki: TestPki) {
    MockRegiXServer(pki, mode = "INNER_OVERRIDE").use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            server.innerOverride = graoValidInner(extra = "<DeathDate>2024-01-02</DeathDate>")
            assertEquals(LocalDate.of(2024, 1, 2), adapter.queryGraoValidPerson(VALID_EGN, ctx).deathDate)
            server.innerOverride = graoValidInner(extra = "<DeathDate>2024-01-02T00:00:00+02:00</DeathDate>")
            assertEquals(LocalDate.of(2024, 1, 2), adapter.queryGraoValidPerson(VALID_EGN, ctx).deathDate)
            for (bad in listOf("2024-02-30", "not-a-date", "2024-01-02junk")) {
                server.innerOverride = graoValidInner(extra = "<DeathDate>$bad</DeathDate>")
                assertEquals("INVALID_DATE", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            }
            server.innerOverride = graoValidInner(ns = null)
            assertEquals("UNEXPECTED_RESPONSE_ELEMENT", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            server.innerOverride = graoValidInner(ns = RegiXAuthenticSourceAdapter.GRAO_PERSON_DATA_SEARCH.responseNamespace)
            assertEquals("UNEXPECTED_RESPONSE_ELEMENT", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            server.innerOverride = personDataInner()
            assertEquals("UNEXPECTED_RESPONSE_ELEMENT", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            server.innerOverride = graoValidInner() + graoValidInner()
            assertEquals("INVALID_RESPONSE_DATA", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
        }
    }
}

/** L10 / A-M5: a hostile server's element names / namespaces must never reach a RegiXException message. */
private fun testServerElementNamesNeverEchoed(pki: TestPki) {
    fun assertNoEcho(expectedCode: String, block: () -> Unit) {
        val error = assertThrows<RegiXException> { block() }
        assertEquals(expectedCode, error.code)
        val text = generateSequence<Throwable>(error) { it.cause }.mapNotNull { it.message }.joinToString(" | ")
        assertTrue(!error.message.orEmpty().contains("PWNED")) { "server-supplied element name echoed: ${error.message}" }
        assertTrue(!text.contains("urn:PWNED")) { "server-supplied namespace echoed: $text" }
    }
    MockRegiXServer(pki, mode = "INNER_OVERRIDE").use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            server.innerOverride = "<PWNEDResponse xmlns=\"urn:PWNED-namespace\"><FirstName>ИВАН</FirstName></PWNEDResponse>"
            assertNoEcho("UNEXPECTED_RESPONSE_ELEMENT") { adapter.queryGraoValidPerson(VALID_EGN, ctx) }
        }
    }
    MockRegiXServer(pki, mode = "UNEXPECTED_ELEMENT").use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertNoEcho("UNEXPECTED_XML_ELEMENT") { adapter.queryGraoValidPerson(VALID_EGN, ctx) }
        }
    }
}

private fun testConfigValidationTlsPolicyAndPrivateNetwork(pki: TestPki) {
    val ssl = pki.clientMtlsSslContext
    assertThrows<IllegalArgumentException> {
        RegiXCallContext(
            serviceUri = "BGOW-001", serviceType = "Service", employeeIdentifier = "emp@egov.bg",
            lawReason = "   ", administrationOid = "2.16.100.1", administrationName = "MEU",
        )
    }
    assertThrows<IllegalArgumentException> {
        RegiXCallContext(
            serviceUri = "BGOW-001", serviceType = "Service", employeeIdentifier = "emp@egov.bg",
            lawReason = "чл. 2\u0000от ЗЕУ", administrationOid = "2.16.100.1", administrationName = "MEU",
        )
    }
    assertThrows<IllegalArgumentException> { RegiXAuthenticSourceAdapter.xmlEscape("bad\u000Bchar") }

    val basicPath = "/RegiX/RegiXEntryPoint.svc/basic"
    assertThrows<IllegalArgumentException> { makeConfig("http://regix-service.egov.bg$basicPath", ssl, pki, allowLoopback = false) }
    assertThrows<IllegalArgumentException> { makeConfig("https://127.0.0.1:8443$basicPath", ssl, pki, allowLoopback = false) }
    // Binding/path agreement with the WSDL ports.
    assertThrows<IllegalArgumentException> { makeConfig("https://127.0.0.1:8443/RegiX/RegiXEntryPoint.svc", ssl, pki) }
    assertThrows<IllegalArgumentException> { makeConfig("https://127.0.0.1:8443/RegiXEntryPointV2.svc", ssl, pki) }
    makeConfig("https://127.0.0.1:8443/regix/RegiXEntryPoint.svc", ssl, pki, binding = RegiXBinding.WS_HTTP)
    // SignResult=true requires pinned result-signer anchors; employee EGN must be valid.
    assertThrows<IllegalArgumentException> {
        makeConfig("https://127.0.0.1:8443$basicPath", ssl, pki).copy(resultSignerTrustAnchors = emptyList())
    }
    assertThrows<IllegalArgumentException> { makeConfig("https://127.0.0.1:8443$basicPath", ssl, pki).copy(employeeEgn = INVALID_EGN) }

    // B-C2: TLS 1.2 AEAD fallback only for the allowlisted Bulgarian state endpoints.
    for (host in listOf("regix-service.egov.bg", "regix-service-test.egov.bg")) {
        makeConfig("https://$host$basicPath", ssl, pki, allowLoopback = false, policy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
    }
    for (host in listOf("regix.example.invalid", "evil-regix-service.egov.bg", "regix-service.egov.bg.example.invalid")) {
        assertThrows<IllegalArgumentException> {
            makeConfig("https://$host$basicPath", ssl, pki, allowLoopback = false, policy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
        }
    }

    // State administration network: RFC 1918 only with explicit opt-in; never metadata/CGNAT/link-local.
    for (privateUrl in listOf("https://10.0.0.1$basicPath", "https://172.16.5.4$basicPath", "https://192.168.1.10$basicPath")) {
        assertThrows<IllegalArgumentException> { makeConfig(privateUrl, ssl, pki, allowLoopback = false) }
        makeConfig(privateUrl, ssl, pki, allowLoopback = false, allowStatePrivateNetwork = true)
    }
    for (badUrl in listOf(
        "https://169.254.169.254$basicPath",
        "https://100.64.0.1$basicPath",
        "https://0.0.0.0$basicPath",
        "https://[fc00::1]$basicPath",
        "https://[64:ff9b::169.254.169.254]$basicPath",
        "https://[::ffff:0:169.254.169.254]$basicPath",
        "https://[::127.0.0.1]$basicPath",
        "https://[2002:a9fe:a9fe::1]$basicPath",
        "https://[2001:0000::1]$basicPath",
        "https://[2001:db8::1]$basicPath",
        "https://[fe80::1]$basicPath",
        "https://regix-service.egov.bg$basicPath?x=1",
        "https://regix-service.egov.bg$basicPath#frag",
        "https://user@regix-service.egov.bg$basicPath",
    )) {
        assertThrows<IllegalArgumentException> {
            makeConfig(badUrl, ssl, pki, allowLoopback = false, allowStatePrivateNetwork = true)
        }
    }

    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10", "test"))
    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10T14:30:00+02:00", "test"))
    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10T14:30:00", "test"))
    assertEquals(LocalDate.of(2016, 3, 31), RegiXAuthenticSourceAdapter.parseIsoDate("2016-03-31T12:07:20.3069319+03:00", "test"))
    assertEquals("INVALID_DATE", regixCode { RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10GARBAGE", "test") })
}

private fun testTlsTransportPolicyNegotiation(pki: TestPki) {
    MockRegiXServer(pki, serverProtocols = arrayOf("TLSv1.2")).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertEquals("TRANSPORT_FAILURE", regixCode { adapter.queryGraoValidPerson(VALID_EGN, ctx) })
            assertEquals(0, server.requestCount.get())
        }
        val fallback = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki, policy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
        RegiXAuthenticSourceAdapter(fallback).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            assertEquals("ИВАН", adapter.queryGraoValidPerson(VALID_EGN, ctx).firstName)
        }
    }
    val p13 = TlsTransportPolicy.TLS_1_3_ONLY
    val p12 = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3
    assertTrue(TlsTransportPolicies.isNegotiatedAcceptable(p13, "TLSv1.3", "TLS_AES_128_GCM_SHA256"))
    assertTrue(!TlsTransportPolicies.isNegotiatedAcceptable(p13, "TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"))
    assertTrue(TlsTransportPolicies.isNegotiatedAcceptable(p12, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"))
    assertTrue(!TlsTransportPolicies.isNegotiatedAcceptable(p12, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"))
    assertTrue(!TlsTransportPolicies.isNegotiatedAcceptable(p12, "TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256"))
    assertTrue(!TlsTransportPolicies.isNegotiatedAcceptable(p12, "TLSv1.1", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"))
    assertTrue(!TlsTransportPolicies.isNegotiatedAcceptable(p12, null, null))
    assertEquals(listOf("TLSv1.3"), TlsTransportPolicies.sslParameters(p13).protocols.toList())
    assertEquals("HTTPS", TlsTransportPolicies.sslParameters(p12).endpointIdentificationAlgorithm)
}

private fun testRecordAndConfigToStringRedacted(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki).copy(
            employeeEgn = OTHER_EGN,
            employeeNames = "Мария Иванова",
            responsiblePersonIdentifier = "RESP-SECRET-7",
        )
        RegiXAuthenticSourceAdapter(config).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ", remark = "преписка 2026/77")
            val rendered = listOf(
                adapter.queryGraoValidPerson(VALID_EGN, ctx).toString(),
                adapter.queryGraoPersonData(VALID_EGN, ctx).toString(),
                adapter.queryGraoPermanentAddress(VALID_EGN, LocalDate.of(2026, 1, 15), ctx).toString(),
                adapter.queryMvrPersonalIdentity(VALID_EGN, DOC_NO, ctx).toString(),
                adapter.queryNacidAcademicRecognition("654321XX", LocalDate.of(2012, 1, 1), ctx).toString(),
                adapter.queryRdsoDiplomaInfo(VALID_EGN, "EGN", "46546", ctx).toString(),
                DrivingCategory("C", LocalDate.of(2012, 4, 1), null, listOf("01.06")).toString(),
                config.toString(),
                ctx.toString(),
            )
            val secrets = listOf(
                VALID_EGN, OTHER_EGN, "ИВАН", "ГЕОРГИЕВ", "ПЕТРОВ", "IVAN", "1985-06-15", "Слатина", DOC_NO, "01.01", "01.06",
                "2012-04-01", "654321XX", "Лиляна", "46546", "Софтуерно", "Петър", "BGOW-PID-ISSUANCE-001",
                "system@bg-open-wallet.egov.bg", "Мария", "RESP-SECRET-7", "2026/77",
            )
            for (text in rendered) {
                for (secret in secrets) {
                    assertTrue(secret !in text) { "toString leaked '$secret': $text" }
                }
                assertTrue("[REDACTED]" in text) { "expected redaction marker: $text" }
            }
            assertTrue("category=C" in rendered[6]) { rendered[6] }
        }
    }
}

private fun testDripTotalDeadline(pki: TestPki) {
    MockRegiXServer(pki, mode = "DRIP").use { server ->
        val config = makeConfig(server.basicUrl, pki.clientMtlsSslContext, pki).copy(timeout = Duration.ofMillis(800))
        RegiXAuthenticSourceAdapter(config).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            val started = System.nanoTime()
            val err = assertThrows<RegiXException> { adapter.queryGraoValidPerson(VALID_EGN, ctx) }
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertEquals("TRANSPORT_TIMEOUT", err.code)
            assertTrue(elapsedMs < 5_000) { "slow-drip body not bounded by total deadline: ${elapsedMs}ms" }
        }
    }
}

fun main() {
    val pki = buildTestPki()
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "bc1-basic-http-all-six-wsdl-operations-over-mtls" to { testBasicHttpAllSixOperationsOverMtls(pki) },
        "bc1-ws-http-soap12-ws-addressing" to { testWsHttpSoap12WsAddressing(pki) },
        "bc1-service-request-data-and-call-context-sequence" to { testServiceRequestDataAndCallContextSequence(pki) },
        "bc1-execute-and-check-result-async" to { testExecuteAndCheckResultAsync(pki) },
        "bc1-xmldsig-result-signature-enforced" to { testXmlDsigResultSignatureEnforced(pki) },
        "am5-soap-fault-has-error-xxe-not-ready-redacted" to { testSoapFaultHasErrorXxeNotReadyRedacted(pki) },
        "invalid-inputs-refused-before-network-call" to { testInvalidInputsRefusedBeforeNetworkCall(pki) },
        "mtls-client-cert-required-by-server" to { testMtlsClientCertRequiredByServer(pki) },
        "bc1-mvr-return-code-and-dl-categories-spellings" to { testMvrReturnCodeAndDlCategoriesSpellings(pki) },
        "am5-duplicate-and-missing-critical-fields" to { testDuplicateAndMissingCriticalFields(pki) },
        "r1-l7-response-element-and-death-date" to { testResponseElementAndDeathDate(pki) },
        "bc2-config-validation-tls-policy-private-network" to { testConfigValidationTlsPolicyAndPrivateNetwork(pki) },
        "bc2-tls-transport-policy-negotiation" to { testTlsTransportPolicyNegotiation(pki) },
        "am5-record-and-config-tostring-redacted" to { testRecordAndConfigToStringRedacted(pki) },
        "r1-h1-total-response-deadline" to { testDripTotalDeadline(pki) },
        "r3-l10-server-element-names-never-echoed" to { testServerElementNamesNeverEchoed(pki) },
        "r4-service-call-id-decimal-bounds" to { testServiceCallIdDecimalBounds(pki) },
        "r4-result-signer-identity-and-end-entity" to { testResultSignerIdentityAndEndEntity(pki) },
    )
    for ((name, fn) in tests) {
        fn()
        println("PASS regix::$name")
    }
    println("All ${tests.size} RegiXAuthenticSourceAdapter tests passed.")
}
