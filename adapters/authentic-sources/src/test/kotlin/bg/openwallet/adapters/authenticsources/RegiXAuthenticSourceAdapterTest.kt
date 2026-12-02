package bg.openwallet.adapters.authenticsources

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsExchange
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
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

private const val VALID_EGN = "8506151239"
private const val INVALID_EGN = "8506151238"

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

private data class TestPki(
    val caCert: X509Certificate,
    val serverSslContext: SSLContext,
    val clientMtlsSslContext: SSLContext,
    val clientNoCertSslContext: SSLContext,
)

private fun buildTestPki(): TestPki {
    val now = Instant.now()
    val notBefore = Date.from(now.minus(Duration.ofHours(1)))
    val notAfter = Date.from(now.plus(Duration.ofDays(30)))

    fun genEc(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    val caKp = genEc()
    val caName = X500Name("CN=BGOW RegiX Test CA, O=MEU, C=BG")
    val caBuilder = JcaX509v3CertificateBuilder(
        caName,
        BigInteger.valueOf(1),
        notBefore,
        notAfter,
        caName,
        caKp.public,
    )
    caBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
    caBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    val caSigner = JcaContentSignerBuilder("SHA256withECDSA").build(caKp.private)
    val caCert = JcaX509CertificateConverter().getCertificate(caBuilder.build(caSigner))

    val serverKp = genEc()
    val serverBuilder = JcaX509v3CertificateBuilder(
        caName,
        BigInteger.valueOf(2),
        notBefore,
        notAfter,
        X500Name("CN=localhost, O=RegiX Test, C=BG"),
        serverKp.public,
    )
    serverBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    serverBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    serverBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
    serverBuilder.addExtension(
        Extension.subjectAlternativeName,
        false,
        GeneralNames(
            arrayOf(
                GeneralName(GeneralName.iPAddress, "127.0.0.1"),
                GeneralName(GeneralName.dNSName, "localhost"),
            ),
        ),
    )
    val serverCert = JcaX509CertificateConverter().getCertificate(serverBuilder.build(caSigner))

    val clientKp = genEc()
    val clientBuilder = JcaX509v3CertificateBuilder(
        caName,
        BigInteger.valueOf(3),
        notBefore,
        notAfter,
        X500Name("CN=bg-open-wallet-regix-client, O=BGOW, C=BG"),
        clientKp.public,
    )
    clientBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    clientBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    clientBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
    val clientCert = JcaX509CertificateConverter().getCertificate(clientBuilder.build(caSigner))

    fun makeSslContext(keyPair: KeyPair?, certChain: Array<X509Certificate>?): SSLContext {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustStore)
        }
        val keyManagers = if (keyPair != null && certChain != null) {
            val password = "changeit".toCharArray()
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry("identity", keyPair.private, password, certChain)
            }
            KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(keyStore, password)
            }.keyManagers
        } else {
            null
        }
        return SSLContext.getInstance("TLSv1.3").apply {
            init(keyManagers, tmf.trustManagers, null)
        }
    }

    return TestPki(
        caCert = caCert,
        serverSslContext = makeSslContext(serverKp, arrayOf(serverCert, caCert)),
        clientMtlsSslContext = makeSslContext(clientKp, arrayOf(clientCert, caCert)),
        clientNoCertSslContext = makeSslContext(null, null),
    )
}

private class MockRegiXServer(
    pki: TestPki,
    @Volatile var mode: String = "NORMAL",
) : AutoCloseable {
    val requestCount = AtomicInteger(0)
    @Volatile var lastRequestBody: String = ""
    @Volatile var lastPeerDn: String = ""

    private val executor = Executors.newFixedThreadPool(4)
    private val server: HttpsServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : HttpsConfigurator(pki.serverSslContext) {
            override fun configure(params: HttpsParameters) {
                val sslParams = sslContext.defaultSSLParameters
                sslParams.needClientAuth = true
                sslParams.protocols = arrayOf("TLSv1.3")
                params.setSSLParameters(sslParams)
            }
        }
        createContext("/RegiXEntryPointV2.svc") { exchange ->
            val httpsExchange = exchange as HttpsExchange
            requestCount.incrementAndGet()
            val peerCert = httpsExchange.sslSession.peerCertificates.firstOrNull() as? X509Certificate
            lastPeerDn = peerCert?.subjectX500Principal?.name ?: ""
            val body = exchange.requestBody.readAllBytes().decodeToString()
            lastRequestBody = body

            val (status, xml) = when (mode) {
                "SOAP_FAULT" -> 500 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
                      <soap:Body>
                        <soap:Fault>
                          <faultcode>soap:Server</faultcode>
                          <faultstring>Registry backend unavailable</faultstring>
                        </soap:Fault>
                      </soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "HAS_ERROR" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body>
                        <reg:ExecuteSynchronousResponse>
                          <reg:ExecuteSynchronousResult>
                            <reg:HasError>true</reg:HasError>
                            <reg:Error>Access denied for administration OID</reg:Error>
                          </reg:ExecuteSynchronousResult>
                        </reg:ExecuteSynchronousResponse>
                      </soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "XXE" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <!DOCTYPE regix [ <!ENTITY secret SYSTEM "file:///etc/passwd"> ]>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
                      <soap:Body><Data>&secret;</Data></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "EGN_MISMATCH" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:HasError>false</reg:HasError>
                        <reg:Data><reg:Response>
                          <ValidPersonResponse>
                            <EGN>7501020018</EGN>
                            <FirstName>ИВАН</FirstName>
                            <FamilyName>ПЕТРОВ</FamilyName>
                            <BirthDate>1985-06-15</BirthDate>
                            <Nationality>BG</Nationality>
                            <PermanentAddress>София</PermanentAddress>
                          </ValidPersonResponse>
                        </reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "MISSING_EGN" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:HasError>false</reg:HasError>
                        <reg:Data><reg:Response>
                          <ValidPersonResponse>
                            <FirstName>ИВАН</FirstName>
                            <FamilyName>ПЕТРОВ</FamilyName>
                            <BirthDate>1985-06-15</BirthDate>
                            <Nationality>BG</Nationality>
                            <PermanentAddress>София</PermanentAddress>
                          </ValidPersonResponse>
                        </reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "MISSING_HAS_ERROR" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:Data><reg:Response>
                          <ValidPersonResponse>
                            <EGN>$VALID_EGN</EGN>
                            <FirstName>ИВАН</FirstName>
                            <FamilyName>ПЕТРОВ</FamilyName>
                            <BirthDate>1985-06-15</BirthDate>
                            <Nationality>BG</Nationality>
                            <PermanentAddress>София</PermanentAddress>
                          </ValidPersonResponse>
                        </reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "DUPLICATE_HAS_ERROR" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:HasError>false</reg:HasError>
                        <reg:HasError>true</reg:HasError>
                        <reg:Data><reg:Response>
                          <ValidPersonResponse>
                            <EGN>$VALID_EGN</EGN>
                            <FirstName>ИВАН</FirstName>
                            <FamilyName>ПЕТРОВ</FamilyName>
                            <BirthDate>1985-06-15</BirthDate>
                            <Nationality>BG</Nationality>
                            <PermanentAddress>София</PermanentAddress>
                          </ValidPersonResponse>
                        </reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "DUPLICATE_EGN" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:HasError>false</reg:HasError>
                        <reg:Data><reg:Response>
                          <ValidPersonResponse>
                            <EGN>$VALID_EGN</EGN>
                            <EGN>7501020018</EGN>
                            <FirstName>ИВАН</FirstName>
                            <FamilyName>ПЕТРОВ</FamilyName>
                            <BirthDate>1985-06-15</BirthDate>
                            <Nationality>BG</Nationality>
                            <PermanentAddress>София</PermanentAddress>
                          </ValidPersonResponse>
                        </reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                "DUPLICATE_BODY" -> 200 to """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">
                      <soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>
                        <reg:HasError>false</reg:HasError>
                        <reg:Data><reg:Response><ValidPersonResponse><EGN>$VALID_EGN</EGN></ValidPersonResponse></reg:Response></reg:Data>
                      </reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>
                      <soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>Hidden fault</faultstring></soap:Fault></soap:Body>
                    </soap:Envelope>
                """.trimIndent()

                else -> 200 to buildSuccessResponse(body)
            }

            val bytes = xml.toByteArray(Charsets.UTF_8)
            exchange.responseHeaders.add("Content-Type", "text/xml; charset=utf-8")
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }
        this.executor = this@MockRegiXServer.executor
        start()
    }

    val url: String = "https://127.0.0.1:${server.address.port}/RegiXEntryPointV2.svc"

    private fun buildSuccessResponse(requestBody: String): String {
        val innerData = when {
            requestBody.contains(RegiXAuthenticSourceAdapter.OP_GRAO_VALID_PERSON_SEARCH) -> """
                <ValidPersonResponse>
                  <EGN>$VALID_EGN</EGN>
                  <FirstName>ИВАН</FirstName>
                  <MiddleName>ГЕОРГИЕВ</MiddleName>
                  <FamilyName>ПЕТРОВ</FamilyName>
                  <BirthDate>1985-06-15</BirthDate>
                  <Nationality>BG</Nationality>
                  <PermanentAddress>гр. София, ул. Гурко 6</PermanentAddress>
                </ValidPersonResponse>
            """.trimIndent()

            requestBody.contains(RegiXAuthenticSourceAdapter.OP_MVR_DRIVING_LICENSE) -> """
                <DrivingLicenseResponse>
                  <EGN>$VALID_EGN</EGN>
                  <DocumentNumber>281234567</DocumentNumber>
                  <IssueDate>2022-03-10</IssueDate>
                  <ExpiryDate>2032-03-10</ExpiryDate>
                  <IssuingAuthority>МВР София</IssuingAuthority>
                  <Categories>
                    <DrivingCategory>
                      <Code>B</Code>
                      <IssueDate>2012-04-01</IssueDate>
                      <ExpiryDate>2032-03-10</ExpiryDate>
                      <Restrictions>01.01</Restrictions>
                    </DrivingCategory>
                    <DrivingCategory>
                      <Code>AM</Code>
                      <IssueDate>2012-04-01</IssueDate>
                      <ExpiryDate>2032-03-10</ExpiryDate>
                    </DrivingCategory>
                  </Categories>
                </DrivingLicenseResponse>
            """.trimIndent()

            requestBody.contains(RegiXAuthenticSourceAdapter.OP_NHIF_HEALTH_INSURANCE) -> """
                <HealthInsuranceResponse>
                  <EGN>$VALID_EGN</EGN>
                  <IsInsured>true</IsInsured>
                  <EhicNumber>80100001234567890123</EhicNumber>
                  <ValidUntil>2028-12-31</ValidUntil>
                  <IssuingInstitution>НЗОК - 2201</IssuingInstitution>
                </HealthInsuranceResponse>
            """.trimIndent()

            requestBody.contains(RegiXAuthenticSourceAdapter.OP_NACID_DIPLOMA) -> """
                <DiplomaResponse>
                  <EGN>$VALID_EGN</EGN>
                  <University>Софийски университет „Св. Климент Охридски“</University>
                  <Degree>Магистър</Degree>
                  <Specialty>Компютърни науки</Specialty>
                  <DiplomaNumber>SU-2010-004219</DiplomaNumber>
                  <GraduationDate>2010-07-15</GraduationDate>
                </DiplomaResponse>
            """.trimIndent()

            else -> error("Unexpected RegiX operation in test request")
        }

        return buildString {
            append("""<?xml version="1.0" encoding="UTF-8"?>""")
            append("""<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:reg="http://egov.bg/RegiX/RegiXEntryPointV2">""")
            append("<soap:Body><reg:ExecuteSynchronousResponse><reg:ExecuteSynchronousResult>")
            append("<reg:HasError>false</reg:HasError><reg:Data><reg:Response>")
            append(innerData)
            append("</reg:Response></reg:Data></reg:ExecuteSynchronousResult></reg:ExecuteSynchronousResponse></soap:Body>")
            append("</soap:Envelope>")
        }
    }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }
}

private fun makeConfig(
    url: String,
    sslContext: SSLContext,
    allowLoopback: Boolean = true,
): RegiXConfig = RegiXConfig(
    entryPointUrl = url,
    administrationOid = "2.16.100.1.1.1.1.13",
    administrationName = "Министерство на електронното управление",
    serviceUri = "BGOW-PID-ISSUANCE-001",
    employeeIdentifier = "system@bg-open-wallet.egov.bg",
    mtlsSslContext = sslContext,
    timeout = Duration.ofSeconds(10),
    allowLoopbackTlsForTest = allowLoopback,
)

private fun testAllFourBulgarianRegistriesOverMtls(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val adapter = RegiXAuthenticSourceAdapter(makeConfig(server.url, pki.clientMtlsSslContext))
        val ctx = adapter.defaultCallContext(
            lawReason = "чл. 2, ал. 1 от ЗЕУ & Регламент (ЕС) 2024/1183 <eIDAS 2.0>",
            remark = "PID & EAA issuance",
        )

        // 1. ГРАО (МРРБ)
        val grao = adapter.queryGraoPerson(VALID_EGN, ctx)
        assertEquals(VALID_EGN, grao.egn)
        assertEquals("ИВАН", grao.firstName)
        assertEquals("ГЕОРГИЕВ", grao.middleName)
        assertEquals("ПЕТРОВ", grao.familyName)
        assertEquals(LocalDate.of(1985, 6, 15), grao.birthDate)
        assertEquals("BG", grao.nationality)
        assertEquals("гр. София, ул. Гурко 6", grao.permanentAddress)
        assertTrue(server.lastPeerDn.contains("bg-open-wallet-regix-client")) {
            "Server must authenticate client mTLS cert; got '${server.lastPeerDn}'"
        }
        assertTrue(server.lastRequestBody.contains("&amp;")) { "XML escaping must escape '&' in LawReason" }
        assertTrue(server.lastRequestBody.contains("&lt;eIDAS 2.0&gt;")) { "XML escaping must escape '<' and '>'" }

        // 2. МВР-СУМПС
        val mvr = adapter.queryMvrDrivingLicense(VALID_EGN, ctx)
        assertEquals(VALID_EGN, mvr.egn)
        assertEquals("281234567", mvr.documentNumber)
        assertEquals(LocalDate.of(2022, 3, 10), mvr.issueDate)
        assertEquals(LocalDate.of(2032, 3, 10), mvr.expiryDate)
        assertEquals("МВР София", mvr.issuingAuthority)
        assertEquals(2, mvr.categories.size)
        assertEquals("B", mvr.categories[0].code)
        assertEquals("01.01", mvr.categories[0].restrictions)
        assertEquals("AM", mvr.categories[1].code)
        assertEquals(null, mvr.categories[1].restrictions)

        // 3. НЗОК
        val nhif = adapter.queryNhifHealthInsurance(VALID_EGN, ctx)
        assertEquals(VALID_EGN, nhif.egn)
        assertEquals(true, nhif.isInsured)
        assertEquals("80100001234567890123", nhif.ehicNumber)
        assertEquals(LocalDate.of(2028, 12, 31), nhif.validUntil)
        assertEquals("НЗОК - 2201", nhif.issuingInstitution)

        // 4. НАЦИД
        val nacid = adapter.queryNacidDiploma(VALID_EGN, ctx)
        assertEquals(VALID_EGN, nacid.egn)
        assertEquals("Софийски университет „Св. Климент Охридски“", nacid.university)
        assertEquals("Магистър", nacid.degree)
        assertEquals("Компютърни науки", nacid.specialty)
        assertEquals("SU-2010-004219", nacid.diplomaNumber)
        assertEquals(LocalDate.of(2010, 7, 15), nacid.graduationDate)

        assertEquals(4, server.requestCount.get())
    }
}

private fun testSoapFaultHasErrorAndXxeRejected(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val adapter = RegiXAuthenticSourceAdapter(makeConfig(server.url, pki.clientMtlsSslContext))
        val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")

        server.mode = "SOAP_FAULT"
        val faultErr = assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }
        assertEquals("SOAP_FAULT", faultErr.code)
        assertTrue(faultErr.message?.contains("Registry backend unavailable") == true)

        server.mode = "HAS_ERROR"
        val regixErr = assertThrows<RegiXException> { adapter.queryMvrDrivingLicense(VALID_EGN, ctx) }
        assertEquals("REGIX_OPERATION_ERROR", regixErr.code)
        assertTrue(regixErr.message?.contains("Access denied") == true)

        server.mode = "XXE"
        val xxeErr = assertThrows<RegiXException> { adapter.queryNhifHealthInsurance(VALID_EGN, ctx) }
        assertEquals("XML_PARSE_ERROR", xxeErr.code)
    }
}

private fun testInvalidEgnRejectedBeforeNetworkCall(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        val adapter = RegiXAuthenticSourceAdapter(makeConfig(server.url, pki.clientMtlsSslContext))
        val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")

        val err = assertThrows<RegiXException> {
            adapter.queryGraoPerson(INVALID_EGN, ctx)
        }
        assertEquals("INVALID_EGN", err.code)
        assertEquals(0, server.requestCount.get())
    }
}

private fun testMissingLawReasonAndNonHttpsConfigRejected(pki: TestPki) {
    assertThrows<IllegalArgumentException> {
        RegiXCallContext(
            serviceUri = "BGOW-001",
            serviceType = "Service",
            employeeIdentifier = "emp@egov.bg",
            lawReason = "   ",
            administrationOid = "2.16.100.1",
            administrationName = "MEU",
        )
    }

    assertThrows<IllegalArgumentException> {
        makeConfig("http://regix.egov.bg/RegiXEntryPointV2.svc", pki.clientMtlsSslContext, allowLoopback = false)
    }

    assertThrows<IllegalArgumentException> {
        makeConfig("https://127.0.0.1:8443/RegiXEntryPointV2.svc", pki.clientMtlsSslContext, allowLoopback = false)
    }
}

private fun testMtlsClientCertRequiredByServer(pki: TestPki) {
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.url, pki.clientNoCertSslContext)).use { noCertAdapter ->
            val ctx = noCertAdapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")
            val err = assertThrows<RegiXException> {
                noCertAdapter.queryGraoPerson(VALID_EGN, ctx)
            }
            assertEquals("TRANSPORT_FAILURE", err.code)
            assertEquals(0, server.requestCount.get())
        }
    }
}

private fun testHardeningH7H8L2M1Regressions(pki: TestPki) {
    // M-1: Invalid EGN error message must not leak raw EGN
    MockRegiXServer(pki).use { server ->
        RegiXAuthenticSourceAdapter(makeConfig(server.url, pki.clientMtlsSslContext)).use { adapter ->
            val ctx = adapter.defaultCallContext(lawReason = "чл. 2 от ЗЕУ")

            val invalidEgnErr = assertThrows<RegiXException> { adapter.queryGraoPerson(INVALID_EGN, ctx) }
            assertEquals("INVALID_EGN", invalidEgnErr.code)
            assertTrue(!invalidEgnErr.message.orEmpty().contains(INVALID_EGN)) {
                "INVALID_EGN error must not leak raw EGN: ${invalidEgnErr.message}"
            }

            // H-7: Returned EGN mismatch rejected
            server.mode = "EGN_MISMATCH"
            val mismatchErr = assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }
            assertEquals("EGN_MISMATCH", mismatchErr.code)
            assertTrue(!mismatchErr.message.orEmpty().contains(VALID_EGN))

            // H-7: Missing EGN rejected (no silent fallback to queried EGN)
            server.mode = "MISSING_EGN"
            val missingEgnErr = assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }
            assertEquals("EGN_MISMATCH", missingEgnErr.code)

            // H-7: Missing HasError fails closed
            server.mode = "MISSING_HAS_ERROR"
            val missingHasErr = assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }
            assertEquals("MISSING_HAS_ERROR", missingHasErr.code)

            // Round-2 LOW-2: Duplicate critical SOAP/RegiX elements rejected fail-closed
            server.mode = "DUPLICATE_HAS_ERROR"
            assertEquals(
                "AMBIGUOUS_XML_ELEMENT",
                assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }.code,
            )

            server.mode = "DUPLICATE_EGN"
            assertEquals(
                "AMBIGUOUS_XML_ELEMENT",
                assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }.code,
            )

            server.mode = "DUPLICATE_BODY"
            assertEquals(
                "AMBIGUOUS_XML_ELEMENT",
                assertThrows<RegiXException> { adapter.queryGraoPerson(VALID_EGN, ctx) }.code,
            )
        }
    }

    // L-2: Illegal XML 1.0 control chars rejected in CallContext & xmlEscape
    assertThrows<IllegalArgumentException> {
        RegiXCallContext(
            serviceUri = "BGOW-001",
            serviceType = "Service",
            employeeIdentifier = "emp@egov.bg",
            lawReason = "чл. 2\u0000от ЗЕУ",
            administrationOid = "2.16.100.1",
            administrationName = "MEU",
        )
    }
    assertThrows<IllegalArgumentException> { RegiXAuthenticSourceAdapter.xmlEscape("bad\u000Bchar") }

    // L-2: Strict parseIsoDate rejects trailing garbage, accepts valid ISO date & timestamps
    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10", "test"))
    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10T14:30:00+02:00", "test"))
    assertEquals(LocalDate.of(2022, 3, 10), RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10T14:30:00", "test"))
    assertEquals(
        "INVALID_DATE",
        assertThrows<RegiXException> { RegiXAuthenticSourceAdapter.parseIsoDate("2022-03-10GARBAGE", "test") }.code,
    )

    // H-8 / L-5 / Round-2 HIGH-2: SSRF private/link-local/CGNAT/ULA/NAT64/SIIT/v4-compat/6to4/Teredo/doc & query/fragment rejected
    for (badUrl in listOf(
        "https://169.254.169.254/RegiXEntryPointV2.svc",
        "https://10.0.0.1/RegiXEntryPointV2.svc",
        "https://100.64.0.1/RegiXEntryPointV2.svc",
        "https://[fc00::1]/RegiXEntryPointV2.svc",
        "https://[64:ff9b::169.254.169.254]/RegiXEntryPointV2.svc",
        "https://[::ffff:0:169.254.169.254]/RegiXEntryPointV2.svc",
        "https://[::127.0.0.1]/RegiXEntryPointV2.svc",
        "https://[2002:a9fe:a9fe::1]/RegiXEntryPointV2.svc",
        "https://[2001:0000::1]/RegiXEntryPointV2.svc",
        "https://[2001:db8::1]/RegiXEntryPointV2.svc",
        "https://regix.egov.bg/RegiXEntryPointV2.svc?x=1",
        "https://regix.egov.bg/RegiXEntryPointV2.svc#frag",
    )) {
        assertThrows<IllegalArgumentException> {
            makeConfig(badUrl, pki.clientMtlsSslContext, allowLoopback = false)
        }
    }
}

fun main() {
    val pki = buildTestPki()
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "allFourBulgarianRegistriesOverMtls" to { testAllFourBulgarianRegistriesOverMtls(pki) },
        "soapFaultHasErrorAndXxeRejected" to { testSoapFaultHasErrorAndXxeRejected(pki) },
        "invalidEgnRejectedBeforeNetworkCall" to { testInvalidEgnRejectedBeforeNetworkCall(pki) },
        "missingLawReasonAndNonHttpsConfigRejected" to { testMissingLawReasonAndNonHttpsConfigRejected(pki) },
        "mtlsClientCertRequiredByServer" to { testMtlsClientCertRequiredByServer(pki) },
        "hardeningH7H8L2M1Regressions" to { testHardeningH7H8L2M1Regressions(pki) },
    )
    for ((name, fn) in tests) {
        fn()
        println("PASS regix::$name")
    }
    println("All ${tests.size} RegiXAuthenticSourceAdapter tests passed.")
}
