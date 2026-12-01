package bg.openwallet.adapters.qtsp

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.tsp.TSPAlgorithms
import org.bouncycastle.tsp.TimeStampRequestGenerator
import org.bouncycastle.tsp.TimeStampToken
import org.bouncycastle.tsp.TimeStampTokenGenerator

private const val VALID_TOKEN = "bgow-qtsp-oauth-access-token-v2"
private const val CREDENTIAL_ID = "bg-qes-cred-evrotrust-0001"
private const val ISSUED_SAD = "SAD-SCAL2-SIGNED-ACTIVATION-DATA-987654"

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

private data class QtspTestPki(
    val caCert: X509Certificate,
    val serverSslContext: SSLContext,
    val signerKeyPair: KeyPair,
    val signerCert: X509Certificate,
    val tsaKeyPair: KeyPair,
    val tsaCert: X509Certificate,
)

private fun buildQtspTestPki(): QtspTestPki {
    val now = Instant.now()
    val notBefore = Date.from(now.minus(Duration.ofHours(1)))
    val notAfter = Date.from(now.plus(Duration.ofDays(30)))

    fun genEc(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    val caKp = genEc()
    val caDn = X500Name("CN=BGOW QTSP Test Root CA, O=Evrotrust Test, C=BG")
    val caBuilder = JcaX509v3CertificateBuilder(
        caDn,
        BigInteger.valueOf(100),
        notBefore,
        notAfter,
        caDn,
        caKp.public,
    )
    caBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
    caBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    val caSigner = JcaContentSignerBuilder("SHA256withECDSA").build(caKp.private)
    val caCert = JcaX509CertificateConverter().getCertificate(caBuilder.build(caSigner))

    val tlsKp = genEc()
    val tlsBuilder = JcaX509v3CertificateBuilder(
        caDn,
        BigInteger.valueOf(101),
        notBefore,
        notAfter,
        X500Name("CN=localhost, O=Evrotrust Test, C=BG"),
        tlsKp.public,
    )
    tlsBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    tlsBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    tlsBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
    tlsBuilder.addExtension(
        Extension.subjectAlternativeName,
        false,
        GeneralNames(
            arrayOf(
                GeneralName(GeneralName.iPAddress, "127.0.0.1"),
                GeneralName(GeneralName.dNSName, "localhost"),
            ),
        ),
    )
    val tlsCert = JcaX509CertificateConverter().getCertificate(tlsBuilder.build(caSigner))

    val signerKp = genEc()
    val signerBuilder = JcaX509v3CertificateBuilder(
        caDn,
        BigInteger.valueOf(102),
        notBefore,
        notAfter,
        X500Name("CN=Ivan Petrov, SERIALNUMBER=PNOBG-8506151239, C=BG"),
        signerKp.public,
    )
    signerBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    signerBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.nonRepudiation or KeyUsage.digitalSignature))
    val signerCert = JcaX509CertificateConverter().getCertificate(signerBuilder.build(caSigner))

    val tsaKp = genEc()
    val tsaBuilder = JcaX509v3CertificateBuilder(
        caDn,
        BigInteger.valueOf(103),
        notBefore,
        notAfter,
        X500Name("CN=BGOW QTSP Test TSA, O=Evrotrust Test, C=BG"),
        tsaKp.public,
    )
    tsaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    tsaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    // RFC 3161 requires id-kp-timeStamping EKU marked critical
    tsaBuilder.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    val tsaCert = JcaX509CertificateConverter().getCertificate(tsaBuilder.build(caSigner))

    val password = "changeit".toCharArray()
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setKeyEntry("server", tlsKp.private, password, arrayOf(tlsCert, caCert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(ks, password)
    }
    val serverSsl = SSLContext.getInstance("TLSv1.3").apply {
        init(kmf.keyManagers, null, null)
    }

    return QtspTestPki(
        caCert = caCert,
        serverSslContext = serverSsl,
        signerKeyPair = signerKp,
        signerCert = signerCert,
        tsaKeyPair = tsaKp,
        tsaCert = tsaCert,
    )
}

private class MockCscV2Server(private val pki: QtspTestPki) : AutoCloseable {
    @Volatile var keyStatusOverride: String = "enabled"
    @Volatile var keyAlgosOverride: List<String> = listOf(CscV2QtspClient.OID_ECDSA_SHA256)
    @Volatile var returnEmptySad: Boolean = false
    @Volatile var returnExpiredSad: Boolean = false
    @Volatile var tamperSignatureCount: Boolean = false
    @Volatile var forceBadRequestError: Boolean = false

    private val executor = Executors.newFixedThreadPool(4)
    private val server: HttpsServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : HttpsConfigurator(pki.serverSslContext) {
            override fun configure(params: HttpsParameters) {
                val sslParams = sslContext.defaultSSLParameters
                sslParams.protocols = arrayOf("TLSv1.3")
                params.setSSLParameters(sslParams)
            }
        }
        createContext("/csc/v2/") { exchange ->
            val authHeader = exchange.requestHeaders.getFirst("Authorization")
            if (authHeader != "Bearer $VALID_TOKEN") {
                sendJson(
                    exchange,
                    401,
                    mapOf("error" to "invalid_token", "error_description" to "OAuth2 bearer token rejected"),
                )
                return@createContext
            }
            if (forceBadRequestError) {
                sendJson(
                    exchange,
                    400,
                    mapOf("error" to "invalid_request", "error_description" to "Simulated CSC 400 error"),
                )
                return@createContext
            }

            val reqBody = exchange.requestBody.readAllBytes().decodeToString()
            val reqJson = if (reqBody.isNotBlank()) CscJson.parseObject(reqBody) else emptyMap()
            val path = exchange.requestURI.path

            when (path) {
                "/csc/v2/info" -> sendJson(
                    exchange,
                    200,
                    mapOf(
                        "specs" to "2.0.0.0",
                        "name" to BgQtspProvider.EVROTRUST.canonicalName,
                        "region" to "BG",
                        "methods" to listOf(
                            "info",
                            "credentials/list",
                            "credentials/info",
                            "credentials/authorize",
                            "signatures/signHash",
                            "signatures/timestamp",
                        ),
                        "signAlgorithms" to mapOf(
                            "algos" to listOf(CscV2QtspClient.OID_ECDSA_SHA256, CscV2QtspClient.OID_RSA_SHA256),
                        ),
                    ),
                )

                "/csc/v2/credentials/list" -> sendJson(
                    exchange,
                    200,
                    mapOf("credentialIDs" to listOf(CREDENTIAL_ID)),
                )

                "/csc/v2/credentials/info" -> sendJson(
                    exchange,
                    200,
                    mapOf(
                        "SCAL" to "2",
                        "auth" to mapOf("mode" to "explicit"),
                        "key" to mapOf(
                            "status" to keyStatusOverride,
                            "algo" to keyAlgosOverride,
                            "len" to 256,
                        ),
                        "cert" to mapOf(
                            "status" to "valid",
                            "certificates" to listOf(
                                Base64.getEncoder().encodeToString(pki.signerCert.encoded),
                                Base64.getEncoder().encodeToString(pki.caCert.encoded),
                            ),
                        ),
                    ),
                )

                "/csc/v2/credentials/authorize" -> {
                    val sadValue = if (returnEmptySad) "" else ISSUED_SAD
                    val expires = if (returnExpiredSad) 0 else 300
                    sendJson(
                        exchange,
                        200,
                        mapOf("SAD" to sadValue, "expiresIn" to expires),
                    )
                }

                "/csc/v2/signatures/signHash" -> {
                    val sad = reqJson["SAD"] as? String
                    if (sad != ISSUED_SAD) {
                        sendJson(
                            exchange,
                            400,
                            mapOf("error" to "invalid_sad", "error_description" to "SAD is invalid or expired"),
                        )
                        return@createContext
                    }
                    val hashesRaw = (reqJson["hashes"] as? List<*>).orEmpty()
                    val sigs = hashesRaw.map { h ->
                        val digest = Base64.getDecoder().decode(h as String)
                        val sig = Signature.getInstance("NONEwithECDSA")
                        sig.initSign(pki.signerKeyPair.private)
                        sig.update(digest)
                        Base64.getEncoder().encodeToString(sig.sign())
                    }
                    val returnedSigs = if (tamperSignatureCount) sigs + sigs.first() else sigs
                    sendJson(exchange, 200, mapOf("signatures" to returnedSigs))
                }

                "/csc/v2/signatures/timestamp" -> {
                    val hash = Base64.getDecoder().decode(reqJson["hash"] as String)
                    val tstBytes = createRfc3161Token(hash)
                    sendJson(
                        exchange,
                        200,
                        mapOf("timestamp" to Base64.getEncoder().encodeToString(tstBytes)),
                    )
                }

                else -> sendJson(
                    exchange,
                    404,
                    mapOf("error" to "not_found", "error_description" to "Unknown endpoint $path"),
                )
            }
        }
        this.executor = this@MockCscV2Server.executor
        start()
    }

    val baseUrl: String = "https://127.0.0.1:${server.address.port}"

    private fun createRfc3161Token(sha256Hash: ByteArray): ByteArray {
        val digestProvider = JcaDigestCalculatorProviderBuilder().build()
        val sha256DigestCalc = digestProvider.get(AlgorithmIdentifier(TSPAlgorithms.SHA256))
        val signerInfoGen = JcaSimpleSignerInfoGeneratorBuilder()
            .build("SHA256withECDSA", pki.tsaKeyPair.private, pki.tsaCert)
        val tokenGen = TimeStampTokenGenerator(
            signerInfoGen,
            sha256DigestCalc,
            ASN1ObjectIdentifier("1.3.6.1.4.1.48414.1.1"),
        )
        tokenGen.addCertificates(JcaCertStore(listOf(pki.tsaCert, pki.caCert)))
        val reqGen = TimeStampRequestGenerator().apply { setCertReq(true) }
        val tsReq = reqGen.generate(TSPAlgorithms.SHA256, sha256Hash)
        val token = tokenGen.generate(tsReq, BigInteger.valueOf(System.nanoTime()), Date())
        return token.encoded
    }

    private fun sendJson(
        exchange: com.sun.net.httpserver.HttpExchange,
        status: Int,
        payload: Map<String, Any>,
    ) {
        val bytes = CscJson.encode(payload).toByteArray(Charsets.UTF_8)
        exchange.responseHeaders.add("Content-Type", "application/json; charset=utf-8")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }
}

private fun testProviderProfilesMetadata() {
    val all = BgQtspProvider.entries
    assertEquals(5, all.size)
    for (p in all) {
        assertEquals("BG", p.countryCode)
        assertEquals("/csc/v2", p.defaultCscBasePath)
        assertTrue(p.canonicalName.isNotBlank())
        assertTrue(p.providerOid.isNotBlank())
    }
}

private fun testFullCscV2QesFlowAndCryptographicVerification(pki: QtspTestPki) {
    MockCscV2Server(pki).use { server ->
        var currentNow = Instant.parse("2026-08-20T12:00:00Z")
        val client = CscV2QtspClient(
            config = QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = VALID_TOKEN,
                trustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
            clock = { currentNow },
        )

        // 1. info()
        val info = client.info()
        assertTrue(info.specs.startsWith("2."))
        assertEquals(BgQtspProvider.EVROTRUST.canonicalName, info.name)
        assertEquals("BG", info.region)
        assertTrue("signatures/signHash" in info.methods)
        assertTrue(CscV2QtspClient.OID_ECDSA_SHA256 in info.signAlgorithms)

        // 2. listCredentials()
        val creds = client.listCredentials(maxResults = 10)
        assertEquals(listOf(CREDENTIAL_ID), creds)

        // 3. credentialInfo()
        val credInfo = client.credentialInfo(CREDENTIAL_ID, certificates = "chain")
        assertEquals("enabled", credInfo.keyStatus)
        assertEquals("valid", credInfo.certStatus)
        assertEquals("2", credInfo.scal)
        assertEquals(2, credInfo.certificates.size)
        val leafCert = credInfo.certificates.first()
        assertTrue(leafCert.subjectX500Principal.name.contains("Ivan Petrov"))

        // 4. authorize()
        val doc1 = "BG Open Wallet QES Contract #1".toByteArray(Charsets.UTF_8)
        val doc2 = "BG Open Wallet QES Contract #2".toByteArray(Charsets.UTF_8)
        val hash1 = MessageDigest.getInstance("SHA-256").digest(doc1)
        val hash2 = MessageDigest.getInstance("SHA-256").digest(doc2)
        val sadAuth = client.authorize(
            credentialId = CREDENTIAL_ID,
            hashes = listOf(hash1, hash2),
            numSignatures = 2,
            otpOrNull = "482910",
            description = "Sign 2 documents with BG QES",
        )
        assertEquals(ISSUED_SAD, sadAuth.sad)
        assertEquals(300, sadAuth.expiresIn)
        assertTrue(!sadAuth.isExpired(currentNow))

        // 5. signHash() + verify real ECDSA signatures against returned X.509 certificate!
        val signatures = client.signHash(
            credentialId = CREDENTIAL_ID,
            authorization = sadAuth,
            hashes = listOf(hash1, hash2),
            hashAlgoOid = CscV2QtspClient.OID_SHA256,
            signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
        )
        assertEquals(2, signatures.size)
        for ((doc, sigBytes) in listOf(doc1 to signatures[0], doc2 to signatures[1])) {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(leafCert.publicKey)
            verifier.update(doc)
            assertTrue(verifier.verify(sigBytes)) { "QES ECDSA signature must verify against returned X.509 leaf cert" }
        }

        // 6. timestamp() + verify RFC 3161 TST structure, imprint hash & TSA signature!
        val tstBytes = client.timestamp(hash1, CscV2QtspClient.OID_SHA256)
        val tst = TimeStampToken(CMSSignedData(tstBytes))
        assertTrue(tst.timeStampInfo.messageImprintDigest.contentEquals(hash1)) {
            "RFC 3161 TST imprint digest must match submitted hash"
        }
        assertTrue(tst.isSignatureValid(JcaSimpleSignerInfoVerifierBuilder().build(pki.tsaCert))) {
            "RFC 3161 TST signature must validate against TSA certificate"
        }

        // 7. Locally expired SAD rejected fail-closed before network call
        currentNow = currentNow.plusSeconds(301)
        val expiredErr = assertThrows<CscV2Exception> {
            client.signHash(
                credentialId = CREDENTIAL_ID,
                authorization = sadAuth,
                hashes = listOf(hash1),
                hashAlgoOid = CscV2QtspClient.OID_SHA256,
                signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
            )
        }
        assertEquals("EXPIRED_SAD", expiredErr.code)
    }
}

private fun testNegativeConfigAndFailClosedRefusals(pki: QtspTestPki) {
    // Non-HTTPS URL rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.B_TRUST_BORICA,
            baseUrl = "http://csc.b-trust.org",
            oauthBearerToken = VALID_TOKEN,
        )
    }

    // Blank / unconfigured URL rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.INFONOTARY,
            baseUrl = "   ",
            oauthBearerToken = VALID_TOKEN,
        )
    }

    // Blank OAuth token rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.STAMPIT,
            baseUrl = "https://csc.stampit.org",
            oauthBearerToken = "",
        )
    }

    // Loopback refused unless allowLoopbackTlsForTest = true
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.EUROTRUST,
            baseUrl = "https://127.0.0.1:8443",
            oauthBearerToken = VALID_TOKEN,
            allowLoopbackTlsForTest = false,
        )
    }

    MockCscV2Server(pki).use { server ->
        val sampleHash = MessageDigest.getInstance("SHA-256").digest("test".toByteArray())

        // HTTP 401 CSC error rejected fail-closed
        val badTokenClient = CscV2QtspClient(
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = "wrong-token",
                trustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
        )
        val err401 = assertThrows<CscV2Exception> { badTokenClient.info() }
        assertEquals("CSC_ERROR", err401.code)
        assertEquals(401, err401.httpStatus)
        assertEquals("invalid_token", err401.cscError)

        val client = CscV2QtspClient(
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = VALID_TOKEN,
                trustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
        )

        // HTTP 400 CSC error rejected fail-closed
        server.forceBadRequestError = true
        val err400 = assertThrows<CscV2Exception> { client.listCredentials() }
        assertEquals("CSC_ERROR", err400.code)
        assertEquals(400, err400.httpStatus)
        assertEquals("invalid_request", err400.cscError)
        server.forceBadRequestError = false

        // Empty SAD from client input rejected
        val emptySadInputErr = assertThrows<CscV2Exception> {
            client.signHash(
                credentialId = CREDENTIAL_ID,
                sad = "   ",
                hashes = listOf(sampleHash),
                hashAlgoOid = CscV2QtspClient.OID_SHA256,
                signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
            )
        }
        assertEquals("EMPTY_SAD", emptySadInputErr.code)

        // Empty SAD from server rejected
        server.returnEmptySad = true
        val emptySadServerErr = assertThrows<CscV2Exception> {
            client.authorize(CREDENTIAL_ID, listOf(sampleHash))
        }
        assertEquals("EMPTY_SAD", emptySadServerErr.code)
        server.returnEmptySad = false

        // Expired SAD (expiresIn=0) from server rejected
        server.returnExpiredSad = true
        val expiredSadServerErr = assertThrows<CscV2Exception> {
            client.authorize(CREDENTIAL_ID, listOf(sampleHash))
        }
        assertEquals("EXPIRED_SAD", expiredSadServerErr.code)
        server.returnExpiredSad = false

        // Tampered numSignatures != hashes.size rejected
        val mismatchNumErr = assertThrows<CscV2Exception> {
            client.authorize(CREDENTIAL_ID, listOf(sampleHash), numSignatures = 2)
        }
        assertEquals("HASH_COUNT_MISMATCH", mismatchNumErr.code)

        // Tampered signature count returned by server rejected
        server.tamperSignatureCount = true
        val sigCountErr = assertThrows<CscV2Exception> {
            client.signHash(
                credentialId = CREDENTIAL_ID,
                sad = ISSUED_SAD,
                hashes = listOf(sampleHash),
                hashAlgoOid = CscV2QtspClient.OID_SHA256,
                signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
            )
        }
        assertEquals("SIGNATURE_COUNT_MISMATCH", sigCountErr.code)
        server.tamperSignatureCount = false

        // Disabled key status rejected
        server.keyStatusOverride = "disabled"
        val disabledKeyErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
        assertEquals("KEY_NOT_ENABLED", disabledKeyErr.code)
        server.keyStatusOverride = "enabled"

        // Unsupported signing algorithm OID rejected
        server.keyAlgosOverride = listOf("1.2.840.113549.1.1.5") // legacy SHA1withRSA
        val weakAlgoErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
        assertEquals("UNSUPPORTED_SIGN_ALGORITHM", weakAlgoErr.code)
        server.keyAlgosOverride = listOf(CscV2QtspClient.OID_ECDSA_SHA256)
    }
}

fun main() {
    val pki = buildQtspTestPki()
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "providerProfilesMetadata" to ::testProviderProfilesMetadata,
        "fullCscV2QesFlowAndCryptographicVerification" to { testFullCscV2QesFlowAndCryptographicVerification(pki) },
        "negativeConfigAndFailClosedRefusals" to { testNegativeConfigAndFailClosedRefusals(pki) },
    )
    for ((name, fn) in tests) {
        fn()
        println("PASS qtsp::$name")
    }
    println("All ${tests.size} CscV2QtspClient tests passed.")
}
