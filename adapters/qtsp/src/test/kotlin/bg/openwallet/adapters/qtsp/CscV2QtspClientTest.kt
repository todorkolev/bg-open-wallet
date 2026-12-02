package bg.openwallet.adapters.qtsp

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.cms.Attribute
import org.bouncycastle.asn1.cms.AttributeTable
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.SignedData
import org.bouncycastle.asn1.cms.SignerInfo
import org.bouncycastle.asn1.ess.ESSCertIDv2
import org.bouncycastle.asn1.ess.SigningCertificateV2
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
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
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.tsp.TSPAlgorithms
import org.bouncycastle.tsp.TimeStampRequestGenerator
import org.bouncycastle.tsp.TimeStampToken
import org.bouncycastle.tsp.TimeStampTokenGenerator

internal const val VALID_TOKEN = "bgow-qtsp-oauth-access-token-v2"
internal const val CREDENTIAL_ID = "bg-qes-cred-evrotrust-0001"
internal const val ISSUED_SAD = "SAD-SCAL2-SIGNED-ACTIVATION-DATA-987654"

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

internal data class QtspTestPki(
    val caKeyPair: KeyPair,
    val caCert: X509Certificate,
    val serverSslContext: SSLContext,
    val signerKeyPair: KeyPair,
    val signerCert: X509Certificate,
    val expiredSignerCert: X509Certificate,
    val nonCaInterSignerCert: X509Certificate,
    val tsaKeyPair: KeyPair,
    val tsaCert: X509Certificate,
    val nonTsaKeyPair: KeyPair,
    val nonTsaCert: X509Certificate,
    val nonCriticalEkuTsaKeyPair: KeyPair,
    val nonCriticalEkuTsaCert: X509Certificate,
    val weakRsaTsaKeyPair: KeyPair,
    val weakRsaTsaCert: X509Certificate,
    val rsaTsaKeyPair: KeyPair,
    val rsaTsaCert: X509Certificate,
    val tlsCaCert: X509Certificate = caCert,
    val tsaCaKeyPair: KeyPair = caKeyPair,
    val tsaCaCert: X509Certificate = caCert,
    val tlsCert: X509Certificate? = null,
)

/**
 * ETSI EN 319 412-5 QcCompliance + QcSSCD + QcType statements carried by a qualified QES leaf. [qcTypes] defaults to
 * id-etsi-qct-esign; `null` omits the QcType statement entirely (L11 negative fixtures).
 */
internal fun qesQcStatements(
    qcTypes: List<String>? = listOf(CscV2QtspClient.OID_QCT_ESIGN),
): org.bouncycastle.asn1.DERSequence {
    val statements = mutableListOf<org.bouncycastle.asn1.ASN1Encodable>(
        org.bouncycastle.asn1.x509.qualified.QCStatement(org.bouncycastle.asn1.ASN1ObjectIdentifier(CscV2QtspClient.OID_QC_COMPLIANCE)),
        org.bouncycastle.asn1.x509.qualified.QCStatement(org.bouncycastle.asn1.ASN1ObjectIdentifier(CscV2QtspClient.OID_QC_SSCD)),
    )
    if (qcTypes != null) {
        statements += org.bouncycastle.asn1.x509.qualified.QCStatement(
            org.bouncycastle.asn1.ASN1ObjectIdentifier(CscV2QtspClient.OID_QC_TYPE),
            org.bouncycastle.asn1.DERSequence(qcTypes.map { org.bouncycastle.asn1.ASN1ObjectIdentifier(it) }.toTypedArray()),
        )
    }
    return org.bouncycastle.asn1.DERSequence(statements.toTypedArray())
}

internal fun buildQtspTestPki(
    separateDomains: Boolean = false,
    qualifiedSigner: Boolean = true,
    signerQcStatements: org.bouncycastle.asn1.DERSequence? = if (qualifiedSigner) qesQcStatements() else null,
    now: Instant = Instant.now(),
): QtspTestPki {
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

    // M4: optional distinct TLS and TSA trust domains (default: all share the single test CA).
    fun extraCa(dn: String, serial: Long): Triple<KeyPair, X509Certificate, X500Name> {
        val kp = genEc()
        val name = X500Name(dn)
        val b = JcaX509v3CertificateBuilder(name, BigInteger.valueOf(serial), notBefore, notAfter, name, kp.public)
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        b.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        val c = JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)))
        return Triple(kp, c, name)
    }
    val (tlsCaKp, tlsCaCert, tlsCaDn) = if (separateDomains) {
        extraCa("CN=BGOW QTSP Test TLS Root, O=Evrotrust Test, C=BG", 200)
    } else {
        Triple(caKp, caCert, caDn)
    }
    val (tsaCaKp, tsaCaCert, tsaCaDn) = if (separateDomains) {
        extraCa("CN=BGOW QTSP Test TSA Root, O=Evrotrust Test, C=BG", 201)
    } else {
        Triple(caKp, caCert, caDn)
    }
    val tlsCaSigner = JcaContentSignerBuilder("SHA256withECDSA").build(tlsCaKp.private)
    val tsaCaSigner = JcaContentSignerBuilder("SHA256withECDSA").build(tsaCaKp.private)

    val tlsKp = genEc()
    val tlsBuilder = JcaX509v3CertificateBuilder(
        tlsCaDn,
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
    val tlsCert = JcaX509CertificateConverter().getCertificate(tlsBuilder.build(tlsCaSigner))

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
    if (signerQcStatements != null) signerBuilder.addExtension(Extension.qCStatements, false, signerQcStatements)
    val signerCert = JcaX509CertificateConverter().getCertificate(signerBuilder.build(caSigner))

    val tsaKp = genEc()
    val tsaBuilder = JcaX509v3CertificateBuilder(
        tsaCaDn,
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
    val tsaCert = JcaX509CertificateConverter().getCertificate(tsaBuilder.build(tsaCaSigner))

    // Expired QES signer cert for negative H-1 test
    val expiredSignerBuilder = JcaX509v3CertificateBuilder(
        caDn,
        BigInteger.valueOf(104),
        Date.from(now.minus(Duration.ofDays(30))),
        Date.from(now.minus(Duration.ofHours(2))),
        X500Name("CN=Expired Signer, C=BG"),
        signerKp.public,
    )
    expiredSignerBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    expiredSignerBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.nonRepudiation))
    expiredSignerBuilder.addExtension(Extension.qCStatements, false, qesQcStatements())
    val expiredSignerCert = JcaX509CertificateConverter().getCertificate(expiredSignerBuilder.build(caSigner))

    // Non-CA intermediate leaf signing another leaf (for H-1 non-CA intermediate test)
    val leafSignedByNonCaKp = genEc()
    val nonCaSigner = JcaContentSignerBuilder("SHA256withECDSA").build(signerKp.private)
    val nonCaLeafBuilder = JcaX509v3CertificateBuilder(
        X500Name("CN=Ivan Petrov, SERIALNUMBER=PNOBG-8506151239, C=BG"),
        BigInteger.valueOf(105),
        notBefore,
        notAfter,
        X500Name("CN=Spoofed Leaf Under Non-CA, C=BG"),
        leafSignedByNonCaKp.public,
    )
    nonCaLeafBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    nonCaLeafBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.nonRepudiation))
    nonCaLeafBuilder.addExtension(Extension.qCStatements, false, qesQcStatements())
    val nonCaInterSignerCert = JcaX509CertificateConverter().getCertificate(nonCaLeafBuilder.build(nonCaSigner))

    // Non-TSA cert (missing id-kp-timeStamping EKU) for H-2 test
    val nonTsaKp = genEc()
    val nonTsaBuilder = JcaX509v3CertificateBuilder(
        tsaCaDn,
        BigInteger.valueOf(106),
        notBefore,
        notAfter,
        X500Name("CN=Non-TSA Signer, O=Evrotrust Test, C=BG"),
        nonTsaKp.public,
    )
    nonTsaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    nonTsaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    nonTsaBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_emailProtection))
    val nonTsaCert = JcaX509CertificateConverter().getCertificate(nonTsaBuilder.build(tsaCaSigner))

    // TSA cert with id-kp-timeStamping EKU marked NON-critical (violates RFC 3161 §2.3)
    val nonCritTsaKp = genEc()
    val nonCritTsaBuilder = JcaX509v3CertificateBuilder(
        tsaCaDn,
        BigInteger.valueOf(107),
        notBefore,
        notAfter,
        X500Name("CN=Non-Critical EKU TSA, O=Evrotrust Test, C=BG"),
        nonCritTsaKp.public,
    )
    nonCritTsaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    nonCritTsaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    nonCritTsaBuilder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    val nonCriticalEkuTsaCert = JcaX509CertificateConverter().getCertificate(nonCritTsaBuilder.build(tsaCaSigner))

    // TSA cert with weak RSA-1024 public key
    val weakRsaTsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
    val weakRsaTsaBuilder = JcaX509v3CertificateBuilder(
        tsaCaDn,
        BigInteger.valueOf(108),
        notBefore,
        notAfter,
        X500Name("CN=Weak RSA-1024 TSA, O=Evrotrust Test, C=BG"),
        weakRsaTsaKp.public,
    )
    weakRsaTsaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    weakRsaTsaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    weakRsaTsaBuilder.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    val weakRsaTsaCert = JcaX509CertificateConverter().getCertificate(weakRsaTsaBuilder.build(tsaCaSigner))

    // Valid RSA-2048 TSA cert for RSASSA-PSS tests
    val rsaTsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    val rsaTsaBuilder = JcaX509v3CertificateBuilder(
        tsaCaDn,
        BigInteger.valueOf(109),
        notBefore,
        notAfter,
        X500Name("CN=BGOW QTSP RSA TSA, O=Evrotrust Test, C=BG"),
        rsaTsaKp.public,
    )
    rsaTsaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
    rsaTsaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    rsaTsaBuilder.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    val rsaTsaCert = JcaX509CertificateConverter().getCertificate(rsaTsaBuilder.build(tsaCaSigner))

    val password = "changeit".toCharArray()
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setKeyEntry("server", tlsKp.private, password, arrayOf(tlsCert, tlsCaCert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(ks, password)
    }
    val serverSsl = SSLContext.getInstance("TLSv1.3").apply {
        init(kmf.keyManagers, null, null)
    }

    return QtspTestPki(
        caKeyPair = caKp,
        caCert = caCert,
        serverSslContext = serverSsl,
        signerKeyPair = signerKp,
        signerCert = signerCert,
        expiredSignerCert = expiredSignerCert,
        nonCaInterSignerCert = nonCaInterSignerCert,
        tsaKeyPair = tsaKp,
        tsaCert = tsaCert,
        nonTsaKeyPair = nonTsaKp,
        nonTsaCert = nonTsaCert,
        nonCriticalEkuTsaKeyPair = nonCritTsaKp,
        nonCriticalEkuTsaCert = nonCriticalEkuTsaCert,
        weakRsaTsaKeyPair = weakRsaTsaKp,
        weakRsaTsaCert = weakRsaTsaCert,
        rsaTsaKeyPair = rsaTsaKp,
        rsaTsaCert = rsaTsaCert,
        tlsCaCert = tlsCaCert,
        tsaCaKeyPair = tsaCaKp,
        tsaCaCert = tsaCaCert,
        tlsCert = tlsCert,
    )
}

internal class MockCscV2Server(private val pki: QtspTestPki) : AutoCloseable {
    @Volatile var scalOverride: String? = "2"
    @Volatile var signWithWrongKey: Boolean = false
    @Volatile var keyStatusOverride: String = "enabled"
    @Volatile var keyAlgosOverride: List<String> = listOf(CscV2QtspClient.OID_ECDSA_SHA256)
    @Volatile var keyLenOverride: Any = 256
    @Volatile var certStatusOverride: String? = "valid"
    @Volatile var certChainOverride: List<X509Certificate>? = null
    @Volatile var returnEmptySad: Boolean = false
    @Volatile var returnExpiredSad: Boolean = false
    @Volatile var expiresInOverride: Any? = null
    @Volatile var tamperSignatureCount: Boolean = false
    @Volatile var forceBadRequestError: Boolean = false
    @Volatile var timestampMode: String = "VALID"
    @Volatile var lastAuthorizeRequest: Map<String, Any?>? = null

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

                "/csc/v2/credentials/info" -> {
                    val certsToReturn = certChainOverride ?: listOf(pki.signerCert, pki.caCert)
                    val certMap = linkedMapOf<String, Any>(
                        "certificates" to certsToReturn.map { Base64.getEncoder().encodeToString(it.encoded) },
                    )
                    certStatusOverride?.let { certMap["status"] = it }
                    sendJson(
                        exchange,
                        200,
                        mapOf(
                            "SCAL" to (scalOverride ?: "1"),
                            "auth" to mapOf("mode" to "explicit"),
                            "key" to mapOf(
                                "status" to keyStatusOverride,
                                "algo" to keyAlgosOverride,
                                "len" to keyLenOverride,
                            ),
                            "cert" to certMap,
                        ),
                    )
                }

                "/csc/v2/credentials/authorize" -> {
                    // CSC API v2.0: hashAlgorithmOID + authData; the v1 top-level PIN/OTP are refused.
                    val v2Compliant = reqJson["hashAlgorithmOID"] is String && "PIN" !in reqJson && "OTP" !in reqJson &&
                        (reqJson["authData"] == null || (reqJson["authData"] as? List<*>)?.all {
                            (it as? Map<*, *>)?.let { entry -> entry["id"] in setOf("PIN", "OTP") && entry["value"] is String } == true
                        } == true)
                    if (!v2Compliant) {
                        sendJson(exchange, 400, mapOf("error" to "invalid_request", "error_description" to "not CSC v2.0"))
                        return@createContext
                    }
                    lastAuthorizeRequest = reqJson
                    val sadValue = if (returnEmptySad) "" else ISSUED_SAD
                    val expires: Any = expiresInOverride ?: if (returnExpiredSad) 0 else 300
                    sendJson(
                        exchange,
                        200,
                        mapOf("SAD" to sadValue, "expiresIn" to expires),
                    )
                }

                "/csc/v2/signatures/signHash" -> {
                    if (reqJson["hashAlgorithmOID"] !is String || "hashAlgo" in reqJson) {
                        sendJson(exchange, 400, mapOf("error" to "invalid_request", "error_description" to "not CSC v2.0"))
                        return@createContext
                    }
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
                        sig.initSign(if (signWithWrongKey) pki.tsaKeyPair.private else pki.signerKeyPair.private)
                        sig.update(digest)
                        Base64.getEncoder().encodeToString(sig.sign())
                    }
                    val returnedSigs = if (tamperSignatureCount) sigs + sigs.first() else sigs
                    sendJson(exchange, 200, mapOf("signatures" to returnedSigs))
                }

                "/csc/v2/signatures/timestamp" -> {
                    val hash = Base64.getDecoder().decode(reqJson["hash"] as String)
                    val tstBytes = when (timestampMode) {
                        "WRONG_HASH" -> createRfc3161Token(
                            MessageDigest.getInstance("SHA-256").digest("different-document".toByteArray()),
                        )
                        "FORGED_SIG" -> createRfc3161Token(hash).also { bytes ->
                            bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0xFF).toByte()
                        }
                        "NON_TSA_CERT" -> createCustomCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.nonTsaKeyPair,
                            signerCert = pki.nonTsaCert,
                            essCert = pki.nonTsaCert,
                            cmsSigAlg = "SHA256withECDSA",
                        )
                        "NON_CRITICAL_EKU_TSA" -> createCustomCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.nonCriticalEkuTsaKeyPair,
                            signerCert = pki.nonCriticalEkuTsaCert,
                            essCert = pki.nonCriticalEkuTsaCert,
                            cmsSigAlg = "SHA256withECDSA",
                        )
                        "WEAK_TSA_KEY" -> createCustomCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.weakRsaTsaKeyPair,
                            signerCert = pki.weakRsaTsaCert,
                            essCert = pki.weakRsaTsaCert,
                            cmsSigAlg = "SHA256withRSA",
                        )
                        "MISMATCHED_ESS_CERT_ID" -> createCustomCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.tsaKeyPair,
                            signerCert = pki.tsaCert,
                            essCert = pki.signerCert,
                            cmsSigAlg = "SHA256withECDSA",
                        )
                        "WEAK_CMS_DIGEST" -> createCustomCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.tsaKeyPair,
                            signerCert = pki.tsaCert,
                            essCert = pki.tsaCert,
                            cmsSigAlg = "SHA1withECDSA",
                        )
                        "RSASSA_PSS_SHA1_PARAMS" -> rewriteCmsSignerEncryptionAlg(
                            validTstDer = createSha256PssCmsTimeStampToken(
                                sha256Hash = hash,
                                signerKeyPair = pki.rsaTsaKeyPair,
                                signerCert = pki.rsaTsaCert,
                            ),
                            replacementSigAlg = AlgorithmIdentifier(
                                PKCSObjectIdentifiers.id_RSASSA_PSS,
                                RSASSAPSSparams(),
                            ),
                        )
                        "RSASSA_PSS_OMITTED_PARAMS" -> rewriteCmsSignerEncryptionAlg(
                            validTstDer = createSha256PssCmsTimeStampToken(
                                sha256Hash = hash,
                                signerKeyPair = pki.rsaTsaKeyPair,
                                signerCert = pki.rsaTsaCert,
                            ),
                            replacementSigAlg = AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS),
                        )
                        "UNAPPROVED_CMS_SIG_ALG" -> rewriteCmsSignerEncryptionAlg(
                            validTstDer = createRfc3161Token(hash),
                            replacementSigAlg = AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption),
                        )
                        "VALID_RSASSA_PSS_SHA256" -> createSha256PssCmsTimeStampToken(
                            sha256Hash = hash,
                            signerKeyPair = pki.rsaTsaKeyPair,
                            signerCert = pki.rsaTsaCert,
                        )
                        "STALE_GEN_TIME" -> createRfc3161Token(
                            hash,
                            genTime = Date.from(Instant.now().minus(Duration.ofMinutes(10))),
                        )
                        "FUTURE_GEN_TIME" -> createRfc3161Token(
                            hash,
                            genTime = Date.from(Instant.now().plus(Duration.ofMinutes(10))),
                        )
                        "TRAILING_BYTES" -> createRfc3161Token(hash) + byteArrayOf(0x05, 0x00)
                        else -> createRfc3161Token(hash)
                    }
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

    private fun createRfc3161Token(sha256Hash: ByteArray, genTime: Date = Date()): ByteArray {
        val digestProvider = JcaDigestCalculatorProviderBuilder().build()
        val sha256DigestCalc = digestProvider.get(AlgorithmIdentifier(TSPAlgorithms.SHA256))
        val signerInfoGen = JcaSimpleSignerInfoGeneratorBuilder()
            .build("SHA256withECDSA", pki.tsaKeyPair.private, pki.tsaCert)
        val tokenGen = TimeStampTokenGenerator(
            signerInfoGen,
            sha256DigestCalc,
            ASN1ObjectIdentifier("1.3.6.1.4.1.48414.1.1"),
        )
        tokenGen.addCertificates(JcaCertStore(listOf(pki.tsaCert, pki.tsaCaCert)))
        val reqGen = TimeStampRequestGenerator().apply { setCertReq(true) }
        val tsReq = reqGen.generate(TSPAlgorithms.SHA256, sha256Hash)
        val token = tokenGen.generate(tsReq, BigInteger.valueOf(System.nanoTime()), genTime)
        return token.encoded
    }

    private fun createCustomCmsTimeStampToken(
        sha256Hash: ByteArray,
        signerKeyPair: KeyPair,
        signerCert: X509Certificate,
        essCert: X509Certificate,
        cmsSigAlg: String,
    ): ByteArray {
        val validToken = TimeStampToken(CMSSignedData(createRfc3161Token(sha256Hash)))
        val tstInfoBytes = validToken.timeStampInfo.encoded
        val certHash = MessageDigest.getInstance("SHA-256").digest(essCert.encoded)
        val scv2 = SigningCertificateV2(arrayOf(ESSCertIDv2(AlgorithmIdentifier(TSPAlgorithms.SHA256), certHash)))
        val signedAttr = Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2, DERSet(scv2))
        val signerInfoGen = JcaSimpleSignerInfoGeneratorBuilder()
            .setSignedAttributeGenerator(DefaultSignedAttributeTableGenerator(AttributeTable(signedAttr)))
            .build(cmsSigAlg, signerKeyPair.private, signerCert)
        val cmsGen = CMSSignedDataGenerator().apply {
            addSignerInfoGenerator(signerInfoGen)
            addCertificates(JcaCertStore(listOf(signerCert, pki.caCert)))
        }
        val cms = cmsGen.generate(
            CMSProcessableByteArray(PKCSObjectIdentifiers.id_ct_TSTInfo, tstInfoBytes),
            true,
        )
        return cms.encoded
    }

    private fun createSha256PssCmsTimeStampToken(
        sha256Hash: ByteArray,
        signerKeyPair: KeyPair,
        signerCert: X509Certificate,
    ): ByteArray {
        val validToken = TimeStampToken(CMSSignedData(createRfc3161Token(sha256Hash)))
        val tstInfoBytes = validToken.timeStampInfo.encoded
        val certHash = MessageDigest.getInstance("SHA-256").digest(signerCert.encoded)
        val scv2 = SigningCertificateV2(arrayOf(ESSCertIDv2(AlgorithmIdentifier(TSPAlgorithms.SHA256), certHash)))
        val signedAttr = Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2, DERSet(scv2))
        val digestAlgId = AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE)
        val mgfAlgId = AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, digestAlgId)
        val pssParams = RSASSAPSSparams(digestAlgId, mgfAlgId, ASN1Integer(32L), ASN1Integer(1L))
        val pssSigAlgId = AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, pssParams)
        val pssSpec = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
        val pssSigner = object : ContentSigner {
            private val out = ByteArrayOutputStream()
            override fun getAlgorithmIdentifier(): AlgorithmIdentifier = pssSigAlgId
            override fun getOutputStream(): ByteArrayOutputStream = out
            override fun getSignature(): ByteArray = Signature.getInstance("RSASSA-PSS").run {
                setParameter(pssSpec)
                initSign(signerKeyPair.private)
                update(out.toByteArray())
                sign()
            }
        }
        val signerInfoGen = JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().build())
            .setSignedAttributeGenerator(DefaultSignedAttributeTableGenerator(AttributeTable(signedAttr)))
            .build(pssSigner, signerCert)
        val cmsGen = CMSSignedDataGenerator().apply {
            addSignerInfoGenerator(signerInfoGen)
            addCertificates(JcaCertStore(listOf(signerCert, pki.caCert)))
        }
        return cmsGen.generate(
            CMSProcessableByteArray(PKCSObjectIdentifiers.id_ct_TSTInfo, tstInfoBytes),
            true,
        ).encoded
    }

    private fun rewriteCmsSignerEncryptionAlg(
        validTstDer: ByteArray,
        replacementSigAlg: AlgorithmIdentifier,
    ): ByteArray {
        val outer = ContentInfo.getInstance(ASN1Primitive.fromByteArray(validTstDer))
        val signedData = SignedData.getInstance(outer.content)
        val origSigner = SignerInfo.getInstance(signedData.signerInfos.getObjectAt(0))
        val replacedSigner = SignerInfo(
            origSigner.sid,
            origSigner.digestAlgorithm,
            origSigner.authenticatedAttributes,
            replacementSigAlg,
            origSigner.encryptedDigest,
            origSigner.unauthenticatedAttributes,
        )
        val replacedSignedData = SignedData(
            signedData.digestAlgorithms,
            signedData.encapContentInfo,
            signedData.certificates,
            signedData.getCRLs(),
            DERSet(replacedSigner),
        )
        return ContentInfo(outer.contentType, replacedSignedData).encoded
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
        assertTrue(p.providerOid.matches(Regex("^1\\.3\\.6\\.1\\.4\\.1\\.[1-9][0-9]*$")))
        assertTrue(p.organizationIdentifier == "NTRBG-" + p.tslVatIdentifier.removePrefix("VATBG-"))
    }
    // Real IANA PEN arcs observed in the live TSL_BG.xml CA/QC certificate policies.
    assertEquals("1.3.6.1.4.1.15862", BgQtspProvider.B_TRUST_BORICA.providerOid)
    assertEquals("1.3.6.1.4.1.22144", BgQtspProvider.INFONOTARY.providerOid)
    assertEquals("1.3.6.1.4.1.11290", BgQtspProvider.STAMPIT.providerOid)
    assertEquals("1.3.6.1.4.1.47272", BgQtspProvider.EVROTRUST.providerOid)
    assertEquals("1.3.6.1.4.1.61227", BgQtspProvider.EDOCS_BULGARIA.providerOid)
    assertTrue(BgQtspProvider.entries.none { it.name == "EUROTRUST" })
}

private fun testFullCscV2QesFlowAndCryptographicVerification(pki: QtspTestPki) {
    MockCscV2Server(pki).use { server ->
        var currentNow = Instant.now()
        val cfg = QtspClientConfig(
            provider = BgQtspProvider.EVROTRUST,
            baseUrl = server.baseUrl,
            oauthBearerToken = VALID_TOKEN,
            tlsTrustedRootCerts = listOf(pki.caCert),
            signingCaTrustedRootCerts = listOf(pki.caCert),
            tsaTrustedRootCerts = listOf(pki.caCert),
            allowLoopbackTlsForTest = true,
        )
        // M-1: toString redacts oauthBearerToken
        assertTrue(!cfg.toString().contains(VALID_TOKEN))
        assertTrue(cfg.toString().contains("oauthBearerToken=[REDACTED]"))

        CscV2QtspClient(
            config = cfg,
            clock = { currentNow },
        ).use { client ->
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
            // CSC API v2.0: hashAlgorithmOID + authData[] instead of top-level PIN/OTP.
            val authorizeBody = server.lastAuthorizeRequest ?: throw AssertionError("authorize body not recorded")
            assertEquals(CscV2QtspClient.OID_SHA256, authorizeBody["hashAlgorithmOID"])
            assertEquals(listOf(mapOf("id" to "OTP", "value" to "482910")), authorizeBody["authData"])
            assertTrue(!authorizeBody.containsKey("OTP") && !authorizeBody.containsKey("PIN"))
            assertEquals(CscV2QtspClient.OID_SHA256, sadAuth.boundHashAlgorithmOid)
            assertTrue(!sadAuth.isExpired(currentNow))
            // M-1: CscSadAuthorization.toString redacts SAD
            assertTrue(!sadAuth.toString().contains(ISSUED_SAD))
            assertTrue(sadAuth.toString().contains("sad=[REDACTED]"))

            // M-7: Wrong credential or wrong hashes rejected before consumption
            val wrongCredErr = assertThrows<CscV2Exception> {
                client.signHash(
                    credentialId = "other-credential-id",
                    authorization = sadAuth,
                    hashes = listOf(hash1, hash2),
                    hashAlgoOid = CscV2QtspClient.OID_SHA256,
                    signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
                )
            }
            assertEquals("SAD_BINDING_MISMATCH", wrongCredErr.code)

            val wrongHashErr = assertThrows<CscV2Exception> {
                client.signHash(
                    credentialId = CREDENTIAL_ID,
                    authorization = sadAuth,
                    hashes = listOf(hash2, hash1),
                    hashAlgoOid = CscV2QtspClient.OID_SHA256,
                    signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
                )
            }
            assertEquals("SAD_BINDING_MISMATCH", wrongHashErr.code)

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

            // M-7: Single-use SAD replay rejected
            val replaySadErr = assertThrows<CscV2Exception> {
                client.signHash(
                    credentialId = CREDENTIAL_ID,
                    authorization = sadAuth,
                    hashes = listOf(hash1, hash2),
                    hashAlgoOid = CscV2QtspClient.OID_SHA256,
                    signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
                )
            }
            assertEquals("SAD_ALREADY_CONSUMED", replaySadErr.code)

            // 6. timestamp() + verify RFC 3161 TST structure, imprint hash & full TSA validation!
            val tstBytes = client.timestamp(hash1, CscV2QtspClient.OID_SHA256)
            val tst = TimeStampToken(CMSSignedData(tstBytes))
            assertTrue(tst.timeStampInfo.messageImprintDigest.contentEquals(hash1)) {
                "RFC 3161 TST imprint digest must match submitted hash"
            }
            tst.validate(JcaSimpleSignerInfoVerifierBuilder().build(pki.tsaCert))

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
}

private fun testNegativeConfigAndFailClosedRefusals(pki: QtspTestPki) {
    // Non-HTTPS URL rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.B_TRUST_BORICA,
            baseUrl = "http://csc.b-trust.org",
            oauthBearerToken = VALID_TOKEN,
            tlsTrustedRootCerts = listOf(pki.caCert),
            signingCaTrustedRootCerts = listOf(pki.caCert),
            tsaTrustedRootCerts = listOf(pki.caCert),
        )
    }

    // Blank / unconfigured URL rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.INFONOTARY,
            baseUrl = "   ",
            oauthBearerToken = VALID_TOKEN,
            tlsTrustedRootCerts = listOf(pki.caCert),
            signingCaTrustedRootCerts = listOf(pki.caCert),
            tsaTrustedRootCerts = listOf(pki.caCert),
        )
    }

    // Blank OAuth token rejected
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.STAMPIT,
            baseUrl = "https://csc.stampit.org",
            oauthBearerToken = "",
            tlsTrustedRootCerts = listOf(pki.caCert),
            signingCaTrustedRootCerts = listOf(pki.caCert),
            tsaTrustedRootCerts = listOf(pki.caCert),
        )
    }

    // H-1: Empty trustedRootCerts rejected fail-closed
    assertThrows<IllegalArgumentException> {
        QtspClientConfig(
            provider = BgQtspProvider.EVROTRUST,
            baseUrl = "https://csc.evrotrust.com",
            oauthBearerToken = VALID_TOKEN,
            tlsTrustedRootCerts = emptyList(),
            signingCaTrustedRootCerts = listOf(pki.caCert),
            tsaTrustedRootCerts = listOf(pki.caCert),
        )
    }
    for (emptyDomain in 1..2) {
        assertThrows<IllegalArgumentException> {
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = "https://csc.evrotrust.com",
                oauthBearerToken = VALID_TOKEN,
                tlsTrustedRootCerts = listOf(pki.caCert),
                signingCaTrustedRootCerts = if (emptyDomain == 1) emptyList() else listOf(pki.caCert),
                tsaTrustedRootCerts = if (emptyDomain == 2) emptyList() else listOf(pki.caCert),
            )
        }
    }

    // Loopback & SSRF private/link-local/CGNAT/ULA/NAT64/SIIT/v4-compat/6to4/Teredo/doc & query/fragment refused
    for (badUrl in listOf(
        "https://127.0.0.1:8443",
        "https://169.254.169.254/latest",
        "https://10.0.0.5/csc",
        "https://100.64.0.1/csc",
        "https://[fc00::1]/csc",
        "https://[64:ff9b::169.254.169.254]/csc",
        "https://[::ffff:0:169.254.169.254]/csc",
        "https://[::127.0.0.1]/csc",
        "https://[2002:a9fe:a9fe::1]/csc",
        "https://[2001:0000::1]/csc",
        "https://[2001:db8::1]/csc",
        "https://csc.evrotrust.com?foo=bar",
        "https://csc.evrotrust.com#frag",
    )) {
        assertThrows<IllegalArgumentException> {
            QtspClientConfig(
                provider = BgQtspProvider.EDOCS_BULGARIA,
                baseUrl = badUrl,
                oauthBearerToken = VALID_TOKEN,
                tlsTrustedRootCerts = listOf(pki.caCert),
                signingCaTrustedRootCerts = listOf(pki.caCert),
                tsaTrustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = false,
            )
        }
    }

    MockCscV2Server(pki).use { server ->
        val sampleHash = MessageDigest.getInstance("SHA-256").digest("test".toByteArray())

        // HTTP 401 CSC error rejected fail-closed
        CscV2QtspClient(
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = "wrong-token",
                tlsTrustedRootCerts = listOf(pki.caCert),
                signingCaTrustedRootCerts = listOf(pki.caCert),
                tsaTrustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
        ).use { badTokenClient ->
            val err401 = assertThrows<CscV2Exception> { badTokenClient.info() }
            assertEquals("CSC_ERROR", err401.code)
            assertEquals(401, err401.httpStatus)
            assertEquals("invalid_token", err401.cscError)
        }

        CscV2QtspClient(
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = VALID_TOKEN,
                tlsTrustedRootCerts = listOf(pki.caCert),
                signingCaTrustedRootCerts = listOf(pki.caCert),
                tsaTrustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
        ).use { client ->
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

            // M-7: Wrong hash byte length for SHA-256 rejected
            val badLenErr = assertThrows<CscV2Exception> {
                client.signHash(
                    credentialId = CREDENTIAL_ID,
                    sad = ISSUED_SAD,
                    hashes = listOf(byteArrayOf(1, 2, 3, 4)),
                    hashAlgoOid = CscV2QtspClient.OID_SHA256,
                    signAlgoOid = CscV2QtspClient.OID_ECDSA_SHA256,
                )
            }
            assertEquals("INVALID_HASH_LENGTH", badLenErr.code)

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

            // M-7: Weak declared key length rejected
            server.keyLenOverride = 128
            val weakLenErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
            assertEquals("WEAK_KEY_LENGTH", weakLenErr.code)
            server.keyLenOverride = 256

            // H-1: Missing cert.status rejected fail-closed (no default "valid")
            server.certStatusOverride = null
            val missingCertStatusErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
            assertEquals("MISSING_FIELD", missingCertStatusErr.code)
            server.certStatusOverride = "valid"

            // H-1: Expired signer certificate rejected via PKIX CertPathValidator
            server.certChainOverride = listOf(pki.expiredSignerCert, pki.caCert)
            val expiredCertErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
            assertEquals("UNTRUSTED_CERTIFICATE_CHAIN", expiredCertErr.code)

            // H-1: Non-CA intermediate certificate rejected via PKIX BasicConstraints/KeyUsage check
            server.certChainOverride = listOf(pki.nonCaInterSignerCert, pki.signerCert, pki.caCert)
            val nonCaInterErr = assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }
            assertEquals("UNTRUSTED_CERTIFICATE_CHAIN", nonCaInterErr.code)
            server.certChainOverride = null

            // H-2: RFC 3161 TST negative tests (wrong hash imprint, forged signature, non-TSA cert, trailing ASN.1 bytes)
            server.timestampMode = "WRONG_HASH"
            assertEquals(
                "TIMESTAMP_IMPRINT_MISMATCH",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "FORGED_SIG"
            val forgedErr = assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }
            assertTrue(forgedErr.code == "INVALID_TIMESTAMP_SIGNATURE" || forgedErr.code == "INVALID_TIMESTAMP_TOKEN")

            server.timestampMode = "NON_TSA_CERT"
            assertEquals(
                "INVALID_TIMESTAMP_SIGNER",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "TRAILING_BYTES"
            assertEquals(
                "INVALID_TIMESTAMP_TOKEN",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            // Round-2 HIGH-1: Non-critical EKU, stale/future genTime, mismatched ESSCertID, weak CMS digest & weak TSA key
            server.timestampMode = "NON_CRITICAL_EKU_TSA"
            assertEquals(
                "INVALID_TIMESTAMP_SIGNER",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "STALE_GEN_TIME"
            assertEquals(
                "STALE_OR_FUTURE_TIMESTAMP",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "FUTURE_GEN_TIME"
            assertEquals(
                "STALE_OR_FUTURE_TIMESTAMP",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "MISMATCHED_ESS_CERT_ID"
            assertEquals(
                "INVALID_TIMESTAMP_SIGNER",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "WEAK_CMS_DIGEST"
            assertEquals(
                "UNSUPPORTED_HASH_ALGORITHM",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "WEAK_TSA_KEY"
            assertEquals(
                "WEAK_KEY_LENGTH",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            // Round-3 MEDIUM-2: RSASSA-PSS with SHA-1 params, omitted PSS params & unapproved CMS sig OID rejected; valid SHA-256 RSASSA-PSS accepted
            server.timestampMode = "RSASSA_PSS_SHA1_PARAMS"
            assertEquals(
                "UNSUPPORTED_SIGN_ALGORITHM",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "RSASSA_PSS_OMITTED_PARAMS"
            assertEquals(
                "UNSUPPORTED_SIGN_ALGORITHM",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "UNAPPROVED_CMS_SIG_ALG"
            assertEquals(
                "UNSUPPORTED_SIGN_ALGORITHM",
                assertThrows<CscV2Exception> { client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256) }.code,
            )

            server.timestampMode = "VALID_RSASSA_PSS_SHA256"
            val pssTstBytes = client.timestamp(sampleHash, CscV2QtspClient.OID_SHA256)
            assertTrue(pssTstBytes.isNotEmpty())
            server.timestampMode = "VALID"

            // Round-2 LOW-1: Non-integral or out-of-range expiresIn and key.len rejected fail-closed
            for (badExpiresIn in listOf<Any>(300.5, 86_401L, 4_294_967_596L)) {
                server.expiresInOverride = badExpiresIn
                assertEquals(
                    "INVALID_SAD_EXPIRY",
                    assertThrows<CscV2Exception> { client.authorize(CREDENTIAL_ID, listOf(sampleHash)) }.code,
                )
            }
            server.expiresInOverride = null

            for (badKeyLen in listOf<Any>(256.5, 0L, 4_294_967_552L)) {
                server.keyLenOverride = badKeyLen
                assertEquals(
                    "INVALID_JSON_TYPE",
                    assertThrows<CscV2Exception> { client.credentialInfo(CREDENTIAL_ID) }.code,
                )
            }
            server.keyLenOverride = 256
        }

        // Round-2 MEDIUM-2: Non-CA leaf anchor cannot validate a delegated child certificate via PKIX
        val serverTrustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("ca", pki.caCert)
        }
        val tlsTmf = javax.net.ssl.TrustManagerFactory.getInstance(
            javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm(),
        ).apply { init(serverTrustStore) }
        val tlsOnlySsl = SSLContext.getInstance("TLSv1.3").apply { init(null, tlsTmf.trustManagers, null) }
        CscV2QtspClient(
            QtspClientConfig(
                provider = BgQtspProvider.EVROTRUST,
                baseUrl = server.baseUrl,
                oauthBearerToken = VALID_TOKEN,
                mtlsSslContextOrNull = tlsOnlySsl,
                tlsTrustedRootCerts = listOf(pki.caCert),
                signingCaTrustedRootCerts = listOf(pki.signerCert), // non-CA leaf!
                tsaTrustedRootCerts = listOf(pki.caCert),
                allowLoopbackTlsForTest = true,
            ),
        ).use { nonCaAnchorClient ->
            server.certChainOverride = listOf(pki.nonCaInterSignerCert)
            assertEquals(
                "UNTRUSTED_CERTIFICATE_CHAIN",
                assertThrows<CscV2Exception> { nonCaAnchorClient.credentialInfo(CREDENTIAL_ID) }.code,
            )
            server.certChainOverride = null
        }

        // H-9 / L-4: CscJson.Parser hardening (depth limit, duplicate keys, strict \uXXXX, non-finite double)
        val deepJson = "[".repeat(65) + "]".repeat(65)
        assertThrows<IllegalArgumentException> { CscJson.parseObject("{\"a\":$deepJson}") }
        assertThrows<IllegalArgumentException> { CscJson.parseObject("{\"k\":1,\"k\":2}") }
        assertThrows<IllegalArgumentException> { CscJson.parseObject("{\"s\":\"\\u+041\"}") }
        assertThrows<IllegalArgumentException> { CscJson.parseObject("{\"n\":1e9999}") }
    }
}

fun main() {
    val pki = buildQtspTestPki()
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "providerProfilesMetadata" to ::testProviderProfilesMetadata,
        "fullCscV2QesFlowAndCryptographicVerification" to { testFullCscV2QesFlowAndCryptographicVerification(pki) },
        "negativeConfigAndFailClosedRefusals" to { testNegativeConfigAndFailClosedRefusals(pki) },
    ) + qtspRound1Tests(pki) + qtspRound2Tests(pki) + qtspRound3Tests(pki)
    for ((name, fn) in tests) {
        fn()
        println("PASS qtsp::$name")
    }
    println("All ${tests.size} CscV2QtspClient tests passed.")
}
