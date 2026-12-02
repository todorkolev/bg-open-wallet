package bg.openwallet.trustpublication

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

private val R1_NOW: Instant = Instant.parse("2026-12-01T12:00:00Z")
private val R1_SERIAL = AtomicLong(910_000L)

fun runTrustHardeningRound1Tests() {
    testLoteCaChainedSignerRequiresTslSigningEkuAndPathLength()
    testLoteSignerCrlRevocation()
    testXmlTslCaChainedSignerEkuAndCrlRevocation()
    testLoteSequenceStoreSurvivesRestart()
    testDripBodyTotalDeadline()
    println("PROOF trust-hardening-r1 eku=tslSigning crl=xml+lote-signer seq-store=file-atomic drip-deadline=xml+lote")
}

private data class R1Pki(
    val caPair: KeyPair,
    val caCert: X509Certificate,
    val ekuSignerPair: KeyPair,
    val ekuSignerCert: X509Certificate,
    val plainSignerPair: KeyPair,
    val plainSignerCert: X509Certificate,
)

private fun r1Pki(territory: String): R1Pki {
    val caPair = r1Ec()
    val caCert = r1Cert("CN=$territory Operator CA, C=$territory", caPair, null, caPair, isCa = true, tslSigning = false)
    val ekuPair = r1Ec()
    val ekuCert = r1Cert("CN=$territory TSL Signer, C=$territory", ekuPair, caCert, caPair, isCa = false, tslSigning = true)
    val plainPair = r1Ec()
    val plainCert = r1Cert("CN=$territory Generic Signer, C=$territory", plainPair, caCert, caPair, isCa = false, tslSigning = false)
    return R1Pki(caPair, caCert, ekuPair, ekuCert, plainPair, plainCert)
}

private fun r1LoteDoc(territory: String, sequence: Long, listType: String = LoteListTypes.MEMBER_STATE_LOTE, pointers: List<LotePointer> = emptyList()) =
    LoteDocument(
        schemeInformation = LoteSchemeInformation(
            listType = listType,
            schemeTerritory = territory,
            schemeOperatorName = "$territory operator",
            listIssueDateTime = R1_NOW.minus(Duration.ofHours(1)),
            nextUpdate = R1_NOW.plus(Duration.ofDays(7)),
            sequenceNumber = sequence,
            pointersToOtherLotes = pointers,
        ),
    )

private fun testLoteCaChainedSignerRequiresTslSigningEkuAndPathLength() {
    val codec = EtsiLoteCodec()
    val pki = r1Pki("BG")
    val doc = r1LoteDoc("BG", 1L)
    val issue = doc.schemeInformation.listIssueDateTime

    // M2: tslSigning EKU leaf under pinned CA verifies.
    val good = codec.signLote(doc, pki.ekuSignerPair.private, listOf(pki.ekuSignerCert, pki.caCert), issue)
    codec.verifyLote(good, listOf(pki.caCert), R1_NOW)

    // M2 negative: non-tslSigning leaf under the same pinned CA is rejected.
    val noEku = codec.signLote(doc, pki.plainSignerPair.private, listOf(pki.plainSignerCert, pki.caCert), issue)
    r1ExpectLote(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN) { codec.verifyLote(noEku, listOf(pki.caCert), R1_NOW) }

    // Exact pin of the same non-EKU leaf keeps working (operator leaf pinning is unchanged).
    codec.verifyLote(noEku, listOf(pki.plainSignerCert), R1_NOW)

    // Path length: CA -> I1 -> I2 -> leaf exceeds the default maxSignerPathLength=1.
    val i1Pair = r1Ec()
    val i1 = r1Cert("CN=BG I1, C=BG", i1Pair, pki.caCert, pki.caPair, isCa = true, tslSigning = false)
    val i2Pair = r1Ec()
    val i2 = r1Cert("CN=BG I2, C=BG", i2Pair, i1, i1Pair, isCa = true, tslSigning = false)
    val deepPair = r1Ec()
    val deep = r1Cert("CN=BG Deep TSL Signer, C=BG", deepPair, i2, i2Pair, isCa = false, tslSigning = true)
    val deepJws = codec.signLote(doc, deepPair.private, listOf(deep, i2, i1), issue)
    r1ExpectLote(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN) { codec.verifyLote(deepJws, listOf(pki.caCert), R1_NOW) }
    codec.verifyLote(deepJws, listOf(pki.caCert), R1_NOW, maxSignerPathLength = 2)
}

private fun testLoteSignerCrlRevocation() {
    val codec = EtsiLoteCodec()
    val pki = r1Pki("DE")
    val doc = r1LoteDoc("DE", 3L)
    val jws = codec.signLote(doc, pki.ekuSignerPair.private, listOf(pki.ekuSignerCert, pki.caCert), doc.schemeInformation.listIssueDateTime)

    val revokingCrl = r1Crl(pki.caCert, pki.caPair, listOf(pki.ekuSignerCert.serialNumber), crlNumber = 1)
    r1ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(crls = listOf(revokingCrl)))
    }
    // A CRL forged by a different key is ignored for revocation and is not evidence.
    val forgerPair = r1Ec()
    val forgedCrl = r1Crl(pki.caCert, forgerPair, emptyList(), crlNumber = 2)
    codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(crls = listOf(forgedCrl)))
    r1ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(crls = listOf(forgedCrl), requireRevocationEvidence = true))
    }
    // requireRevocationEvidence with no CRL fails closed; with a fresh clean CRL it passes.
    r1ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(requireRevocationEvidence = true))
    }
    val cleanCrl = r1Crl(pki.caCert, pki.caPair, emptyList(), crlNumber = 3)
    codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(crls = listOf(cleanCrl), requireRevocationEvidence = true))
    // A stale (expired nextUpdate) clean CRL is not valid evidence.
    val staleCrl = r1Crl(pki.caCert, pki.caPair, emptyList(), crlNumber = 4, thisUpdate = R1_NOW.minus(Duration.ofDays(10)), nextUpdate = R1_NOW.minus(Duration.ofDays(1)))
    r1ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        codec.verifyLote(jws, listOf(pki.caCert), R1_NOW, TrustRevocationPolicy(crls = listOf(staleCrl), requireRevocationEvidence = true))
    }

    // Framework-level policy: a revoked Member State signer is isolated to its territory.
    val euPair = r1Ec()
    val euCert = r1Cert("CN=EU LoTL Operator, C=EU", euPair, null, euPair, isCa = false, tslSigning = false)
    val lotl = r1LoteDoc("EU", 1L, LoteListTypes.EU_LOTL, listOf(LotePointer("https://lote.example.de/de.jwt", "DE", listOf(pki.caCert.encoded))))
    val lotlJws = codec.signLote(lotl, euPair.private, listOf(euCert), lotl.schemeInformation.listIssueDateTime)
    val framework = CrossBorderTrustFramework(codec, revocationPolicy = TrustRevocationPolicy(crls = listOf(revokingCrl)))
    val result = framework.resolveFromLotl(lotlJws, listOf(euCert), R1_NOW) { jws }
    check(result.failedTerritories == mapOf("DE" to LoteRefusalReason.SIGNER_REVOKED)) { "unexpected ${result.failedTerritories}" }
    check(result.memberStateLotes.isEmpty())
}

private fun testXmlTslCaChainedSignerEkuAndCrlRevocation() {
    val pki = r1Pki("BG")
    val doc = XmlTslDocument(
        schemeInformation = XmlTslSchemeInformation(
            tslVersionIdentifier = 6,
            tslSequenceNumber = 77L,
            tslType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeOperatorNames = mapOf("en" to "Communications Regulation Commission"),
            schemeTerritory = "BG",
            listIssueDateTime = R1_NOW.minus(Duration.ofHours(2)),
            nextUpdate = R1_NOW.plus(Duration.ofDays(30)),
        ),
    )
    val good = EtsiTs119612XmlLotl.signXmlTsl(doc, pki.ekuSignerPair.private, listOf(pki.ekuSignerCert, pki.caCert))
    EtsiTs119612XmlLotl.verifyXmlTsl(good, listOf(pki.caCert), R1_NOW)

    // M2 negative: CA-chained signer without id-tsl-kp-tslSigning EKU rejected.
    val noEku = EtsiTs119612XmlLotl.signXmlTsl(doc, pki.plainSignerPair.private, listOf(pki.plainSignerCert, pki.caCert))
    r1ExpectXml(XmlTslRefusalReason.UNTRUSTED_SIGNER) { EtsiTs119612XmlLotl.verifyXmlTsl(noEku, listOf(pki.caCert), R1_NOW) }
    // Exact pin of the non-EKU leaf keeps working.
    EtsiTs119612XmlLotl.verifyXmlTsl(noEku, listOf(pki.plainSignerCert), R1_NOW)

    // M1: XML TSL signer revoked by supplied CRL fails closed (CA-chained and exact-pin paths).
    val revokingCrl = r1Crl(pki.caCert, pki.caPair, listOf(pki.ekuSignerCert.serialNumber, pki.plainSignerCert.serialNumber), crlNumber = 9)
    r1ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(good, listOf(pki.caCert), R1_NOW, revocationPolicy = TrustRevocationPolicy(crls = listOf(revokingCrl)))
    }
    r1ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(noEku, listOf(pki.plainSignerCert), R1_NOW, revocationPolicy = TrustRevocationPolicy(crls = listOf(revokingCrl)))
    }
    r1ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(good, listOf(pki.caCert), R1_NOW, revocationPolicy = TrustRevocationPolicy(requireRevocationEvidence = true))
    }
    val cleanCrl = r1Crl(pki.caCert, pki.caPair, emptyList(), crlNumber = 10)
    EtsiTs119612XmlLotl.verifyXmlTsl(
        good,
        listOf(pki.caCert),
        R1_NOW,
        revocationPolicy = TrustRevocationPolicy(crls = listOf(cleanCrl), requireRevocationEvidence = true),
    )
}

private fun testLoteSequenceStoreSurvivesRestart() {
    val codec = EtsiLoteCodec()
    val dir = Files.createTempDirectory("bgow-lote-seq")
    try {
        val storePath = dir.resolve("lote-sequence.state")
        val euPair = r1Ec()
        val euCert = r1Cert("CN=EU LoTL Operator, C=EU", euPair, null, euPair, isCa = false, tslSigning = false)
        val bgPair = r1Ec()
        val bgCert = r1Cert("CN=BG Operator, C=BG", bgPair, null, bgPair, isCa = false, tslSigning = false)
        val pointer = LotePointer("https://lote.example.bg/bg.jwt", "BG", listOf(bgCert.encoded))
        fun lotlJws(seq: Long): String {
            val doc = r1LoteDoc("EU", seq, LoteListTypes.EU_LOTL, listOf(pointer))
            return codec.signLote(doc, euPair.private, listOf(euCert), doc.schemeInformation.listIssueDateTime)
        }
        fun bgJws(seq: Long): String {
            val doc = r1LoteDoc("BG", seq)
            return codec.signLote(doc, bgPair.private, listOf(bgCert), doc.schemeInformation.listIssueDateTime)
        }

        val first = CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath, initializeIfMissing = true))
        val bg5 = bgJws(5L)
        first.resolveFromLotl(lotlJws(10L), listOf(euCert), R1_NOW) { bg5 }
        check(Files.exists(storePath))

        // Restart: a new framework over the same durable store rejects rollbacks it never saw in memory.
        val restarted = CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath))
        check(restarted.loadedTerritories().isEmpty())
        r1ExpectLote(LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) {
            restarted.resolveFromLotl(lotlJws(9L), listOf(euCert), R1_NOW) { bg5 }
        }
        r1ExpectLote(LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) {
            restarted.loadMemberStateLote(bgJws(4L), listOf(bgCert), R1_NOW)
        }
        val rolledBack = restarted.resolveFromLotl(lotlJws(11L), listOf(euCert), R1_NOW) { bgJws(4L) }
        check(rolledBack.failedTerritories == mapOf("BG" to LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK))
        val advanced = restarted.resolveFromLotl(lotlJws(12L), listOf(euCert), R1_NOW) { bgJws(6L) }
        check(advanced.memberStateLotes.getValue("BG").document.schemeInformation.sequenceNumber == 6L)
        val reloaded = FileLoteSequenceStore(storePath).load()
        check(reloaded.lotl?.sequenceNumber == 12L && reloaded.territories.getValue("BG").sequenceNumber == 6L)

        // Corrupt persisted state fails closed at construction.
        Files.writeString(storePath, "garbage\n")
        r1ExpectLote(LoteRefusalReason.SEQUENCE_STATE_UNAVAILABLE) {
            CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath))
        }
        // Failing commit refuses the update and does not advance in-memory state.
        val failing = object : LoteSequenceStore {
            override fun load() = LoteSequenceSnapshot()
            override fun commit(snapshot: LoteSequenceSnapshot): Unit = throw java.io.IOException("disk full")
        }
        val failingFramework = CrossBorderTrustFramework(codec, sequenceStore = failing)
        r1ExpectLote(LoteRefusalReason.SEQUENCE_STATE_UNAVAILABLE) {
            failingFramework.resolveFromLotl(lotlJws(20L), listOf(euCert), R1_NOW) { bgJws(7L) }
        }
        check(failingFramework.loadedTerritories().isEmpty())
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun testDripBodyTotalDeadline() {
    val serverPair = r1Ec()
    val serverCert = r1Cert("CN=127.0.0.1", serverPair, null, serverPair, isCa = false, tslSigning = false, sanIp = "127.0.0.1")
    val sslContext = r1SslContext(serverPair, serverCert)
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    val executor = Executors.newCachedThreadPool()
    server.executor = executor
    server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
        override fun configure(params: HttpsParameters) {
            params.setSSLParameters(sslContext.defaultSSLParameters.apply { protocols = arrayOf("TLSv1.3") })
        }
    }
    // Sends HTTP 200 headers immediately, then drips one byte every 200 ms for up to 20 s.
    server.createContext("/drip") { exchange ->
        try {
            exchange.sendResponseHeaders(200, 0)
            exchange.responseBody.use { body ->
                repeat(100) {
                    body.write('A'.code)
                    body.flush()
                    Thread.sleep(200)
                }
            }
        } catch (_: Exception) {
            // client cancelled
        } finally {
            exchange.close()
        }
    }
    server.start()
    try {
        val port = server.address.port
        val uri = URI("https://127.0.0.1:$port/drip")

        val xmlClient = EtsiTs119612XmlLotl.createTls13HttpClient(sslContext)
        try {
            val started = System.nanoTime()
            r1ExpectXml(XmlTslRefusalReason.HTTP_FETCH_FAILED) {
                EtsiTs119612XmlLotl.fetchPublicEuLotl(
                    client = xmlClient,
                    uri = uri,
                    requestTimeout = Duration.ofMillis(800),
                    allowLoopbackForTest = true,
                )
            }
            val elapsed = Duration.ofNanos(System.nanoTime() - started)
            check(elapsed < Duration.ofSeconds(5)) { "XML drip fetch was not bounded by the total deadline: $elapsed" }
        } finally {
            xmlClient.close()
        }

        LoteHttpClient(sslContext = sslContext, requestTimeout = Duration.ofMillis(800), allowLoopbackForTest = true).use { client ->
            val started = System.nanoTime()
            r1ExpectLote(LoteRefusalReason.HTTP_FETCH_FAILED) { client.fetch(uri) }
            val elapsed = Duration.ofNanos(System.nanoTime() - started)
            check(elapsed < Duration.ofSeconds(5)) { "LoTE drip fetch was not bounded by the total deadline: $elapsed" }
        }
    } finally {
        server.stop(0)
        executor.shutdownNow()
    }
}

private fun r1ExpectLote(expected: LoteRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: LoteVerificationException) {
        check(failure.reason == expected) { "expected $expected, got ${failure.reason}: ${failure.message}" }
        return
    }
    error("expected LoteVerificationException($expected) but succeeded")
}

private fun r1ExpectXml(expected: XmlTslRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: XmlTslVerificationException) {
        check(failure.reason == expected) { "expected $expected, got ${failure.reason}: ${failure.message}" }
        return
    }
    error("expected XmlTslVerificationException($expected) but succeeded")
}

private fun r1Ec(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    generateKeyPair()
}

private fun r1Cert(
    subject: String,
    subjectKey: KeyPair,
    issuerCert: X509Certificate?,
    issuerKey: KeyPair,
    isCa: Boolean,
    tslSigning: Boolean,
    sanIp: String? = null,
): X509Certificate {
    val subjectName = X500Name(subject)
    val issuerName = issuerCert?.let { X500Name.getInstance(it.subjectX500Principal.encoded) } ?: subjectName
    val builder = JcaX509v3CertificateBuilder(
        issuerName,
        BigInteger.valueOf(R1_SERIAL.incrementAndGet()),
        Date.from(R1_NOW.minus(Duration.ofDays(30))),
        Date.from(R1_NOW.plus(Duration.ofDays(365))),
        subjectName,
        subjectKey.public,
    )
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
    builder.addExtension(
        Extension.keyUsage,
        true,
        KeyUsage(if (isCa) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature),
    )
    if (tslSigning) {
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(TSL_SIGNING_EKU_OID))),
        )
    }
    if (sanIp != null) {
        builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, sanIp)))
    }
    return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)))
}

private fun r1Crl(
    issuerCert: X509Certificate,
    signingKey: KeyPair,
    revokedSerials: List<BigInteger>,
    crlNumber: Long,
    thisUpdate: Instant = R1_NOW.minus(Duration.ofHours(1)),
    nextUpdate: Instant = R1_NOW.plus(Duration.ofDays(1)),
): X509CRL {
    val builder = X509v2CRLBuilder(X500Name.getInstance(issuerCert.subjectX500Principal.encoded), Date.from(thisUpdate))
    builder.setNextUpdate(Date.from(nextUpdate))
    revokedSerials.forEach { builder.addCRLEntry(it, Date.from(thisUpdate), CRLReason.keyCompromise) }
    builder.addExtension(Extension.cRLNumber, false, org.bouncycastle.asn1.ASN1Integer(crlNumber))
    return JcaX509CRLConverter().getCRL(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signingKey.private)))
}

private fun r1SslContext(keyPair: KeyPair, cert: X509Certificate): SSLContext {
    val password = "r1-drip".toCharArray()
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("server", keyPair.private, password, arrayOf(cert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
    val trustStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setCertificateEntry("server", cert)
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
}
