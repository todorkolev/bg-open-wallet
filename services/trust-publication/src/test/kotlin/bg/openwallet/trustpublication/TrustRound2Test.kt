package bg.openwallet.trustpublication

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.IssuingDistributionPoint
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal val R2_NOW: Instant = Instant.parse("2026-12-02T12:00:00Z")
private val R2_SERIAL = AtomicLong(920_000L)
internal const val R2_OJ = EuTrustChainResolver.OJ_2026_1944_URL
internal const val R2_OJ_2019 = "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=uriserv:OJ.C_.2019.276.01.0001.01.ENG"
private const val R2_PIVOT_A = "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-341.xml"
private const val R2_PIVOT_B = "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-378.xml"
internal const val R2_BG_URL = "https://crc.bg/files/_en/TSL_BG.xml"
private const val R2_CA_QC = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
private const val R2_FORESIGNATURES = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures"
private const val R2_SUPERVISION_IN_CESSATION = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionincessation"

fun runTrustRound2Tests() {
    testXmlServiceDetailsRoundTrip()
    testRealTslBgShapedServiceDetails()
    testEuTrustChainDirectAndPivots()
    testEuTrustChainNegatives()
    testTlsTransportPolicyForTrustFetch()
    testEuTrustListEndpoints()
    testTrustListVerifierCli()
    testLoteSequenceStoreFailClosedAndSharedRollback()
    testPinnedSignerRevocationEvidenceAndIdpScope()
    testRevokedDirectEntityLeaf()
    testStrictPemDer()
    println(
        "PROOF trust-round2 tsl-details=history+ski+qualifications+takenover+asi+tradenames " +
            "eu-chain=oj+pivots->bg tls=1.3-default+1.2-allowlist endpoints=503/400/200/502 cli=ok " +
            "seq-store=fail-closed+shared-cas revocation=pinned-evidence+idp-scope+direct-leaf",
    )
}

// ---------------------------------------------------------------- B-H2 TSL service details

private fun testXmlServiceDetailsRoundTrip() {
    val signer = R2Signer("CN=BG TSL Signer, O=CRC, C=BG")
    val caPair = r2Ec()
    val caCert = r2Cert("CN=Test Qualified CA, O=Test TSP, C=BG", caPair, null, caPair, isCa = true)
    val ski = requireNotNull(XmlDigitalIdentity.subjectKeyIdentifier(caCert))
    val skiB64 = Base64.getEncoder().encodeToString(ski)
    val identity = XmlDigitalIdentity(listOf(caCert.subjectX500Principal.name), listOf(skiB64))
    val qualification = XmlQualificationElement(
        qualifierUris = listOf(
            "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig",
            "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD",
        ),
        criteriaAssert = "atLeastOne",
        policyIdentifiers = listOf("1.3.6.1.4.1.22144.3.1"),
        keyUsageBits = mapOf("nonRepudiation" to true),
    )
    val takenOver = XmlTakenOverBy(
        uri = "http://www.b-trust.org/docs_en.html",
        tspNames = mapOf("en" to "BORICA AD"),
        schemeOperatorNames = mapOf("en" to "Communications Regulation Commission"),
        schemeTerritory = "BG",
    )
    val names = mapOf("en" to "Test QC CA", "bg" to "Тестов КУЦ")
    val service = XmlTspService(
        serviceTypeIdentifier = R2_CA_QC,
        serviceNames = names,
        serviceStatus = LoteServiceStatuses.WITHDRAWN,
        statusStartingTime = R2_NOW.minus(Duration.ofDays(10)),
        certificatesDer = listOf(caCert.encoded),
        digitalIdentity = identity,
        extensions = XmlServiceExtensions(listOf(R2_FORESIGNATURES), listOf(qualification), listOf(takenOver)),
        history = listOf(
            XmlServiceHistoryInstance(
                R2_CA_QC, names, LoteServiceStatuses.GRANTED, R2_NOW.minus(Duration.ofDays(400)), identity,
                extensions = XmlServiceExtensions(additionalServiceInformation = listOf(R2_FORESIGNATURES)),
            ),
            XmlServiceHistoryInstance(R2_CA_QC, names, R2_SUPERVISION_IN_CESSATION, R2_NOW.minus(Duration.ofDays(900)), identity),
        ),
    )
    val tradeNames = listOf(
        XmlLangName("en", "Test TSP - BULSTAT 000000000"),
        XmlLangName("en", "VATBG-000000000"),
        XmlLangName("en", "NTRBG-000000000"),
        XmlLangName("bg", "Тест ДУУ"),
    )
    val document = XmlTslDocument(
        r2SchemeInfo(65L, LoteListTypes.MEMBER_STATE_LOTE, "BG", uris = listOf("https://crc.bg/en/tsl")),
        listOf(XmlTrustServiceProvider(mapOf("en" to "Test TSP"), services = listOf(service), tradeNames = tradeNames)),
    )
    val signed = EtsiTs119612XmlLotl.signXmlTsl(document, signer.pair.private, listOf(signer.cert))
    val verified = EtsiTs119612XmlLotl.verifyXmlTsl(signed, listOf(signer.cert), R2_NOW)
    check(verified.document.schemeInformation.schemeInformationUris == listOf("https://crc.bg/en/tsl"))
    val provider = verified.document.trustServiceProviders.single()
    check(provider.tradeNames == tradeNames) { "trade names: ${provider.tradeNames}" }
    val parsed = provider.services.single()
    check(parsed == service) { "service round trip differs" }
    check(parsed.history.size == 2 && parsed.extensions.qualifications.single().policyIdentifiers == listOf("1.3.6.1.4.1.22144.3.1"))
    check(parsed.extensions.qualifications.single().keyUsageBits == mapOf("nonRepudiation" to true))
    check(parsed.extensions.takenOverBy.single() == takenOver && !parsed.hasUnrecognizedCriticalExtension())

    // ServiceHistory: status in force at a given time.
    check(parsed.statusAt(R2_NOW) == LoteServiceStatuses.WITHDRAWN)
    check(parsed.statusAt(R2_NOW.minus(Duration.ofDays(100))) == LoteServiceStatuses.GRANTED)
    check(parsed.statusAt(R2_NOW.minus(Duration.ofDays(500))) == R2_SUPERVISION_IN_CESSATION)
    check(parsed.statusAt(R2_NOW.minus(Duration.ofDays(1000))) == null)

    // Digital identity by SKI (+ subject), byte-exact certificate, or neither.
    check(identity.identifies(caCert) && parsed.identifies(caCert))
    val otherPair = r2Ec()
    val sameSubjectOtherKey = r2Cert("CN=Test Qualified CA, O=Test TSP, C=BG", otherPair, null, otherPair, isCa = true)
    check(!identity.identifies(sameSubjectOtherKey) && !parsed.identifies(sameSubjectOtherKey))
    check(!XmlDigitalIdentity(subjectNames = listOf(caCert.subjectX500Principal.name)).identifies(caCert)) { "subject alone must not identify" }
    check(!XmlDigitalIdentity(listOf("CN=Someone Else, C=BG"), listOf(skiB64)).identifies(caCert))
    val historyOnly = XmlTspService(R2_CA_QC, names, LoteServiceStatuses.WITHDRAWN, certificatesDer = emptyList(), history = service.history)
    check(historyOnly.identifies(caCert)) { "history SKI must identify" }
}

private fun testRealTslBgShapedServiceDetails() {
    // Shape and prefixes copied from the live TSL_BG (sequence 65): ns3 = additionaltypes, ns4 = XAdES 1.3.2,
    // ns5 = SIE; X509SubjectName in RFC 1779 "OID.x=" form; repeated English trade names.
    val tsl = r2TslBgShapedXml(extraExtension = "")
    val document = EtsiTs119612XmlLotl.parseXmlTslUnverified(tsl)
    check(document.schemeInformation.tslSequenceNumber == 65L && document.schemeInformation.schemeTerritory == "BG")
    val provider = document.trustServiceProviders.single()
    check(provider.tradeNames.map { it.value } == listOf("Bankservice PLC - BULSTAT U 000640954", "NTRBG-BULSTATU000640954"))
    val service = provider.services.single()
    check(service.extensions.additionalServiceInformation == listOf(R2_FORESIGNATURES))
    check(service.extensions.takenOverBy.single().tspNames == mapOf("en" to "BORICA AD"))
    check(service.extensions.takenOverBy.single().schemeTerritory == "BG")
    val qualification = service.extensions.qualifications.single()
    check(qualification.qualifierUris.size == 2 && qualification.criteriaAssert == "atLeastOne")
    check(qualification.policyIdentifiers == listOf("1.3.6.1.4.1.22144.3.1"))
    check(!service.hasUnrecognizedCriticalExtension())
    check(service.history.size == 2)
    check(service.history[0].digitalIdentity.skisBase64 == listOf("nv+tacFWDGZiagfwBYh+deyW/ng="))
    check(service.history[0].digitalIdentity.subjectNames.single().startsWith("OID.2.5.4.97=NTRBG-000640954"))
    check(service.statusAt(Instant.parse("2016-06-30T22:00:00Z")) == LoteServiceStatuses.GRANTED)
    check(service.statusAt(Instant.parse("2016-06-30T22:00:01Z")) == LoteServiceStatuses.WITHDRAWN)
    check(service.statusAt(Instant.parse("2012-01-01T00:00:00Z")) == R2_SUPERVISION_IN_CESSATION)

    // An unknown critical extension makes the service unreliable; an unknown non-critical one is ignored.
    val unknownCritical = EtsiTs119612XmlLotl.parseXmlTslUnverified(
        r2TslBgShapedXml("""<Extension Critical="true"><x:Future xmlns:x="urn:example:future">1</x:Future></Extension>"""),
    ).trustServiceProviders.single().services.single()
    check(unknownCritical.hasUnrecognizedCriticalExtension() && unknownCritical.extensions.unrecognizedCriticalExtensions == 1)
    val unknownNonCritical = EtsiTs119612XmlLotl.parseXmlTslUnverified(
        r2TslBgShapedXml("""<Extension Critical="false"><x:Future xmlns:x="urn:example:future">1</x:Future></Extension>"""),
    ).trustServiceProviders.single().services.single()
    check(!unknownNonCritical.hasUnrecognizedCriticalExtension())

    // Malformed details are schema errors, not silently dropped.
    r2ExpectXml(XmlTslRefusalReason.INVALID_SCHEMA) {
        EtsiTs119612XmlLotl.parseXmlTslUnverified(r2TslBgShapedXml("", ski = ""))
    }
    r2ExpectXml(XmlTslRefusalReason.INVALID_SCHEMA) {
        EtsiTs119612XmlLotl.parseXmlTslUnverified(r2TslBgShapedXml("", ski = Base64.getEncoder().encodeToString(ByteArray(65))))
    }
    r2ExpectXml(XmlTslRefusalReason.INVALID_SCHEMA) {
        EtsiTs119612XmlLotl.parseXmlTslUnverified(r2TslBgShapedXml("", takenOverUri = ""))
    }
    r2ExpectXml(XmlTslRefusalReason.INVALID_SCHEMA) {
        EtsiTs119612XmlLotl.parseXmlTslUnverified(
            r2TslBgShapedXml(
                """<Extension Critical="false"><ns5:Qualifications><ns5:QualificationElement><ns5:Qualifiers/></ns5:QualificationElement></ns5:Qualifications></Extension>""",
            ),
        )
    }
}

// ---------------------------------------------------------------- B-H2 EU LOTL -> pivots -> TSL_BG

internal class R2EuFixture {
    val oj = R2Signer("CN=EU LOTL Signer 2026, O=European Commission, C=BE")
    val keyB = R2Signer("CN=EU LOTL Signer B, O=European Commission, C=BE")
    val keyC = R2Signer("CN=EU LOTL Signer C, O=European Commission, C=BE")
    val bg = R2Signer("CN=CRC TSL Signer, O=Communications Regulation Commission, C=BG")
    val tspCaPair: KeyPair = r2Ec()
    val tspCa: X509Certificate = r2Cert("CN=StampIT Test Qualified CA, O=Information Services JSC, C=BG", tspCaPair, null, tspCaPair, isCa = true)
    val bgTsl: ByteArray = r2BgTsl(bg, tspCa)
}

private fun testEuTrustChainDirectAndPivots() {
    val fx = R2EuFixture()

    // Direct: the current LOTL is signed with a key published in the configured OJ.
    val direct = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), listOf(R2_OJ, R2_PIVOT_B, R2_PIVOT_A, R2_OJ_2019), listOf(r2BgPointer(listOf(fx.bg.cert))))
    val fetched = mutableListOf<String>()
    val chain = EuTrustChainResolver.resolveEuTrustChain(direct, R2_OJ, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_BG_URL to fx.bgTsl), fetched), R2_NOW)
    check(chain.euLotl.pivots.isEmpty() && fetched == listOf(R2_BG_URL)) { "direct path fetched $fetched" }
    check(chain.territory == "BG" && chain.memberStateTsl.document.schemeInformation.tslSequenceNumber == 65L)
    check(chain.memberStateTsl.signerCertificate == fx.bg.cert)
    check(chain.euLotl.announcedSigningCertificates == listOf(fx.oj.cert))
    val issuer = r2Ec()
    val leaf = r2Cert("CN=Qualified Signer, C=BG", issuer, fx.tspCa, fx.tspCaPair, isCa = false)
    val issuers = TrustListVerifierCli.findIssuingServices(chain.memberStateTsl.document, leaf)
    check(issuers.size == 1 && issuers.single().second.statusAt(R2_NOW) == LoteServiceStatuses.GRANTED)

    // Pivot walk after two key changes since the 2019 OJ: OJ key -> pivot A -> key B -> pivot B -> key C -> LOTL.
    val pivotA = r2Lotl(341L, fx.oj, listOf(fx.keyB.cert), listOf(R2_PIVOT_A, R2_OJ_2019))
    val pivotB = r2Lotl(378L, fx.keyB, listOf(fx.keyC.cert), listOf(R2_PIVOT_B, R2_PIVOT_A, R2_OJ_2019))
    val current = r2Lotl(398L, fx.keyC, listOf(fx.keyC.cert), listOf(R2_OJ, R2_PIVOT_B, R2_PIVOT_A, R2_OJ_2019), listOf(r2BgPointer(listOf(fx.bg.cert))))
    val sources = mapOf(R2_PIVOT_A to pivotA, R2_PIVOT_B to pivotB, R2_BG_URL to fx.bgTsl)
    val walkFetched = mutableListOf<String>()
    val walked = EuTrustChainResolver.resolveEuTrustChain(current, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(sources, walkFetched), R2_NOW)
    check(walked.euLotl.pivots.map { it.location } == listOf(R2_PIVOT_A, R2_PIVOT_B)) { "pivots ${walked.euLotl.pivots}" }
    check(walked.euLotl.pivots.map { it.sequenceNumber } == listOf(341L, 378L))
    check(walkFetched == listOf(R2_PIVOT_A, R2_PIVOT_B, R2_BG_URL))
    check(walked.euLotl.lotl.signerCertificate == fx.keyC.cert)

    // With the newer OJ pins the same LOTL fails (it is signed by key C, not the 2026 OJ key)...
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(current, R2_OJ, listOf(fx.oj.cert), r2Fetcher(sources), R2_NOW)
    }
    // ...but succeeds when the 2026 OJ publishes key C.
    EuTrustChainResolver.verifyEuLotl(current, R2_OJ, listOf(fx.keyC.cert), r2Fetcher(sources), R2_NOW)
}

private fun testEuTrustChainNegatives() {
    val fx = R2EuFixture()
    val bgPointer = listOf(r2BgPointer(listOf(fx.bg.cert)))
    val uris = listOf(R2_OJ, R2_PIVOT_B, R2_PIVOT_A, R2_OJ_2019)
    val direct = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), uris, bgPointer)
    val okSources = mapOf(R2_BG_URL to fx.bgTsl)

    r2ExpectChain(EuTrustChainFailure.OJ_URL_NOT_LISTED) {
        EuTrustChainResolver.verifyEuLotl(direct, "https://eur-lex.europa.eu/eli/C/2099/1/oj", listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW)
    }
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl("<not-xml".toByteArray(), R2_OJ, listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW)
    }
    // Wrong OJ key.
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(direct, R2_OJ, listOf(fx.keyB.cert), r2Fetcher(okSources), R2_NOW)
    }
    // A member-state list presented as the LOTL.
    val notLotl = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), uris, bgPointer, territory = "BG", type = LoteListTypes.MEMBER_STATE_LOTE)
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(notLotl, R2_OJ, listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW)
    }

    // Pivots: wrongly signed, unreachable, non-increasing sequence, and final LOTL not newer than the last pivot.
    val pivotUris = listOf(R2_PIVOT_B, R2_PIVOT_A, R2_OJ_2019)
    val current = r2Lotl(398L, fx.keyC, listOf(fx.keyC.cert), listOf(R2_OJ) + pivotUris, bgPointer)
    val goodA = r2Lotl(341L, fx.oj, listOf(fx.keyB.cert), listOf(R2_PIVOT_A, R2_OJ_2019))
    val goodB = r2Lotl(378L, fx.keyB, listOf(fx.keyC.cert), pivotUris)
    val forgedA = r2Lotl(341L, fx.keyC, listOf(fx.keyB.cert), listOf(R2_PIVOT_A, R2_OJ_2019))
    r2ExpectChain(EuTrustChainFailure.PIVOT_INVALID) {
        EuTrustChainResolver.verifyEuLotl(current, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_PIVOT_A to forgedA, R2_PIVOT_B to goodB)), R2_NOW)
    }
    r2ExpectChain(EuTrustChainFailure.PIVOT_FETCH_FAILED) {
        EuTrustChainResolver.verifyEuLotl(current, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_PIVOT_A to goodA)), R2_NOW)
    }
    val staleB = r2Lotl(300L, fx.keyB, listOf(fx.keyC.cert), pivotUris)
    r2ExpectChain(EuTrustChainFailure.PIVOT_INVALID) {
        EuTrustChainResolver.verifyEuLotl(current, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_PIVOT_A to goodA, R2_PIVOT_B to staleB)), R2_NOW)
    }
    val oldCurrent = r2Lotl(378L, fx.keyC, listOf(fx.keyC.cert), listOf(R2_OJ) + pivotUris, bgPointer)
    r2ExpectChain(EuTrustChainFailure.LOTL_INVALID) {
        EuTrustChainResolver.verifyEuLotl(oldCurrent, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_PIVOT_A to goodA, R2_PIVOT_B to goodB)), R2_NOW)
    }
    // A pivot that announces no LOTL signing certificates breaks the walk.
    val emptyA = r2Lotl(341L, fx.oj, emptyList(), listOf(R2_PIVOT_A, R2_OJ_2019))
    r2ExpectChain(EuTrustChainFailure.PIVOT_INVALID) {
        EuTrustChainResolver.verifyEuLotl(current, R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(mapOf(R2_PIVOT_A to emptyA, R2_PIVOT_B to goodB)), R2_NOW)
    }
    // Too many pivots.
    val manyPivots = (1..EuTrustChainResolver.MAX_PIVOTS + 1).map { "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-$it.xml" }
    r2ExpectChain(EuTrustChainFailure.TOO_MANY_PIVOTS) {
        EuTrustChainResolver.verifyEuLotl(
            r2Lotl(398L, fx.oj, listOf(fx.oj.cert), manyPivots + R2_OJ_2019, bgPointer), R2_OJ_2019, listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW,
        )
    }

    // Member-state pointer resolution.
    val verified = EuTrustChainResolver.verifyEuLotl(direct, R2_OJ, listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW)
    r2ExpectChain(EuTrustChainFailure.TERRITORY_POINTER_MISSING) {
        EuTrustChainResolver.resolveMemberState(verified, "RO", r2Fetcher(okSources), R2_NOW)
    }
    val ambiguous = EuTrustChainResolver.verifyEuLotl(
        r2Lotl(398L, fx.oj, listOf(fx.oj.cert), uris, bgPointer + r2BgPointer(listOf(fx.bg.cert), "https://crc.bg/files/_en/TSL_BG_copy.xml")),
        R2_OJ, listOf(fx.oj.cert), r2Fetcher(okSources), R2_NOW,
    )
    r2ExpectChain(EuTrustChainFailure.TERRITORY_POINTER_AMBIGUOUS) {
        EuTrustChainResolver.resolveMemberState(ambiguous, "BG", r2Fetcher(okSources), R2_NOW)
    }
    r2ExpectChain(EuTrustChainFailure.MEMBER_STATE_FETCH_FAILED) {
        EuTrustChainResolver.resolveMemberState(verified, "BG", r2Fetcher(emptyMap()), R2_NOW)
    }
    // TSL_BG signed by a key the LOTL pointer does not list.
    val rogue = R2Signer("CN=Rogue, C=BG")
    r2ExpectChain(EuTrustChainFailure.MEMBER_STATE_TSL_INVALID) {
        EuTrustChainResolver.resolveMemberState(verified, "BG", r2Fetcher(mapOf(R2_BG_URL to r2BgTsl(rogue, fx.tspCa))), R2_NOW)
    }
    // Correctly signed, but for another territory / list type.
    r2ExpectChain(EuTrustChainFailure.MEMBER_STATE_TSL_INVALID) {
        EuTrustChainResolver.resolveMemberState(verified, "BG", r2Fetcher(mapOf(R2_BG_URL to r2BgTsl(fx.bg, fx.tspCa, territory = "RO"))), R2_NOW)
    }
    r2ExpectChain(EuTrustChainFailure.MEMBER_STATE_TSL_INVALID) {
        EuTrustChainResolver.resolveMemberState(
            verified, "BG", r2Fetcher(mapOf(R2_BG_URL to r2BgTsl(fx.bg, fx.tspCa, type = LoteListTypes.EU_LOTL))), R2_NOW,
        )
    }
    check(runCatching { EuTrustChainResolver.resolveMemberState(verified, "EU", r2Fetcher(okSources), R2_NOW) }.exceptionOrNull() is IllegalArgumentException)
}

// ---------------------------------------------------------------- B-C2 TLS transport policy

private fun testTlsTransportPolicyForTrustFetch() {
    check(EuTrustChainResolver.defaultPolicyForHost("crc.bg") == TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
    check(EuTrustChainResolver.defaultPolicyForHost("CRC.BG") == TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
    check(EuTrustChainResolver.defaultPolicyForHost("ec.europa.eu") == TlsTransportPolicy.TLS_1_3_ONLY)
    check(EuTrustChainResolver.defaultPolicyForHost("evil-crc.bg") == TlsTransportPolicy.TLS_1_3_ONLY)
    for (host in listOf("crc.bg", "eauth.egov.bg", "eauth-test.egov.bg", "regix-service.egov.bg", "regix-service-test.egov.bg")) {
        TlsTransportPolicies.requirePermitted(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, host)
    }
    for (host in listOf("ec.europa.eu", "www.crc.bg", "crc.bg.evil.example", "127.0.0.1")) {
        check(runCatching { TlsTransportPolicies.requirePermitted(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, host) }.exceptionOrNull() is IllegalArgumentException) {
            "TLS 1.2 must not be permitted for $host"
        }
    }
    check(TlsTransportPolicies.isNegotiatedAcceptable(TlsTransportPolicy.TLS_1_3_ONLY, "TLSv1.3", "TLS_AES_128_GCM_SHA256"))
    check(!TlsTransportPolicies.isNegotiatedAcceptable(TlsTransportPolicy.TLS_1_3_ONLY, "TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"))
    check(TlsTransportPolicies.isNegotiatedAcceptable(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"))
    check(!TlsTransportPolicies.isNegotiatedAcceptable(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, "TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256"))
    check(!TlsTransportPolicies.isNegotiatedAcceptable(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, "TLSv1.1", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"))

    // A TLS 1.2 policy for a non-allowlisted (public literal) host is refused before any connection.
    EtsiTs119612XmlLotl.createHttpClient(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3).use { client ->
        r2ExpectXml(XmlTslRefusalReason.INSECURE_TRANSPORT) {
            EtsiTs119612XmlLotl.fetchPublicEuLotl(client, URI.create("https://203.0.114.10/tsl.xml"), tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
        }
    }
    // A TLS 1.3-only client may not be passed off under the TLS 1.2 policy (and vice versa).
    EtsiTs119612XmlLotl.createTls13HttpClient().use { client ->
        r2ExpectXml(XmlTslRefusalReason.INSECURE_TRANSPORT) {
            EtsiTs119612XmlLotl.fetchPublicEuLotl(
                client, URI.create("https://127.0.0.1:1/tsl.xml"), allowLoopbackForTest = true, tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3,
            )
        }
    }

    // Loopback server that only speaks TLS 1.2 (ECDHE-ECDSA-AES-GCM).
    val serverPair = r2Ec()
    val serverCert = r2Cert("CN=127.0.0.1", serverPair, null, serverPair, isCa = false, sanIp = "127.0.0.1")
    val sslContext = r2SslContext(serverPair, serverCert)
    val body = "<TrustServiceStatusList/>".toByteArray()
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
        override fun configure(params: HttpsParameters) {
            val sslParams = sslContext.defaultSSLParameters
            sslParams.protocols = arrayOf("TLSv1.2")
            sslParams.cipherSuites = arrayOf("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
            params.setSSLParameters(sslParams)
        }
    }
    server.createContext("/tsl.xml") { exchange ->
        exchange.sendResponseHeaders(200, body.size.toLong())
        exchange.responseBody.use { it.write(body) }
    }
    server.start()
    try {
        val uri = URI.create("https://127.0.0.1:${server.address.port}/tsl.xml")
        EtsiTs119612XmlLotl.createHttpClient(TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, sslContext).use { client ->
            val fetched = EtsiTs119612XmlLotl.fetchPublicEuLotl(
                client, uri, Duration.ofSeconds(10), allowLoopbackForTest = true, tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3,
            )
            check(fetched.contentEquals(body))
        }
        EtsiTs119612XmlLotl.createHttpClient(TlsTransportPolicy.TLS_1_3_ONLY, sslContext).use { client ->
            r2ExpectXml(XmlTslRefusalReason.HTTP_FETCH_FAILED) {
                EtsiTs119612XmlLotl.fetchPublicEuLotl(client, uri, Duration.ofSeconds(10), allowLoopbackForTest = true)
            }
        }
        // The resolver fetcher picks TLS 1.3 for the loopback host by default, so the TLS 1.2 server is refused.
        val fetcher = EuTrustChainResolver.httpsFetcher(sslContext, Duration.ofSeconds(10), allowLoopbackForTest = true)
        check(runCatching { fetcher(uri) }.exceptionOrNull() is XmlTslVerificationException)
        val allowlisted = EuTrustChainResolver.httpsFetcher(sslContext, Duration.ofSeconds(10), allowLoopbackForTest = true) {
            TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3
        }
        check(allowlisted(uri).contentEquals(body))
    } finally {
        server.stop(0)
    }
}

// ---------------------------------------------------------------- B-H2 endpoints and CLI

private fun testEuTrustListEndpoints() {
    val fx = R2EuFixture()
    val lotl = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), listOf(R2_OJ, R2_OJ_2019), listOf(r2BgPointer(listOf(fx.bg.cert))))
    val clock = Clock.fixed(R2_NOW, ZoneOffset.UTC)

    val unconfigured = EuTrustListHttpHandler(EuTrustListService(null, { error("must not fetch") }, clock))
    check(unconfigured.render(EuTrustListHttpHandler.Target.EU_LOTL, null).r2Status("EU_TRUST_LIST_NOT_CONFIGURED") == 503)
    check(unconfigured.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").r2Status("EU_TRUST_LIST_NOT_CONFIGURED") == 503)
    for (bad in listOf("bg", "EU", "BGR", "", null)) {
        check(unconfigured.render(EuTrustListHttpHandler.Target.MEMBER_STATE, bad).r2Status("INVALID_TERRITORY") == 400) { "territory $bad" }
    }

    // fromProperties: null unless both OJ URL and certificate bundle are configured.
    check(EuTrustListSettings.fromProperties { null } == null)
    check(EuTrustListSettings.fromProperties { if (it == EuTrustListSettings.PROPERTY_OJ_URL) R2_OJ else null } == null)
    val dir = Files.createTempDirectory("bgow-r2-eu")
    try {
        val pem = dir.resolve("oj.pem")
        Files.writeString(pem, r2Pem(fx.oj.cert))
        val settings = requireNotNull(
            EuTrustListSettings.fromProperties {
                when (it) {
                    EuTrustListSettings.PROPERTY_OJ_URL -> R2_OJ
                    EuTrustListSettings.PROPERTY_OJ_CERTIFICATES_FILE -> pem.toString()
                    EuTrustListSettings.PROPERTY_CACHE_TTL -> "PT10M"
                    else -> null
                }
            },
        )
        check(settings.ojCertificates == listOf(fx.oj.cert) && settings.cacheTtl == Duration.ofMinutes(10))
        check(settings.lotlUrl == URI.create(PUBLIC_EU_LOTL_URL))

        val fetches = AtomicInteger()
        val sources = mapOf(PUBLIC_EU_LOTL_URL to lotl, R2_BG_URL to fx.bgTsl)
        val service = EuTrustListService(settings, { uri -> fetches.incrementAndGet(); r2Fetcher(sources)(uri) }, clock)
        val handler = EuTrustListHttpHandler(service)
        val (lotlStatus, lotlBody) = handler.render(EuTrustListHttpHandler.Target.EU_LOTL, null)
        check(lotlStatus == 200)
        val lotlJson = JSON.readTree(lotlBody)
        check(lotlJson["territory"].asString() == "EU" && lotlJson["sequence_number"].asLong() == 398L)
        check(lotlJson["pointers"].size() == 2 && lotlJson["pivots"].size() == 0)
        val (bgStatus, bgBody) = handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG")
        check(bgStatus == 200)
        val bgJson = JSON.readTree(bgBody)
        check(bgJson["territory"].asString() == "BG" && bgJson["location"].asString() == R2_BG_URL)
        check(bgJson["lotl_sequence_number"].asLong() == 398L)
        val provider = bgJson["trust_service_providers"][0]
        check(provider["trade_names"].size() == 2 && provider["services"][0]["history_entries"].asInt() == 1)
        check(provider["services"][0]["relied_on"].asBoolean())
        // Cached: rendering again does not refetch.
        val before = fetches.get()
        check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").first == 200 && fetches.get() == before)
        // No pointer for RO -> 502 with the failure name.
        check(handler.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "RO").r2Status("TERRITORY_POINTER_MISSING") == 502)

        // Upstream failures map to 502.
        val failing = EuTrustListHttpHandler(EuTrustListService(settings, { uri -> if (uri.toString() == R2_BG_URL) error("down") else lotl }, clock))
        check(failing.render(EuTrustListHttpHandler.Target.MEMBER_STATE, "BG").r2Status("MEMBER_STATE_FETCH_FAILED") == 502)
        val noLotl = EuTrustListHttpHandler(EuTrustListService(settings, { error("down") }, clock))
        check(noLotl.render(EuTrustListHttpHandler.Target.EU_LOTL, null).r2Status("LOTL_INVALID") == 502)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun testTrustListVerifierCli() {
    check(runCatching { TrustListVerifierCli.parseArgs(arrayOf()) }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching { TrustListVerifierCli.parseArgs(arrayOf("--oj-certs")) }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching { TrustListVerifierCli.parseArgs(arrayOf("--oj-certs", "a.pem", "--bogus")) }.exceptionOrNull() is IllegalArgumentException)
    val parsed = TrustListVerifierCli.parseArgs(arrayOf("--insecure-tofu", "--territory", "bg", "--now", "2026-12-02T12:00:00Z", "--check-cert", "/certs/a.pem", "--check-cert", "b.der"))
    check(parsed.insecureTofu && parsed.territory == "BG" && parsed.now == R2_NOW)
    check(parsed.checkCerts == listOf(java.nio.file.Path.of("/certs/a.pem"), java.nio.file.Path.of("b.der"))) { "check certs ${parsed.checkCerts}" }
    check(parsed.ojUrl == R2_OJ && parsed.lotl == PUBLIC_EU_LOTL_URL)

    val fx = R2EuFixture()
    val lotl = r2Lotl(398L, fx.oj, listOf(fx.oj.cert), listOf(R2_OJ, R2_OJ_2019), listOf(r2BgPointer(listOf(fx.bg.cert))))
    val dir = Files.createTempDirectory("bgow-r2-cli")
    try {
        val lotlFile = dir.resolve("eu-lotl.xml").also { Files.write(it, lotl) }
        val tslFile = dir.resolve("TSL_BG.xml").also { Files.write(it, fx.bgTsl) }
        val ojPem = dir.resolve("oj.pem").also { Files.writeString(it, r2Pem(fx.oj.cert)) }
        val wrongPem = dir.resolve("wrong.pem").also { Files.writeString(it, r2Pem(fx.keyB.cert)) }
        val leafPair = r2Ec()
        val leaf = r2Cert("CN=Qualified Signer, C=BG", leafPair, fx.tspCa, fx.tspCaPair, isCa = false)
        val leafPem = dir.resolve("leaf.pem").also { Files.writeString(it, r2Pem(leaf)) }
        val strangerPair = r2Ec()
        val stranger = r2Cert("CN=Stranger, C=BG", strangerPair, null, strangerPair, isCa = false)
        val strangerDer = dir.resolve("stranger.der").also { Files.write(it, stranger.encoded) }
        val noNetwork: (URI) -> ByteArray = { error("network disabled in test: $it") }
        val base = arrayOf("--lotl", lotlFile.toString(), "--tsl", tslFile.toString(), "--now", R2_NOW.toString())

        val out = mutableListOf<String>()
        val ok = TrustListVerifierCli.run(TrustListVerifierCli.parseArgs(base + arrayOf("--oj-certs", ojPem.toString(), "--check-cert", leafPem.toString())), out::add, noNetwork)
        check(ok == 0) { "cli output: $out" }
        check(out.any { it.startsWith("EU LOTL: sequence=398") } && out.any { it.startsWith("BG TSL: $R2_BG_URL sequence=65") })
        check(out.any { it.contains("issued by 'StampIT Test QC CA'") && it.contains("statusNow=${LoteServiceStatuses.GRANTED}") }) { "cli output: $out" }

        val unknown = mutableListOf<String>()
        check(TrustListVerifierCli.run(TrustListVerifierCli.parseArgs(base + arrayOf("--oj-certs", ojPem.toString(), "--check-cert", strangerDer.toString())), unknown::add, noNetwork) == 2)
        check(unknown.any { it.contains("no issuing service") })

        val wrong = mutableListOf<String>()
        check(TrustListVerifierCli.run(TrustListVerifierCli.parseArgs(base + arrayOf("--oj-certs", wrongPem.toString())), wrong::add, noNetwork) == 2)
        check(wrong.single().startsWith("FAILED: LOTL_INVALID")) { "cli output: $wrong" }

        val tofu = mutableListOf<String>()
        check(TrustListVerifierCli.run(TrustListVerifierCli.parseArgs(base + arrayOf("--insecure-tofu")), tofu::add, noNetwork) == 0)
        check(tofu.first().startsWith("WARNING: --insecure-tofu"))
    } finally {
        dir.toFile().deleteRecursively()
    }
}

// ---------------------------------------------------------------- Part A regressions

private fun testLoteSequenceStoreFailClosedAndSharedRollback() {
    val codec = EtsiLoteCodec()
    val dir = Files.createTempDirectory("bgow-r2-seq")
    try {
        val storePath = dir.resolve("lote-sequence.state")
        // A missing store fails closed unless explicitly initialised.
        check(runCatching { FileLoteSequenceStore(storePath).load() }.exceptionOrNull() is java.io.IOException)
        r2ExpectLote(LoteRefusalReason.SEQUENCE_STATE_UNAVAILABLE) { CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath)) }
        FileLoteSequenceStore(storePath).initializeNewStore()
        check(FileLoteSequenceStore(storePath).load() == LoteSequenceSnapshot())
        check(runCatching { FileLoteSequenceStore(storePath).initializeNewStore() }.exceptionOrNull() is java.io.IOException) { "re-initialisation must be refused" }
        val link = dir.resolve("link.state")
        Files.createSymbolicLink(link, storePath)
        check(runCatching { FileLoteSequenceStore(link).load() }.exceptionOrNull() is java.io.IOException) { "symlinked store must be refused" }

        // Shared store: two verifier instances; B must not accept what A has already superseded.
        val bgSigner = R2Signer("CN=BG LoTE Operator, C=BG")
        fun bgJws(seq: Long): String {
            val doc = LoteDocument(
                LoteSchemeInformation(
                    listType = LoteListTypes.MEMBER_STATE_LOTE,
                    schemeTerritory = "BG",
                    schemeOperatorName = "BG operator",
                    listIssueDateTime = R2_NOW.minus(Duration.ofHours(1)),
                    nextUpdate = R2_NOW.plus(Duration.ofDays(7)),
                    sequenceNumber = seq,
                ),
            )
            return codec.signLote(doc, bgSigner.pair.private, listOf(bgSigner.cert), doc.schemeInformation.listIssueDateTime)
        }
        val instanceA = CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath))
        val instanceB = CrossBorderTrustFramework(codec, sequenceStore = FileLoteSequenceStore(storePath))
        instanceA.loadMemberStateLote(bgJws(5L), listOf(bgSigner.cert), R2_NOW)
        instanceB.loadMemberStateLote(bgJws(6L), listOf(bgSigner.cert), R2_NOW)
        instanceA.loadMemberStateLote(bgJws(9L), listOf(bgSigner.cert), R2_NOW)
        // B's in-memory mark is 6, but the durable mark (9, by A) wins inside the store's lock.
        r2ExpectLote(LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) { instanceB.loadMemberStateLote(bgJws(7L), listOf(bgSigner.cert), R2_NOW) }
        check(FileLoteSequenceStore(storePath).load().territories.getValue("BG").sequenceNumber == 9L)
        instanceB.loadMemberStateLote(bgJws(10L), listOf(bgSigner.cert), R2_NOW)
        check(FileLoteSequenceStore(storePath).load().territories.getValue("BG").sequenceNumber == 10L)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun testPinnedSignerRevocationEvidenceAndIdpScope() {
    val caPair = r2Ec()
    val caCert = r2Cert("CN=BG TSL Operator CA, C=BG", caPair, null, caPair, isCa = true)
    val signerPair = r2Ec()
    val signerCert = r2Cert("CN=BG TSL Signer, C=BG", signerPair, caCert, caPair, isCa = false)
    val document = XmlTslDocument(r2SchemeInfo(70L, LoteListTypes.MEMBER_STATE_LOTE, "BG"))
    val signed = EtsiTs119612XmlLotl.signXmlTsl(document, signerPair.private, listOf(signerCert))

    // A non-self-signed exact pin with mandatory evidence but no known issuer fails closed.
    val evidenceOnly = TrustRevocationPolicy(requireRevocationEvidence = true)
    r2ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(signed, listOf(signerCert), R2_NOW, revocationPolicy = evidenceOnly)
    }
    // With its issuer and a fresh CRL (IDP critical, user-certs-only) the pin verifies.
    val idpUserOnly = IssuingDistributionPoint(null, true, false, null, false, false)
    val freshCrl = r2Crl(caCert, caPair, emptyList(), idp = idpUserOnly)
    val withEvidence = TrustRevocationPolicy(crls = listOf(freshCrl), requireRevocationEvidence = true, issuerCertificates = listOf(caCert))
    EtsiTs119612XmlLotl.verifyXmlTsl(signed, listOf(signerCert), R2_NOW, revocationPolicy = withEvidence)
    // Revoked by that CRL -> refused.
    val revokedCrl = r2Crl(caCert, caPair, listOf(signerCert.serialNumber), idp = idpUserOnly)
    r2ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(
            signed, listOf(signerCert), R2_NOW,
            revocationPolicy = TrustRevocationPolicy(crls = listOf(revokedCrl), issuerCertificates = listOf(caCert)),
        )
    }
    // An expired CRL is not evidence.
    val staleCrl = r2Crl(caCert, caPair, emptyList(), thisUpdate = R2_NOW.minus(Duration.ofDays(3)), nextUpdate = R2_NOW.minus(Duration.ofDays(1)))
    r2ExpectXml(XmlTslRefusalReason.SIGNER_REVOKED) {
        EtsiTs119612XmlLotl.verifyXmlTsl(
            signed, listOf(signerCert), R2_NOW,
            revocationPolicy = TrustRevocationPolicy(crls = listOf(staleCrl), requireRevocationEvidence = true, issuerCertificates = listOf(caCert)),
        )
    }

    // Critical IssuingDistributionPoint scope.
    check(TrustPathRevocation.crlScopeCovers(freshCrl, signerCert))
    check(!TrustPathRevocation.crlScopeCovers(freshCrl, caCert)) { "user-certs-only CRL must not cover a CA" }
    val caOnly = r2Crl(caCert, caPair, emptyList(), idp = IssuingDistributionPoint(null, false, true, null, false, false))
    check(!TrustPathRevocation.crlScopeCovers(caOnly, signerCert))
    val indirect = r2Crl(caCert, caPair, emptyList(), idp = IssuingDistributionPoint(null, false, false, null, true, false))
    check(!TrustPathRevocation.crlScopeCovers(indirect, signerCert))
    check(TrustPathRevocation.crlScopeCovers(r2Crl(caCert, caPair, emptyList()), signerCert))
    val unknownCritical = r2Crl(caCert, caPair, emptyList(), unknownCriticalExtension = true)
    check(!TrustPathRevocation.crlScopeCovers(unknownCritical, signerCert)) { "unknown critical CRL extension must not be evidence" }
}

private fun testRevokedDirectEntityLeaf() {
    val codec = EtsiLoteCodec()
    val operator = R2Signer("CN=BG LoTE Operator, C=BG")
    val caPair = r2Ec()
    val caCert = r2Cert("CN=BG PID Provider CA, C=BG", caPair, null, caPair, isCa = true)
    val leafPair = r2Ec()
    val leaf = r2Cert("CN=BG PID Provider Signer, C=BG", leafPair, caCert, caPair, isCa = false)
    val entity = LoteTrustedEntity(
        entityId = "bg-pid-1",
        entityName = "BG PID Provider",
        serviceType = LoteEntityServiceType.PID_PROVIDER,
        serviceStatus = LoteServiceStatuses.GRANTED,
        certificatesDer = listOf(leaf.encoded),
        statusStartingTime = R2_NOW.minus(Duration.ofDays(30)),
    )
    val doc = LoteDocument(
        LoteSchemeInformation(
            listType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeTerritory = "BG",
            schemeOperatorName = "BG operator",
            listIssueDateTime = R2_NOW.minus(Duration.ofHours(1)),
            nextUpdate = R2_NOW.plus(Duration.ofDays(7)),
            sequenceNumber = 3L,
        ),
        listOf(entity),
    )
    val jws = codec.signLote(doc, operator.pair.private, listOf(operator.cert), doc.schemeInformation.listIssueDateTime)

    val plain = CrossBorderTrustFramework(codec)
    plain.loadMemberStateLote(jws, listOf(operator.cert), R2_NOW)
    plain.verifyEntityCertificate(leaf, expectedServiceType = LoteEntityServiceType.PID_PROVIDER, expectedTerritoryOrNull = "BG", now = R2_NOW)

    val revokedPolicy = TrustRevocationPolicy(crls = listOf(r2Crl(caCert, caPair, listOf(leaf.serialNumber))), issuerCertificates = listOf(caCert))
    val revoking = CrossBorderTrustFramework(codec, revocationPolicy = revokedPolicy)
    revoking.loadMemberStateLote(jws, listOf(operator.cert), R2_NOW)
    r2ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        revoking.verifyEntityCertificate(leaf, expectedServiceType = LoteEntityServiceType.PID_PROVIDER, expectedTerritoryOrNull = "BG", now = R2_NOW)
    }
    // The issuer may also be supplied as an intermediate when evidence is mandatory.
    val evidence = CrossBorderTrustFramework(
        codec,
        revocationPolicy = TrustRevocationPolicy(crls = listOf(r2Crl(caCert, caPair, emptyList())), requireRevocationEvidence = true),
    )
    evidence.loadMemberStateLote(jws, listOf(operator.cert), R2_NOW)
    evidence.verifyEntityCertificate(leaf, listOf(caCert), LoteEntityServiceType.PID_PROVIDER, "BG", R2_NOW)
    r2ExpectLote(LoteRefusalReason.SIGNER_REVOKED) {
        evidence.verifyEntityCertificate(leaf, expectedServiceType = LoteEntityServiceType.PID_PROVIDER, expectedTerritoryOrNull = "BG", now = R2_NOW)
    }
}

private fun testStrictPemDer() {
    val pair = r2Ec()
    val cert = r2Cert("CN=OJ Pin, C=BE", pair, null, pair, isCa = false)
    check(EuTrustChainResolver.parsePemCertificates(r2Pem(cert) + r2Pem(cert)).size == 2)
    val trailing = cert.encoded + byteArrayOf(0)
    val trailingPem = "-----BEGIN CERTIFICATE-----\n${Base64.getMimeEncoder().encodeToString(trailing)}\n-----END CERTIFICATE-----\n"
    check(runCatching { EuTrustChainResolver.parsePemCertificates(trailingPem) }.isFailure) { "trailing bytes must be refused" }
    check(runCatching { EuTrustChainResolver.parsePemCertificates("no certificates") }.exceptionOrNull() is IllegalArgumentException)
}

// ---------------------------------------------------------------- fixtures and helpers

internal class R2Signer(subject: String) {
    val pair: KeyPair = r2Ec()
    val cert: X509Certificate = r2Cert(subject, pair, null, pair, isCa = false)
}

internal fun r2SchemeInfo(
    sequence: Long,
    type: String,
    territory: String,
    pointers: List<XmlTslPointer> = emptyList(),
    uris: List<String> = emptyList(),
) = XmlTslSchemeInformation(
    tslVersionIdentifier = 6,
    tslSequenceNumber = sequence,
    tslType = type,
    schemeOperatorNames = mapOf("en" to "$territory scheme operator"),
    schemeTerritory = territory,
    listIssueDateTime = R2_NOW.minus(Duration.ofHours(1)),
    nextUpdate = R2_NOW.plus(Duration.ofDays(30)),
    pointersToOtherTsl = pointers,
    schemeInformationUris = uris,
)

internal fun r2BgPointer(certs: List<X509Certificate>, location: String = R2_BG_URL) = XmlTslPointer(
    tslLocation = location,
    schemeTerritory = "BG",
    mimeType = ETSI_TSL_XML_MIME_TYPE,
    tslType = LoteListTypes.MEMBER_STATE_LOTE,
    schemeOperatorNames = mapOf("en" to "Communications Regulation Commission"),
    certificatesDer = certs.map { it.encoded },
)

internal fun r2Lotl(
    sequence: Long,
    signer: R2Signer,
    announced: List<X509Certificate>,
    uris: List<String>,
    otherPointers: List<XmlTslPointer> = emptyList(),
    territory: String = "EU",
    type: String = LoteListTypes.EU_LOTL,
): ByteArray {
    val self = XmlTslPointer(
        tslLocation = PUBLIC_EU_LOTL_URL,
        schemeTerritory = "EU",
        mimeType = ETSI_TSL_XML_MIME_TYPE,
        tslType = LoteListTypes.EU_LOTL,
        schemeOperatorNames = mapOf("en" to "European Commission"),
        certificatesDer = announced.map { it.encoded },
    )
    val pointers = if (announced.isEmpty()) otherPointers else listOf(self) + otherPointers
    return EtsiTs119612XmlLotl.signXmlTsl(XmlTslDocument(r2SchemeInfo(sequence, type, territory, pointers, uris)), signer.pair.private, listOf(signer.cert))
}

internal fun r2BgTsl(
    signer: R2Signer,
    tspCa: X509Certificate,
    territory: String = "BG",
    type: String = LoteListTypes.MEMBER_STATE_LOTE,
    sequence: Long = 65L,
): ByteArray {
    val names = mapOf("en" to "StampIT Test QC CA", "bg" to "СтампИТ тестов КУЦ")
    val service = XmlTspService(
        serviceTypeIdentifier = R2_CA_QC,
        serviceNames = names,
        serviceStatus = LoteServiceStatuses.GRANTED,
        statusStartingTime = R2_NOW.minus(Duration.ofDays(200)),
        certificatesDer = listOf(tspCa.encoded),
        extensions = XmlServiceExtensions(additionalServiceInformation = listOf(R2_FORESIGNATURES)),
        history = listOf(XmlServiceHistoryInstance(R2_CA_QC, names, R2_SUPERVISION_IN_CESSATION, R2_NOW.minus(Duration.ofDays(900)))),
    )
    val provider = XmlTrustServiceProvider(
        tspNames = mapOf("en" to "Information Services JSC"),
        services = listOf(service),
        tradeNames = listOf(XmlLangName("en", "Information Services JSC"), XmlLangName("en", "VATBG-831641791")),
    )
    val document = XmlTslDocument(r2SchemeInfo(sequence, type, territory, uris = listOf("https://crc.bg/en/rubriki/108")), listOf(provider))
    return EtsiTs119612XmlLotl.signXmlTsl(document, signer.pair.private, listOf(signer.cert))
}

internal fun r2Fetcher(sources: Map<String, ByteArray>, log: MutableList<String>? = null): (URI) -> ByteArray = { uri ->
    log?.add(uri.toString())
    sources[uri.toString()] ?: throw java.io.IOException("no fixture for $uri")
}

internal fun Pair<Int, ByteArray>.r2Status(expectedError: String): Int {
    val error = JSON.readTree(second)["error"]?.asString()
    check(error == expectedError) { "expected error $expectedError, got ${String(second, StandardCharsets.UTF_8)}" }
    return first
}

internal fun r2Pem(cert: X509Certificate): String =
    "-----BEGIN CERTIFICATE-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded)}\n-----END CERTIFICATE-----\n"

private fun r2TslBgShapedXml(
    extraExtension: String,
    ski: String = "nv+tacFWDGZiagfwBYh+deyW/ng=",
    takenOverUri: String = "http://www.b-trust.org/docs_en.html",
): ByteArray = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" xmlns:ns2="http://www.w3.org/2000/09/xmldsig#" xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#" xmlns:ns4="http://uri.etsi.org/01903/v1.3.2#" xmlns:ns5="http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#" Id="BG_TSL" TSLTag="http://uri.etsi.org/19612/TSLTag">
  <SchemeInformation>
    <TSLVersionIdentifier>6</TSLVersionIdentifier>
    <TSLSequenceNumber>65</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
    <SchemeOperatorName><Name xml:lang="en">Communications Regulation Commission</Name><Name xml:lang="bg">Комисия за регулиране на съобщенията</Name></SchemeOperatorName>
    <SchemeInformationURI><URI xml:lang="en">https://crc.bg/en/rubriki/108</URI></SchemeInformationURI>
    <SchemeTerritory>BG</SchemeTerritory>
    <ListIssueDateTime>2026-10-01T00:00:00Z</ListIssueDateTime>
    <NextUpdate><dateTime>2027-03-31T00:00:00Z</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation>
        <TSPName><Name xml:lang="en">Bankservice PLC</Name><Name xml:lang="bg">БАНКСЕРВИЗ АД</Name></TSPName>
        <TSPTradeName><Name xml:lang="en">Bankservice PLC - BULSTAT U 000640954</Name><Name xml:lang="en">NTRBG-BULSTATU000640954</Name></TSPTradeName>
      </TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">B-Trust Operational CA – Universal Electronic Signature</Name></ServiceName>
            <ServiceDigitalIdentity><DigitalId><X509SKI>$ski</X509SKI></DigitalId></ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</ServiceStatus>
            <StatusStartingTime>2016-06-30T22:00:01Z</StatusStartingTime>
            <ServiceInformationExtensions>
              <Extension Critical="false">
                <ns3:TakenOverBy>
                  <ns3:URI xml:lang="en">$takenOverUri</ns3:URI>
                  <ns3:TSPName><Name xml:lang="en">BORICA AD</Name></ns3:TSPName>
                  <SchemeOperatorName><Name xml:lang="en">Communications Regulation Commission</Name></SchemeOperatorName>
                  <SchemeTerritory>BG</SchemeTerritory>
                </ns3:TakenOverBy>
              </Extension>
              <Extension Critical="true">
                <AdditionalServiceInformation><URI xml:lang="en">http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</URI></AdditionalServiceInformation>
              </Extension>
              <Extension Critical="false">
                <ns5:Qualifications>
                  <ns5:QualificationElement>
                    <ns5:Qualifiers>
                      <ns5:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig"/>
                      <ns5:Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement"/>
                    </ns5:Qualifiers>
                    <ns5:CriteriaList assert="atLeastOne">
                      <ns5:PolicySet><ns5:PolicyIdentifier><ns4:Identifier Qualifier="OIDAsURI">1.3.6.1.4.1.22144.3.1</ns4:Identifier><ns4:Description/></ns5:PolicyIdentifier></ns5:PolicySet>
                      <ns5:Description/>
                    </ns5:CriteriaList>
                  </ns5:QualificationElement>
                </ns5:Qualifications>
              </Extension>
              $extraExtension
            </ServiceInformationExtensions>
          </ServiceInformation>
          <ServiceHistory>
            <ServiceHistoryInstance>
              <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
              <ServiceName><Name xml:lang="en">B-Trust Operational CA – Universal Electronic Signature</Name></ServiceName>
              <ServiceDigitalIdentity>
                <DigitalId><X509SubjectName>OID.2.5.4.97=NTRBG-000640954, CN=B-Trust Operational CA, O=BORICA AD, L=Sofia, C=BG</X509SubjectName></DigitalId>
                <DigitalId><X509SKI>nv+tacFWDGZiagfwBYh+deyW/ng=</X509SKI></DigitalId>
              </ServiceDigitalIdentity>
              <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
              <StatusStartingTime>2016-06-30T22:00:00Z</StatusStartingTime>
              <ServiceInformationExtensions>
                <Extension Critical="true"><AdditionalServiceInformation><URI xml:lang="en">http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</URI></AdditionalServiceInformation></Extension>
              </ServiceInformationExtensions>
            </ServiceHistoryInstance>
            <ServiceHistoryInstance>
              <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
              <ServiceName><Name xml:lang="en">B-Trust Operational CA – Universal Electronic Signature</Name></ServiceName>
              <ServiceDigitalIdentity><DigitalId><X509SKI>nv+tacFWDGZiagfwBYh+deyW/ng=</X509SKI></DigitalId></ServiceDigitalIdentity>
              <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionincessation</ServiceStatus>
              <StatusStartingTime>2010-09-09T21:00:00Z</StatusStartingTime>
            </ServiceHistoryInstance>
          </ServiceHistory>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>
""".toByteArray(StandardCharsets.UTF_8)

internal fun r2ExpectXml(expected: XmlTslRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: XmlTslVerificationException) {
        check(failure.reason == expected) { "expected $expected, got ${failure.reason}: ${failure.message}" }
        return
    }
    error("expected XmlTslVerificationException($expected) but succeeded")
}

internal fun r2ExpectLote(expected: LoteRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: LoteVerificationException) {
        check(failure.reason == expected) { "expected $expected, got ${failure.reason}: ${failure.message}" }
        return
    }
    error("expected LoteVerificationException($expected) but succeeded")
}

internal fun r2ExpectChain(expected: EuTrustChainFailure, block: () -> Unit) {
    try {
        block()
    } catch (failure: EuTrustChainException) {
        check(failure.failure == expected) { "expected $expected, got ${failure.failure}: ${failure.message}" }
        return
    }
    error("expected EuTrustChainException($expected) but succeeded")
}

internal fun r2Ec(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    generateKeyPair()
}

internal fun r2Cert(
    subject: String,
    subjectKey: KeyPair,
    issuerCert: X509Certificate?,
    issuerKey: KeyPair,
    isCa: Boolean,
    sanIp: String? = null,
): X509Certificate {
    val subjectName = X500Name(subject)
    val issuerName = issuerCert?.let { X500Name.getInstance(it.subjectX500Principal.encoded) } ?: subjectName
    val builder = JcaX509v3CertificateBuilder(
        issuerName,
        BigInteger.valueOf(R2_SERIAL.incrementAndGet()),
        Date.from(R2_NOW.minus(Duration.ofDays(30))),
        Date.from(R2_NOW.plus(Duration.ofDays(365))),
        subjectName,
        subjectKey.public,
    )
    val extUtils = JcaX509ExtensionUtils()
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
    builder.addExtension(Extension.keyUsage, true, KeyUsage(if (isCa) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature))
    builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(subjectKey.public))
    if (sanIp != null) {
        builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, sanIp)))
    }
    return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)))
}

private fun r2Crl(
    issuerCert: X509Certificate,
    signingKey: KeyPair,
    revokedSerials: List<BigInteger>,
    thisUpdate: Instant = R2_NOW.minus(Duration.ofHours(1)),
    nextUpdate: Instant = R2_NOW.plus(Duration.ofDays(1)),
    idp: IssuingDistributionPoint? = null,
    unknownCriticalExtension: Boolean = false,
): X509CRL {
    val builder = X509v2CRLBuilder(X500Name.getInstance(issuerCert.subjectX500Principal.encoded), Date.from(thisUpdate))
    builder.setNextUpdate(Date.from(nextUpdate))
    revokedSerials.forEach { builder.addCRLEntry(it, Date.from(thisUpdate), CRLReason.keyCompromise) }
    builder.addExtension(Extension.cRLNumber, false, ASN1Integer(R2_SERIAL.incrementAndGet()))
    if (idp != null) builder.addExtension(Extension.issuingDistributionPoint, true, idp)
    if (unknownCriticalExtension) builder.addExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"), true, ASN1Integer(1))
    return JcaX509CRLConverter().getCRL(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signingKey.private)))
}

private fun r2SslContext(keyPair: KeyPair, cert: X509Certificate): SSLContext {
    val password = "r2-tls".toCharArray()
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
    return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
}
