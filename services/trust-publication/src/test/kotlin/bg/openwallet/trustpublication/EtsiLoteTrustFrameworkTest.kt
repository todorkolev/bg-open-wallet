package bg.openwallet.trustpublication

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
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
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

private val LOTE_TEST_NOW: Instant = Instant.parse("2026-09-01T12:00:00Z")
private val SERIAL_SEQ = AtomicLong(1000L)

fun runEtsiLoteTrustFrameworkTests() {
    testTwoTierEuLotlAndCrossBorderVerification()
    testLoteCodecRefusalsAndHighSRejection()
    testLoteHttpClientTls13EtagAndGuards()
    println("PROOF etsi-ts-119-602 lotl->lote=2-tier cross-border=DE-PID-verified-by-BG algs=ES256,ES384,RS256 transport=tls1.3-etag-304")
}

private fun testTwoTierEuLotlAndCrossBorderVerification() {
    val codec = EtsiLoteCodec()
    val now = LOTE_TEST_NOW
    val issueTime = now.minus(Duration.ofHours(1))
    val nextUpdate = now.plus(Duration.ofDays(7))

    // 1. EU LoTL root CA + operator leaf (RS256 to exercise RSA verification as well)
    val euRootPair = generateRsaKeyPair(2048)
    val euRootCert = issueCert(
        subject = "CN=European Commission LoTL Root CA, C=EU",
        subjectKey = euRootPair,
        issuerCert = null,
        issuerKey = euRootPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
        sigAlg = "SHA256withRSA",
    )
    val euSignerPair = generateRsaKeyPair(2048)
    val euSignerCert = issueCert(
        subject = "CN=European Commission LoTL Signer, C=EU",
        subjectKey = euSignerPair,
        issuerCert = euRootCert,
        issuerKey = euRootPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA256withRSA",
    )

    // 2. BG scheme operator (ES256, self-signed pinned directly in EU LoTL pointer)
    val bgOpPair = generateEcKeyPair("secp256r1")
    val bgOpCert = issueCert(
        subject = "CN=Bulgaria eIDAS LoTE Operator, C=BG",
        subjectKey = bgOpPair,
        issuerCert = null,
        issuerKey = bgOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA256withECDSA",
    )

    // 3. DE scheme operator CA + leaf (ES384, CA pinned in EU LoTL pointer)
    val deOpCaPair = generateEcKeyPair("secp384r1")
    val deOpCaCert = issueCert(
        subject = "CN=Germany BSI LoTE Operator CA, C=DE",
        subjectKey = deOpCaPair,
        issuerCert = null,
        issuerKey = deOpCaPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
        sigAlg = "SHA384withECDSA",
    )
    val deOpSignerPair = generateEcKeyPair("secp384r1")
    val deOpSignerCert = issueCert(
        subject = "CN=Germany BSI LoTE Signer, C=DE",
        subjectKey = deOpSignerPair,
        issuerCert = deOpCaCert,
        issuerKey = deOpCaPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
        sigAlg = "SHA384withECDSA",
    )

    // 4. Trusted entity CAs & leaves in BG and DE
    val bgPidCaPair = generateEcKeyPair("secp256r1")
    val bgPidCaCert = issueCert(
        subject = "CN=Bulgaria PID Root CA, C=BG",
        subjectKey = bgPidCaPair,
        issuerCert = null,
        issuerKey = bgPidCaPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
    )
    val bgPidLeafPair = generateEcKeyPair("secp256r1")
    val bgPidLeafCert = issueCert(
        subject = "CN=BG PID Issuer Leaf, C=BG",
        subjectKey = bgPidLeafPair,
        issuerCert = bgPidCaCert,
        issuerKey = bgPidCaPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    // DE PID Issuer uses a 3-tier chain (Anchor CA -> Intermediate CA -> Leaf)
    val dePidRootPair = generateEcKeyPair("secp256r1")
    val dePidRootCert = issueCert(
        subject = "CN=Germany PID Root CA, C=DE",
        subjectKey = dePidRootPair,
        issuerCert = null,
        issuerKey = dePidRootPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
    )
    val dePidInterPair = generateEcKeyPair("secp256r1")
    val dePidInterCert = issueCert(
        subject = "CN=Germany PID Intermediate CA, C=DE",
        subjectKey = dePidInterPair,
        issuerCert = dePidRootCert,
        issuerKey = dePidRootPair,
        notBefore = now.minus(Duration.ofDays(20)),
        notAfter = now.plus(Duration.ofDays(300)),
        isCa = true,
    )
    val dePidLeafPair = generateEcKeyPair("secp256r1")
    val dePidLeafCert = issueCert(
        subject = "CN=Germany Federal PID Issuer, C=DE",
        subjectKey = dePidLeafPair,
        issuerCert = dePidInterCert,
        issuerKey = dePidInterPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    // DE EAA Provider (valid, granted, but EAA_PROVIDER — not PID_PROVIDER!)
    val deEaaCaPair = generateEcKeyPair("secp256r1")
    val deEaaCaCert = issueCert(
        subject = "CN=Germany EAA Provider CA, C=DE",
        subjectKey = deEaaCaPair,
        issuerCert = null,
        issuerKey = deEaaCaPair,
        notBefore = now.minus(Duration.ofDays(30)),
        notAfter = now.plus(Duration.ofDays(365)),
        isCa = true,
    )
    val deEaaLeafPair = generateEcKeyPair("secp256r1")
    val deEaaLeafCert = issueCert(
        subject = "CN=Germany EAA Issuer Leaf, C=DE",
        subjectKey = deEaaLeafPair,
        issuerCert = deEaaCaCert,
        issuerKey = deEaaCaPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    // DE Revoked / Withdrawn PID Issuer
    val deRevokedPidPair = generateEcKeyPair("secp256r1")
    val deRevokedPidCert = issueCert(
        subject = "CN=Germany Withdrawn PID Issuer, C=DE",
        subjectKey = deRevokedPidPair,
        issuerCert = null,
        issuerKey = deRevokedPidPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    // Untrusted rogue PID Issuer (not in any LoTE)
    val rogueCaPair = generateEcKeyPair("secp256r1")
    val rogueCaCert = issueCert(
        subject = "CN=Rogue CA, C=XX",
        subjectKey = rogueCaPair,
        issuerCert = null,
        issuerKey = rogueCaPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = true,
    )
    val rogueLeafPair = generateEcKeyPair("secp256r1")
    val rogueLeafCert = issueCert(
        subject = "CN=Rogue PID Issuer, C=XX",
        subjectKey = rogueLeafPair,
        issuerCert = rogueCaCert,
        issuerKey = rogueCaPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    // 5. Build and sign BG LoTE (ES256) and DE LoTE (ES384)
    val bgLoteDoc = LoteDocument(
        schemeInformation = LoteSchemeInformation(
            listType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeTerritory = "BG",
            schemeOperatorName = "Ministry of e-Governance Bulgaria",
            listIssueDateTime = issueTime,
            nextUpdate = nextUpdate,
            sequenceNumber = 42L,
        ),
        trustedEntities = listOf(
            LoteTrustedEntity(
                entityId = "urn:eudi:bg:pid-issuer:1",
                entityName = "BG National PID Provider",
                serviceType = LoteEntityServiceType.PID_PROVIDER,
                serviceStatus = LoteServiceStatuses.GRANTED,
                certificatesDer = listOf(bgPidCaCert.encoded),
                statusStartingTime = now.minus(Duration.ofDays(10)),
            ),
        ),
    )
    val bgLoteJws = codec.signLote(bgLoteDoc, bgOpPair.private, listOf(bgOpCert), issueTime)

    val deLoteDoc = LoteDocument(
        schemeInformation = LoteSchemeInformation(
            listType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeTerritory = "DE",
            schemeOperatorName = "Bundesamt fuer Sicherheit in der Informationstechnik",
            listIssueDateTime = issueTime,
            nextUpdate = nextUpdate,
            sequenceNumber = 17L,
        ),
        trustedEntities = listOf(
            LoteTrustedEntity(
                entityId = "urn:eudi:de:pid-issuer:1",
                entityName = "DE Federal PID Provider",
                serviceType = LoteEntityServiceType.PID_PROVIDER,
                serviceStatus = LoteServiceStatuses.GRANTED,
                certificatesDer = listOf(dePidRootCert.encoded),
                statusStartingTime = now.minus(Duration.ofDays(10)),
            ),
            LoteTrustedEntity(
                entityId = "urn:eudi:de:eaa-issuer:1",
                entityName = "DE Commercial EAA Provider",
                serviceType = LoteEntityServiceType.EAA_PROVIDER,
                serviceStatus = LoteServiceStatuses.GRANTED,
                certificatesDer = listOf(deEaaCaCert.encoded),
                statusStartingTime = now.minus(Duration.ofDays(10)),
            ),
            LoteTrustedEntity(
                entityId = "urn:eudi:de:pid-issuer:withdrawn",
                entityName = "DE Withdrawn PID Provider",
                serviceType = LoteEntityServiceType.PID_PROVIDER,
                serviceStatus = LoteServiceStatuses.WITHDRAWN,
                certificatesDer = listOf(deRevokedPidCert.encoded),
                statusStartingTime = now.minus(Duration.ofDays(5)),
            ),
        ),
    )
    val deLoteJws = codec.signLote(deLoteDoc, deOpSignerPair.private, listOf(deOpSignerCert, deOpCaCert), issueTime)

    // 6. Build and sign EU LoTL (RS256) pointing to BG and DE LoTEs
    val bgUrl = "https://trust.egov.bg/eudi/lote-bg.jwt"
    val deUrl = "https://trust.bsi.bund.de/eudi/lote-de.jwt"
    val euLotlDoc = LoteDocument(
        schemeInformation = LoteSchemeInformation(
            listType = LoteListTypes.EU_LOTL,
            schemeTerritory = "EU",
            schemeOperatorName = "European Commission",
            listIssueDateTime = issueTime,
            nextUpdate = nextUpdate,
            sequenceNumber = 105L,
            pointersToOtherLotes = listOf(
                LotePointer(bgUrl, "BG", listOf(bgOpCert.encoded)),
                LotePointer(deUrl, "DE", listOf(deOpCaCert.encoded)),
            ),
        ),
    )
    val euLotlJws = codec.signLote(euLotlDoc, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)

    // 7. Resolve EU LoTL -> BG + DE LoTEs via CrossBorderTrustFramework
    val remoteStore = mapOf(bgUrl to bgLoteJws, deUrl to deLoteJws)
    val framework = CrossBorderTrustFramework(codec)
    val resolved = framework.resolveFromLotl(euLotlJws, listOf(euRootCert), now) { pointer ->
        requireNotNull(remoteStore[pointer.location]) { "unexpected pointer URL ${pointer.location}" }
    }
    check(resolved.lotl.algorithm == "RS256")
    check(resolved.memberStateLotes.keys == setOf("BG", "DE"))
    check(resolved.memberStateLotes.getValue("BG").algorithm == "ES256")
    check(resolved.memberStateLotes.getValue("DE").algorithm == "ES384")

    // 8. Cross-border verification: BG verifier trusts DE PID Issuer via EU LoTL -> DE LoTE!
    val dePidTrust = framework.verifyEntityCertificate(
        leafCert = dePidLeafCert,
        intermediateCerts = listOf(dePidInterCert),
        expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
        expectedTerritoryOrNull = "DE",
        now = now,
    )
    check(dePidTrust.schemeTerritory == "DE")
    check(dePidTrust.entity.entityId == "urn:eudi:de:pid-issuer:1")
    check(dePidTrust.entity.serviceType == LoteEntityServiceType.PID_PROVIDER)

    // Also verify with expectedTerritoryOrNull = null (cross-EU discovery)
    val bgPidTrust = framework.verifyEntityCertificate(
        leafCert = bgPidLeafCert,
        intermediateCerts = emptyList(),
        expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
        expectedTerritoryOrNull = null,
        now = now,
    )
    check(bgPidTrust.schemeTerritory == "BG")

    // 9. Refusal: untrusted issuer
    expectLoteRefusal(LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE) {
        framework.verifyEntityCertificate(
            leafCert = rogueLeafCert,
            intermediateCerts = listOf(rogueCaCert),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = null,
            now = now,
        )
    }

    // 10. Refusal: wrong service type (DE EAA posing as PID_PROVIDER)
    expectLoteRefusal(LoteRefusalReason.WRONG_SERVICE_TYPE) {
        framework.verifyEntityCertificate(
            leafCert = deEaaLeafCert,
            intermediateCerts = emptyList(),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "DE",
            now = now,
        )
    }

    // 11. Refusal: revoked/withdrawn entity status
    expectLoteRefusal(LoteRefusalReason.INACTIVE_SERVICE_STATUS) {
        framework.verifyEntityCertificate(
            leafCert = deRevokedPidCert,
            intermediateCerts = emptyList(),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "DE",
            now = now,
        )
    }

    // 12. Refusal: wrong territory (DE PID cert verified against BG)
    expectLoteRefusal(LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE) {
        framework.verifyEntityCertificate(
            leafCert = dePidLeafCert,
            intermediateCerts = listOf(dePidInterCert),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "BG",
            now = now,
        )
    }

    // 13. Refusal: unknown territory
    expectLoteRefusal(LoteRefusalReason.TERRITORY_MISMATCH) {
        framework.verifyEntityCertificate(
            leafCert = dePidLeafCert,
            intermediateCerts = listOf(dePidInterCert),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "FR",
            now = now,
        )
    }

    // 14. Refusal: expired LoTE nextUpdate during verifyEntityCertificate (fail-closed)
    expectLoteRefusal(LoteRefusalReason.EXPIRED_NEXT_UPDATE) {
        framework.verifyEntityCertificate(
            leafCert = bgPidLeafCert,
            intermediateCerts = emptyList(),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "BG",
            now = nextUpdate,
        )
    }

    // 15. Refusal: CA cert presented as entity leaf
    expectLoteRefusal(LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE) {
        framework.verifyEntityCertificate(
            leafCert = bgPidCaCert,
            intermediateCerts = emptyList(),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "BG",
            now = now,
        )
    }

    // 16. Refusal: MS LoTE signed by rogue operator not pinned in EU LoTL pointer
    val rogueOpPair = generateEcKeyPair("secp256r1")
    val rogueOpCert = issueCert(
        subject = "CN=Rogue Operator, C=DE",
        subjectKey = rogueOpPair,
        issuerCert = null,
        issuerKey = rogueOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )
    val rogueDeLoteJws = codec.signLote(deLoteDoc, rogueOpPair.private, listOf(rogueOpCert), issueTime)
    // L3: a single Member State failure no longer aborts the other territories; with no last-good
    // DE LoTE the territory is omitted and the refusal reason is reported.
    val poisonedFramework = CrossBorderTrustFramework(codec)
    val poisonedResult = poisonedFramework.resolveFromLotl(euLotlJws, listOf(euRootCert), now) { pointer ->
        if (pointer.schemeTerritory == "DE") rogueDeLoteJws else bgLoteJws
    }
    check(poisonedResult.failedTerritories == mapOf("DE" to LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN))
    check(poisonedResult.memberStateLotes.keys == setOf("BG"))
    check(poisonedResult.lastGoodTerritories.isEmpty())
    check(poisonedFramework.loadedLote("DE") == null)

    // 17. Refusal: MS LoTE claims territory FR when EU LoTL pointer expects DE
    val wrongTerritoryDeDoc = deLoteDoc.copy(
        schemeInformation = deLoteDoc.schemeInformation.copy(schemeTerritory = "FR"),
    )
    val wrongTerritoryJws = codec.signLote(wrongTerritoryDeDoc, deOpSignerPair.private, listOf(deOpSignerCert, deOpCaCert), issueTime)
    val wrongTerritoryResult = CrossBorderTrustFramework(codec).resolveFromLotl(euLotlJws, listOf(euRootCert), now) { pointer ->
        if (pointer.schemeTerritory == "DE") wrongTerritoryJws else bgLoteJws
    }
    check(wrongTerritoryResult.failedTerritories == mapOf("DE" to LoteRefusalReason.TERRITORY_MISMATCH))
    check(wrongTerritoryResult.memberStateLotes.keys == setOf("BG"))

    // 18. H-3 Regression: EU LoTL sequence-number rollback & conflicting digest at equal sequence number
    val rolledBackLotlDoc = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(sequenceNumber = 104L),
    )
    val rolledBackLotlJws = codec.signLote(rolledBackLotlDoc, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    expectLoteRefusal(LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) {
        framework.resolveFromLotl(rolledBackLotlJws, listOf(euRootCert), now) { pointer ->
            requireNotNull(remoteStore[pointer.location])
        }
    }
    val conflictingSameSeqLotlDoc = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(schemeOperatorName = "European Commission Modified"),
    )
    val conflictingSameSeqLotlJws = codec.signLote(conflictingSameSeqLotlDoc, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    expectLoteRefusal(LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) {
        framework.resolveFromLotl(conflictingSameSeqLotlJws, listOf(euRootCert), now) { pointer ->
            requireNotNull(remoteStore[pointer.location])
        }
    }

    // 19. H-3 Regression: MS LoTE sequence-number rollback rejected
    val rolledBackDeDoc = deLoteDoc.copy(
        schemeInformation = deLoteDoc.schemeInformation.copy(sequenceNumber = 16L),
    )
    val rolledBackDeJws = codec.signLote(rolledBackDeDoc, deOpSignerPair.private, listOf(deOpSignerCert, deOpCaCert), issueTime)
    val nextLotlDoc = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(sequenceNumber = 106L),
    )
    val nextLotlJws = codec.signLote(nextLotlDoc, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    // L3: the DE rollback is refused for DE only; DE keeps its last-good (seq 17) LoTE, BG refreshes.
    val rollbackResult = framework.resolveFromLotl(nextLotlJws, listOf(euRootCert), now) { pointer ->
        if (pointer.schemeTerritory == "DE") rolledBackDeJws else bgLoteJws
    }
    check(rollbackResult.failedTerritories == mapOf("DE" to LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK))
    check(rollbackResult.lastGoodTerritories == setOf("DE"))
    // Failed territory must NOT corrupt previously loaded state
    check(framework.loadedTerritories() == setOf("BG", "DE"))
    check(framework.loadedLote("DE")?.document?.schemeInformation?.sequenceNumber == 17L)
    // A fetch failure (network) for DE is likewise isolated and served from last-good.
    val fetchFailResult = framework.resolveFromLotl(nextLotlJws, listOf(euRootCert), now) { pointer ->
        if (pointer.schemeTerritory == "DE") throw java.io.IOException("simulated DE outage") else bgLoteJws
    }
    check(fetchFailResult.failedTerritories == mapOf("DE" to LoteRefusalReason.POINTER_RESOLUTION_FAILED))
    check(fetchFailResult.lastGoodTerritories == setOf("DE"))
    check(framework.loadedTerritories() == setOf("BG", "DE"))
    framework.verifyEntityCertificate(
        leafCert = dePidLeafCert,
        intermediateCerts = listOf(dePidInterCert),
        expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
        expectedTerritoryOrNull = "DE",
        now = now,
    )

    // 20. H-3 Regression: Stale territory eviction when Member State removed from newer EU LoTL
    val bgOnlyLotlDoc = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(
            sequenceNumber = 107L,
            pointersToOtherLotes = listOf(LotePointer(bgUrl, "BG", listOf(bgOpCert.encoded))),
        ),
    )
    val bgOnlyLotlJws = codec.signLote(bgOnlyLotlDoc, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    val bgOnlyResult = framework.resolveFromLotl(bgOnlyLotlJws, listOf(euRootCert), now) { pointer ->
        requireNotNull(remoteStore[pointer.location])
    }
    check(bgOnlyResult.memberStateLotes.keys == setOf("BG"))
    check(framework.loadedTerritories() == setOf("BG"))
    check(framework.loadedLote("DE") == null)
    expectLoteRefusal(LoteRefusalReason.TERRITORY_MISMATCH) {
        framework.verifyEntityCertificate(
            leafCert = dePidLeafCert,
            intermediateCerts = listOf(dePidInterCert),
            expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
            expectedTerritoryOrNull = "DE",
            now = now,
        )
    }

    // 21. H-3 Regression: duplicate territory pointers and invalid list_type rejected
    val dupPointerLotl = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(
            sequenceNumber = 108L,
            pointersToOtherLotes = listOf(
                LotePointer(bgUrl, "BG", listOf(bgOpCert.encoded)),
                LotePointer(bgUrl, "BG", listOf(bgOpCert.encoded)),
            ),
        ),
    )
    val dupPointerLotlJws = codec.signLote(dupPointerLotl, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    expectLoteRefusal(LoteRefusalReason.INVALID_PAYLOAD) {
        CrossBorderTrustFramework(codec).resolveFromLotl(dupPointerLotlJws, listOf(euRootCert), now) { bgLoteJws }
    }
    val wrongListTypeLotl = euLotlDoc.copy(
        schemeInformation = euLotlDoc.schemeInformation.copy(listType = LoteListTypes.MEMBER_STATE_LOTE),
    )
    val wrongListTypeLotlJws = codec.signLote(wrongListTypeLotl, euSignerPair.private, listOf(euSignerCert, euRootCert), issueTime)
    expectLoteRefusal(LoteRefusalReason.INVALID_PAYLOAD) {
        CrossBorderTrustFramework(codec).resolveFromLotl(wrongListTypeLotlJws, listOf(euRootCert), now) { bgLoteJws }
    }
}

private fun testLoteCodecRefusalsAndHighSRejection() {
    val codec = EtsiLoteCodec(maxClockSkew = Duration.ofMinutes(5))
    val now = LOTE_TEST_NOW
    val opPair = generateEcKeyPair("secp256r1")
    val opCert = issueCert(
        subject = "CN=BG Test Operator, C=BG",
        subjectKey = opPair,
        issuerCert = null,
        issuerKey = opPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
    )
    val validDoc = LoteDocument(
        schemeInformation = LoteSchemeInformation(
            listType = LoteListTypes.MEMBER_STATE_LOTE,
            schemeTerritory = "BG",
            schemeOperatorName = "BG Operator",
            listIssueDateTime = now.minus(Duration.ofMinutes(10)),
            nextUpdate = now.plus(Duration.ofHours(24)),
            sequenceNumber = 1L,
        ),
    )
    val validJws = codec.signLote(validDoc, opPair.private, listOf(opCert), now)

    // 1. Expired nextUpdate rejected (fail-closed at exact nextUpdate and after)
    expectLoteRefusal(LoteRefusalReason.EXPIRED_NEXT_UPDATE) {
        codec.verifyLote(validJws, listOf(opCert), validDoc.schemeInformation.nextUpdate)
    }
    expectLoteRefusal(LoteRefusalReason.EXPIRED_NEXT_UPDATE) {
        codec.verifyLote(validJws, listOf(opCert), validDoc.schemeInformation.nextUpdate.plusSeconds(60))
    }

    // 2. Future listIssueDateTime beyond clock skew rejected
    val futureDoc = validDoc.copy(
        schemeInformation = validDoc.schemeInformation.copy(
            listIssueDateTime = now.plus(Duration.ofMinutes(6)),
            nextUpdate = now.plus(Duration.ofHours(24)),
        ),
    )
    val futureJws = codec.signLote(futureDoc, opPair.private, listOf(opCert), now)
    expectLoteRefusal(LoteRefusalReason.FUTURE_ISSUE_TIME) {
        codec.verifyLote(futureJws, listOf(opCert), now)
    }

    // 3. Tampered JWS signature rejected
    val parts = validJws.split('.')
    val tamperedSig = decodeB64(parts[2]).also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
    val tamperedJws = "${parts[0]}.${parts[1]}.${B64.encodeToString(tamperedSig)}"
    expectLoteRefusal(LoteRefusalReason.INVALID_SIGNATURE) {
        codec.verifyLote(tamperedJws, listOf(opCert), now)
    }

    // 4. High-S ECDSA signature malleability rejected
    val rawSig = decodeB64(parts[2])
    val p256Order = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    val sLow = BigInteger(1, rawSig.copyOfRange(32, 64))
    val sHigh = p256Order.subtract(sLow)
    val sHighBytes = sHigh.toByteArray().let { raw ->
        when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            else -> ByteArray(32 - raw.size) + raw
        }
    }
    val highSJws = "${parts[0]}.${parts[1]}.${B64.encodeToString(rawSig.copyOfRange(0, 32) + sHighBytes)}"
    expectLoteRefusal(LoteRefusalReason.NON_CANONICAL_SIGNATURE) {
        codec.verifyLote(highSJws, listOf(opCert), now)
    }

    // 5. Untrusted scheme operator cert rejected
    val otherOpPair = generateEcKeyPair("secp256r1")
    val otherOpCert = issueCert(
        subject = "CN=Other Operator, C=BG",
        subjectKey = otherOpPair,
        issuerCert = null,
        issuerKey = otherOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
    )
    expectLoteRefusal(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN) {
        codec.verifyLote(validJws, listOf(otherOpCert), now)
    }

    // 6. All LoteEntityServiceType official ETSI and LoTE URIs round-trip
    LoteEntityServiceType.entries.forEach { serviceType ->
        check(LoteEntityServiceType.fromUri(serviceType.etsiUri) == serviceType)
        check(LoteEntityServiceType.fromUri(serviceType.loteUri) == serviceType)
        check(serviceType.etsiUri.startsWith("http://uri.etsi.org/TrstSvc/Svctype/"))
        check(serviceType.loteUri.startsWith("urn:eu:europa:ec:eudi:lote:service:"))
    }

    // 7. H-4 Regression: RFC 7515 forbidden/unknown header params, crit enforcement, and sigT window
    fun resignWithHeaderOverride(headerMutator: (tools.jackson.databind.node.ObjectNode) -> Unit): String {
        val headerObj = JSON.readTree(decodeB64(parts[0])) as tools.jackson.databind.node.ObjectNode
        headerMutator(headerObj)
        val newHeaderB64 = B64.encodeToString(Jcs.encode(headerObj))
        val signingInput = "$newHeaderB64.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
        val der = java.security.Signature.getInstance("SHA256withECDSA").run {
            initSign(opPair.private)
            update(signingInput)
            sign()
        }
        val seq = org.bouncycastle.asn1.ASN1Sequence.getInstance(der)
        val r = org.bouncycastle.asn1.ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        var s = org.bouncycastle.asn1.ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        if (s > p256Order.shiftRight(1)) s = p256Order.subtract(s)
        fun fix32(v: BigInteger): ByteArray = v.toByteArray().let { b ->
            when {
                b.size == 32 -> b
                b.size == 33 && b[0] == 0.toByte() -> b.copyOfRange(1, 33)
                else -> ByteArray(32 - b.size) + b
            }
        }
        val sigB64 = B64.encodeToString(fix32(r) + fix32(s))
        return "$newHeaderB64.${parts[1]}.$sigB64"
    }

    // Disallowed header params: jwk, jku, x5u, b64, unknown
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.put("b64", false) }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.put("jku", "https://attacker.example/jwks.json") }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.put("x5u", "https://attacker.example/cert.pem") }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.set("jwk", JSON.createObjectNode().put("kty", "EC")) }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.put("customUnknown", "x") }, listOf(opCert), now)
    }
    // Invalid crit headers: empty array, unknown extension, duplicate entry, missing referenced header
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.set("crit", JSON.createArrayNode()) }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.set("crit", JSON.createArrayNode().add("unknownExt")) }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(resignWithHeaderOverride { it.set("crit", JSON.createArrayNode().add("sigT").add("sigT")) }, listOf(opCert), now)
    }
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(
            resignWithHeaderOverride {
                it.remove("sigT")
                it.set("crit", JSON.createArrayNode().add("sigT"))
            },
            listOf(opCert),
            now,
        )
    }
    // Valid crit=["sigT"] with sigT present succeeds
    val validCritJws = resignWithHeaderOverride { it.set("crit", JSON.createArrayNode().add("sigT")) }
    check(codec.verifyLote(validCritJws, listOf(opCert), now).signingTime != null)

    // Future sigT beyond clock skew rejected
    val futureSigTJws = codec.signLote(validDoc, opPair.private, listOf(opCert), now.plus(Duration.ofMinutes(10)))
    expectLoteRefusal(LoteRefusalReason.FUTURE_ISSUE_TIME) {
        codec.verifyLote(futureSigTJws, listOf(opCert), now)
    }
    // sigT outside leaf cert validity window (before notBefore) rejected
    val preCertSigTJws = codec.signLote(validDoc, opPair.private, listOf(opCert), now.minus(Duration.ofDays(30)))
    expectLoteRefusal(LoteRefusalReason.INVALID_HEADER) {
        codec.verifyLote(preCertSigTJws, listOf(opCert), now)
    }

    // 8. Round-2 MEDIUM-2 Regression: non-CA leaf anchor cannot validate a delegated child cert via PKIX
    val delegatedOpPair = generateEcKeyPair("secp256r1")
    val delegatedOpCert = issueCert(
        subject = "CN=Delegated Child Under Non-CA Operator Leaf, C=BG",
        subjectKey = delegatedOpPair,
        issuerCert = opCert,
        issuerKey = opPair,
        notBefore = now.minus(Duration.ofDays(5)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )
    val delegatedLoteJws = codec.signLote(validDoc, delegatedOpPair.private, listOf(delegatedOpCert, opCert), now)
    expectLoteRefusal(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN) {
        codec.verifyLote(delegatedLoteJws, listOf(opCert), now)
    }
}

private fun testLoteHttpClientTls13EtagAndGuards() {
    val codec = EtsiLoteCodec()
    val now = LOTE_TEST_NOW
    val issueTime = now.minus(Duration.ofMinutes(5))
    val nextUpdate = now.plus(Duration.ofDays(7))

    val euOpPair = generateEcKeyPair("secp256r1")
    val euOpCert = issueCert(
        subject = "CN=EU Loopback LoTL Operator, C=EU",
        subjectKey = euOpPair,
        issuerCert = null,
        issuerKey = euOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
    )
    val deOpPair = generateEcKeyPair("secp256r1")
    val deOpCert = issueCert(
        subject = "CN=DE Loopback LoTE Operator, C=DE",
        subjectKey = deOpPair,
        issuerCert = null,
        issuerKey = deOpPair,
        notBefore = now.minus(Duration.ofDays(10)),
        notAfter = now.plus(Duration.ofDays(180)),
        isCa = false,
    )
    val dePidPair = generateEcKeyPair("secp256r1")
    val dePidCert = issueCert(
        subject = "CN=DE Loopback PID Issuer, C=DE",
        subjectKey = dePidPair,
        issuerCert = null,
        issuerKey = dePidPair,
        notBefore = now.minus(Duration.ofDays(1)),
        notAfter = now.plus(Duration.ofDays(90)),
        isCa = false,
    )

    val deLoteJws = codec.signLote(
        document = LoteDocument(
            schemeInformation = LoteSchemeInformation(
                listType = LoteListTypes.MEMBER_STATE_LOTE,
                schemeTerritory = "DE",
                schemeOperatorName = "DE Loopback Operator",
                listIssueDateTime = issueTime,
                nextUpdate = nextUpdate,
                sequenceNumber = 1L,
            ),
            trustedEntities = listOf(
                LoteTrustedEntity(
                    entityId = "urn:eudi:de:pid:loopback",
                    entityName = "DE Loopback PID",
                    serviceType = LoteEntityServiceType.PID_PROVIDER,
                    serviceStatus = LoteServiceStatuses.GRANTED,
                    certificatesDer = listOf(dePidCert.encoded),
                    statusStartingTime = issueTime,
                ),
            ),
        ),
        signerKey = deOpPair.private,
        signerCertChain = listOf(deOpCert),
        signingTime = issueTime,
    )

    // Create self-signed loopback TLS 1.3 server cert for 127.0.0.1
    val tlsPair = generateEcKeyPair("secp256r1")
    val tlsCert = issueCert(
        subject = "CN=127.0.0.1",
        subjectKey = tlsPair,
        issuerCert = null,
        issuerKey = tlsPair,
        notBefore = Instant.now().minus(Duration.ofDays(1)),
        notAfter = Instant.now().plus(Duration.ofDays(30)),
        isCa = false,
        sanIp = "127.0.0.1",
    )
    val sslContext = buildLoopbackSslContext(tlsPair, tlsCert)

    val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    server.httpsConfigurator = object : HttpsConfigurator(sslContext) {
        override fun configure(params: HttpsParameters) {
            val engine = sslContext.createSSLEngine()
            val sslParams = sslContext.defaultSSLParameters
            sslParams.protocols = arrayOf("TLSv1.3")
            sslParams.cipherSuites = engine.enabledCipherSuites
            params.setSSLParameters(sslParams)
        }
    }

    val etagValue = "\"lote-de-v1\""
    val fullFetches = AtomicInteger(0)
    val notModifiedHits = AtomicInteger(0)
    server.createContext("/lote/de.jwt") { exchange ->
        val ifNoneMatch = exchange.requestHeaders.getFirst("If-None-Match")
        if (ifNoneMatch == etagValue) {
            notModifiedHits.incrementAndGet()
            exchange.responseHeaders.add("ETag", etagValue)
            exchange.sendResponseHeaders(304, -1)
        } else {
            fullFetches.incrementAndGet()
            val body = deLoteJws.toByteArray(StandardCharsets.UTF_8)
            exchange.responseHeaders.add("Content-Type", LOTE_MEDIA_TYPE)
            exchange.responseHeaders.add("ETag", etagValue)
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        exchange.close()
    }
    server.createContext("/lote/oversized.jwt") { exchange ->
        val big = ByteArray(2048) { 'A'.code.toByte() }
        exchange.sendResponseHeaders(200, big.size.toLong())
        exchange.responseBody.use { it.write(big) }
        exchange.close()
    }
    server.start()

    try {
        val port = server.address.port
        val deHttpsUri = URI("https://127.0.0.1:$port/lote/de.jwt")
        val httpUri = URI("http://127.0.0.1:$port/lote/de.jwt")
        val oversizedUri = URI("https://127.0.0.1:$port/lote/oversized.jwt")

        // 1. Fail-closed when unconfigured
        LoteHttpClient.unconfigured().use { unconfigured ->
            expectLoteRefusal(LoteRefusalReason.HTTP_CLIENT_UNCONFIGURED) {
                unconfigured.fetch(deHttpsUri)
            }
        }

        // 2. H-8 SSRF regression: loopback and private/link-local/CGNAT/ULA hosts rejected by default
        LoteHttpClient(sslContext = sslContext, maxResponseBytes = 1024 * 1024).use { strictClient ->
            for (badUri in listOf(
                deHttpsUri,
                URI("https://169.254.169.254/latest/meta-data/"),
                URI("https://10.0.0.1/lote.jwt"),
                URI("https://100.64.0.1/lote.jwt"),
                URI("https://[fc00::1]/lote.jwt"),
                URI("https://127.0.0.1:$port/lote/de.jwt?x=1"),
                URI("https://127.0.0.1:$port/lote/de.jwt#frag"),
            )) {
                expectLoteRefusal(LoteRefusalReason.INSECURE_TRANSPORT) {
                    strictClient.fetch(badUri)
                }
            }
        }

        // 3. TLS 1.3 HTTPS fetch + ETag 304 caching + HTTP non-TLS rejection
        LoteHttpClient(
            sslContext = sslContext,
            maxResponseBytes = 1024 * 1024,
            allowLoopbackForTest = true,
        ).use { client ->
            // Non-TLS HTTP must be rejected
            expectLoteRefusal(LoteRefusalReason.INSECURE_TRANSPORT) {
                client.fetch(httpUri)
            }

            // First fetch: 200 OK
            val first = client.fetch(deHttpsUri)
            check(first.statusCode == 200 && !first.fromCache && first.etag == etagValue && first.body == deLoteJws)
            check(fullFetches.get() == 1 && notModifiedHits.get() == 0)

            // Second fetch: If-None-Match -> 304 Not Modified -> served from cache
            val second = client.fetch(deHttpsUri)
            check(second.statusCode == 304 && second.fromCache && second.etag == etagValue && second.body == deLoteJws)
            check(fullFetches.get() == 1 && notModifiedHits.get() == 1)

            // H-10 ETag syntax validation checks
            check(LoteHttpClient.isValidRfc9110Etag("\"abc-123\""))
            check(LoteHttpClient.isValidRfc9110Etag("W/\"abc-123\""))
            check(!LoteHttpClient.isValidRfc9110Etag("\"bad\r\nX-Injected: 1\""))
            check(!LoteHttpClient.isValidRfc9110Etag("unquoted-etag"))

            // End-to-end 2-tier CrossBorderTrustFramework resolution using the real HTTPS LoteHttpClient
            val euLotlJws = codec.signLote(
                document = LoteDocument(
                    schemeInformation = LoteSchemeInformation(
                        listType = LoteListTypes.EU_LOTL,
                        schemeTerritory = "EU",
                        schemeOperatorName = "EU Loopback Commission",
                        listIssueDateTime = issueTime,
                        nextUpdate = nextUpdate,
                        sequenceNumber = 1L,
                        pointersToOtherLotes = listOf(
                            LotePointer(deHttpsUri.toString(), "DE", listOf(deOpCert.encoded)),
                        ),
                    ),
                ),
                signerKey = euOpPair.private,
                signerCertChain = listOf(euOpCert),
                signingTime = issueTime,
            )
            val framework = CrossBorderTrustFramework(codec, client)
            val resolved = framework.resolveFromLotl(euLotlJws, listOf(euOpCert), now)
            check(resolved.memberStateLotes.keys == setOf("DE"))
            check(notModifiedHits.get() == 2)

            val verified = framework.verifyEntityCertificate(
                leafCert = dePidCert,
                expectedServiceType = LoteEntityServiceType.PID_PROVIDER,
                expectedTerritoryOrNull = "DE",
                now = now,
            )
            check(verified.entity.entityId == "urn:eudi:de:pid:loopback")
        }

        // 4. Response size cap rejection (via bounded BodySubscriber)
        LoteHttpClient(
            sslContext = sslContext,
            maxResponseBytes = 512,
            allowLoopbackForTest = true,
        ).use { smallClient ->
            expectLoteRefusal(LoteRefusalReason.RESPONSE_TOO_LARGE) {
                smallClient.fetch(oversizedUri)
            }
        }
    } finally {
        server.stop(0)
    }
}

private fun expectLoteRefusal(expected: LoteRefusalReason, block: () -> Unit) {
    try {
        block()
    } catch (failure: LoteVerificationException) {
        check(failure.reason == expected) {
            "expected refusal $expected, got ${failure.reason}: ${failure.message}"
        }
        return
    }
    error("expected LoteVerificationException($expected) but succeeded")
}

private fun generateEcKeyPair(curve: String): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec(curve), SecureRandom())
    generateKeyPair()
}

private fun generateRsaKeyPair(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").run {
    initialize(bits, SecureRandom())
    generateKeyPair()
}

private fun issueCert(
    subject: String,
    subjectKey: KeyPair,
    issuerCert: X509Certificate?,
    issuerKey: KeyPair,
    notBefore: Instant,
    notAfter: Instant,
    isCa: Boolean,
    sigAlg: String = "SHA256withECDSA",
    sanIp: String? = null,
    tslSigningEku: Boolean = !isCa && sanIp == null,
): X509Certificate {
    val subjectName = X500Name(subject)
    val issuerName = issuerCert?.let { X500Name.getInstance(it.subjectX500Principal.encoded) } ?: subjectName
    val builder = JcaX509v3CertificateBuilder(
        issuerName,
        BigInteger.valueOf(SERIAL_SEQ.incrementAndGet()),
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
    if (tslSigningEku) {
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(TSL_SIGNING_EKU_OID))),
        )
    }
    val signer = JcaContentSignerBuilder(sigAlg).build(issuerKey.private)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

private fun buildLoopbackSslContext(keyPair: KeyPair, cert: X509Certificate): SSLContext {
    val password = "test-lote-tls".toCharArray()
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
