package bg.openwallet.verifier

import android.app.Application
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestLote
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.CompletedCheck
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderAuthKey
import bg.openwallet.verifier.proximity.ReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.TokenStatusListEvidence
import bg.openwallet.verifier.proximity.VerifierMdocQrParser
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.zip.Deflater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-2 B-C2: full verifier <-> wallet ISO/IEC 18013-5 presentation with real provisioning and
 * trust material — no packaged fixture is involved:
 *
 * - the verifier's reader key issues a PKCS#10 request; a test RP CA certifies it and the chain is
 *   imported through [VerifierReaderProvisioning];
 * - IACA trust comes from an operator-signed LoTE loaded by [VerifierTrustListLoader];
 * - the holder credential is a genuinely signed `IssuerSigned` with an extra, non-requested element;
 * - the wallet admits the ReaderAuth-signed request, discloses only `age_over_18`, signs
 *   `DeviceAuthentication`, and encrypts the response; the controller decrypts and the session
 *   verifies it, including Token Status List evidence.
 */
class ProvisionedReaderEndToEndTest {
    private val now = Instant.now()
    private val statusUri = "https://status.example.test/poa/v1/$poaTestRun/list-1"

    @Test
    fun provisionedReaderAndSignedTrustListCompleteSelectiveAgeDisclosure() {
        // Reader provisioning: CSR -> RP CA -> import.
        val (provisioning, rpRoot, policy) = provisionReader()

        // Signed IACA trust list.
        val operator = TestLote.Operator(now)
        val issuer = MdocTestPki.create(now, dsExtensions = listOf(poaCrlDistributionPointExtension()))
        val trust = VerifierTrustListLoader(listOf(operator.anchor), clock = { now }).load(
            operator.sign(listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))), now.minusSeconds(60), now.plusSeconds(86_400), 3),
        )
        assertEquals(listOf(issuer.iaca), trust.roots)

        // Holder credential bound to the holder's device key.
        val device = TestX509.p256()
        val doc = DisclosureMinimizer.AGE_DOCUMENT_TYPE
        val validFrom = now.minusSeconds(600).truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val validUntil = minOf(validFrom.plusSeconds(30L * 86_400), issuer.ds.notAfter.toInstant(), issuer.iaca.notAfter.toInstant())
        val issuerSigned = MdocTestIssuer.issuerSigned(
            issuer, doc, doc,
            listOf(DisclosureMinimizer.AGE_ATTRIBUTE to MdocTestIssuer.TRUE),
            device.public as ECPublicKey, validFrom, validUntil,
            status = 9L to statusUri,
        )
        val validStatus = TokenStatusListEvidence(statusUri, 1, zlib(ByteArray(8)), now.minusSeconds(60), now.plusSeconds(3_600))
        val revokedStatus = TokenStatusListEvidence(
            statusUri, 1, zlib(ByteArray(8).also { it[1] = 0b10 }), now.minusSeconds(60), now.plusSeconds(3_600),
        )

        val session = VerifierSession(scheduleExpiryOverride = {})
        session.provisionedReaderSigner = { provisioning.signer() }
        session.presentationTimeSource = { now }
        session.trustedIacaSource = { trust.roots }
        session.documentTrustSource = { poaTestTrust(issuer, MdocTestPki.create(now, dsEku = false), "https://status.example.test", now, documentSigningStart = validFrom) }
        session.statusCheckerSource = { { reference, instant, _ -> validStatus.status(reference, instant) } }
        var check: CompletedCheck? = null
        var revokedCheck: CompletedCheck? = null
        var untrustedCheck: CompletedCheck? = null
        val controller = VerifierProximityController(
            context = Application(),
            readerRequestSigner = { transcript -> session.signedReaderRequest(transcript) },
            onResponsePayload = { payload, transcript, eReaderPrivateKey ->
                revokedCheck = session.verifyProximityResponse(payload, transcript, statusChecker = { reference, instant, _ -> revokedStatus.status(reference, instant) })
                untrustedCheck = session.verifyProximityResponse(payload, transcript, trustedIacaRoots = listOf(MdocTestPki.create(now).iaca))
                check = session.verifyProximityResponse(payload, transcript, eReaderPrivateKey = eReaderPrivateKey)
            },
        )

        val wallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(wallet.qrUri))
        assertTrue(controller.hasActiveSessionForTest())
        val establishment = requireNotNull(controller.pendingSessionEstablishmentForTest())

        var disclosed = ByteArray(0)
        val sessionData = wallet.openIncomingSessionEstablishment(establishment, handoverCbor = null).use { opened ->
            val transcript = opened.session.sessionTranscript
            val request = MdocDeviceRequestVerifier.parse(
                opened.deviceRequest,
                transcript,
                trustedReaderRoots = listOf(rpRoot),
                now = now,
                readerAccessPolicy = policy,
            )
            MdocDeviceRequestVerifier.requireAgeProfile(request)
            assertTrue(request.readerAuthVerified)
            assertEquals("Provisioned Age Reader", request.readerIdentity)
            assertFalse(request.anyIntentToRetain)
            val response = MdocDeviceResponseBuilder.build(request, issuerSigned, transcript) { sigStructure ->
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(device.private)
                    update(sigStructure)
                    sign()
                }
            }
            disclosed = response.copyOf()
            opened.session.encryptDeviceResponse(response).encoded
        }
        val text = String(disclosed, Charsets.ISO_8859_1)
        assertTrue(text.contains(DisclosureMinimizer.AGE_ATTRIBUTE))
        assertFalse("non-requested elements are never disclosed", text.contains("resident_city") || text.contains("never-disclosed-city"))

        controller.handleIncomingBleResponse(sessionData)
        assertEquals(CheckOutcome.Verified(ageOver18 = true), check?.outcome)
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED), revokedCheck?.outcome)
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), untrustedCheck?.outcome)
        assertFalse(controller.hasActiveSessionForTest())
    }

    @Test
    fun holderDeclineIsReportedDistinctlyFromTransportFailure() {
        val (provisioning, _, _) = provisionReader()
        val session = VerifierSession(scheduleExpiryOverride = {})
        session.provisionedReaderSigner = { provisioning.signer() }
        val controller = VerifierProximityController(
            context = Application(),
            readerRequestSigner = { transcript -> session.signedReaderRequest(transcript) },
            onResponsePayload = { _, _, _ -> error("no response payload is expected") },
        )
        val wallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(wallet.qrUri))
        requireNotNull(controller.pendingSessionEstablishmentForTest())
        controller.handleIncomingBleResponse(CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(20L)))
        assertEquals(RefusalCode.HOLDER_DECLINED, controller.state.value.refusal)
        assertFalse(controller.hasActiveSessionForTest())
    }

    private fun provisionReader(): Triple<VerifierReaderProvisioning, java.security.cert.X509Certificate, ProximityReaderAccessPolicy> {
        val rpKey = TestX509.p256()
        val rpName = TestX509.name("Test RP Access CA")
        val rpRoot = TestX509.issue(rpName, rpName, rpKey.public, rpKey.private, 1, now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0)
        var policy: ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            SoftwareKeys(),
            MemoryStore(),
            approvedAccessRoots = { listOf(rpRoot) },
            clock = { now },
            readerAccessPolicy = { policy },
        )
        val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Provisioned Age Reader", "Test RP"))
        val readerLeaf = TestX509.issue(
            TestX509.name("Provisioned Age Reader", "Test RP"), rpName, csrKey, rpKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 29L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val crl = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600))
        policy = TestX509.readerAccessPolicy(readerLeaf, crl, now)
        provisioning.importIssuedChain(listOf(readerLeaf.encoded, rpRoot.encoded))
        return Triple(provisioning, rpRoot, policy)
    }

    private fun zlib(data: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(256)
        while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer))
        deflater.end()
        return out.toByteArray()
    }

    private class SoftwareKeys : ReaderProvisioningKeyStore {
        private val pairs = HashMap<String, KeyPair>()
        override fun open(alias: String): ReaderAuthKey? = pairs[alias]?.let(::wrap)
        override fun generate(alias: String): ReaderAuthKey = wrap(pairs.getOrPut(alias) { TestX509.p256() })
        override fun delete(alias: String) {
            pairs.remove(alias)
        }

        private fun wrap(pair: KeyPair) = object : ReaderAuthKey {
            override val publicKey: PublicKey = pair.public
            override fun signEs256Der(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(message)
                sign()
            }
        }
    }

    private class MemoryStore : ProvisioningTextStore {
        private var value: String? = null
        override fun load(): String? = value
        override fun save(value: String) {
            this.value = value
        }
        override fun clear() {
            value = null
        }
    }
}
