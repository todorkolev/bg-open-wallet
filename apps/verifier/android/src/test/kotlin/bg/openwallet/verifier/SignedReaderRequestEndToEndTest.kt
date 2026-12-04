package bg.openwallet.verifier

import android.app.Application
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.MdocReaderRequestBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.Iso18013DeviceResponseVerifier
import bg.openwallet.verifier.proximity.ReaderAuthKey
import bg.openwallet.verifier.proximity.ReaderAuthKeyStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.VerifierEphemeralMdocSession
import bg.openwallet.verifier.proximity.VerifierMdocQrParser
import bg.openwallet.verifier.proximity.VerifierProximityController
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Properties
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression for the Round-1 H3/M2 findings: the verifier transmits only a reader-signed
 * `DeviceRequest` (readerAuth COSE_Sign1 over `ReaderAuthenticationBytes` with `x5chain`), the
 * wallet's strict parser admits it against the configured reader root, and an unsigned request is
 * refused on both sides.
 */
class SignedReaderRequestEndToEndTest {
    private class SoftwareReaderKeys : ReaderAuthKeyStore {
        private val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }

        override fun open(alias: String): ReaderAuthKey? = if (alias != ALIAS) null else object : ReaderAuthKey {
            override val publicKey: PublicKey = pair.public
            override fun signEs256Der(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(message)
                sign()
            }
        }
    }

    private val keys = SoftwareReaderKeys()
    private val signer = ReaderRequestSigner.synthetic(keys, ALIAS)

    private val fixture = Properties().apply {
        requireNotNull(Iso18013DeviceResponseVerifier::class.java.getResourceAsStream("service-age-fixture.properties"))
            .use(::load)
    }
    private val b64 = Base64.getDecoder()
    private val issuerSigned = b64.decode(fixture.getProperty("issuer_signed"))
    private val admittedIaca = CertificateFactory.getInstance("X.509")
        .generateCertificate(b64.decode(fixture.getProperty("admitted_iaca")).inputStream()) as X509Certificate
    private val devicePrivateKey = KeyFactory.getInstance("EC")
        .generatePrivate(PKCS8EncodedKeySpec(b64.decode(fixture.getProperty("device_private"))))
    private val verificationTime = Instant.parse(fixture.getProperty("verification_time"))

    @Test
    fun signedRequestPassesWalletParserAndCompletesStrictAgeCheck() {
        val wallet = WalletOwnedMdocEngagement.start()
        val qr = VerifierMdocQrParser.parse(wallet.qrUri)
        VerifierEphemeralMdocSession.establish(qr.deviceEngagementCbor, qr.eDeviceKeyBytes).use { reader ->
            val signedRequest = signer.signedAgeDeviceRequest(reader.sessionTranscriptCopy())
            val establishment = reader.buildSessionEstablishment(signedRequest)

            val sessionData = wallet.openIncomingSessionEstablishment(establishment).use { opened ->
                assertArrayEquals(signedRequest, opened.deviceRequest)
                val transcript = opened.session.sessionTranscript
                val accessPolicy = TestX509.readerAccessPolicy(signer.readerLeaf, requireNotNull(signer.syntheticCrlDer))
                val request = MdocDeviceRequestVerifier.parse(
                    opened.deviceRequest,
                    transcript,
                    trustedReaderRoots = listOf(signer.trustedRoot),
                    readerAccessPolicy = accessPolicy,
                )
                MdocDeviceRequestVerifier.requireAgeProfile(request)
                assertTrue(request.readerAuthVerified)
                assertEquals("Synthetic Age Check Reader", request.readerIdentity)
                assertEquals(DisclosureMinimizer.AGE_DOCUMENT_TYPE, request.docType)
                assertFalse(request.anyIntentToRetain)

                // A foreign reader root (or an unconfigured wallet) never yields consent.
                val foreignRoot = ReaderRequestSigner.synthetic(SoftwareReaderKeys(), ALIAS).trustedRoot
                assertEquals(
                    MdocRefusalReason.READER_AUTH_INVALID,
                    MdocDeviceRequestVerifier.inspect(
                        opened.deviceRequest,
                        transcript,
                        listOf(foreignRoot),
                        readerAccessPolicy = accessPolicy,
                    ).readerAuthFailure,
                )
                assertEquals(
                    MdocRefusalReason.READER_TRUST_UNCONFIGURED,
                    assertThrows(MdocRequestRefused::class.java) {
                        MdocDeviceRequestVerifier.parse(opened.deviceRequest, transcript, emptyList(), readerAccessPolicy = accessPolicy)
                    }.reason,
                )

                val response = MdocDeviceResponseBuilder.build(request, issuerSigned, transcript) { sigStructure ->
                    Signature.getInstance("SHA256withECDSA").run {
                        initSign(devicePrivateKey)
                        update(sigStructure)
                        sign()
                    }
                }
                opened.session.encryptDeviceResponse(response).encoded
            }

            val deviceResponse = reader.decryptDeviceSessionData(sessionData)
            val verified = Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = deviceResponse,
                sessionTranscript = reader.sessionTranscriptCopy(),
                trustedIacaRoots = listOf(admittedIaca),
                verificationTime = verificationTime,
                // The packaged synthetic Document Signer predates the DS EKU requirement.
                requireDsEku = false,
                requireStatusCheck = false,
            )
            assertEquals(DisclosureMinimizer.AGE_DOCUMENT_TYPE, verified.docType)
            assertTrue(verified.ageOver18)
        }
        qr.wipe()
    }

    @Test
    fun unsignedRequestIsRejectedByWalletParserAndNeverSentByVerifier() {
        val wallet = WalletOwnedMdocEngagement.start()
        val qr = VerifierMdocQrParser.parse(wallet.qrUri)
        VerifierEphemeralMdocSession.establish(qr.deviceEngagementCbor, qr.eDeviceKeyBytes).use { reader ->
            val transcript = reader.sessionTranscriptCopy()
            val items = MdocReaderRequestBuilder.itemsRequestBytes(
                DisclosureMinimizer.AGE_DOCUMENT_TYPE,
                mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
            )
            val unsigned = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("docRequests") to CborEncoding.array(
                    CborEncoding.map(CborEncoding.text("itemsRequest") to items),
                ),
            )
            val accessPolicy = TestX509.readerAccessPolicy(signer.readerLeaf, requireNotNull(signer.syntheticCrlDer))
            assertEquals(
                MdocRefusalReason.READER_AUTH_ABSENT,
                assertThrows(MdocRequestRefused::class.java) {
                    MdocDeviceRequestVerifier.parse(unsigned, transcript, listOf(signer.trustedRoot), readerAccessPolicy = accessPolicy)
                }.reason,
            )
            assertThrows(IllegalStateException::class.java) { reader.buildSessionEstablishment(unsigned) }

            // A signed request with intentToRetain=true is refused before it can leave the reader.
            val retaining = MdocReaderRequestBuilder.signedDeviceRequest(
                transcript,
                MdocReaderRequestBuilder.itemsRequestBytes(
                    DisclosureMinimizer.AGE_DOCUMENT_TYPE,
                    mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
                    intentToRetain = true,
                ),
                listOf(signer.readerLeaf.encoded),
            ) { message -> requireNotNull(keys.open(ALIAS)).signEs256Der(message) }
            assertThrows(IllegalStateException::class.java) { reader.buildSessionEstablishment(retaining) }
            assertEquals(
                MdocRefusalReason.INTENT_TO_RETAIN,
                assertThrows(MdocRequestRefused::class.java) {
                    MdocDeviceRequestVerifier.parse(retaining, transcript, listOf(signer.trustedRoot), readerAccessPolicy = accessPolicy)
                }.reason,
            )
        }
        qr.wipe()
    }

    @Test
    fun verifierWithoutProvisionedReaderKeyFailsClosed() {
        assertThrows(IllegalArgumentException::class.java) { ReaderRequestSigner.synthetic(keys, "absent-alias") }
        val controller = VerifierProximityController(Application(), readerRequestSigner = null)
        val wallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(wallet.qrUri))
        assertFalse(controller.hasActiveSessionForTest())
        assertNull(controller.pendingSessionEstablishmentForTest())
        assertEquals(RefusalCode.READER_KEY_UNAVAILABLE, controller.state.value.refusal)
    }

    @Test
    fun verifierRejectsTerminalSessionDataWithoutStatus20() {
        val wallet = WalletOwnedMdocEngagement.start()
        val qr = VerifierMdocQrParser.parse(wallet.qrUri)
        VerifierEphemeralMdocSession.establish(qr.deviceEngagementCbor, qr.eDeviceKeyBytes).use { reader ->
            val ciphertext = ByteArray(32) { 7 }
            for (bad in listOf(
                CborEncoding.map(CborEncoding.text("data") to CborEncoding.bytes(ciphertext)),
                CborEncoding.map(
                    CborEncoding.text("data") to CborEncoding.bytes(ciphertext),
                    CborEncoding.text("status") to CborEncoding.integer(0L),
                ),
                CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(20L)),
                CborEncoding.map(
                    CborEncoding.text("data") to CborEncoding.bytes(ciphertext),
                    CborEncoding.text("status") to CborEncoding.integer(20L),
                    CborEncoding.text("extra") to CborEncoding.integer(1L),
                ),
            )) {
                assertThrows(RuntimeException::class.java) { reader.decryptDeviceSessionData(bad) }
            }
        }
        qr.wipe()
    }

    @Test
    fun emptyIacaTrustListIsAnExplicitUnconfiguredRefusal() {
        val session = VerifierSession(scheduleExpiryOverride = {})
        val check = session.verifyProximityResponse(
            responsePayload = CborEncoding.map(CborEncoding.text("version") to CborEncoding.text("1.0")),
            sessionTranscript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue()),
            trustedIacaRoots = emptyList(),
            verificationTime = verificationTime,
            eReaderPrivateKey = null,
        )
        assertEquals(CheckOutcome.Refused(RefusalCode.TRUST_UNCONFIGURED), check.outcome)
    }

    private companion object {
        const val ALIAS = "e2e-reader"
    }
}
