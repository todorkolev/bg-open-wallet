package bg.openwallet.synthetic.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ProximityVerifierTest {
    @get:Rule val sandbox = TemporaryFolder()

    private val pair = p256KeyPair()
    private val key = object : ReaderAuthKey {
        override val publicKey = pair.public
        override fun signEs256Der(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(message)
            sign()
        }
    }
    private val registration = SyntheticReaderRegistration.issue("test-keystore-alias", key.publicKey)
    private val keys = ReaderAuthKeyStore { alias -> key.takeIf { alias == registration.current.alias } }

    @Test fun exchangesOneAuthenticatedProofOrAnAuthenticatedEmptyResponse() {
        val stages = mutableListOf<ExchangeStage>()
        val verifier = SyntheticProximityVerifier(keys, registration)
        assertEquals(
            CompletedCheck(CheckOutcome.Verified(true), ExchangeStage.READER_AUTH_VERIFIED, true),
            verifier.check(ProximityFixture.ADULT, stages::add),
        )
        assertEquals(
            listOf(ExchangeStage.ENGAGEMENT_PARSED, ExchangeStage.SESSION_ESTABLISHED, ExchangeStage.READER_AUTH_VERIFIED),
            stages,
        )
        assertEquals(
            CompletedCheck(CheckOutcome.Verified(false), ExchangeStage.READER_AUTH_VERIFIED, true),
            verifier.check(ProximityFixture.UNDER_18),
        )
    }

    @Test fun refusesForeignCredentialIssuerAfterReaderAuthentication() {
        val verifier = SyntheticProximityVerifier(keys, registration, fixtureIssuer = p256KeyPair().private)
        assertEquals(
            CompletedCheck(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), ExchangeStage.READER_AUTH_VERIFIED, true),
            verifier.check(ProximityFixture.ADULT),
        )
    }

    @Test fun rejectsAnUnboundIssuerItemAndUncertifiedDeviceKey() {
        val issuer = p256KeyPair()
        val device = p256KeyPair()
        val uncertifiedDevice = p256KeyPair()
        val now = Instant.now()
        ProximitySessionEraser().use { eraser ->
            val wire = ProximityWire(eraser)
            val transcript = byteArrayOf(0x80.toByte())
            val authentication = wire.deviceAuthentication(transcript)
            val credential = wire.issueFixtureCredential(device.public as ECPublicKey, issuer.private, now)
            val proof = FixtureAgeProof(credential, CoseSign1.signDetached(device.private, authentication))
            wire.verifyAgeProof(proof, issuer.public, authentication, now)

            val changedItem = credential.item.copyOf().apply {
                // Change the issuer item's random salt and keep the disclosed Boolean and structure intact.
                val saltHead = indexOf(0x50.toByte())
                this[saltHead + 1] = (this[saltHead + 1].toInt() xor 1).toByte()
            }
            assertThrows(IllegalArgumentException::class.java) {
                wire.verifyAgeProof(proof.copy(credential = credential.copy(item = changedItem)), issuer.public, authentication, now)
            }
            val wrongSignature = CoseSign1.signDetached(uncertifiedDevice.private, authentication)
            assertThrows(IllegalArgumentException::class.java) {
                wire.verifyAgeProof(proof.copy(deviceSignature = wrongSignature), issuer.public, authentication, now)
            }
        }
    }

    @Test fun acceptsOnlyTheSixteenByteBleUuidOption() {
        val wallet = WalletOwnedMdocEngagement.start()
        ProximitySessionEraser().use { eraser ->
            val wire = ProximityWire(eraser)
            val parsed = wire.parseQr(wallet.qrUri)
            assertEquals(wallet.bleServiceUuid, parsed.bleServiceUuid.toString())
            val bytes = wallet.encodedDeviceEngagement
            assertEquals(0x0a.toByte(), bytes[bytes.size - 18])
            assertEquals(0x50.toByte(), bytes[bytes.size - 17])
            val prefix = bytes.copyOf(bytes.size - 17)
            fun asQr(option: ByteArray) = "mdoc:" + Base64.getUrlEncoder().withoutPadding().encodeToString(prefix + option)
            assertThrows(IllegalArgumentException::class.java) {
                wire.parseQr(asQr(CborEncoding.text(wallet.bleServiceUuid)))
            }
            assertThrows(IllegalArgumentException::class.java) {
                wire.parseQr(asQr(CborEncoding.bytes(ByteArray(15))))
            }
        }
    }

    @Test fun refusesEachReaderAuthFixtureAfterSessionSetup() {
        val verifier = SyntheticProximityVerifier(keys, registration)
        val refusals = mapOf(
            ProximityFixture.READER_AUTH_UNSET to RefusalCode.READER_AUTH_UNSET,
            ProximityFixture.NULL_CERTIFICATE to RefusalCode.READER_CERTIFICATE_MISSING,
            ProximityFixture.FOREIGN_ROOT to RefusalCode.READER_CERTIFICATE_FOREIGN_ROOT,
            ProximityFixture.EXPIRED_CERTIFICATE to RefusalCode.READER_CERTIFICATE_EXPIRED,
        )
        refusals.forEach { (fixture, reason) ->
            assertEquals(
                CompletedCheck(CheckOutcome.Refused(reason), ExchangeStage.SESSION_ESTABLISHED, true),
                verifier.check(fixture),
            )
        }
    }

    @Test fun refusesARegistrationWithoutItsExactKey() {
        val unavailable = SyntheticProximityVerifier(ReaderAuthKeyStore { null }, registration)
        val wrongRegistration = SyntheticReaderRegistration.issue(registration.current.alias, p256KeyPair().public)
        val mismatched = SyntheticProximityVerifier(keys, wrongRegistration)
        assertEquals(CheckOutcome.Refused(RefusalCode.READER_KEY_UNAVAILABLE), unavailable.check(ProximityFixture.ADULT).outcome)
        assertEquals(CheckOutcome.Refused(RefusalCode.READER_KEY_MISMATCH), mismatched.check(ProximityFixture.ADULT).outcome)
    }

    @Test fun erasesActualReaderBuffersBeforePublishingAndLeavesNoFixtureFiles() {
        assertErasure()
    }

    @Test fun theSameErasureCheckFailsWhenResponseZeroizationIsBypassed() {
        assertErasure()
        val failure = assertThrows(IllegalStateException::class.java) { assertErasure(skip = BufferKind.RESPONSE) }
        assertEquals("Proximity erasure failed", failure.message)
    }

    private fun assertErasure(skip: BufferKind? = null) {
        val inspected = mutableListOf<ErasableByteBuffer>()
        val verifier = SyntheticProximityVerifier(keys, registration) {
            ProximitySessionEraser { buffer ->
                if (buffer.kind != BufferKind.TEMPORARY) {
                    assertFalse("Expected live ${buffer.kind} bytes before erasure", buffer.isErased())
                    inspected += buffer
                }
                if (buffer.kind != skip) buffer.erase()
            }
        }
        val storeSurfaces = listOf("files", "cache", "databases", "shared_prefs").map(sandbox::newFolder)
        try {
            assertEquals(CheckOutcome.Verified(true), verifier.check(ProximityFixture.ADULT).outcome)
            assertEquals(
                setOf(BufferKind.ENGAGEMENT, BufferKind.TRANSCRIPT, BufferKind.RESPONSE),
                inspected.map { it.kind }.toSet(),
            )
            assertTrue(inspected.all(ErasableByteBuffer::isErased))
            assertTrue(storeSurfaces.all { it.listFiles()!!.isEmpty() })
        } finally {
            storeSurfaces.forEach { it.deleteRecursively() }
        }
    }
}
