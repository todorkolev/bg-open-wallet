package bg.openwallet.synthetic.verifier.proximity

import java.security.Signature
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
