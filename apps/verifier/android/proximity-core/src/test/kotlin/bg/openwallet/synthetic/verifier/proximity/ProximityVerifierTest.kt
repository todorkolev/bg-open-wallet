package bg.openwallet.synthetic.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.X509Certificates
import java.security.GeneralSecurityException
import java.security.Signature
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
        val foreignDer = requireNotNull(javaClass.getResourceAsStream("foreign-iaca.base64")).bufferedReader()
            .use { Base64.getDecoder().decode(it.readText().trim()) }
        val foreign = X509Certificates.parse(foreignDer)
        val holder = SyntheticAgeHolder.load()
        assertEquals(holder.admittedIaca.subjectX500Principal, foreign.subjectX500Principal)
        assertEquals(0, foreign.basicConstraints)
        val verifier = SyntheticProximityVerifier(keys, registration, holder, admittedIaca = foreign)
        assertEquals(
            CompletedCheck(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), ExchangeStage.READER_AUTH_VERIFIED, true),
            verifier.check(ProximityFixture.ADULT),
        )
    }

    @Test fun rejectsAnUnboundIssuerItemAnAlteredMsoAndAnUncertifiedDeviceKey() {
        val holder = SyntheticAgeHolder.load()
        val uncertifiedDevice = p256KeyPair()
        ProximitySessionEraser().use { eraser ->
            val wire = ProximityWire(eraser)
            val transcript = byteArrayOf(0x80.toByte())
            val authentication = wire.deviceAuthentication(transcript)
            val credential = holder.issuerSigned()
            val proof = FixtureAgeProof(credential, holder.deviceKey.sign(authentication))
            fun verify(candidate: FixtureAgeProof) =
                wire.verifyAgeProof(candidate, holder.admittedIaca, authentication, holder.verificationTime)
            verify(proof)

            val changedItem = credential.copyOf().apply {
                val saltPrefix = CborEncoding.text("random") + byteArrayOf(0x58, 0x20)
                val saltStart = offsetOf(saltPrefix) + saltPrefix.size
                this[saltStart] = (this[saltStart].toInt() xor 1).toByte()
            }
            assertThrows(IllegalArgumentException::class.java) {
                verify(proof.copy(issuerSigned = changedItem))
            }
            val changedMso = credential.copyOf().apply {
                this[offsetOf("fixture-list".encodeToByteArray())] = 'F'.code.toByte()
            }
            assertThrows(IllegalArgumentException::class.java) {
                verify(proof.copy(issuerSigned = changedMso))
            }
            val wrongSignature = CoseSign1.signDetached(uncertifiedDevice.private, authentication)
            assertThrows(IllegalArgumentException::class.java) {
                verify(proof.copy(deviceSignature = wrongSignature))
            }
            assertThrows(IllegalArgumentException::class.java) {
                wire.verifyAgeProof(proof, holder.admittedIaca, authentication, holder.verificationTime.plusSeconds(3_600))
            }
            assertThrows(GeneralSecurityException::class.java) {
                wire.verifyAgeProof(proof, holder.admittedIaca, authentication, holder.verificationTime.plusSeconds(40 * 86_400L))
            }
        }
    }

    private fun ByteArray.offsetOf(sequence: ByteArray): Int =
        (0..size - sequence.size).first { start -> sequence.indices.all { this[start + it] == sequence[it] } }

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

    @Test fun hardwareReaderKeyCheckEnforcesSecureHardwareAndGeneratedSigningKey() {
        // API 31+ requires StrongBox or TEE security level, ORIGIN_GENERATED, and PURPOSE_SIGN.
        assertTrue(isHardwareBackedReaderKey(31, false, 2 /* STRONGBOX */, 1 /* GENERATED */, 4 /* SIGN */))
        assertTrue(isHardwareBackedReaderKey(34, false, 1 /* TRUSTED_ENVIRONMENT */, 1, 4))
        assertFalse(isHardwareBackedReaderKey(34, true, 0 /* SOFTWARE */, 1, 4))
        assertFalse(isHardwareBackedReaderKey(34, true, -1 /* UNKNOWN */, 1, 4))
        assertFalse(isHardwareBackedReaderKey(34, true, 2, 2 /* IMPORTED */, 4))
        assertFalse(isHardwareBackedReaderKey(34, true, 2, 1, 8 /* VERIFY only */))

        // API < 31 relies on isInsideSecureHardware alongside ORIGIN_GENERATED and PURPOSE_SIGN.
        assertTrue(isHardwareBackedReaderKey(29, true, -2, 1, 4))
        assertFalse(isHardwareBackedReaderKey(29, false, -2, 1, 4))
        assertFalse(isHardwareBackedReaderKey(29, true, -2, 2, 4))
    }
}
