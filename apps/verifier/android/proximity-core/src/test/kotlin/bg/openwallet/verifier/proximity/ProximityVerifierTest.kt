package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.testing.MdocTestPki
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
        val verifier = SyntheticProximityVerifier(keys, registration, SyntheticAgeHolder.load())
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
        val verifier = SyntheticProximityVerifier(keys, registration, SyntheticAgeHolder.load())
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
        val unavailable = SyntheticProximityVerifier(ReaderAuthKeyStore { null }, registration, SyntheticAgeHolder.load())
        val wrongRegistration = SyntheticReaderRegistration.issue(registration.current.alias, p256KeyPair().public)
        val mismatched = SyntheticProximityVerifier(keys, wrongRegistration, SyntheticAgeHolder.load())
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
        val verifier = SyntheticProximityVerifier(keys, registration, SyntheticAgeHolder.load()) {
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

    @Test fun deviceResponseVerifierRejectsCraftedUnsignedCborAndAcceptsSignedIso18013DeviceResponse() {
        // The packaged synthetic SVC-ATTEST fixture predates the DS EKU profile, so these replays opt out explicitly.
        val holder = SyntheticAgeHolder.load()
        val transcript = CborEncoding.array(
            byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(byteArrayOf(0xA0.toByte())),
            byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(byteArrayOf(0xA0.toByte())),
            CborEncoding.nullValue(),
        )
        // 1. Raw 14-byte crafted unsigned CBOR {"age_over_18": true} MUST be rejected!
        val forged = CborEncoding.map(
            CborEncoding.text("age_over_18") to byteArrayOf(0xF5.toByte()),
        )
        assertEquals(14, forged.size)
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = forged,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(holder.admittedIaca),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }

        // 2. Build a genuinely signed ISO/IEC 18013-5 DeviceResponse using holder's real IssuerSigned + DeviceSignature
        val deviceNameSpacesBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(CborEncoding.map())
        val deviceAuthBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
            CborEncoding.array(
                CborEncoding.text("DeviceAuthentication"),
                transcript,
                CborEncoding.text(AGE_DOCUMENT),
                deviceNameSpacesBytes,
            ),
        )
        val deviceSignature = holder.deviceKey.sign(deviceAuthBytes)
        val signedDeviceResponse = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("documents") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                    CborEncoding.text("issuerSigned") to holder.issuerSigned(),
                    CborEncoding.text("deviceSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                        CborEncoding.text("deviceAuth") to CborEncoding.map(
                            CborEncoding.text("deviceSignature") to deviceSignature,
                        ),
                    ),
                ),
            ),
            CborEncoding.text("status") to CborEncoding.integer(0L),
        )

        val verified = Iso18013DeviceResponseVerifier.verifyAgeResponse(
            deviceResponseCbor = signedDeviceResponse,
            sessionTranscript = transcript,
            trustedIacaRoots = listOf(holder.admittedIaca),
            verificationTime = holder.verificationTime,
            requireDsEku = false,
            requireStatusCheck = false,
        )
        assertEquals(AGE_DOCUMENT, verified.docType)
        assertTrue(verified.ageOver18)

        // 3. Reject when bound to a different SessionTranscript
        val otherTranscript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = signedDeviceResponse,
                sessionTranscript = otherTranscript,
                trustedIacaRoots = listOf(holder.admittedIaca),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }

        // 4. Reject when MSO validity window has expired
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = signedDeviceResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(holder.admittedIaca),
                verificationTime = holder.verificationTime.plusSeconds(3_600),
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }

        // 5. An empty trust list is an explicit "unconfigured" refusal; a foreign root is a verification failure.
        assertThrows(IacaTrustUnconfigured::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = signedDeviceResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = emptyList(),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }
        val foreignIaca = X509Certificates.parse(
            requireNotNull(javaClass.getResourceAsStream("foreign-iaca.base64")).bufferedReader()
                .use { Base64.getDecoder().decode(it.readText().trim()) },
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = signedDeviceResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(foreignIaca),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }

        // 6. DeviceAuth via deviceMac (COSE_Mac0) bound to SessionTranscript + eReaderPrivateKey
        val readerKeyPair = p256KeyPair()
        val ecdhSecret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
            init(readerKeyPair.private)
            doPhase(holder.deviceKey.publicKey, true)
            generateSecret()
        }
        val salt = java.security.MessageDigest.getInstance("SHA-256")
            .digest(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(transcript))
        fun hmac(key: ByteArray, data: ByteArray): ByteArray = javax.crypto.Mac.getInstance("HmacSHA256").run {
            init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }
        val emacKey = hmac(hmac(salt, ecdhSecret), "EMacKey\u0001".toByteArray(Charsets.US_ASCII))
        val macProtected = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(5L))
        val macStructure = CborEncoding.array(
            CborEncoding.text("MAC0"),
            CborEncoding.bytes(macProtected),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(deviceAuthBytes),
        )
        val deviceMac = CborEncoding.array(
            CborEncoding.bytes(macProtected),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(hmac(emacKey, macStructure)),
        )
        val macDeviceResponse = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("documents") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                    CborEncoding.text("issuerSigned") to holder.issuerSigned(),
                    CborEncoding.text("deviceSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                        CborEncoding.text("deviceAuth") to CborEncoding.map(
                            CborEncoding.text("deviceMac") to deviceMac,
                        ),
                    ),
                ),
            ),
            CborEncoding.text("status") to CborEncoding.integer(0L),
        )
        // The strict proximity profile refuses DeviceMAC unless explicitly allowed.
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = macDeviceResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(holder.admittedIaca),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                eReaderPrivateKey = readerKeyPair.private,
                requireStatusCheck = false,
            )
        }
        val verifiedMac = Iso18013DeviceResponseVerifier.verifyAgeResponse(
            deviceResponseCbor = macDeviceResponse,
            sessionTranscript = transcript,
            trustedIacaRoots = listOf(holder.admittedIaca),
            verificationTime = holder.verificationTime,
            requireDsEku = false,
            eReaderPrivateKey = readerKeyPair.private,
            allowDeviceMac = true,
            requireStatusCheck = false,
        )
        assertTrue(verifiedMac.ageOver18)
        // Missing eReaderPrivateKey fails closed for deviceMac
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = macDeviceResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(holder.admittedIaca),
                verificationTime = holder.verificationTime,
                requireDsEku = false,
                eReaderPrivateKey = null,
                allowDeviceMac = true,
                requireStatusCheck = false,
            )
        }
    }

    @Test fun rejectsInvalidIssuerAndDeviceSignedAgeClaims() {
        for ((age, salt, digestId) in listOf(Triple(0xf4, 32, 0), Triple(0xf5, 16, 0), Triple(0xf5, 32, 1))) {
            assertInvalidSignedAge(age, salt, digestId)
        }
    }

    private fun assertInvalidSignedAge(age: Int, salt: Int, digestId: Int) {
        val now = java.time.Instant.now()
        val pki = bg.openwallet.androidwallet.testing.MdocTestPki.create(now)
        val device = p256KeyPair()
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val issuerSigned = bg.openwallet.androidwallet.testing.MdocTestIssuer.issuerSigned(
            pki, AGE_DOCUMENT, AGE_DOCUMENT, listOf("age_over_18" to byteArrayOf(age.toByte())),
            device.public as java.security.interfaces.ECPublicKey, now.minusSeconds(30), now.plusSeconds(60),
            saltBytes = salt, firstDigestId = digestId,
        )
        val request = bg.openwallet.androidwallet.ParsedMdocDeviceRequest(
            docType = AGE_DOCUMENT, requestedElements = mapOf(AGE_DOCUMENT to listOf("age_over_18")),
            version = "1.0", readerAuthPresent = true, readerIdentity = "Test verifier", readerAuthVerified = true,
        )
        val response = bg.openwallet.androidwallet.MdocDeviceResponseBuilder.build(request, issuerSigned, transcript) { bytes ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(device.private)
                update(bytes)
                sign()
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                response, transcript, listOf(pki.iaca), now, requireStatusCheck = false,
            )
        }
    }

    @Test fun deviceResponseVerifierEnforcesOneLeafAndTheMdocProfile() {
        val now = java.time.Instant.parse("2026-12-01T12:00:00Z")
        val notBefore = now.minusSeconds(3600)
        val notAfter = now.plusSeconds(86_400)

        fun derLen(len: Int): ByteArray = when {
            len < 128 -> byteArrayOf(len.toByte())
            len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
            else -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
        }
        fun derTlv(tag: Int, body: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + derLen(body.size) + body
        fun derSeq(vararg items: ByteArray): ByteArray = derTlv(0x30, items.fold(ByteArray(0)) { a, b -> a + b })
        fun derSet(vararg items: ByteArray): ByteArray = derTlv(0x31, items.fold(ByteArray(0)) { a, b -> a + b })
        fun derInt(v: java.math.BigInteger): ByteArray = derTlv(0x02, v.toByteArray())
        fun derBool(v: Boolean): ByteArray = derTlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0x00))
        fun derOctet(v: ByteArray): ByteArray = derTlv(0x04, v)
        fun derBitString(v: ByteArray, unused: Int = 0): ByteArray = derTlv(0x03, byteArrayOf(unused.toByte()) + v)
        fun derUtf8(s: String): ByteArray = derTlv(0x0C, s.toByteArray(Charsets.UTF_8))
        fun derOid(oid: String): ByteArray {
            val parts = oid.split('.').map(String::toInt)
            val out = java.io.ByteArrayOutputStream()
            out.write(parts[0] * 40 + parts[1])
            for (i in 2 until parts.size) {
                var n = parts[i]
                val buf = mutableListOf<Byte>()
                buf += (n and 0x7F).toByte()
                n = n ushr 7
                while (n > 0) {
                    buf += ((n and 0x7F) or 0x80).toByte()
                    n = n ushr 7
                }
                buf.reversed().forEach { out.write(it.toInt()) }
            }
            return derTlv(0x06, out.toByteArray())
        }
        fun derUtc(instant: java.time.Instant): ByteArray {
            val fmt = java.text.SimpleDateFormat("yyMMddHHmmss'Z'", java.util.Locale.US).apply {
                timeZone = java.util.TimeZone.getTimeZone("UTC")
            }
            return derTlv(0x17, fmt.format(java.util.Date.from(instant)).toByteArray(Charsets.US_ASCII))
        }
        fun derName(cn: String): ByteArray = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(cn))))
        fun derExt(oid: String, critical: Boolean, inner: ByteArray): ByteArray =
            if (critical) derSeq(derOid(oid), derBool(true), derOctet(inner))
            else derSeq(derOid(oid), derOctet(inner))

        fun issueCert(
            subjectCn: String,
            issuerCn: String,
            subjectKey: java.security.PublicKey,
            issuerPrivate: java.security.PrivateKey,
            serial: Long,
            isCa: Boolean,
            pathLen: Int? = null,
            ekus: List<String>? = null,
            extraExtensions: List<ByteArray> = emptyList(),
        ): java.security.cert.X509Certificate {
            val algId = derSeq(derOid("1.2.840.10045.4.3.2"))
            val bcInner = when {
                !isCa -> derSeq()
                pathLen != null -> derSeq(derBool(true), derInt(java.math.BigInteger.valueOf(pathLen.toLong())))
                else -> derSeq(derBool(true))
            }
            val kuBits = if (isCa) byteArrayOf(0x04) else byteArrayOf(0x80.toByte())
            val kuUnused = if (isCa) 2 else 7
            val exts = listOfNotNull(
                derExt("2.5.29.19", true, bcInner),
                derExt("2.5.29.15", true, derBitString(kuBits, kuUnused)),
                ekus?.let { oids -> derExt("2.5.29.37", false, derSeq(*oids.map(::derOid).toTypedArray())) },
            ) + extraExtensions
            val tbs = derSeq(
                derTlv(0xA0, derInt(java.math.BigInteger.valueOf(2))),
                derInt(java.math.BigInteger.valueOf(serial)),
                algId,
                derName(issuerCn),
                derSeq(derUtc(notBefore), derUtc(notAfter)),
                derName(subjectCn),
                subjectKey.encoded,
                derTlv(0xA3, derSeq(*exts.toTypedArray())),
            )
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(issuerPrivate)
                update(tbs)
                sign()
            }
            return X509Certificates.parse(derSeq(tbs, algId, derBitString(sig)))
        }

        fun fixed32(value: java.math.BigInteger): ByteArray {
            val raw = value.toByteArray()
            val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
            return ByteArray(32 - unsigned.size) + unsigned
        }

        val rootKey = p256KeyPair()
        val intKey = p256KeyPair()
        val dsKey = p256KeyPair()
        val deviceKey = p256KeyPair()

        val rootPathLen0 = issueCert("Test IACA Root", "Test IACA Root", rootKey.public, rootKey.private, 1, isCa = true, pathLen = 0)
        val rootPathLen1 = issueCert("Test IACA Root", "Test IACA Root", rootKey.public, rootKey.private, 2, isCa = true, pathLen = 1)
        val intermediate = issueCert("Test Intermediate CA", "Test IACA Root", intKey.public, rootKey.private, 3, isCa = true, pathLen = 0)
        val leaf = issueCert(
            "Test DS Leaf", "Test Intermediate CA", dsKey.public, intKey.private, 4, isCa = false,
            ekus = listOf("1.0.18013.5.1.2"),
        )
        val noEkuLeaf = issueCert("Test DS Leaf", "Test IACA Root", dsKey.public, rootKey.private, 7, isCa = false)
        val dsEkuLeaf = issueCert(
            "Test DS Leaf", "Test IACA Root", dsKey.public, rootKey.private, 6, isCa = false,
            ekus = listOf("1.0.18013.5.1.2"),
        )

        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val itemInner = CborEncoding.map(
            CborEncoding.text("digestID") to CborEncoding.integer(0L),
            CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { (it + 1).toByte() }),
            CborEncoding.text("elementIdentifier") to CborEncoding.text("age_over_18"),
            CborEncoding.text("elementValue") to byteArrayOf(0xF5.toByte()),
        )
        val itemTag24 = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(itemInner)
        val itemDigest = java.security.MessageDigest.getInstance("SHA-256").digest(itemTag24)
        // A second, genuinely issuer-signed element that the strict age profile must still refuse to accept.
        val extraItemTag24 = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
            CborEncoding.map(
                CborEncoding.text("digestID") to CborEncoding.integer(1L),
                CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { (it + 33).toByte() }),
                CborEncoding.text("elementIdentifier") to CborEncoding.text("age_over_21"),
                CborEncoding.text("elementValue") to byteArrayOf(0xF5.toByte()),
            ),
        )

        val deviceEcPub = deviceKey.public as java.security.interfaces.ECPublicKey
        val deviceCoseKey = CborEncoding.map(
            CborEncoding.integer(1L) to CborEncoding.integer(2L),
            CborEncoding.integer(-1L) to CborEncoding.integer(1L),
            CborEncoding.integer(-2L) to CborEncoding.bytes(fixed32(deviceEcPub.w.affineX)),
            CborEncoding.integer(-3L) to CborEncoding.bytes(fixed32(deviceEcPub.w.affineY)),
        )
        fun tdate(instant: java.time.Instant): ByteArray = byteArrayOf(0xC0.toByte()) + CborEncoding.text(instant.toString())
        val mso = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
            CborEncoding.text("valueDigests") to CborEncoding.map(
                CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(
                    CborEncoding.integer(0L) to CborEncoding.bytes(itemDigest),
                ),
            ),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(
                CborEncoding.text("deviceKey") to deviceCoseKey,
            ),
            CborEncoding.text("validityInfo") to CborEncoding.map(
                CborEncoding.text("signed") to tdate(notBefore),
                CborEncoding.text("validFrom") to tdate(notBefore),
                CborEncoding.text("validUntil") to tdate(notAfter),
            ),
        )
        val msoPayload = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(mso)
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
        val issuerSigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(msoPayload),
        )
        val issuerSig = bg.openwallet.androidwallet.EcdsaP1363.sign(dsKey.private, issuerSigStructure)

        val deviceNameSpacesBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(CborEncoding.map())
        val deviceAuthBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
            CborEncoding.array(
                CborEncoding.text("DeviceAuthentication"),
                transcript,
                CborEncoding.text(AGE_DOCUMENT),
                deviceNameSpacesBytes,
            ),
        )
        val deviceSig = CoseSign1.signDetached(deviceKey.private, deviceAuthBytes)

        fun buildDeviceResponse(
            x5chain: List<java.security.cert.X509Certificate>,
            items: List<ByteArray> = listOf(itemTag24),
            documentCount: Int = 1,
            forceArray: Boolean = false,
        ): ByteArray {
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(
                    CborEncoding.integer(33L) to if (x5chain.size == 1 && !forceArray) CborEncoding.bytes(x5chain.single().encoded)
                    else CborEncoding.array(*x5chain.map { CborEncoding.bytes(it.encoded) }.toTypedArray()),
                ),
                CborEncoding.bytes(msoPayload),
                CborEncoding.bytes(issuerSig),
            )
            val document = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                CborEncoding.text("issuerSigned") to CborEncoding.map(
                    CborEncoding.text("nameSpaces") to CborEncoding.map(
                        CborEncoding.text(AGE_DOCUMENT) to CborEncoding.array(*items.toTypedArray()),
                    ),
                    CborEncoding.text("issuerAuth") to issuerAuth,
                ),
                CborEncoding.text("deviceSigned") to CborEncoding.map(
                    CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                    CborEncoding.text("deviceAuth") to CborEncoding.map(
                        CborEncoding.text("deviceSignature") to deviceSig,
                    ),
                ),
            )
            return CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("documents") to CborEncoding.array(*List(documentCount) { document }.toTypedArray()),
                CborEncoding.text("status") to CborEncoding.integer(0L),
            )
        }

        // [leaf, intermediate, root(pathLen=0)] MUST be rejected!
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(leaf, intermediate, rootPathLen0)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen0),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }

        // [leaf, intermediate] matched against root(pathLen=0) MUST also be rejected!
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(leaf, intermediate)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen0),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf), forceArray = true),
                sessionTranscript = transcript, trustedIacaRoots = listOf(rootPathLen1), verificationTime = now,
                requireStatusCheck = false,
            )
        }

        // Control: directly issued document-signer leaf.
        val accepted = Iso18013DeviceResponseVerifier.verifyAgeResponse(
            deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf)),
            sessionTranscript = transcript,
            trustedIacaRoots = listOf(rootPathLen1),
            verificationTime = now,
            requireStatusCheck = false,
        )
        assertTrue(accepted.ageOver18)

        // Strict profile: exactly one document.
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf), documentCount = 2),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }
        // Strict profile: only age_over_18, even when the extra element is validly issuer-signed.
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf), items = listOf(itemTag24, extraItemTag24)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }
        val unrelatedFixtureRoot = MdocTestPki.create(now, dsEku = false, name = "Synthetic fixture IACA").iaca
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(noEkuLeaf)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(unrelatedFixtureRoot, rootPathLen1),
                ekuExemptIacaRoots = listOf(unrelatedFixtureRoot),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }
        // DS EKU: the default (required) mode refuses a DS without the mdoc DS EKU; a present but wrong EKU is always refused.
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(noEkuLeaf)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }
        val wrongEkuLeaf = issueCert(
            "Test DS Leaf", "Test IACA Root", dsKey.public, rootKey.private, 5, isCa = false,
            ekus = listOf("1.0.18013.5.1.6"),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(wrongEkuLeaf)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = false,
                requireStatusCheck = false,
            )
        }
        assertTrue(
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            ).ageOver18,
        )

        // Finding 5: Intermediate CA with critical Name Constraints (2.5.29.30) or unknown critical OID MUST be rejected.
        val nameConstraintsInner = derSeq(derTlv(0xA0, derSeq(derTlv(0x82, "example.test".toByteArray(Charsets.US_ASCII)))))
        val criticalNameConstraintsIntermediate = issueCert(
            "Test Intermediate CA", "Test IACA Root", intKey.public, rootKey.private, 8, isCa = true, pathLen = 0,
            extraExtensions = listOf(derExt("2.5.29.30", true, nameConstraintsInner)),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf, criticalNameConstraintsIntermediate)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }
        val unknownCriticalIntermediate = issueCert(
            "Test Intermediate CA", "Test IACA Root", intKey.public, rootKey.private, 9, isCa = true, pathLen = 0,
            extraExtensions = listOf(derExt("1.2.3.4.5.6.7.8.9", true, derOctet(byteArrayOf(1, 2, 3)))),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildDeviceResponse(listOf(dsEkuLeaf, unknownCriticalIntermediate)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }

        // Finding 11: Bare MSO map (missing Tag 24), missing validityInfo.signed, and signed != validFrom MUST be rejected.
        fun buildResponseWithMso(rawPayload: ByteArray): ByteArray {
            val sigStruct = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(rawPayload),
            )
            val sig = bg.openwallet.androidwallet.EcdsaP1363.sign(dsKey.private, sigStruct)
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(
                    CborEncoding.integer(33L) to CborEncoding.array(
                        CborEncoding.bytes(dsEkuLeaf.encoded),
                    ),
                ),
                CborEncoding.bytes(rawPayload),
                CborEncoding.bytes(sig),
            )
            val doc = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                CborEncoding.text("issuerSigned") to CborEncoding.map(
                    CborEncoding.text("nameSpaces") to CborEncoding.map(
                        CborEncoding.text(AGE_DOCUMENT) to CborEncoding.array(itemTag24),
                    ),
                    CborEncoding.text("issuerAuth") to issuerAuth,
                ),
                CborEncoding.text("deviceSigned") to CborEncoding.map(
                    CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                    CborEncoding.text("deviceAuth") to CborEncoding.map(
                        CborEncoding.text("deviceSignature") to deviceSig,
                    ),
                ),
            )
            return CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("documents") to CborEncoding.array(doc),
                CborEncoding.text("status") to CborEncoding.integer(0L),
            )
        }
        // 11a: Bare MSO map (no Tag 24 wrapper)
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildResponseWithMso(mso),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }
        // 11b: Missing validityInfo.signed
        val msoMissingSigned = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
            CborEncoding.text("valueDigests") to CborEncoding.map(
                CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(CborEncoding.integer(0L) to CborEncoding.bytes(itemDigest)),
            ),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(CborEncoding.text("deviceKey") to deviceCoseKey),
            CborEncoding.text("validityInfo") to CborEncoding.map(
                CborEncoding.text("validFrom") to tdate(notBefore),
                CborEncoding.text("validUntil") to tdate(notAfter),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildResponseWithMso(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(msoMissingSigned)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }
        // 11c: validityInfo.signed != validFrom
        val msoMismatchedSigned = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
            CborEncoding.text("valueDigests") to CborEncoding.map(
                CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(CborEncoding.integer(0L) to CborEncoding.bytes(itemDigest)),
            ),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(CborEncoding.text("deviceKey") to deviceCoseKey),
            CborEncoding.text("validityInfo") to CborEncoding.map(
                CborEncoding.text("signed") to tdate(notBefore.plusSeconds(60)),
                CborEncoding.text("validFrom") to tdate(notBefore),
                CborEncoding.text("validUntil") to tdate(notAfter),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = buildResponseWithMso(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(msoMismatchedSigned)),
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }

        // Finding 12a: Non-empty DeviceNameSpaces MUST be rejected under the age-only profile.
        val nonEmptyDeviceNameSpaces = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
            CborEncoding.map(
                CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(
                    CborEncoding.text("extra_device_claim") to byteArrayOf(0xF5.toByte()),
                ),
            ),
        )
        val nonEmptyDeviceAuthBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
            CborEncoding.array(
                CborEncoding.text("DeviceAuthentication"),
                transcript,
                CborEncoding.text(AGE_DOCUMENT),
                nonEmptyDeviceNameSpaces,
            ),
        )
        val nonEmptyDeviceSig = CoseSign1.signDetached(deviceKey.private, nonEmptyDeviceAuthBytes)
        val nonEmptyDeviceNsResponse = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("documents") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                    CborEncoding.text("issuerSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to CborEncoding.map(
                            CborEncoding.text(AGE_DOCUMENT) to CborEncoding.array(itemTag24),
                        ),
                        CborEncoding.text("issuerAuth") to CborEncoding.array(
                            CborEncoding.bytes(protectedHeader),
                            CborEncoding.map(
                                CborEncoding.integer(33L) to CborEncoding.array(
                                    CborEncoding.bytes(dsEkuLeaf.encoded),
                                            ),
                            ),
                            CborEncoding.bytes(msoPayload),
                            CborEncoding.bytes(issuerSig),
                        ),
                    ),
                    CborEncoding.text("deviceSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to nonEmptyDeviceNameSpaces,
                        CborEncoding.text("deviceAuth") to CborEncoding.map(
                            CborEncoding.text("deviceSignature") to nonEmptyDeviceSig,
                        ),
                    ),
                ),
            ),
            CborEncoding.text("status") to CborEncoding.integer(0L),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = nonEmptyDeviceNsResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }

        // Finding 12b: Ambiguous dual deviceSignature + deviceMac MUST be rejected unconditionally.
        val dummyMac0 = CborEncoding.array(
            CborEncoding.bytes(CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(5L))),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(ByteArray(32) { 0x42 }),
        )
        val dualDeviceAuthResponse = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("documents") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                    CborEncoding.text("issuerSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to CborEncoding.map(
                            CborEncoding.text(AGE_DOCUMENT) to CborEncoding.array(itemTag24),
                        ),
                        CborEncoding.text("issuerAuth") to CborEncoding.array(
                            CborEncoding.bytes(protectedHeader),
                            CborEncoding.map(
                                CborEncoding.integer(33L) to CborEncoding.array(
                                    CborEncoding.bytes(dsEkuLeaf.encoded),
                                            ),
                            ),
                            CborEncoding.bytes(msoPayload),
                            CborEncoding.bytes(issuerSig),
                        ),
                    ),
                    CborEncoding.text("deviceSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                        CborEncoding.text("deviceAuth") to CborEncoding.map(
                            CborEncoding.text("deviceSignature") to deviceSig,
                            CborEncoding.text("deviceMac") to dummyMac0,
                        ),
                    ),
                ),
            ),
            CborEncoding.text("status") to CborEncoding.integer(0L),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = dualDeviceAuthResponse,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(rootPathLen1),
                verificationTime = now,
                requireDsEku = true,
                requireStatusCheck = false,
            )
        }
    }
}
