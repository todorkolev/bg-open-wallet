package bg.openwallet.verifier

import android.app.Application
import android.bluetooth.BluetoothGatt
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.verifier.proximity.CameraQrEngagementScanner
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.Iso18013BleCentralFramer
import bg.openwallet.verifier.proximity.Iso18013BleCentralTransport
import bg.openwallet.verifier.proximity.Iso18013DeviceResponseVerifier
import bg.openwallet.verifier.proximity.Iso18013HandoverSelect
import bg.openwallet.verifier.proximity.Iso18013NfcApduExchange
import bg.openwallet.verifier.proximity.ReaderAuthKey
import bg.openwallet.verifier.proximity.ReaderAuthKeyStore
import bg.openwallet.verifier.proximity.ReaderRequestSigner
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.ScannedMdocQrEngagement
import bg.openwallet.verifier.proximity.VerifierEphemeralMdocSession
import bg.openwallet.verifier.proximity.VerifierMdocQrParser
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.VerifierQrDecoder
import bg.openwallet.verifier.proximity.VerifierRadioStatus
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import kotlinx.coroutines.flow.first
import org.junit.Test

class ProximityTransportTest {
    /** Software stand-in for the Android Keystore reader key (only public key + sign cross the boundary). */
    private class SoftwareReaderKeys : ReaderAuthKeyStore {
        private val pair = java.security.KeyPairGenerator.getInstance("EC").run {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }

        override fun open(alias: String): ReaderAuthKey = object : ReaderAuthKey {
            override val publicKey: java.security.PublicKey = pair.public
            override fun signEs256Der(message: ByteArray): ByteArray =
                java.security.Signature.getInstance("SHA256withECDSA").run {
                    initSign(pair.private)
                    update(message)
                    sign()
                }
        }
    }

    private val readerSigner = ReaderRequestSigner.synthetic(SoftwareReaderKeys(), "test-reader")
    private val signRequest: (ByteArray) -> ByteArray = { transcript -> readerSigner.signedAgeDeviceRequest(transcript) }

    @Test
    fun bleCentralFramerChunksReassemblesAndVerifiesIdent() {
        val payload = ByteArray(1111) { ((it * 19 + 7) and 0xFF).toByte() }
        for (mtu in listOf(23, 185, 512)) {
            val frames = Iso18013BleCentralFramer.chunk(payload, mtu)
            assertTrue(frames.size >= 3)
            val reassembler = Iso18013BleCentralFramer.Reassembler()
            var output: ByteArray? = null
            for (index in frames.indices) {
                val piece = reassembler.append(frames[index])
                if (index < frames.lastIndex) assertNull(piece) else output = piece
            }
            assertArrayEquals(payload, output)
        }

        val eDeviceKey = ByteArray(65) { (it + 11).toByte() }
        val expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(eDeviceKey)
        assertEquals(16, expectedIdent.size)
        assertTrue(Iso18013BleCentralFramer.verifyBleIdent(expectedIdent, eDeviceKey))

        val tampered = expectedIdent.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(Iso18013BleCentralFramer.verifyBleIdent(tampered, eDeviceKey))
        assertFalse(Iso18013BleCentralFramer.verifyBleIdent(ByteArray(8), eDeviceKey))

        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleCentralFramer.chunk(ByteArray(Iso18013BleCentralFramer.MAX_MESSAGE_BYTES + 1), 512)
        }
    }

    @Test
    fun nfcReaderReadsChunkedHandoverSelectAndExtractsBleUuidAndEngagementCbor() {
        val expectedUuid = UUID.fromString("45EFEF74-2B2C-4837-A9A3-B0E1D05A6917")
        val expectedCbor = ByteArray(96) { ((it + 3) and 0xFF).toByte() }
        val ndefMessage = buildTestHandoverSelect(expectedUuid, expectedCbor)
        val ndefFile = byteArrayOf(
            ((ndefMessage.size ushr 8) and 0xFF).toByte(),
            (ndefMessage.size and 0xFF).toByte(),
        ) + ndefMessage

        // Capability Container with small MLe=32 to force multi-chunk READ BINARY
        val cc = byteArrayOf(
            0x00, 0x0F,
            0x20,
            0x00, 0x20, // MLe = 32 bytes
            0x00, 0x20,
            0x04, 0x06,
            0xE1.toByte(), 0x04,
            0x7F, 0xFF.toByte(),
            0x00, 0xFF.toByte(),
        )

        var selected = ""
        var readBinaryCount = 0
        val handover = Iso18013NfcApduExchange.readHandoverSelect { apdu ->
            val ins = apdu[1].toInt() and 0xFF
            val p1 = apdu[2].toInt() and 0xFF
            val p2 = apdu[3].toInt() and 0xFF
            when (ins) {
                0xA4 -> {
                    val lc = apdu[4].toInt() and 0xFF
                    val data = apdu.copyOfRange(5, 5 + lc)
                    when {
                        p1 == 0x04 && data.contentEquals(Iso18013NfcApduExchange.NDEF_APP_AID) -> {
                            selected = "APP"
                            byteArrayOf(0x90.toByte(), 0x00)
                        }
                        p1 == 0x00 && data.contentEquals(Iso18013NfcApduExchange.CC_FILE_ID) -> {
                            selected = "CC"
                            byteArrayOf(0x90.toByte(), 0x00)
                        }
                        p1 == 0x00 && data.contentEquals(byteArrayOf(0xE1.toByte(), 0x04)) -> {
                            selected = "NDEF"
                            byteArrayOf(0x90.toByte(), 0x00)
                        }
                        else -> byteArrayOf(0x6A, 0x82.toByte())
                    }
                }
                0xB0 -> {
                    readBinaryCount++
                    val offset = (p1 shl 8) or p2
                    val le = apdu[4].toInt() and 0xFF
                    val file = if (selected == "CC") cc else ndefFile
                    val slice = file.copyOfRange(offset, minOf(offset + le, file.size))
                    slice + byteArrayOf(0x90.toByte(), 0x00)
                }
                else -> byteArrayOf(0x6D, 0x00)
            }
        }

        assertEquals(expectedUuid, handover.bleServiceUuid)
        assertArrayEquals(expectedCbor, handover.deviceEngagementCbor)
        assertArrayEquals(ndefMessage, handover.rawNdefMessage)
        assertTrue("Expected multi-chunk READ BINARY calls", readBinaryCount >= 5)

        // Tag returning 6A82 fails cleanly
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013NfcApduExchange.readHandoverSelect { byteArrayOf(0x6A, 0x82.toByte()) }
        }
    }

    @Test
    fun qrAndSessionRejectMissingAndUnsupportedEngagementVersions() {
        val wallet = WalletOwnedMdocEngagement.start()
        val engagement = wallet.encodedDeviceEngagement
        val qr = VerifierMdocQrParser.parse(wallet.qrUri)
        val wrongVersion = engagement.copyOf().apply { this[5] = '1'.code.toByte() }
        val missingVersion = byteArrayOf(0xa2.toByte()) + engagement.copyOfRange(6, engagement.size)
        val nonTextVersion = byteArrayOf(0xa3.toByte(), 0, 1) + engagement.copyOfRange(6, engagement.size)
        listOf(wrongVersion, missingVersion, nonTextVersion).forEach { invalid ->
            val uri = "mdoc:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(invalid)
            assertThrows(IllegalArgumentException::class.java) { VerifierMdocQrParser.parse(uri) }
            assertThrows(IllegalArgumentException::class.java) {
                VerifierEphemeralMdocSession.establish(invalid, qr.eDeviceKeyBytes).close()
            }
        }
        VerifierEphemeralMdocSession.establish(engagement, qr.eDeviceKeyBytes).close()
    }

    @Test
    fun verifierProximityControllerDisablesNfcHandoverAndHandlesMissingBleRadios() {
        val controller = VerifierProximityController(Application(), readerRequestSigner = signRequest)
        val wallet = WalletOwnedMdocEngagement.start()
        val serviceUuid = UUID.fromString(wallet.bleServiceUuid)
        val engagementCbor = wallet.encodedDeviceEngagement.copyOf()
        val rawNdef = buildTestHandoverSelect(serviceUuid, engagementCbor)
        val handover = Iso18013HandoverSelect(serviceUuid, engagementCbor, rawNdef)

        // WAL-004: NFC handover is executable-disabled in QR-only proximity mode; it must be refused and zeroized.
        controller.handleHandoverSelect(handover)
        assertFalse(controller.state.value.handoverDetected)
        assertFalse(controller.hasActiveSessionForTest())
        assertEquals(VerifierRadioStatus.UNAVAILABLE, controller.state.value.nfcStatus)
        assertEquals(VerifierRadioStatus.UNAVAILABLE, controller.state.value.bleStatus)
        assertEquals(RefusalCode.EXCHANGE_FAILED, controller.state.value.refusal)
        assertTrue(engagementCbor.all { it == 0.toByte() })
        assertTrue(rawNdef.all { it == 0.toByte() })

        // QR engagement without BLE permissions reports handoverDetected and BLE permission required.
        val qrWallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(qrWallet.qrUri))
        assertTrue(controller.state.value.handoverDetected)
        assertEquals(VerifierRadioStatus.PERMISSION_REQUIRED, controller.state.value.bleStatus)

        // With BLE permissions granted on JVM/emulator without BLE hardware, falls back cleanly without crashing.
        controller.updateBlePermissions(true)
        val expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(qrWallet.eDeviceKeyBytes)
        assertFalse(controller.connectBleCentral(UUID.fromString(qrWallet.bleServiceUuid), expectedIdent))
        assertEquals(VerifierRadioStatus.UNAVAILABLE, controller.state.value.bleStatus)
        assertFalse(controller.state.value.handoverDetected)
        assertEquals(RefusalCode.EXCHANGE_FAILED, controller.state.value.refusal)

        controller.stopScanning(null)
        assertEquals(RefusalCode.EXCHANGE_FAILED, controller.state.value.refusal)
        assertFalse(controller.isScanningActive)
        assertEquals(VerifierRadioStatus.IDLE, controller.state.value.bleStatus)
        assertEquals(VerifierRadioStatus.IDLE, controller.state.value.nfcStatus)
    }

    @Test
    fun verifierQrAdmissionRejectsBleEngagementWithoutPeripheralServerSupportFlag() {
        val wallet = WalletOwnedMdocEngagement.start()
        val uuid = UUID.fromString(wallet.bleServiceUuid)
        val uuidBytes = ByteBuffer.allocate(16)
            .putLong(uuid.mostSignificantBits)
            .putLong(uuid.leastSignificantBits)
            .array()

        fun buildEngagement(bleOptions: ByteArray): ByteArray = CborEncoding.map(
            CborEncoding.integer(0L) to CborEncoding.text("1.0"),
            CborEncoding.integer(1L) to CborEncoding.array(
                CborEncoding.integer(1L),
                wallet.eDeviceKeyBytes,
            ),
            CborEncoding.integer(2L) to CborEncoding.array(
                CborEncoding.array(
                    CborEncoding.integer(2L),
                    CborEncoding.integer(1L),
                    bleOptions,
                ),
            ),
        )

        // Option 0 missing (only option 10 UUID present) -> MUST be rejected.
        val missingFlagCbor = buildEngagement(
            CborEncoding.map(
                CborEncoding.integer(10L) to CborEncoding.bytes(uuidBytes),
            ),
        )
        val missingFlagQr = "mdoc:" + Base64.getUrlEncoder().withoutPadding().encodeToString(missingFlagCbor)
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleCentralFramer.extractBleServiceUuid(missingFlagCbor)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VerifierMdocQrParser.parse(missingFlagQr)
        }

        // Option 0 explicitly false alongside option 10 UUID -> MUST be rejected.
        val falseFlagCbor = buildEngagement(
            CborEncoding.map(
                CborEncoding.integer(0L) to byteArrayOf(0xF4.toByte()),
                CborEncoding.integer(1L) to byteArrayOf(0xF5.toByte()),
                CborEncoding.integer(10L) to CborEncoding.bytes(uuidBytes),
            ),
        )
        val falseFlagQr = "mdoc:" + Base64.getUrlEncoder().withoutPadding().encodeToString(falseFlagCbor)
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleCentralFramer.extractBleServiceUuid(falseFlagCbor)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VerifierMdocQrParser.parse(falseFlagQr)
        }

        // Even if passed directly into controller, handleScannedQrEngagement refuses without establishing session.
        val controller = VerifierProximityController(Application(), readerRequestSigner = signRequest)
        controller.handleScannedQrEngagement(
            ScannedMdocQrEngagement(uuid, falseFlagCbor.copyOf(), wallet.eDeviceKeyBytes.copyOf()),
        )
        assertFalse(controller.state.value.handoverDetected)
        assertFalse(controller.hasActiveSessionForTest())
        assertEquals(RefusalCode.EXCHANGE_FAILED, controller.state.value.refusal)

        // Control: option 0 == true alongside valid option 10 UUID succeeds.
        val validCbor = buildEngagement(
            CborEncoding.map(
                CborEncoding.integer(0L) to byteArrayOf(0xF5.toByte()),
                CborEncoding.integer(1L) to byteArrayOf(0xF4.toByte()),
                CborEncoding.integer(10L) to CborEncoding.bytes(uuidBytes),
            ),
        )
        assertEquals(uuid, Iso18013BleCentralFramer.extractBleServiceUuid(validCbor))
    }

    @Test
    fun verifierQrAdmissionRejectsOriginInfoAndNonBleRetrievalMethods() {
        val wallet = WalletOwnedMdocEngagement.start()
        val uuid = UUID.fromString(wallet.bleServiceUuid)
        val uuidBytes = ByteBuffer.allocate(16).putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()
        val ble = CborEncoding.array(CborEncoding.integer(2), CborEncoding.integer(1), CborEncoding.map(
            CborEncoding.integer(0) to byteArrayOf(0xf5.toByte()), CborEncoding.integer(10) to CborEncoding.bytes(uuidBytes),
        ))
        val nfc = CborEncoding.array(CborEncoding.integer(1), CborEncoding.integer(1), CborEncoding.map())
        fun engagement(methods: List<ByteArray>, vararg extra: Pair<ByteArray, ByteArray>) = CborEncoding.map(
            CborEncoding.integer(0) to CborEncoding.text("1.0"),
            CborEncoding.integer(1) to CborEncoding.array(CborEncoding.integer(1), wallet.eDeviceKeyBytes),
            CborEncoding.integer(2) to CborEncoding.array(*methods.toTypedArray()),
            *extra,
        )
        for (cbor in listOf(
            engagement(listOf(ble), CborEncoding.integer(3) to CborEncoding.array()),
            engagement(listOf(ble), CborEncoding.integer(4) to CborEncoding.nullValue()),
            engagement(listOf(ble, nfc)), engagement(listOf(nfc, ble)), engagement(listOf(nfc)),
        )) {
            val qr = "mdoc:" + Base64.getUrlEncoder().withoutPadding().encodeToString(cbor)
            assertThrows(IllegalArgumentException::class.java) { VerifierMdocQrParser.parse(qr) }
        }
        assertEquals(uuid, Iso18013BleCentralFramer.extractBleServiceUuid(engagement(listOf(ble))))
    }

    @Test
    fun activeSessionDeadlineAndFailedSendClearTheHandover() = kotlinx.coroutines.runBlocking {
        val controller = VerifierProximityController(Application(), readerRequestSigner = signRequest, sessionDeadlineMillis = 250)
        val wallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(wallet.qrUri))
        val refused = kotlinx.coroutines.withTimeout(5_000) {
            controller.state.first { it.refusal == RefusalCode.EXCHANGE_FAILED }
        }
        assertFalse(refused.handoverDetected)
        assertFalse(controller.hasActiveSessionForTest())
        assertNull(controller.pendingSessionEstablishmentForTest())

        val next = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(next.qrUri))
        assertFalse(controller.sendRequest(byteArrayOf(1)))
        assertFalse(controller.state.value.handoverDetected)
        assertEquals(RefusalCode.EXCHANGE_FAILED, controller.state.value.refusal)
    }

    @Test
    fun walletAndVerifierDeriveByteIdenticalIso18013BleIdentFromRealDeviceEngagement() {
        val wallet = WalletOwnedMdocEngagement.start()
        val extractedEDeviceKey = Iso18013BleCentralFramer.extractEDeviceKeyBytes(wallet.encodedDeviceEngagement)
        assertArrayEquals(wallet.eDeviceKeyBytes, extractedEDeviceKey)
        assertEquals(0xD8.toByte(), extractedEDeviceKey[0])
        assertEquals(0x18.toByte(), extractedEDeviceKey[1])

        val verifierIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(extractedEDeviceKey)
        val walletIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(wallet.eDeviceKeyBytes)
        assertEquals(16, verifierIdent.size)
        assertArrayEquals(walletIdent, verifierIdent)

        // Independently verify against raw ISO/IEC 18013-5 §8.3.3.1.1.3 HKDF-SHA256
        fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }
        val prk = hmac(ByteArray(32), extractedEDeviceKey)
        val okm = hmac(prk, "BLEIdent".toByteArray(Charsets.UTF_8) + byteArrayOf(0x01))
        assertArrayEquals(okm.copyOf(16), verifierIdent)
        assertTrue(Iso18013BleCentralFramer.verifyBleIdent(walletIdent, extractedEDeviceKey))

        // Extracted BLE service UUID matches wallet engagement UUID
        assertEquals(
            UUID.fromString(wallet.bleServiceUuid),
            Iso18013BleCentralFramer.extractBleServiceUuid(wallet.encodedDeviceEngagement),
        )
    }

    @Test
    fun nfcParserRejectsIntegerOverflowPayloadLengthAndOversizedReadBinaryChunk() {
        // Malicious non-short NDEF record with payloadLength = 0x7FFFFF00 (would overflow 32-bit Int addition!)
        val maliciousNdef = byteArrayOf(
            0xC1.toByte(), // MB=1, ME=1, CF=0, SR=0, IL=0, TNF=1
            0x02,          // type length = 2
            0x7F, 0xFF.toByte(), 0xFF.toByte(), 0x00, // payloadLength = 0x7FFFFF00
            0x48, 0x73,    // "Hs"
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013NfcApduExchange.parseHandoverSelectNdef(maliciousNdef)
        }

        // Malicious tag returning more bytes than remaining during READ BINARY
        val cc = byteArrayOf(
            0x00, 0x0F, 0x20, 0x00, 0xFF.toByte(), 0x00, 0xFF.toByte(),
            0x04, 0x06, 0xE1.toByte(), 0x04, 0x7F, 0xFF.toByte(), 0x00, 0xFF.toByte(),
        )
        var step = 0
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013NfcApduExchange.readHandoverSelect { _ ->
                when (step++) {
                    0 -> byteArrayOf(0x90.toByte(), 0x00) // SELECT AID
                    1 -> byteArrayOf(0x90.toByte(), 0x00) // SELECT CC
                    2 -> cc + byteArrayOf(0x90.toByte(), 0x00) // READ CC
                    3 -> byteArrayOf(0x90.toByte(), 0x00) // SELECT NDEF
                    4 -> byteArrayOf(0x00, 0x04, 0x90.toByte(), 0x00) // NLEN = 4
                    else -> ByteArray(10) + byteArrayOf(0x90.toByte(), 0x00) // Oversized chunk (10 > 4)!
                }
            }
        }
    }

    @Test
    fun bleCentralFiresOnConnectedAfterStateStartWriteAndRejectsConcurrentSendRequest() {
        var connectedCount = 0
        val errors = mutableListOf<Throwable>()
        val transport = Iso18013BleCentralTransport(
            context = Application(),
            serviceUuid = UUID.randomUUID(),
            expectedIdent = ByteArray(16) { it.toByte() },
            listener = object : Iso18013BleCentralTransport.Listener {
                override fun onConnected() { connectedCount++ }
                override fun onResponseReceived(payload: ByteArray) {}
                override fun onDisconnected() {}
                override fun onError(error: Throwable) { errors += error }
            },
        )

        // onConnected fires only once when STATE_UUID write completes after STATE_START
        transport.markAwaitingStartAckForTest()
        assertEquals(0, connectedCount)
        transport.handleCharacteristicWriteComplete(
            Iso18013BleCentralFramer.STATE_UUID,
            BluetoothGatt.GATT_SUCCESS,
        ) { true }
        assertEquals(1, connectedCount)

        // Multi-chunk sendRequest rejects concurrent sendRequest until drained
        val sent = mutableListOf<ByteArray>()
        val payload = ByteArray(64) { (it + 7).toByte() }
        assertTrue(transport.enqueueRequest(payload, mtu = 23) { chunk ->
            sent += chunk.copyOf()
            true
        })
        assertFalse("Concurrent sendRequest must be rejected while in-flight",
            transport.enqueueRequest(byteArrayOf(1, 2, 3), mtu = 23) { true })

        repeat(4) {
            transport.handleCharacteristicWriteComplete(
                Iso18013BleCentralFramer.CLIENT2SERVER_UUID,
                BluetoothGatt.GATT_SUCCESS,
            ) { chunk ->
                sent += chunk.copyOf()
                true
            }
        }
        assertTrue(errors.isEmpty())
        val reassembler = Iso18013BleCentralFramer.Reassembler()
        var reassembled: ByteArray? = null
        for (chunk in sent) reassembled = reassembler.append(chunk)
        assertArrayEquals(payload, reassembled)

        // After draining, a subsequent request is accepted; after close(), rejected
        assertTrue(transport.enqueueRequest(byteArrayOf(9, 8, 7), mtu = 23) { true })
        transport.close()
        assertFalse(transport.enqueueRequest(byteArrayOf(1, 2, 3), mtu = 23) { true })
    }

    @Test
    fun verifierAndWalletCompleteIso18013SessionEstablishmentForQrAndNfcHandover() {
        // 1. QR handover (null)
        val qrWallet = WalletOwnedMdocEngagement.start()
        val parsedQr = VerifierMdocQrParser.parse(qrWallet.qrUri)
        VerifierEphemeralMdocSession.establish(
            parsedQr.deviceEngagementCbor,
            parsedQr.eDeviceKeyBytes,
            handoverCbor = null,
        ).use { verifierSession ->
            val requestPlaintext = signRequest(verifierSession.sessionTranscriptCopy())
            val establishment = verifierSession.buildSessionEstablishment(requestPlaintext)
            val holderReply = qrWallet.handleIncomingSessionEstablishment(establishment, handoverCbor = null) { req ->
                assertArrayEquals(requestPlaintext, req)
                CborEncoding.map(
                    CborEncoding.text("status") to CborEncoding.integer(0L),
                    CborEncoding.text("age_over_18") to byteArrayOf(0xF5.toByte()),
                )
            }
            val decryptedReply = verifierSession.decryptDeviceSessionData(holderReply)
            assertTrue(decryptedReply.isNotEmpty())
        }
        parsedQr.wipe()

        // 2. NFC static handover ([HandoverSelectMessage, null])
        val nfcWallet = WalletOwnedMdocEngagement.start()
        val serviceUuid = UUID.fromString(nfcWallet.bleServiceUuid)
        val rawNdef = buildTestHandoverSelect(serviceUuid, nfcWallet.encodedDeviceEngagement)
        val handoverCbor = WalletOwnedMdocEngagement.nfcStaticHandover(rawNdef)
        val eDeviceKey = Iso18013BleCentralFramer.extractEDeviceKeyBytes(nfcWallet.encodedDeviceEngagement)
        VerifierEphemeralMdocSession.establish(
            nfcWallet.encodedDeviceEngagement,
            eDeviceKey,
            handoverCbor = handoverCbor,
        ).use { verifierSession ->
            val establishment = verifierSession.buildSessionEstablishment(signRequest(verifierSession.sessionTranscriptCopy()))
            val holderReply = nfcWallet.handleIncomingSessionEstablishment(establishment, handoverCbor = handoverCbor) {
                CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(0L))
            }
            val decryptedReply = verifierSession.decryptDeviceSessionData(holderReply)
            assertTrue(decryptedReply.isNotEmpty())
        }

        // Stride-safe luma extraction on verifier CameraQrEngagementScanner
        val padded = ByteArray(10 * 4)
        for (row in 0 until 4) {
            for (col in 0 until 6) {
                padded[row * 10 + col] = (row * 6 + col + 1).toByte()
            }
        }
        val packed = CameraQrEngagementScanner.extractPackedLuma(ByteBuffer.wrap(padded), 6, 4, 10, 1)
        assertEquals(24, packed.size)
        for (i in 0 until 24) assertEquals((i + 1).toByte(), packed[i])
    }

    @Test
    fun verifierSessionRejectsCraftedUnsignedAgeCborAndRequiresFullCryptographicProof() {
        val session = VerifierSession()
        val forged = CborEncoding.map(
            CborEncoding.text("age_over_18") to byteArrayOf(0xF5.toByte()),
        )
        assertEquals(14, forged.size)
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val check = session.verifyProximityResponse(
            responsePayload = forged,
            verificationTime = java.time.Instant.now(),
            sessionTranscript = transcript,
        )
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), check.outcome)
        assertTrue(check.sessionBytesErased)
    }

    @Test
    fun verifierProximityControllerDropsUnencryptedFallbackAfterFailedDecryption() {
        val delivered = mutableListOf<Pair<ByteArray, ByteArray>>()
        val controller = VerifierProximityController(Application(), readerRequestSigner = signRequest) { payload, transcript, _ ->
            delivered += payload.copyOf() to transcript.copyOf()
        }
        val wallet = WalletOwnedMdocEngagement.start()
        val parsedQr = VerifierMdocQrParser.parse(wallet.qrUri)

        // Populate activeSession via handleScannedQrEngagement (BLE permissions false so transport stays null)
        controller.handleScannedQrEngagement(parsedQr)
        assertTrue(controller.hasActiveSessionForTest())

        // 1. Corrupted/tampered SessionData fails AES-GCM decryption and clears activeSession
        val badSessionData = CborEncoding.map(
            CborEncoding.text("data") to CborEncoding.bytes(ByteArray(32) { 0x55 }),
        )
        controller.handleIncomingBleResponse(badSessionData)
        assertFalse(controller.hasActiveSessionForTest())
        assertFalse(controller.hasActiveBleTransportForTest())
        assertEquals(VerifierRadioStatus.UNAVAILABLE, controller.state.value.bleStatus)
        assertTrue("Failed decryption must never deliver bytes", delivered.isEmpty())

        // 2. Second unencrypted notification after failed decryption MUST be dropped (no plaintext fallback!)
        val forgedPlaintext = CborEncoding.map(
            CborEncoding.text("age_over_18") to byteArrayOf(0xF5.toByte()),
        )
        controller.handleIncomingBleResponse(forgedPlaintext)
        assertTrue("Second unencrypted notification must never reach VerifierSession", delivered.isEmpty())
        assertTrue("Dropped payload buffer must be zeroized", forgedPlaintext.all { it == 0.toByte() })
    }

    @Test
    fun verifierQrDecoderBlockDataCountsMatchIso18004Table9AcrossAll48Entries() {
        val totalCodewords = intArrayOf(26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466)
        // Indexed by ecBits: 0=M, 1=L, 2=H, 3=Q
        val ecPerBlock = arrayOf(
            intArrayOf(10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22), // M
            intArrayOf(7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24),  // L
            intArrayOf(17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28), // H
            intArrayOf(13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26), // Q
        )
        assertEquals(4, VerifierQrDecoder.BLOCK_DATA_COUNTS.size)
        for (ecBits in 0 until 4) {
            assertEquals(12, VerifierQrDecoder.BLOCK_DATA_COUNTS[ecBits].size)
            for (version in 1..12) {
                val blocks = VerifierQrDecoder.BLOCK_DATA_COUNTS[ecBits][version - 1]
                val computedTotal = blocks.sum() + blocks.size * ecPerBlock[ecBits][version - 1]
                assertEquals(
                    "ISO 18004 Table 9 mismatch at ecBits=$ecBits version=$version",
                    totalCodewords[version - 1],
                    computedTotal,
                )
            }
        }
    }

    @Test
    fun verifierCameraQrScannerIgnoresNonEngagementFramesWithoutFailing() {
        val wallet = WalletOwnedMdocEngagement.start()
        var frameIdx = 0
        val errors = mutableListOf<Throwable>()
        val engagements = mutableListOf<UUID>()
        val scanner = CameraQrEngagementScanner(
            context = Application(),
            frameDecoder = { _, _, _ ->
                when (frameIdx++) {
                    0 -> "https://unrelated.example/not-mdoc"
                    1 -> "mdoc:!!!not-valid-base64!!!"
                    else -> wallet.qrUri
                }
            },
            onEngagement = { scanned ->
                engagements += scanned.bleServiceUuid
                scanned.wipe()
            },
            onError = { errors += it },
            callbackDispatcher = { it.run() },
        )

        val dummyLuma = ByteArray(25 * 25)
        assertFalse(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertFalse(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertTrue("Non-engagement QR frames must not dispatch errors", errors.isEmpty())

        assertTrue(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertEquals(listOf(UUID.fromString(wallet.bleServiceUuid)), engagements)
        assertTrue(errors.isEmpty())
    }

    @Test
    fun liveBleSessionDataWithDeviceMacVerifiesEndToEndThroughControllerAndVerifierSession() {
        // Load bundled age fixture (same IACA root & certified deviceKey used by VerifierSession)
        val props = java.util.Properties().apply {
            requireNotNull(
                Iso18013DeviceResponseVerifier::class.java.getResourceAsStream("service-age-fixture.properties"),
            ).use(::load)
        }
        val b64 = java.util.Base64.getDecoder()
        val issuerSigned = b64.decode(props.getProperty("issuer_signed"))
        val admittedIaca = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(java.io.ByteArrayInputStream(b64.decode(props.getProperty("admitted_iaca"))))
            as java.security.cert.X509Certificate
        val devicePrivateKey = java.security.KeyFactory.getInstance("EC")
            .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(b64.decode(props.getProperty("device_private"))))
        val verificationTime = java.time.Instant.parse(props.getProperty("verification_time"))

        val wallet = WalletOwnedMdocEngagement.start()
        val parsedQr = VerifierMdocQrParser.parse(wallet.qrUri)

        val verifierSession = VerifierSession(scheduleExpiryOverride = {})
        var forwardedKeyPresent = false
        var checkWithoutKey: bg.openwallet.verifier.proximity.CompletedCheck? = null
        var macAcceptedWhenExplicitlyAllowed = false
        val controller = VerifierProximityController(
            context = Application(),
            readerRequestSigner = signRequest,
            onResponsePayload = { payload, transcript, eReaderPrivateKey ->
                forwardedKeyPresent = eReaderPrivateKey != null
                macAcceptedWhenExplicitlyAllowed = Iso18013DeviceResponseVerifier.verifyAgeResponse(
                    deviceResponseCbor = payload,
                    sessionTranscript = transcript,
                    trustedIacaRoots = listOf(admittedIaca),
                    verificationTime = verificationTime,
                    eReaderPrivateKey = eReaderPrivateKey,
                    allowDeviceMac = true,
                    // The packaged synthetic Document Signer predates the DS EKU requirement.
                    requireDsEku = false,
                    requireStatusCheck = false,
                ).ageOver18
                checkWithoutKey = verifierSession.verifyProximityResponse(
                    responsePayload = payload,
                    sessionTranscript = transcript,
                    trustedIacaRoots = listOf(admittedIaca),
                    verificationTime = verificationTime,
                    eReaderPrivateKey = null,
                )
                verifierSession.onProximityResponse(
                    responsePayload = payload,
                    sessionTranscript = transcript,
                    trustedIacaRoots = listOf(admittedIaca),
                    verificationTime = verificationTime,
                    eReaderPrivateKey = eReaderPrivateKey,
                )
            },
        )

        // 1. Verifier scans wallet QR -> establishes VerifierEphemeralMdocSession retaining eReaderPrivateKey
        controller.handleScannedQrEngagement(parsedQr)
        assertTrue(controller.hasActiveSessionForTest())
        val establishment = requireNotNull(controller.pendingSessionEstablishmentForTest())

        // 2. Wallet opens SessionEstablishment, extracts eReaderPublicKey, builds ISO 18013-5 DeviceResponse
        //    authenticated with deviceMac (COSE_Mac0 using EMacKey = HKDF(ECDH(devicePriv, eReaderPub), SHA256(Transcript)))
        val eReaderPub = extractEReaderPublicKeyFromEstablishment(establishment)
        val encryptedSessionData = wallet.openIncomingSessionEstablishment(establishment, handoverCbor = null).use { opened ->
            val transcript = opened.session.sessionTranscript
            val deviceNameSpacesBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(CborEncoding.map())
            val deviceAuthBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
                CborEncoding.array(
                    CborEncoding.text("DeviceAuthentication"),
                    transcript,
                    CborEncoding.text(bg.openwallet.androidwallet.DisclosureMinimizer.AGE_DOCUMENT_TYPE),
                    deviceNameSpacesBytes,
                ),
            )
            val ecdhSecret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
                init(devicePrivateKey)
                doPhase(eReaderPub, true)
                generateSecret()
            }
            val salt = java.security.MessageDigest.getInstance("SHA-256")
                .digest(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(transcript))
            fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(key, "HmacSHA256"))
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
            val deviceResponse = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("documents") to CborEncoding.array(
                    CborEncoding.map(
                        CborEncoding.text("docType") to CborEncoding.text(bg.openwallet.androidwallet.DisclosureMinimizer.AGE_DOCUMENT_TYPE),
                        CborEncoding.text("issuerSigned") to issuerSigned,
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
            opened.session.encryptDeviceResponse(deviceResponse).encoded
        }

        // 3. Deliver live BLE SessionData into VerifierProximityController -> VerifierSession.onProximityResponse
        controller.handleIncomingBleResponse(encryptedSessionData)
        assertTrue("Controller must forward eReaderPrivateKey", forwardedKeyPresent)
        assertFalse("Active session must be cleared after response", controller.hasActiveSessionForTest())
        assertEquals(
            "Without eReaderPrivateKey, deviceMac verification must fail closed",
            CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
            checkWithoutKey?.outcome,
        )
        assertTrue("DeviceMAC verifies cryptographically only with explicit allowDeviceMac=true", macAcceptedWhenExplicitlyAllowed)
        val screen = verifierSession.screen.value as VerifierScreen.Result
        assertEquals(
            "The proximity profile refuses DeviceMAC by default",
            CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
            screen.check.outcome,
        )
        assertTrue(screen.check.sessionBytesErased)

        // 4. Closing VerifierEphemeralMdocSession clears its eReaderPrivateKey reference
        val wallet2 = WalletOwnedMdocEngagement.start()
        val parsedQr2 = VerifierMdocQrParser.parse(wallet2.qrUri)
        val ephemeral = VerifierEphemeralMdocSession.establish(parsedQr2.deviceEngagementCbor, parsedQr2.eDeviceKeyBytes)
        assertTrue(ephemeral.readerPrivateKeyOrNull() != null)
        ephemeral.close()
        assertNull(ephemeral.readerPrivateKeyOrNull())
        parsedQr2.wipe()
    }

    private fun extractEReaderPublicKeyFromEstablishment(establishmentCbor: ByteArray): java.security.PublicKey {
        // SessionEstablishment = {"eReaderKey": #6.24(bstr .cbor COSE_Key), "data": bstr}
        var pos = 0
        fun next(): Int = establishmentCbor[pos++].toInt() and 0xFF
        fun readLen(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> next()
            25 -> (next() shl 8) or next()
            else -> error("Unexpected CBOR length")
        }
        fun readHead(expectedMajor: Int): Int {
            val h = next()
            require(h ushr 5 == expectedMajor)
            return readLen(h and 0x1F)
        }
        fun readBytes(): ByteArray {
            val len = readHead(2)
            return establishmentCbor.copyOfRange(pos, pos + len).also { pos += len }
        }
        fun readText(): String {
            val len = readHead(3)
            return establishmentCbor.copyOfRange(pos, pos + len).toString(Charsets.UTF_8).also { pos += len }
        }
        val count = readHead(5)
        var eReaderKeyCose: ByteArray? = null
        repeat(count) {
            val key = readText()
            if (key == "eReaderKey") {
                require(readHead(6) == 24)
                eReaderKeyCose = readBytes()
            } else {
                readBytes()
            }
        }
        val cose = requireNotNull(eReaderKeyCose)
        var cpos = 0
        fun cnext(): Int = cose[cpos++].toInt() and 0xFF
        fun clen(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> cnext()
            else -> error("Unexpected COSE length")
        }
        fun cint(): Int {
            val h = cnext()
            val v = clen(h and 0x1F)
            return if (h ushr 5 == 0) v else -1 - v
        }
        fun cbytes(): ByteArray {
            val h = cnext()
            require(h ushr 5 == 2)
            val l = clen(h and 0x1F)
            return cose.copyOfRange(cpos, cpos + l).also { cpos += l }
        }
        val mapLen = clen(cnext() and 0x1F)
        var x: ByteArray? = null
        var y: ByteArray? = null
        repeat(mapLen) {
            when (cint()) {
                -2 -> x = cbytes()
                -3 -> y = cbytes()
                else -> cint()
            }
        }
        val params = java.security.AlgorithmParameters.getInstance("EC").run {
            init(java.security.spec.ECGenParameterSpec("secp256r1"))
            getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        }
        return java.security.KeyFactory.getInstance("EC").generatePublic(
            java.security.spec.ECPublicKeySpec(
                java.security.spec.ECPoint(
                    java.math.BigInteger(1, requireNotNull(x)),
                    java.math.BigInteger(1, requireNotNull(y)),
                ),
                params,
            ),
        )
    }

    private fun buildTestHandoverSelect(serviceUuid: UUID, engagementCbor: ByteArray): ByteArray {
        fun record(mb: Boolean, me: Boolean, tnf: Int, type: String, id: String, payload: ByteArray): ByteArray {
            val typeBytes = type.toByteArray(Charsets.US_ASCII)
            val idBytes = id.toByteArray(Charsets.US_ASCII)
            val sr = payload.size <= 0xFF
            var h = tnf and 0x07
            if (mb) h = h or 0x80
            if (me) h = h or 0x40
            if (sr) h = h or 0x10
            if (idBytes.isNotEmpty()) h = h or 0x08
            return ByteArrayOutputStream().apply {
                write(h)
                write(typeBytes.size)
                if (sr) {
                    write(payload.size)
                } else {
                    write((payload.size ushr 24) and 0xFF)
                    write((payload.size ushr 16) and 0xFF)
                    write((payload.size ushr 8) and 0xFF)
                    write(payload.size and 0xFF)
                }
                if (idBytes.isNotEmpty()) write(idBytes.size)
                write(typeBytes)
                write(idBytes)
                write(payload)
            }.toByteArray()
        }

        val ac = record(true, true, 0x01, "ac", "", byteArrayOf(0x01, 0x01, '0'.code.toByte(), 0x01, 0x04, 'm'.code.toByte(), 'd'.code.toByte(), 'o'.code.toByte(), 'c'.code.toByte()))
        val hs = record(true, false, 0x01, "Hs", "", byteArrayOf(0x15) + ac)
        val leUuid = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN)
            .putLong(serviceUuid.mostSignificantBits)
            .putLong(serviceUuid.leastSignificantBits)
            .array()
            .reversedArray()
        val ble = record(false, false, 0x02, "application/vnd.bluetooth.le.oob", "0", byteArrayOf(0x02, 0x1C, 0x00, 0x11, 0x07) + leUuid)
        val eng = record(false, true, 0x04, "iso.org:18013:deviceengagement", "mdoc", engagementCbor)
        return hs + ble + eng
    }
}
